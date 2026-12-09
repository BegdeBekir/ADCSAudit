"""CA configuration (ESC6 / ESC7 / ESC11 / ESC16), DC certificate mapping (ESC10), CA certificate and the MS-RRP codec."""
import argparse
import struct

from test_adcsaudit import AU, DA, DOM, directory, run, sd, tmpl

from adcsaudit import _msrpc as rpc
from adcsaudit import _rrp as rrp
from adcsaudit import _sd as SD
from adcsaudit import cli


class FakeReg:
    def __init__(self, values):
        self.values = values

    def get(self, path, name, default=None):
        return self.values.get((path, name), default)


def audit_obj():
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, timeout=1)
    d = argparse.Namespace(sid=DOM, base="DC=corp,DC=local", config="CN=Configuration,DC=corp,DC=local")
    au = cli.Audit("10.0.0.10", None, d, a)
    au.names = {AU: "Authenticated Users"}
    return au


class CA:
    def __init__(self, cn="CORP-CA", host="ca01.corp.local", der=b""):
        self.d = {"cn": cn, "dNSHostName": host}
        self.der = der

    def get(self, k):
        return self.d.get(k)

    def bytes(self, k):
        return self.der


def test_read_ca_config_paths():
    base = cli.CERTSVC + "\\CORP-CA"
    pol = base + "\\PolicyModules\\CertificateAuthority_MicrosoftDefault.Policy"
    reg = FakeReg({(base, "InterfaceFlags"): 0x641, (base + "\\PolicyModules", "Active"): "CertificateAuthority_MicrosoftDefault.Policy",
                   (pol, "EditFlags"): 0x11014E, (pol, "DisableExtensionList"): [cli.SID_SECURITY_EXT]})
    cfg = cli.Audit.read_ca_config(reg, "CORP-CA")
    assert cfg["interface_flags"] == 0x641 and cfg["edit_flags"] == 0x11014E and cfg["disabled_extensions"] == [cli.SID_SECURITY_EXT]


def test_ca_config_findings_all():
    au = audit_obj()
    sec = SD.build(DA, [SD.Ace(SD.ACCESS_ALLOWED, 0, cli.CA_MANAGE | cli.CA_OFFICER, AU), SD.Ace(SD.ACCESS_ALLOWED, 0, 0x200, AU)])
    row = {}
    au.ca_config_findings(CA(), "ca01.corp.local", {"edit_flags": 0x15014E | cli.EDITF_ATTRIBUTESUBJECTALTNAME2, "interface_flags": 0x41,
                                                    "security": sec, "disabled_extensions": [cli.SID_SECURITY_EXT]}, row)
    f = {x.check: x for x in au.findings}
    assert set(f) == {"adcs-esc6", "adcs-esc7", "adcs-esc11", "adcs-esc16"}
    assert f["adcs-esc7"].severity == "critical" and "ManageCA" in f["adcs-esc7"].detail
    assert f["adcs-esc6"].severity == "high" and f["adcs-esc6"].host == "ca01.corp.local"
    assert row["issues"] == "ESC6, ESC11, ESC7, ESC16"


def test_ca_config_hardened():
    au = audit_obj()
    sec = SD.build(DA, [SD.Ace(SD.ACCESS_ALLOWED, 0, cli.CA_MANAGE, DOM + "-512"), SD.Ace(SD.ACCESS_ALLOWED, 0, 0x200, AU)])
    row = {}
    au.ca_config_findings(CA(), "ca01", {"edit_flags": 0x11014E, "interface_flags": 0x641, "security": sec,
                                         "disabled_extensions": [], "request_disposition": 1}, row)
    assert au.findings == [] and row["issues"] == ""


def test_esc6_pending_is_medium():
    au = audit_obj()
    au.ca_config_findings(CA(), "ca01", {"edit_flags": cli.EDITF_ATTRIBUTESUBJECTALTNAME2, "interface_flags": 0x200,
                                         "request_disposition": 0x100}, {})
    assert [(x.check, x.severity) for x in au.findings] == [("adcs-esc6", "medium")]


def test_mapping_findings():
    au = audit_obj()
    row = {}
    au.mapping_findings(0, 0x1F, row)
    sev = {x.check: x.severity for x in au.findings}
    assert sev == {"adcs-esc10-kdc": "high", "adcs-esc10-schannel": "medium"}
    au2, row2 = audit_obj(), {}
    au2.mapping_findings(None, None, row2)
    assert au2.findings == [] and "full enforcement" in row2["ekus"]


def test_ca_cert_findings(monkeypatch):
    au = audit_obj()
    monkeypatch.setattr(cli.x509, "parse_cert", lambda der: {"key": "RSA", "bits": 1024, "signature": "sha1WithRSAEncryption",
                                                              "not_after": "2020-01-01T00:00:00+00:00", "expired": True,
                                                              "subject": "CN=CORP-CA"})
    au.ca_cert(CA(der=b"x"))
    assert {x.check for x in au.findings} == {"adcs-ca-weak-key", "adcs-ca-weak-signature", "adcs-ca-expired"}
    assert au.rows[-1]["template"] == "(CA certificate)" and "RSA 1024" in au.rows[-1]["ekus"]


def test_registry_errors_leave_a_row(monkeypatch):
    def boom(self, host):
        raise rrp.RegError(5, "OpenKey")
    monkeypatch.setattr(cli.Audit, "registry", boom)
    rows, f, _ = run(monkeypatch, directory([tmpl("User", [cli.CLIENT_AUTH])], ["User"]), no_registry=False)
    cfg = [r for r in rows if r["template"] in ("(CA configuration)", "(certificate mapping)")]
    assert len(cfg) == 2 and all("access denied" in r["ekus"] for r in cfg)
    assert not [c for c in f if c.startswith(("adcs-esc6", "adcs-esc7", "adcs-esc10", "adcs-esc11"))]


# --- MS-RRP codec --------------------------------------------------------------------------------------------------

class FakePipe:
    def __init__(self, replies):
        self.replies, self.sent = list(replies), []

    def call(self, op, stub):
        self.sent.append((op, stub))
        return self.replies.pop(0)


def query_reply(vtype, data, code=0, cb=None):
    w = rpc.W().ptr(True).u32(vtype).ptr(True).u32(len(data)).u32(0).u32(len(data)).raw(data).align(4)
    w.ptr(True).u32(len(data) if cb is None else cb).ptr(True).u32(len(data)).u32(code)
    return w.bytes()


def test_rrp_string_and_open():
    p = FakePipe([b"H" * 20 + b"\x00" * 4, b"K" * 20 + b"\x00" * 4])
    h = rrp.open_hklm(p)
    k = rrp.open_key(p, h, "SYSTEM")
    assert h == b"H" * 20 and k == b"K" * 20
    op, stub = p.sent[1]
    assert op == rrp.OP_OPEN_KEY and stub[:20] == h
    assert struct.unpack_from("<HH", stub, 20) == (14, 14) and "SYSTEM\x00".encode("utf-16-le") in stub
    assert struct.unpack_from("<II", stub, len(stub) - 8) == (0, rrp.KEY_READ)


def test_query_values_and_errors():
    p = FakePipe([query_reply(rrp.REG_DWORD, struct.pack("<I", 0x40000)), query_reply(rrp.REG_SZ, "Pol\x00".encode("utf-16-le")),
                  query_reply(rrp.REG_MULTI_SZ, "a\x00b\x00\x00".encode("utf-16-le")), query_reply(0, b"", code=2)])
    assert rrp.decode(*rrp.query_value(p, b"K" * 20, "EditFlags")) == 0x40000
    assert rrp.decode(*rrp.query_value(p, b"K" * 20, "Active")) == "Pol"
    assert rrp.decode(*rrp.query_value(p, b"K" * 20, "List")) == ["a", "b"]
    try:
        rrp.query_value(p, b"K" * 20, "Missing")
        assert False
    except rrp.RegError as e:
        assert e.code == 2 and "not found" in str(e)


def test_query_value_grows_buffer():
    big = b"\x01" * 6000
    p = FakePipe([query_reply(0, b"", code=rrp.ERROR_MORE_DATA, cb=6000), query_reply(rrp.REG_BINARY, big)])
    assert rrp.query_value(p, b"K" * 20, "Security") == (rrp.REG_BINARY, big)
    assert struct.unpack_from("<I", p.sent[1][1], len(p.sent[1][1]) - 12)[0] == 6000


def test_registry_get_default():
    class R(rrp.Registry):
        def __init__(self):
            self.p, self.hklm, self.keys = FakePipe([b"K" * 20 + b"\x00" * 4, query_reply(0, b"", code=2)]), b"H" * 20, {}
    assert R().get("SYSTEM\\X", "Y", "dflt") == "dflt"
