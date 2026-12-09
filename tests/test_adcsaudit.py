import argparse

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from adcsaudit import _sd as SD
from adcsaudit import cli

BASE = "DC=corp,DC=local"
CFG = "CN=Configuration," + BASE
PKS = "CN=Public Key Services,CN=Services," + CFG
DOM = "S-1-5-21-1-2-3"
DU, DA, AU = DOM + "-513", DOM + "-512", "S-1-5-11"


def sd(enroll=(DU,), extra=()):
    aces = [SD.Ace(SD.ACCESS_ALLOWED, 0, SD.FULL_CONTROL, DA), SD.Ace(SD.ACCESS_ALLOWED, 0, SD.READ_PROP, AU)]
    aces += [SD.Ace(SD.ACCESS_ALLOWED_OBJECT, 0, SD.CONTROL_ACCESS, s, cli.ENROLL) for s in enroll]
    return SD.build(DA, aces + list(extra))


def tmpl(name, ekus, name_flag=0, enroll_flag=0, ra=0, schema=2, sdb=None, policies=()):
    return FakeEntry("CN=%s,CN=Certificate Templates,%s" % (name, PKS), objectClass=["top", "pKICertificateTemplate"], cn=name,
                     **{"msPKI-Certificate-Name-Flag": name_flag, "msPKI-Enrollment-Flag": enroll_flag, "msPKI-RA-Signature": ra,
                        "msPKI-Template-Schema-Version": schema, "pKIExtendedKeyUsage": list(ekus),
                        "msPKI-Certificate-Policy": list(policies), "nTSecurityDescriptor": sdb or sd()})


def directory(templates, published, ca_host="ca01.corp.local", container_extra=()):
    ca = FakeEntry("CN=CORP-CA,CN=Enrollment Services," + PKS, objectClass=["top", "pKIEnrollmentService"], cn="CORP-CA",
                   dNSHostName=ca_host, certificateTemplates=list(published), nTSecurityDescriptor=sd(enroll=(AU,)))
    nt = FakeEntry("CN=NTAuthCertificates," + PKS, objectClass=["certificationAuthority"],
                   nTSecurityDescriptor=SD.build(DA, [SD.Ace(SD.ACCESS_ALLOWED, 0, SD.READ_PROP, AU)] + list(container_extra)))
    oid = FakeEntry("CN=Pol,CN=OID," + PKS, objectClass=["msPKI-Enterprise-Oid"], **{"msPKI-Cert-Template-OID": "1.2.3.4",
                                                                                    "msDS-OIDToGroupLink": "CN=Domain Admins,CN=Users," + BASE})
    return FakeDirectory([FakeEntry(BASE, objectClass=["domain"], objectSid=sid_bytes(DOM)), ca, nt, oid] + templates)


def run(monkeypatch, d, web=(401, ["NTLM"]), **kw):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    calls = []

    def fake_http(host, port, tls, path, timeout):
        calls.append((host, port, tls))
        if tls:
            raise OSError("refused")
        return web
    monkeypatch.setattr(cli, "http_auth", fake_http)
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           no_web=False, all_templates=False, no_registry=True)
    a.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}, calls


def test_esc_matrix(monkeypatch):
    ts = [tmpl("ESC1", [cli.CLIENT_AUTH], name_flag=1), tmpl("ESC2", [cli.ANY_PURPOSE]), tmpl("NoEKU", []),
          tmpl("ESC3", [cli.AGENT]), tmpl("ESC9", [cli.CLIENT_AUTH], enroll_flag=0x80000),
          tmpl("ESC13", [cli.CLIENT_AUTH], policies=["1.2.3.4"]), tmpl("ESC15", ["1.3.6.1.5.5.7.3.1"], name_flag=1, schema=1),
          tmpl("ESC4", ["1.3.6.1.5.5.7.3.1"], sdb=sd(enroll=(DA,), extra=[SD.Ace(SD.ACCESS_ALLOWED, 0, SD.WRITE_DAC, AU)])),
          tmpl("Safe", [cli.CLIENT_AUTH]), tmpl("Approval", [cli.CLIENT_AUTH], name_flag=1, enroll_flag=2),
          tmpl("Signed", [cli.CLIENT_AUTH], name_flag=1, ra=1), tmpl("AdminsOnly", [cli.CLIENT_AUTH], name_flag=1, sdb=sd(enroll=(DA,))),
          tmpl("Unpublished", [cli.CLIENT_AUTH], name_flag=1)]
    names = [t.get("cn") for t in ts if t.get("cn") != "Unpublished"]
    rows, by, _ = run(monkeypatch, directory(ts, names))
    assert by["adcs-esc1"].evidence["templates"] == ["ESC1"]
    assert by["adcs-esc1"].severity == "critical"
    assert sorted(by["adcs-esc2"].evidence["templates"]) == ["ESC2", "NoEKU"]
    assert by["adcs-esc3"].evidence["templates"] == ["ESC3"]
    assert by["adcs-esc4"].evidence["templates"] == ["ESC4"] and "WriteDacl" in by["adcs-esc4"].detail
    assert by["adcs-esc9"].evidence["templates"] == ["ESC9"]
    assert by["adcs-esc13"].evidence["templates"] == ["ESC13"] and "Domain Admins" in by["adcs-esc13"].detail
    assert by["adcs-esc15"].evidence["templates"] == ["ESC15"]
    assert "adcs-esc5" not in by
    assert all(r["template"] != "Unpublished" for r in rows)
    issues = {r["template"]: r["issues"] for r in rows}
    assert issues["Safe"] == issues["Approval"] == issues["Signed"] == issues["AdminsOnly"] == ""


def test_esc8_http_and_https(monkeypatch):
    rows, by, calls = run(monkeypatch, directory([], []))
    assert by["adcs-esc8"].host == "ca01.corp.local" and by["adcs-esc8"].port == 80
    assert ("ca01.corp.local", 443, True) in calls
    rows, by, _ = run(monkeypatch, directory([], []), web=(404, []))
    assert "adcs-esc8" not in by
    rows, by, calls = run(monkeypatch, directory([], []), no_web=True)
    assert calls == []


def test_esc5_container_write(monkeypatch):
    rows, by, _ = run(monkeypatch, directory([], [], container_extra=[SD.Ace(SD.ACCESS_ALLOWED, 0, SD.GENERIC_ALL, DU)]), no_web=True)
    assert "NTAuthCertificates" in by["adcs-esc5"].detail


def test_no_ca(monkeypatch):
    d = FakeDirectory([FakeEntry(BASE, objectClass=["domain"], objectSid=sid_bytes(DOM))])
    rows, by, _ = run(monkeypatch, d)
    assert not by and rows[0]["issues"].startswith("no Enterprise CA")


def test_permission_helpers():
    s = SD.parse(sd(enroll=(DU,), extra=[SD.Ace(SD.ACCESS_ALLOWED, SD.INHERIT_ONLY_ACE, SD.GENERIC_ALL, AU)]))
    assert cli.enroll_sids(s) == {DA, DU}
    w = cli.write_sids(s)
    assert AU not in w and w[DA] == ["GenericAll", "Owner"]


def test_http_auth_parsing(monkeypatch):
    class Sock:
        def __init__(self):
            self.data = [b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\n\r\n", b""]

        def settimeout(self, t):
            pass

        def sendall(self, b):
            pass

        def recv(self, n):
            return self.data.pop(0)

        def close(self):
            pass
    monkeypatch.setattr(cli.socket, "create_connection", lambda *a, **k: Sock())
    assert cli.http_auth("h", 80, False, "/certsrv/", 1) == (401, ["Negotiate", "NTLM"])


def test_requires_account():
    assert cli.main(["10.0.0.10"]) == 2
