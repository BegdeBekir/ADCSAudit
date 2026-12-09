"""Minimal X.509 reader for probes: subject / issuer (CN, O), validity, self-signed, key type and size, signature
algorithm. Enough for reporting, no verification."""
from __future__ import annotations

from datetime import datetime, timezone

SIG_ALGS = {"2a864886f70d010105": "sha1WithRSA", "2a864886f70d01010b": "sha256WithRSA", "2a864886f70d01010c": "sha384WithRSA",
            "2a864886f70d01010d": "sha512WithRSA", "2a864886f70d010104": "md5WithRSA", "2a8648ce3d040302": "ecdsa-with-SHA256",
            "2a8648ce3d040303": "ecdsa-with-SHA384", "2a8648ce3d040301": "ecdsa-with-SHA1",
            "2a8648ce3d040304": "ecdsa-with-SHA512", "2a864886f70d01010a": "RSASSA-PSS", "2a864886f70d010102": "md2WithRSA",
            "2b0e03021d": "sha1WithRSA", "2a8648ce380403": "dsa-with-SHA1", "608648016503040302": "dsa-with-SHA256", "2b6570": "Ed25519",
            "2b6571": "Ed448"}
KEY_ALGS = {"2a864886f70d010101": "RSA", "2a8648ce3d0201": "EC", "2a8648ce380401": "DSA", "2b6570": "Ed25519", "2b6571": "Ed448",
            "2a864886f70d01010a": "RSA-PSS"}
WEAK_SIGS = {"sha1WithRSA", "md5WithRSA", "md2WithRSA", "ecdsa-with-SHA1", "dsa-with-SHA1"}


def _tlv(b: bytes, p: int):
    tag, ln = b[p], b[p + 1]
    p += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[p:p + n], "big")
        p += n
    return tag, b[p:p + ln], p + ln


def _children(b: bytes) -> list:
    out, p = [], 0
    while p < len(b):
        t, v, p = _tlv(b, p)
        out.append((t, v))
    return out


def _name(v: bytes) -> str:
    parts = []
    for _, rdn in _children(v):
        for _, atv in _children(rdn):
            kids = _children(atv)
            if len(kids) == 2 and kids[0][1] in (b"\x55\x04\x03", b"\x55\x04\x0a"):
                parts.append(("CN=" if kids[0][1] == b"\x55\x04\x03" else "O=") + kids[1][1].decode("utf-8", "replace"))
    return ", ".join(parts)


def _time(t: int, v: bytes):
    s = v.decode()
    fmt = "%y%m%d%H%M%SZ" if t == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)


def parse_cert(der: bytes) -> dict:
    if not der:
        return {}
    _, cert, _ = _tlv(der, 0)
    tbs = _children(_children(cert)[0][1])
    i = 1 if tbs[0][0] == 0xA0 else 0  # optional version
    issuer, validity, subject = tbs[i + 2][1], tbs[i + 3][1], tbs[i + 4][1]
    nb, na = [_time(t, v) for t, v in _children(validity)[:2]]
    out = {"subject": _name(subject), "issuer": _name(issuer), "not_before": nb.isoformat(), "not_after": na.isoformat(),
           "self_signed": subject == issuer, "expired": na < datetime.now(timezone.utc), "not_yet_valid": nb > datetime.now(timezone.utc),
           "key": "", "bits": 0, "signature": "", "san": [], "ca": False}
    try:
        sig = _children(_children(cert)[1][1])[0][1].hex()
        out["signature"] = SIG_ALGS.get(sig, sig)
        spki = _children(tbs[i + 5][1])
        alg = _children(spki[0][1])[0][1].hex()
        out["key"] = KEY_ALGS.get(alg, alg)
        if out["key"] == "RSA":
            rsa = _children(spki[1][1][1:])  # BIT STRING: skip the unused-bits byte
            mod_ = _children(rsa[0][1])[0][1].lstrip(b"\x00")
            out["bits"] = len(mod_) * 8
        elif out["key"] == "EC":
            out["bits"] = (len(spki[1][1]) - 2) * 4
        elif out["key"] == "DSA":
            params = _children(spki[0][1])[1][1]
            out["bits"] = len(_children(params)[0][1].lstrip(b"\x00")) * 8
        elif out["key"] in ("Ed25519", "Ed448"):
            out["bits"] = 256 if out["key"] == "Ed25519" else 456
        for t, v in tbs[i + 6:]:
            if t != 0xA3:
                continue
            for _, ext in _children(_children(v)[0][1]):
                kids = _children(ext)
                oid, val = kids[0][1], kids[-1][1]
                if oid == b"\x55\x1d\x11":  # subjectAltName
                    for gt, gv in _children(_children(val)[0][1]):
                        if gt == 0x82:
                            out["san"].append(gv.decode("ascii", "replace"))
                        elif gt == 0x87 and len(gv) in (4, 16):
                            import ipaddress
                            out["san"].append(str(ipaddress.ip_address(gv)))
                elif oid == b"\x55\x1d\x13":  # basicConstraints
                    bc = _children(_children(val)[0][1])
                    out["ca"] = bool(bc and bc[0][0] == 0x01 and bc[0][1] != b"\x00")
    except (IndexError, ValueError):
        pass
    return out


def common_name(subject: str) -> str:
    for part in subject.split(", "):
        if part.startswith("CN="):
            return part[3:]
    return ""


def name_matches(cert: dict, host: str) -> bool:
    """True when host matches a SAN entry (or the CN when there is no SAN); wildcards cover one label."""
    host = host.lower().rstrip(".")
    names = [n.lower() for n in cert.get("san") or []] or [common_name(cert.get("subject", "")).lower()]
    for n in names:
        if n == host:
            return True
        if n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:] and not host.replace(".", "").isdigit():
            return True
    return False
