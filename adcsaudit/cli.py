"""ADCSAudit — Active Directory Certificate Services misconfigurations (ESC1–ESC11, ESC13, ESC15, ESC16), read-only.

Reads the Enterprise CAs, certificate templates, issuance policies and PKI container permissions over LDAP, works out
who can enroll and who can write, and checks each CA's Web Enrollment endpoint for NTLM over HTTP (ESC8). Over the
remote registry (MS-RRP, read-only) it reads each CA's configuration (EditFlags, InterfaceFlags, CA permissions, disabled
extensions: ESC6, ESC7, ESC11, ESC16) and the DC's certificate-mapping settings (ESC10). It never requests a certificate."""
from __future__ import annotations

import functools
import socket
import ssl

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _rrp as rrp
from . import _sd as SD
from . import _smb as smb
from . import _x509 as x509

ENROLL = "0e10c968-78fb-11d2-90d4-00c04fc2dcd2"
AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
CLIENT_AUTH, PKINIT, SMARTCARD, ANY_PURPOSE = "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"
AGENT = "1.3.6.1.4.1.311.20.2.1"
AUTH_EKUS = {CLIENT_AUTH, PKINIT, SMARTCARD, ANY_PURPOSE}
EKU_NAMES = {CLIENT_AUTH: "Client Authentication", PKINIT: "PKINIT Client Authentication", SMARTCARD: "Smart Card Logon",
             ANY_PURPOSE: "Any Purpose", AGENT: "Certificate Request Agent", "1.3.6.1.5.5.7.3.1": "Server Authentication",
             "1.3.6.1.5.5.7.3.4": "Secure Email", "1.3.6.1.5.5.7.3.3": "Code Signing", "1.3.6.1.4.1.311.10.3.4": "Encrypting File System",
             "1.3.6.1.4.1.311.10.3.12": "Document Signing", "1.3.6.1.4.1.311.21.6": "Key Recovery Agent"}
NAME_ENROLLEE_SUPPLIES_SUBJECT = 0x1
ENROLL_PEND_ALL_REQUESTS = 0x2
ENROLL_NO_SECURITY_EXTENSION = 0x80000
SD_FLAGS = 0x7  # owner, group, DACL
EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000
IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200
CA_MANAGE, CA_OFFICER = 0x1, 0x2
SID_SECURITY_EXT = "1.3.6.1.4.1.311.25.2"
CERTSVC = r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
KDC_KEY = r"SYSTEM\CurrentControlSet\Services\Kdc"
SCHANNEL_KEY = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel"
WEAK_SIGS = ("md5", "sha1")
TEMPLATE_ATTRS = ["cn", "displayName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature",
                  "msPKI-Template-Schema-Version", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy",
                  "msPKI-Certificate-Policy", "msPKI-RA-Application-Policies", "nTSecurityDescriptor"]


# --- permission helpers --------------------------------------------------------------------------------------------

def _applies(a: SD.Ace) -> bool:
    return a.allow and not a.inherit_only


def enroll_sids(sd: SD.SecurityDescriptor) -> set:
    if sd.dacl is None:
        return {"S-1-1-0"}
    out = set()
    for a in sd.dacl:
        if not _applies(a):
            continue
        if a.mask & SD.GENERIC_ALL or a.mask & SD.FULL_CONTROL == SD.FULL_CONTROL:
            out.add(a.sid)
        elif a.mask & SD.CONTROL_ACCESS and a.object_type in ("", ENROLL, AUTOENROLL):
            out.add(a.sid)
    return out


def write_sids(sd: SD.SecurityDescriptor) -> dict:
    """{sid: [rights]} for principals that can change the object (or its permissions / owner)."""
    out: dict = {}
    if sd.dacl is None:
        return {"S-1-1-0": ["no DACL"]}
    for a in sd.dacl:
        if not _applies(a):
            continue
        rights = []
        if a.mask & SD.GENERIC_ALL or a.mask & SD.FULL_CONTROL == SD.FULL_CONTROL:
            rights.append("GenericAll")
        else:
            if a.mask & SD.GENERIC_WRITE:
                rights.append("GenericWrite")
            if a.mask & SD.WRITE_DAC:
                rights.append("WriteDacl")
            if a.mask & SD.WRITE_OWNER:
                rights.append("WriteOwner")
            if a.mask & SD.WRITE_PROP:
                rights.append("WriteProperty" + ("(%s)" % a.right_name() if a.object_type else ""))
        if rights:
            out.setdefault(a.sid, []).extend(rights)
    if sd.owner:
        out.setdefault(sd.owner, []).append("Owner")
    return out


# --- web enrollment (ESC8) -----------------------------------------------------------------------------------------

def http_auth(host: str, port: int, tls: bool, path: str, timeout: float) -> tuple[int, list[str]]:
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        raw.settimeout(timeout)
        raw.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: adcsaudit\r\nConnection: close\r\n\r\n" % (path, host)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = raw.recv(4096)
            if not chunk:
                break
            buf += chunk
    finally:
        raw.close()
    head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return 0, []
    schemes = [ln.split(":", 1)[1].strip().split()[0] for ln in lines[1:] if ln.lower().startswith("www-authenticate:") and ln.split(":", 1)[1].strip()]
    return status, schemes


# --- audit ---------------------------------------------------------------------------------------------------------

class Audit:
    def __init__(self, host: str, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.names: dict = {}
        self.pks = "CN=Public Key Services,CN=Services," + d.config
        self.low = set(SD.BROAD_SIDS) | {d.sid + "-513", d.sid + "-515"}

    def find(self, check, title, sev, detail, remediation, evidence, port=389, host=None) -> None:
        self.findings.append(core.Finding(host or self.host, port, check, title, sev, detail, evidence, remediation))

    def resolve(self, sid: str) -> str:
        name = SD.sid_name(sid, self.d.sid, self.names)
        if name != sid:
            return name
        try:
            r = self.c.search(self.d.base, "(objectSid=%s)" % sid, ["sAMAccountName"], page_size=0)
            name = r[0].get("sAMAccountName") if r else sid
        except L.LDAPError:
            name = sid
        self.names[sid] = name
        return name

    def load_user_groups(self) -> None:
        """Adds the bound user and its groups (tokenGroups) to the low-privileged set, so 'you can enroll' is exact."""
        user = L.creds_from_args(self.args).user
        if not user:
            return
        try:
            r = self.c.search(self.d.base, "(sAMAccountName=%s)" % L.escape(user), ["objectSid"], page_size=0)
            if not r:
                return
            self.low.add(L.sid_to_str(r[0].bytes("objectSid")))
            tg = self.c.search(r[0].dn, "(objectClass=*)", ["tokenGroups"], L.BASE, 0)
            for raw in (tg[0].raw("tokenGroups") if tg else []):
                s = L.sid_to_str(raw)
                if not SD.is_privileged(s, self.d.sid):
                    self.low.add(s)
        except L.LDAPError as e:
            core.debug("tokenGroups: %s" % e)

    def low_of(self, sids) -> list[str]:
        return sorted({self.resolve(s) for s in sids if s in self.low})

    def run(self) -> None:
        self.load_user_groups()
        cas = self.c.search("CN=Enrollment Services," + self.pks, "(objectClass=pKIEnrollmentService)",
                            ["cn", "dNSHostName", "certificateTemplates", "nTSecurityDescriptor", "cACertificate"], L.ONELEVEL, 0,
                            sd_flags=SD_FLAGS)
        if not cas:
            self.rows.append({"host": self.host, "ca": "-", "template": "-", "enroll": "", "auth": "", "subject": "", "approval": "",
                              "schema": "", "issues": "no Enterprise CA in this forest"})
            return
        published: dict = {}
        for ca in cas:
            for t in ca.all("certificateTemplates"):
                published.setdefault(t.lower(), []).append(ca.get("cn"))
        templates = self.c.search("CN=Certificate Templates," + self.pks, "(objectClass=pKICertificateTemplate)", TEMPLATE_ATTRS,
                                  L.ONELEVEL, 0, sd_flags=SD_FLAGS)
        linked = {}
        try:
            for o in self.c.search("CN=OID," + self.pks, "(msDS-OIDToGroupLink=*)", ["msPKI-Cert-Template-OID", "msDS-OIDToGroupLink"],
                                   L.ONELEVEL, 0):
                linked[o.get("msPKI-Cert-Template-OID")] = o.get("msDS-OIDToGroupLink")
        except L.LDAPError:
            pass
        esc: dict = {k: [] for k in ("ESC1", "ESC2", "ESC3", "ESC4", "ESC9", "ESC13", "ESC15")}
        for t in sorted(templates, key=lambda t: t.get("cn").lower()):
            self.template(t, published.get(t.get("cn").lower(), []), linked, esc)
        self.template_findings(esc)
        self.containers(cas)
        for ca in cas:
            self.ca_cert(ca)
        if not getattr(self.args, "no_registry", False):
            for ca in cas:
                self.ca_config(ca)
            self.dc_mapping()
        if not self.args.no_web:
            for ca in cas:
                self.web(ca)

    # -- CA certificate ------------------------------------------------------------------------------------------
    def ca_cert(self, ca) -> None:
        try:
            cert = x509.parse_cert(ca.bytes("cACertificate"))
        except (ValueError, IndexError, TypeError):
            cert = {}
        if not cert:
            return
        name = ca.get("cn")
        days = None
        try:
            from datetime import datetime, timezone
            days = (datetime.fromisoformat(cert["not_after"]) - datetime.now(timezone.utc)).days
        except (ValueError, KeyError, TypeError):
            pass
        issues = []
        if cert.get("key") == "RSA" and 0 < cert.get("bits", 0) < 2048:
            issues.append("weak key")
            self.find("adcs-ca-weak-key", "CA %s signs with a %d-bit RSA key" % (name, cert["bits"]), "high",
                      "The CA certificate of %s has a %d-bit RSA key. Every certificate it issues, including the ones DCs accept for "
                      "PKINIT, rests on a key that can be factored with enough effort." % (name, cert["bits"]),
                      "Renew the CA with a new key of at least 3072-bit RSA (or ECDSA P-384) and migrate issued certificates.",
                      {"ca": name, "bits": cert["bits"], "subject": cert.get("subject")})
        sig = (cert.get("signature") or "").lower()
        if any(sig.startswith(w) for w in WEAK_SIGS):
            issues.append("weak signature")
            self.find("adcs-ca-weak-signature", "CA %s certificate is signed with %s" % (name, cert["signature"]), "medium",
                      "The CA certificate of %s uses %s. Collision attacks on MD5 / SHA-1 have produced rogue CA certificates "
                      "before; current clients reject them." % (name, cert["signature"]),
                      "Renew the CA certificate with SHA-256 or better (CSPs: AlternateSignatureAlgorithm / HashAlgorithm).",
                      {"ca": name, "signature": cert["signature"]})
        if cert.get("expired"):
            issues.append("expired")
            self.find("adcs-ca-expired", "CA %s certificate has expired" % name, "medium",
                      "The CA certificate of %s expired on %s; certificates it issued no longer validate." % (name, cert["not_after"][:10]),
                      "Renew the CA certificate or decommission the CA and remove it from NTAuthCertificates.",
                      {"ca": name, "not_after": cert["not_after"]})
        elif days is not None and days < 180:
            issues.append("expires in %d days" % days)
            self.find("adcs-ca-expiring", "CA %s certificate expires in %d days" % (name, days), "low",
                      "The CA certificate of %s expires on %s." % (name, cert["not_after"][:10]),
                      "Plan the CA renewal before issued certificates start failing.", {"ca": name, "not_after": cert["not_after"]})
        self.rows.append({"host": self.host, "ca": name, "template": "(CA certificate)", "enroll": "", "auth": "", "subject": "",
                          "approval": "", "schema": "",
                          "ekus": "%s %s, %s, until %s" % (cert.get("key", "?"), cert.get("bits", "?"), cert.get("signature", "?"),
                                                           cert.get("not_after", "?")[:10]),
                          "issues": ", ".join(issues)})

    # -- remote registry (CA configuration, DC certificate mapping) ----------------------------------------------
    def registry(self, host: str):
        cr = L.creds_from_args(self.args)
        c = smb.SMB2(host, 445, self.args.timeout)
        c.negotiate((0x0202, 0x0210, 0x0300, 0x0302, 0x0311))
        c.login(cr.user, cr.password, cr.domain, cr.nthash)
        c.enable_signing()
        try:
            return c, rrp.Registry(c)
        except Exception:
            c.close()
            raise

    def ca_config(self, ca) -> None:
        name, host = ca.get("cn"), ca.get("dNSHostName") or self.host
        row = {"host": self.host, "ca": name, "template": "(CA configuration)", "enroll": "", "auth": "", "subject": "", "approval": "",
               "schema": "", "ekus": "", "issues": ""}
        self.rows.append(row)
        try:
            c, reg = self.registry(host)
        except (OSError, ConnectionError, ValueError, smb.SMBError, rrp.rpc.RPCError, rrp.RegError) as e:
            row["ekus"] = "remote registry on %s: %s" % (host, e)
            return
        try:
            cfg = self.read_ca_config(reg, name)
        except (OSError, ConnectionError, ValueError, smb.SMBError, rrp.rpc.RPCError, rrp.RegError) as e:
            row["ekus"] = "remote registry on %s: %s" % (host, e)
            return
        finally:
            try:
                reg.close()
                c.close()
            except Exception:
                pass
        self.ca_config_findings(ca, host, cfg, row)

    @staticmethod
    def read_ca_config(reg, name: str) -> dict:
        base = CERTSVC + "\\" + name
        cfg = {"edit_flags": None, "interface_flags": reg.get(base, "InterfaceFlags"), "security": reg.get(base, "Security"),
               "disabled_extensions": [], "policy": ""}
        policy = reg.get(base + "\\PolicyModules", "Active") or "CertificateAuthority_MicrosoftDefault.Policy"
        cfg["policy"] = policy
        pk = base + "\\PolicyModules\\" + policy
        cfg["edit_flags"] = reg.get(pk, "EditFlags")
        cfg["request_disposition"] = reg.get(pk, "RequestDisposition")
        cfg["disabled_extensions"] = reg.get(pk, "DisableExtensionList") or []
        return cfg

    def ca_config_findings(self, ca, host: str, cfg: dict, row: dict) -> None:
        name = ca.get("cn")
        issues, notes = [], []
        ef, itf = cfg.get("edit_flags"), cfg.get("interface_flags")
        pending = isinstance(cfg.get("request_disposition"), int) and cfg["request_disposition"] & 0x100
        if isinstance(ef, int):
            notes.append("EditFlags 0x%x" % ef)
            if ef & EDITF_ATTRIBUTESUBJECTALTNAME2:
                issues.append("ESC6")
                self.find("adcs-esc6", "ESC6: CA %s accepts a subject alternative name from any request" % name,
                          "medium" if pending else "high",
                          "EDITF_ATTRIBUTESUBJECTALTNAME2 is set on %s (%s): any template a user can enroll in (the default User "
                          "template is enough) issues a certificate for the UPN / SID the requester names, i.e. any account. On DCs "
                          "in full enforcement mode the SID extension limits this, which makes it ESC6 + ESC9/ESC16 territory%s." % (
                              name, host, "; the CA sets requests to pending, so an officer must approve them" if pending else ""),
                          "certutil -config \"%s\\%s\" -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 and restart CertSvc." % (host, name),
                          {"ca": name, "host": host, "edit_flags": ef}, port=445, host=host)
        if isinstance(itf, int):
            notes.append("InterfaceFlags 0x%x" % itf)
            if not itf & IF_ENFORCEENCRYPTICERTREQUEST:
                issues.append("ESC11")
                self.find("adcs-esc11", "ESC11: CA %s accepts unencrypted RPC enrollment (NTLM relay to ICPR)" % name, "high",
                          "IF_ENFORCEENCRYPTICERTREQUEST is off on %s (%s): certificate requests over MS-ICPR are accepted without "
                          "packet privacy, so a coerced machine authentication relayed to the CA's RPC interface yields a certificate "
                          "for that machine (ntlmrelayx -t rpc://%s -rpc-mode ICPR)." % (name, host, host),
                          "certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST and restart CertSvc.",
                          {"ca": name, "host": host, "interface_flags": itf}, port=445, host=host)
        sec = cfg.get("security")
        if isinstance(sec, (bytes, bytearray)) and sec:
            try:
                sd = SD.parse(bytes(sec))
            except (ValueError, IndexError):
                sd = None
            if sd is not None:
                managers = {}
                for a in sd.dacl or []:
                    if not a.allow or a.sid not in self.low:
                        continue
                    rights = [r for bit, r in ((CA_MANAGE, "ManageCA"), (CA_OFFICER, "ManageCertificates")) if a.mask & bit]
                    if rights:
                        managers.setdefault(self.resolve(a.sid), []).extend(rights)
                if managers:
                    issues.append("ESC7")
                    who = ", ".join("%s: %s" % (k, "/".join(v)) for k, v in sorted(managers.items()))
                    self.find("adcs-esc7", "ESC7: low-privileged principals manage CA %s" % name, "critical" if any(
                                  "ManageCA" in v for v in managers.values()) else "high",
                              "On %s these principals hold CA rights: %s. ManageCA can turn on ESC6 or enable the SubCA template and "
                              "approve its own failed requests; ManageCertificates approves pending requests." % (name, who),
                              "Limit ManageCA / ManageCertificates to PKI administrators (certsrv.msc > Properties > Security).",
                              {"ca": name, "host": host, "principals": managers}, port=445, host=host)
        if SID_SECURITY_EXT in cfg.get("disabled_extensions", []):
            issues.append("ESC16")
            self.find("adcs-esc16", "ESC16: CA %s does not add the SID security extension" % name, "high",
                      "%s lists %s (szOID_NTDS_CA_SECURITY_EXT) in DisableExtensionList, so no certificate it issues carries the "
                      "requester's SID: every template behaves like ESC9 and, with UPN changes or ESC6, maps to another account." % (
                          name, SID_SECURITY_EXT),
                      "Remove the OID from DisableExtensionList (certutil -setreg policy\\DisableExtensionList -%s)." % SID_SECURITY_EXT,
                      {"ca": name, "host": host}, port=445, host=host)
        row["ekus"] = "; ".join(notes) or "registry read, no flags"
        row["issues"] = ", ".join(issues)

    def dc_mapping(self) -> None:
        row = {"host": self.host, "ca": "(DC %s)" % self.host, "template": "(certificate mapping)", "enroll": "", "auth": "", "subject": "",
               "approval": "", "schema": "", "ekus": "", "issues": ""}
        self.rows.append(row)
        try:
            c, reg = self.registry(self.host)
        except (OSError, ConnectionError, ValueError, smb.SMBError, rrp.rpc.RPCError, rrp.RegError) as e:
            row["ekus"] = "remote registry: %s" % e
            return
        try:
            strong = reg.get(KDC_KEY, "StrongCertificateBindingEnforcement")
            methods = reg.get(SCHANNEL_KEY, "CertificateMappingMethods")
        except (OSError, ConnectionError, ValueError, smb.SMBError, rrp.rpc.RPCError, rrp.RegError) as e:
            row["ekus"] = "remote registry: %s" % e
            return
        finally:
            try:
                reg.close()
                c.close()
            except Exception:
                pass
        self.mapping_findings(strong, methods, row)

    def mapping_findings(self, strong, methods, row) -> None:
        issues = []
        row["ekus"] = "StrongCertificateBindingEnforcement %s; CertificateMappingMethods %s" % (
            "not set (full enforcement on current DCs)" if strong is None else strong,
            "not set" if methods is None else "0x%x" % methods if isinstance(methods, int) else methods)
        if strong in (0, 1):
            issues.append("ESC10 (KDC)")
            self.find("adcs-esc10-kdc", "ESC10: KDC certificate binding is %s" % ("disabled" if strong == 0 else "in compatibility mode"),
                      "high" if strong == 0 else "medium",
                      "StrongCertificateBindingEnforcement = %d on %s: PKINIT accepts certificates mapped only by UPN / DNS name, "
                      "without the SID extension. Whoever can change a user's UPN (GenericWrite) can enroll as it under another "
                      "account's name (ESC10 case 1)." % (strong, self.host),
                      "Set StrongCertificateBindingEnforcement = 2 (full enforcement) after the audit events show no weak mappings.",
                      {"value": strong}, port=445)
        if isinstance(methods, int) and methods & 0x4:
            issues.append("ESC10 (Schannel)")
            self.find("adcs-esc10-schannel", "ESC10: Schannel maps certificates by UPN", "medium",
                      "CertificateMappingMethods = 0x%x on %s includes UPN mapping (0x4): Schannel (LDAPS client certificates) maps a "
                      "certificate to whatever account matches its UPN, including machine accounts without one (ESC10 case 2)." % (
                          methods, self.host),
                      "Remove 0x4 from CertificateMappingMethods (default 0x18) once strong mappings are in place.",
                      {"value": methods}, port=445)
        row["issues"] = ", ".join(issues)

    def template(self, t, cas, linked, esc) -> None:
        name = t.get("cn")
        try:
            sd = SD.parse(t.bytes("nTSecurityDescriptor"))
        except (ValueError, IndexError):
            sd = None
        enroll_low = self.low_of(enroll_sids(sd)) if sd else []
        writers = write_sids(sd) if sd else {}
        write_low = {self.resolve(s): r for s, r in writers.items() if s in self.low}
        ekus = set(t.all("pKIExtendedKeyUsage")) | set(t.all("msPKI-Certificate-Application-Policy"))
        auth = not ekus or bool(ekus & AUTH_EKUS)
        any_purpose = not ekus or ANY_PURPOSE in ekus
        name_flag, enroll_flag = t.int("msPKI-Certificate-Name-Flag"), t.int("msPKI-Enrollment-Flag")
        supplies = bool(name_flag & NAME_ENROLLEE_SUPPLIES_SUBJECT)
        approval = bool(enroll_flag & ENROLL_PEND_ALL_REQUESTS)
        ra = t.int("msPKI-RA-Signature")
        schema = t.int("msPKI-Template-Schema-Version", 1)
        policies = [p for p in t.all("msPKI-Certificate-Policy") if p in linked]
        open_enroll = bool(enroll_low) and not approval and not ra
        issues = []
        if cas:
            if open_enroll and auth and supplies:
                issues.append("ESC1")
                esc["ESC1"].append((name, cas, enroll_low))
            if open_enroll and any_purpose:
                issues.append("ESC2")
                esc["ESC2"].append((name, cas, enroll_low))
            if open_enroll and AGENT in ekus:
                issues.append("ESC3")
                esc["ESC3"].append((name, cas, enroll_low))
            if enroll_low and auth and enroll_flag & ENROLL_NO_SECURITY_EXTENSION:
                issues.append("ESC9")
                esc["ESC9"].append((name, cas, enroll_low))
            if open_enroll and auth and policies:
                issues.append("ESC13")
                esc["ESC13"].append((name, cas, ["%s -> %s" % (p, linked[p].split(",")[0][3:]) for p in policies], enroll_low))
            if open_enroll and schema == 1 and supplies and "ESC1" not in issues:
                issues.append("ESC15")
                esc["ESC15"].append((name, cas, enroll_low))
        if write_low:
            issues.append("ESC4")
            esc["ESC4"].append((name, cas, write_low))
        if not cas and not write_low and not self.args.all_templates:
            return
        self.rows.append({"host": self.host, "ca": ", ".join(cas) or "(not published)", "template": name,
                          "enroll": ", ".join(enroll_low), "auth": "yes" if auth else "no", "subject": "yes" if supplies else "",
                          "approval": "yes" if approval else ("RA x%d" % ra if ra else ""), "schema": schema,
                          "ekus": ", ".join(EKU_NAMES.get(e, e) for e in sorted(ekus)) or "(none = any purpose)",
                          "issues": ", ".join(issues)})

    def template_findings(self, esc) -> None:
        def fmt(items):
            return "; ".join("%s (CA %s; enroll: %s)" % (n, ", ".join(c), ", ".join(who)) for n, c, who in items)
        if esc["ESC1"]:
            self.find("adcs-esc1", "ESC1: enrollee supplies subject on an authentication template", "critical",
                      "Low-privileged principals can enroll and put any user (e.g. a Domain Admin) in the subject alternative name, "
                      "then authenticate as that user with PKINIT / Schannel: %s." % fmt(esc["ESC1"]),
                      "Clear 'Supply in the request' (or require manager approval), and restrict enrollment to the accounts that need it.",
                      {"templates": [x[0] for x in esc["ESC1"]]})
        if esc["ESC2"]:
            self.find("adcs-esc2", "ESC2: Any Purpose / no-EKU template enrollable by low-privileged users", "high",
                      "Certificates from these templates are valid for any purpose (including client authentication and, without "
                      "an EKU, as a subordinate CA): %s." % fmt(esc["ESC2"]),
                      "Set explicit EKUs, require manager approval, restrict enrollment.", {"templates": [x[0] for x in esc["ESC2"]]})
        if esc["ESC3"]:
            self.find("adcs-esc3", "ESC3: Certificate Request Agent template enrollable by low-privileged users", "high",
                      "An enrollment-agent certificate lets its holder request certificates on behalf of any user (on a template "
                      "that accepts agent signatures, such as the default User template): %s." % fmt(esc["ESC3"]),
                      "Restrict enrollment on agent templates and configure enrollment-agent restrictions on the CA.",
                      {"templates": [x[0] for x in esc["ESC3"]]})
        if esc["ESC4"]:
            self.find("adcs-esc4", "ESC4: low-privileged principals can modify certificate templates", "high",
                      "Write access lets an attacker turn the template into an ESC1 template and revert it afterwards: %s." % "; ".join(
                          "%s (%s)" % (n, ", ".join("%s: %s" % (who, "/".join(r)) for who, r in w.items())) for n, c, w in esc["ESC4"]),
                      "Remove write / owner rights of non-admins on templates.", {"templates": [x[0] for x in esc["ESC4"]]})
        if esc["ESC9"]:
            self.find("adcs-esc9", "ESC9: authentication template without the security extension", "medium",
                      "CT_FLAG_NO_SECURITY_EXTENSION: issued certificates lack the SID extension, so with weak certificate mapping "
                      "(StrongCertificateBindingEnforcement below 2) anyone who can change another account's UPN can impersonate "
                      "it: %s." % fmt(esc["ESC9"]),
                      "Remove the flag; enforce strong certificate binding on DCs (full enforcement mode).", {"templates": [x[0] for x in esc["ESC9"]]})
        if esc["ESC13"]:
            self.find("adcs-esc13", "ESC13: issuance policy linked to a group", "high",
                      "Enrolling grants a certificate whose issuance policy is linked (msDS-OIDToGroupLink) to a group, and a "
                      "logon with it carries that group's membership: %s." % "; ".join(
                          "%s (CA %s; %s; enroll: %s)" % (n, ", ".join(c), ", ".join(p), ", ".join(w)) for n, c, p, w in esc["ESC13"]),
                      "Remove the OID group link or restrict enrollment to the group's intended members.",
                      {"templates": [x[0] for x in esc["ESC13"]]})
        if esc["ESC15"]:
            self.find("adcs-esc15", "ESC15 (EKUwu, CVE-2024-49019): schema v1 template with enrollee-supplied subject", "high",
                      "On a CA without the November 2024 update, application policies in the request override the template's "
                      "EKUs, so these templates issue client-authentication certificates for any subject: %s." % fmt(esc["ESC15"]),
                      "Patch the CA (KB5046616 and later); clear 'Supply in the request' or duplicate the template to schema v2+.",
                      {"templates": [x[0] for x in esc["ESC15"]]})

    def containers(self, cas) -> None:
        objs = []
        for dn in (self.pks, "CN=NTAuthCertificates," + self.pks, "CN=Enrollment Services," + self.pks,
                   "CN=Certificate Templates," + self.pks, "CN=OID," + self.pks):
            try:
                objs += self.c.search(dn, "(objectClass=*)", ["nTSecurityDescriptor"], L.BASE, 0, sd_flags=SD_FLAGS)
            except L.LDAPError:
                pass
        objs += cas
        bad = []
        for o in objs:
            try:
                sd = SD.parse(o.bytes("nTSecurityDescriptor"))
            except (ValueError, IndexError):
                continue
            w = {self.resolve(s): r for s, r in write_sids(sd).items() if s in self.low}
            if w:
                bad.append("%s (%s)" % (o.dn.split(",")[0], ", ".join("%s: %s" % (k, "/".join(v)) for k, v in w.items())))
        if bad:
            self.find("adcs-esc5", "ESC5: low-privileged write access to PKI objects", "high",
                      "Control over these PKI objects (CA objects, NTAuthCertificates, template / OID containers) leads to forged "
                      "or attacker-trusted certificates: %s." % "; ".join(bad), "Restrict write access on PKI objects to PKI admins.",
                      {"objects": bad})

    def web(self, ca) -> None:
        host = ca.get("dNSHostName")
        if not host:
            return
        results = []
        for port, tls in ((80, False), (443, True)):
            try:
                status, schemes = http_auth(host, port, tls, "/certsrv/", self.args.timeout)
            except (OSError, ssl.SSLError) as e:
                core.debug("%s:%d certsrv: %s" % (host, port, e))
                continue
            ntlm = [s for s in schemes if s.lower() in ("ntlm", "negotiate")]
            results.append((port, tls, status, ntlm))
            self.rows.append({"host": self.host, "ca": ca.get("cn"), "template": "(web enrollment)", "enroll": "",
                              "auth": ", ".join(schemes), "subject": "", "approval": "", "schema": "",
                              "ekus": "%s://%s/certsrv/ -> %d" % ("https" if tls else "http", host, status),
                              "issues": "ESC8" if ntlm and not tls else ("ESC8? (check EPA)" if ntlm else "")})
        http_ntlm = [r for r in results if not r[1] and r[3] and r[2] in (401, 200)]
        https_ntlm = [r for r in results if r[1] and r[3] and r[2] in (401, 200)]
        if http_ntlm:
            self.find("adcs-esc8", "ESC8: AD CS Web Enrollment accepts NTLM over HTTP", "high",
                      "http://%s/certsrv/ offers %s. A coerced DC authentication relayed here yields a certificate for the DC "
                      "account, and with it the domain (PetitPotam + ntlmrelayx --adcs)." % (host, "/".join(http_ntlm[0][3])),
                      "Disable HTTP, require HTTPS with Extended Protection for Authentication, disable NTLM on the IIS site, or "
                      "remove Web Enrollment if unused.", {"ca": ca.get("cn"), "url": "http://%s/certsrv/" % host}, port=80, host=host)
        elif https_ntlm:
            self.find("adcs-esc8-https", "AD CS Web Enrollment accepts NTLM over HTTPS (verify Extended Protection)", "medium",
                      "https://%s/certsrv/ offers %s. Without Extended Protection for Authentication it is still an NTLM relay "
                      "target (ESC8)." % (host, "/".join(https_ntlm[0][3])),
                      "Enable EPA (Required) and disable NTLM on the certsrv site.", {"ca": ca.get("cn"), "url": "https://%s/certsrv/" % host},
                      port=443, host=host)


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except L.LDAPError as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("adcsaudit: an account is needed (-u / -p or -H): templates and permissions are read over authenticated LDAP", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("adcsaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 2, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("adcsaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    if args.vulnerable_only:
        report.results = [r for r in report.results if r.get("issues")]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("ca", "CA"), ("template", "TEMPLATE"), ("enroll", "LOW-PRIV ENROLL"), ("auth", "AUTH"), ("subject", "SUPPLY SUBJECT"),
           ("approval", "APPROVAL"), ("schema", "V"), ("ekus", "EKU / ENDPOINT"), ("issues", "ISSUES")]


def parser():
    p = core.base_parser("adcsaudit", "AD CS misconfigurations: ESC1-ESC11, ESC13, ESC15, ESC16, CA certificate. Read-only: no "
                         "certificate is requested.", __version__,
                         epilog="examples:\n  adcsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  adcsaudit 10.0.0.10 -u alice -H <NT hash> -d CORP --vulnerable-only -o adcs.json -o adcs.md")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--vulnerable-only", action="store_true", help="table shows only templates / endpoints with an issue")
    g.add_argument("--all-templates", action="store_true", help="also list templates not published on any CA")
    g.add_argument("--no-web", action="store_true", help="skip the Web Enrollment (ESC8) check")
    g.add_argument("--no-registry", action="store_true", help="skip the remote-registry reads of CA configuration (ESC6, ESC7, ESC11, "
                   "ESC16) and DC certificate mapping (ESC10)")
    p.set_defaults(timeout=10.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
