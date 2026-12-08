# ADCSAudit

[![CI](https://github.com/BegdeBekir/ADCSAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/ADCSAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find AD CS misconfigurations — ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13 and ESC15 — with any domain user, without requesting a certificate.**

Active Directory Certificate Services is the fastest route from a domain user to domain admin in a large share of
real networks: one template that lets the enrollee choose the subject (ESC1), one HTTP Web Enrollment page that
accepts NTLM (ESC8), and the domain is gone.

ADCSAudit reads the Enterprise CAs, every certificate template with its security descriptor, the issuance-policy
OIDs and the PKI container permissions over a single LDAP session, works out which low-privileged principals
(Everyone, Authenticated Users, Domain Users, Domain Computers — and the groups of the account you run it with) can
enroll in or write to each object, and checks each CA's `/certsrv/` for NTLM over HTTP. It requests no certificate
and changes nothing. LDAP client and security-descriptor parser are built in; no third-party package.

Step **13** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `adcs-esc1` | critical | Published auth template, enrollee supplies subject, no approval / signatures, low-priv enroll |
| `adcs-esc2` | high | Any Purpose or no EKU, low-priv enroll |
| `adcs-esc3` | high | Certificate Request Agent EKU, low-priv enroll |
| `adcs-esc4` | high | Low-priv write / WriteDacl / WriteOwner / owner on a template |
| `adcs-esc5` | high | Low-priv write on CA objects, NTAuthCertificates or PKI containers |
| `adcs-esc8 / adcs-esc8-https` | high / medium | Web Enrollment offers NTLM over HTTP (or HTTPS: verify EPA) |
| `adcs-esc9` | medium | Auth template with CT_FLAG_NO_SECURITY_EXTENSION, low-priv enroll |
| `adcs-esc13` | high | Template issuance policy linked to a group (msDS-OIDToGroupLink) |
| `adcs-esc15` | high | Schema v1 template with enrollee-supplied subject (EKUwu, CVE-2024-49019) |

## How it works

* **LDAP** — pKIEnrollmentService objects (published templates, CA host), pKICertificateTemplate objects with
  `nTSecurityDescriptor` (read with the SD-flags control: owner, group and DACL only, so no special rights are
  needed), msPKI-Enterprise-Oid objects with group links, and the descriptors of the PKI containers.
* **Rights** — enroll = Certificate-Enrollment / AutoEnrollment extended right, all extended rights or GenericAll;
  write = GenericAll, GenericWrite, WriteDacl, WriteOwner, WriteProperty or ownership. Inherit-only ACEs are ignored.
  The low-privileged set is the broad built-in groups plus the running account and its `tokenGroups`.
* **ESC8** — one unauthenticated `GET /certsrv/` per CA on 80 and 443; the `WWW-Authenticate` schemes decide.

Not covered (they need RPC or registry access on the CA): ESC6, ESC7, ESC11, ESC16 — and ESC10 / ESC14 (DC
registry, explicit mappings).

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/ADCSAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/ADCSAudit/releases/latest) and `pip install` it. Without installing: `python -m adcsaudit …` from a checkout.

## Usage

```bash
# with a domain user
adcsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP

# only problems, report files
adcsaudit 10.0.0.10 -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP --vulnerable-only -o adcs.json -o adcs.md
```

Example output (from the [test lab](#tested-against)):

```text
CA      TEMPLATE          LOW-PRIV ENROLL  AUTH             SUPPLY SUBJECT  APPROVAL  V  EKU / ENDPOINT                      ISSUES
------  ----------------  ---------------  ---------------  --------------  --------  -  ----------------------------------  ------
LAB-CA  LabApproval       Domain Users     yes              yes             yes       2  Client Authentication
LAB-CA  LabESC1           Domain Users     yes              yes                       2  Client Authentication               ESC1
LAB-CA  LabESC13          Domain Users     yes                                        2  Client Authentication               ESC13
LAB-CA  LabESC15          Domain Users     no               yes                       1  Server Authentication               ESC15
LAB-CA  LabESC2           Domain Users     yes                                        2  Any Purpose                         ESC2
LAB-CA  LabESC3Agent      Domain Users     no                                         2  Certificate Request Agent           ESC3
LAB-CA  LabESC4                            no                                         2  Server Authentication               ESC4
LAB-CA  LabESC9           Domain Users     yes                                        2  Client Authentication               ESC9
LAB-CA  LabUserSafe       Domain Users     yes                                        2  Client Authentication
LAB-CA  (web enrollment)                   Negotiate, NTLM                               http://10.77.0.100/certsrv/ -> 401  ESC8

SEVERITY  TARGET          FINDING
--------  --------------  --------------------------------------------------------------------------------
CRITICAL  10.77.0.10:389  ESC1: enrollee supplies subject on an authentication template
HIGH      10.77.0.100:80  ESC8: AD CS Web Enrollment accepts NTLM over HTTP
HIGH      10.77.0.10:389  ESC2: Any Purpose / no-EKU template enrollable by low-privileged users
HIGH      10.77.0.10:389  ESC3: Certificate Request Agent template enrollable by low-privileged users
HIGH      10.77.0.10:389  ESC4: low-privileged principals can modify certificate templates
HIGH      10.77.0.10:389  ESC13: issuance policy linked to a group
HIGH      10.77.0.10:389  ESC15 (EKUwu, CVE-2024-49019): schema v1 template with enrollee-supplied subject
MEDIUM    10.77.0.10:389  ESC9: authentication template without the security extension
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | domain account (required): any user works |
| `--vulnerable-only` | table shows only templates / endpoints with an issue |
| `--all-templates` | also list templates that are not published on any CA |
| `--no-web` | skip the /certsrv/ (ESC8) requests |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
adcsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP -o adcs.json
coercionsurface --from hosts.json      # ESC8 needs a coerced DC authentication
relaysurface --from hosts.json
```

## Safety

Read-only: LDAP searches plus one unauthenticated GET /certsrv/ per CA. No certificate is requested, no template or ACL is changed.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Samba has no CA, so the lab seeds a CA object, ten templates (one per ESC case plus safe controls: manager approval, RA signature, admin-only, unpublished) and an OID group link into the directory, and a /certsrv/ stub answering NTLM over HTTP. Every vulnerable template and the endpoint were reported; none of the controls were.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | **ADCSAudit** | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
