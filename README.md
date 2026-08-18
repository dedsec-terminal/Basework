# Basework

This documentation explains folder and file permissions, process and file internals, and event log identifiers relevant to system security.

## Overview

Understanding permissions, file types, process relationships, and event log identifiers is important for maintaining secure and properly functioning systems. Incorrect permissions or misconfigured access controls can lead to unauthorized access, data exposure, or undetected compromise. This repository provides a clear, structured explanation of these topics.

**Scope:** This is a defensive and detection reference. It does not contain exploit code, working injection payloads, or offensive tooling. All ATT&CK mappings, event IDs, and technique descriptions are documented solely at the detection and identification level.

**Live Version:** [View the interactive tools and Knowledge Base](https://dedsec-terminal.github.io/Basework/tools/index.html).

---

## Table of Contents

### Reference Docs

| #   | File                                                                        | Topic                                                                                                                 |
| --- | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| 01  | [Unix Permissions](docs/01-unix-permissions.md)                             | rwx model, octal table, setuid/setgid/sticky, POSIX ACLs, extended attrs, web-root baselines                          |
| 02  | [Windows NTFS Permissions](docs/02-windows-ntfs-permissions.md)             | NTFS permission model, inheritance, icacls/Get-Acl, common misconfigs                                                 |
| 03  | [Windows File Types](docs/03-windows-file-types.md)                         | PE format basics, common extensions, abuse patterns                                                                   |
| 04  | [DLL Types and Loading](docs/04-dll-types-and-loading.md)                   | DLL types, search order, side-loading, injection techniques at detection level                                        |
| 05  | [Threads and Processes](docs/05-threads-and-processes.md)                   | Thread vs process, remote threads, APC injection, process hollowing — detection artifacts                             |
| 06  | [Process Tree Construction](docs/06-process-tree-construction.md)           | PID/PPID relationships, expected Windows process tree, suspicious chains, command-line analysis, and LOLBin reference |
| 07  | [Windows Event IDs](docs/07-windows-event-ids.md)                           | Security event ID reference grouped by category                                                                       |
| 08  | [Sysmon Event IDs](docs/08-sysmon-event-ids.md)                             | Sysmon event ID reference, schema 4.90/4.91                                                                           |
| 09  | [Event ID Ranges by Source](docs/09-event-id-ranges-by-source.md)           | Quick lookup: ID range → log source                                                                                   |
| 10  | [Registry Hives and Persistence](docs/10-registry-hives-and-persistence.md) | The five hives, persistence keys, process tree connection                                                             |
| 11  | [Ports and Protocols](docs/11-ports-and-protocols.md)                       | Common ports with detection relevance notes                                                                           |
| 12  | [HTTP Status Codes](docs/12-http-status-codes.md)                           | Full 1xx–5xx reference with security annotations                                                                      |
| 13  | [MITRE ATT&CK Quick Map](docs/13-mitre-attack-quick-map.md)                 | Cross-reference index: techniques mapped to ATT&CK IDs                                                                |
| 14  | [Email Headers and Phishing](docs/14-email-headers-and-phishing-indicators.md) | SPF/DKIM/DMARC, header analysis, homograph/lookalike domains, phishing indicators                     |
| 15  | [File Hashing and Identification](docs/15-file-hashing-and-identification.md)   | MD5/SHA1/SHA256, cryptographic integrity, imphash, ssdeep/fuzzy hashing                               |
| 16  | [Windows Scheduled Tasks](docs/16-windows-scheduled-tasks.md)                   | Architecture, triggers, actions, schtasks, Task XML, event IDs, persistence                           |
| 17  | [Windows Auth Fundamentals](docs/17-windows-authentication-fundamentals.md)     | Auth vs authz, LSASS/LSA/SAM, NTLM challenge-response, Kerberos ticket flow, logon types              |
| 18  | [Linux Filesystem](docs/18-linux-filesystem.md)                                 | FHS overview, purpose of core directories, security/forensic artifacts                                |
| 19  | [Linux Processes and Logging](docs/19-linux-processes-and-logging.md)           | PID/PPID, process states, /proc, syslog/journald, auditd fundamentals                                 |
| 20  | [Security Fundamentals](docs/20-security-fundamentals.md)                       | CIA triad, AAA, defense in depth, least privilege, threat/vulnerability/exploit/risk definitions      |

### Interactive Tools

| Tool                                            | Description                                                                           |
| ----------------------------------------------- | ------------------------------------------------------------------------------------- |
| [Permission Calculator](tools/permissions.html) | Unix rwx/octal toggle with symbolic string, octal, and description outputs            |
| [Process Tree Viewer](tools/process-tree.html)  | Example trees (normal boot, Office macro chain, PPID spoofing) with ATT&CK ID mapping |

---

## Usage

- **General navigation:** Search (Ctrl+F / Cmd+F) within a document, or use the interactive tools.
- **Event ID reference:** Consult [07](docs/07-windows-event-ids.md) or [08](docs/08-sysmon-event-ids.md). For unfamiliar sources, refer to [09](docs/09-event-id-ranges-by-source.md).
- **Process trees:** Use [06](docs/06-process-tree-construction.md) for expected relationships. Associated ATT&CK IDs are indexed in [13](docs/13-mitre-attack-quick-map.md).
- **Permissions:** See [01](docs/01-unix-permissions.md) for Unix, [02](docs/02-windows-ntfs-permissions.md) for Windows, or access the [permission calculator](tools/permissions.html).

---

## License

MIT — see [LICENSE](LICENSE).
