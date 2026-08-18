# Basework

Quick-reference knowledge base for SOC L1/L2/L3 analysts. Intended use: open during triage or investigation and search for what you need. Not structured for sequential reading. Every entry is written to be useful under time pressure — if a line does not help someone during triage or an interview, it is not here.

**Scope:** Defensive and detection reference only. No exploit code, no working injection payloads, no offensive tooling. All ATT&CK mappings, event IDs, and technique descriptions are explained at the detection and identification level.

**Live Version:** [View the interactive tools and markdown renderer hosted on GitHub Pages](https://dedsec-terminal.github.io/Basework/tools/index.html).

---

## Table of Contents

### Reference Docs

| # | File | Topic |
|---|------|-------|
| 01 | [Unix Permissions](docs/01-unix-permissions.md) | rwx model, octal table, setuid/setgid/sticky, POSIX ACLs, extended attrs, web-root baselines |
| 02 | [Windows NTFS Permissions](docs/02-windows-ntfs-permissions.md) | NTFS permission model, inheritance, icacls/Get-Acl, common misconfigs |
| 03 | [Windows File Types](docs/03-windows-file-types.md) | PE format basics, common extensions, abuse patterns |
| 04 | [DLL Types and Loading](docs/04-dll-types-and-loading.md) | DLL types, search order, side-loading, injection techniques at detection level |
| 05 | [Threads and Processes](docs/05-threads-and-processes.md) | Thread vs process, remote threads, APC injection, process hollowing — detection artifacts |
| 06 | [Process Tree Construction](docs/06-process-tree-construction.md) | **Flagship doc.** PID/PPID relationships, expected Windows process tree, suspicious chains, command-line analysis, LOLBin table, L1/L2/L3 responsibilities |
| 07 | [Windows Event IDs](docs/07-windows-event-ids.md) | Security event ID reference grouped by category |
| 08 | [Sysmon Event IDs](docs/08-sysmon-event-ids.md) | Sysmon event ID reference, schema 4.90/4.91 |
| 09 | [Event ID Ranges by Source](docs/09-event-id-ranges-by-source.md) | Quick lookup: ID range → log source |
| 10 | [Registry Hives and Persistence](docs/10-registry-hives-and-persistence.md) | The five hives, persistence keys, process tree connection |
| 11 | [Ports and Protocols](docs/11-ports-and-protocols.md) | Common ports with detection relevance notes |
| 12 | [HTTP Status Codes](docs/12-http-status-codes.md) | Full 1xx–5xx reference with security annotations |
| 13 | [MITRE ATT&CK Quick Map](docs/13-mitre-attack-quick-map.md) | Cross-reference index: every technique in this repo mapped to its ATT&CK ID |

### Interactive Tools

| Tool | Description |
|------|-------------|
| [Permission Calculator](tools/permissions.html) | Unix rwx/octal live toggle — symbolic string, octal, and description |
| [Process Tree Viewer](tools/process-tree.html) | Pre-built example trees (normal boot, Office macro chain, PPID spoofing); click a node for ATT&CK ID and parent–child analysis |

---

## Usage

- **During triage:** use browser search (Ctrl+F / Cmd+F) within a doc, or open the tools directly.
- **Event ID lookup:** start at [07](docs/07-windows-event-ids.md) or [08](docs/08-sysmon-event-ids.md); if the source is unfamiliar, check [09](docs/09-event-id-ranges-by-source.md) first.
- **Process tree anomaly:** [06](docs/06-process-tree-construction.md) is the primary reference. ATT&CK IDs cross-reference to [13](docs/13-mitre-attack-quick-map.md).
- **Permission question:** [01](docs/01-unix-permissions.md) for Unix, [02](docs/02-windows-ntfs-permissions.md) for Windows, or use the [permission calculator](tools/permissions.html).

---

## License

MIT — see [LICENSE](LICENSE).
