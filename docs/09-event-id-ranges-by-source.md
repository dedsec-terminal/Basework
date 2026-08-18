# Event ID Ranges by Log Source — Quick Lookup

**Purpose:** Place an unfamiliar Event ID in context by identifying its likely source channel. Use this table as an initial triage step before consulting source-specific references.

> **Important:** Event ID numbers are not globally unique across Windows. The same number can appear in different channels from different sources — for example, Event ID 1 exists in both Sysmon (`Microsoft-Windows-Sysmon/Operational`) and Task Scheduler (`Microsoft-Windows-TaskScheduler/Operational`) with entirely different meanings. Always record the full channel name alongside an Event ID when logging, alerting, or documenting findings.

---

## Source Reference Table

| Log Source | Channel Name | Key IDs / Range | What it covers |
|------------|-------------|-----------------|----------------|
| Security | `Security` | 4608–4799, 1100–1102 | Logon, account management, privilege use, process creation (4688), object access, policy changes, log cleared (1102) |
| System | `System` | Varies by source; 104 (log clear), 7036 (service state) | System events, service start/stop, driver load, hardware, kernel |
| Application | `Application` | Varies by source | Application-level events; varies widely by software |
| Windows PowerShell (Operational) | `Microsoft-Windows-PowerShell/Operational` | 4103, 4104, 4105, 4106 | Script block logging, module logging, pipeline execution |
| Sysmon | `Microsoft-Windows-Sysmon/Operational` | 1–29, 255 | Process creation, network, registry, file, injection detection (see `docs/08-sysmon-event-ids.md`) |
| Windows Defender | `Microsoft-Windows-Windows Defender/Operational` | 1006, 1007, 1008, 1116, 1117, 1121 | Malware detections, quarantine actions, behavior block |
| Task Scheduler | `Microsoft-Windows-TaskScheduler/Operational` | 106, 140, 141, 200, 201 | Task registration, modification, deletion, execution start/end |
| WMI Activity | `Microsoft-Windows-WMI-Activity/Operational` | 5857, 5858, 5860, 5861 | WMI provider loads, query activity, subscription activity |
| BITS Client | `Microsoft-Windows-Bits-Client/Operational` | 3, 59, 60, 61 | BITS job creation, transfer, completion |
| Terminal Services / RDP | `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` | 1149 | Successful RDP authentication (pre-Windows logon) |
| RDP Local Session | `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` | 21, 22, 23, 24, 25 | RDP session connect, reconnect, disconnect, logoff |
| AppLocker | `Microsoft-Windows-AppLocker/EXE and DLL` | 8003, 8004 | Executable allowed (8003) or blocked (8004) |

---

## Related Documents

- [`docs/07-windows-event-ids.md`](07-windows-event-ids.md) — Security log event ID reference (Logon, Account Management, Kerberos, NTLM, PowerShell, Log Tampering)
- [`docs/08-sysmon-event-ids.md`](08-sysmon-event-ids.md) — Full Sysmon event ID reference with process tree reconstruction notes
