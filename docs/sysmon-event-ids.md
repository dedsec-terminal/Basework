# Sysmon Event IDs

**Scope:** Microsoft Sysinternals Sysmon, schema 4.90/4.91. Log channel: `Microsoft-Windows-Sysmon/Operational`.

Events marked with a specific version were introduced in that Sysmon release and are not present in earlier deployments.

---

## Fundamentals

System Monitor (Sysmon) is a Windows system service and device driver that, once installed on a system, remains resident across system reboots to monitor and log system activity to the Windows event log. It provides detailed information about process creations, network connections, and changes to file creation time. By collecting the events it generates, administrators can monitor anomalous activity and understand system interactions.

---

## Event ID Reference Table

| Event ID | Name | XML Filter Tag | Description & Notes |
|----------|------|---------------|---------------------|
| 1 | Process Creation | ProcessCreate | PID, PPID, ParentImage, CommandLine, Hashes — primary source for process tree reconstruction |
| 2 | File Creation Time Changed | FileCreateTime | Timestamp modification (timestomping) — T1070.006 |
| 3 | Network Connection | NetworkConnect | Outbound/inbound TCP/UDP with initiating process; network communication monitoring |
| 4 | Sysmon Service State Changed | (system event) | Sysmon service start/stop — unexpected stop may indicate tampering |
| 5 | Process Terminated | ProcessTerminate | Process exit with PID/GUID; pair with Event ID 1 for execution duration |
| 6 | Driver Loaded | DriverLoad | Kernel driver load with signature status; unsigned driver load |
| 7 | Image Loaded | ImageLoad | DLL path and signature status |
| 8 | CreateRemoteThread | CreateRemoteThread | Thread created in another process; SourceImage → TargetImage pair; null StartModule indicates shellcode |
| 9 | RawAccessRead | RawAccessRead | Raw disk access via `\\.\`; typically bypasses the filesystem |
| 10 | ProcessAccess | ProcessAccess | Handle access to processes; frequently used to monitor LSASS access |
| 11 | FileCreate | FileCreate | File creation/overwrite; monitor autostart locations and temp directories |
| 12 | Registry Object Created/Deleted | RegistryEvent | Registry key/value creation or deletion; monitor key paths |
| 13 | Registry Value Set | RegistryEvent | Registry value data written; captures data written to keys |
| 14 | Registry Key/Value Renamed | RegistryEvent | Registry rename operations |
| 15 | File Stream Created (Hash) | FileCreateStreamHash | NTFS Alternate Data Stream creation; data or executable content hidden in ADS |
| 16 | Sysmon Config Changed | (system event) | Sysmon configuration update — verify expected changes |
| 17 | Named Pipe Created | PipeEvent | Named pipe creation (including SMB named pipes) |
| 18 | Named Pipe Connected | PipeEvent | Named pipe connection established; correlate with Event ID 17 |
| 19 | WMI Event Filter Registered | WmiEvent | WMI persistence filter registration — T1546.003 |
| 20 | WMI Event Consumer Registered | WmiEvent | WMI persistence consumer registration |
| 21 | WMI Consumer-Filter Binding | WmiEvent | WMI persistence binding — all three (19/20/21) together = WMI persistence fully installed |
| 22 | DNS Query | DnsQuery | Process-level DNS resolution (Windows 8.1+) |
| 23 | File Deleted (Archived) | FileDelete | File deletion with copy preserved in Sysmon archive directory |
| 24 | Clipboard Contents Changed | ClipboardChange | Clipboard modification |
| 25 | Process Tampering | ProcessTampering | Process hollowing and herpaderping logging; added in Sysmon v13.0 |
| 26 | File Delete Detected (Not Archived) | FileDeleteDetected | File deletion logged without archiving; telemetry-only variant of Event ID 23; added in Sysmon v13.10 |
| 27 | Executable File Blocked | FileBlockExecutable | PE file creation blocked by Sysmon policy; added in Sysmon v14.0 |
| 28 | File Shredding Blocked | FileBlockShredding | File shredding/wiping blocked; added in Sysmon v14.1 |
| 29 | Executable File Detected | FileExecutableDetected | PE file creation detected (not blocked); complements Event ID 11 for executable-specific monitoring; added in Sysmon v15.0 |
| 255 | Sysmon Error | (system event) | Internal Sysmon service error; schema mismatch or configuration problem |

---

## Process Tree Reconstruction: Key Event IDs

Process tree reconstruction requires correlating multiple Sysmon events to establish parent-child relationships, injection chains, and execution timelines. The four event IDs most directly relevant to this task are 1, 8, 10, and 25.

See [`docs/process-tree-construction.md`](process-tree-construction.md) for the full reconstruction methodology. The summary below describes each event's role.

### Event ID 1 — Process Creation (`ProcessCreate`)

The primary building block of any process tree. Each Event ID 1 record contains:

- `ProcessId` / `ProcessGuid` — identifies the new process
- `ParentProcessId` / `ParentProcessGuid` — links to the spawning process
- `ParentImage` — parent executable path
- `CommandLine` — full command line of the new process
- `Hashes` — file hash for reputation lookup and deduplication

Correlating Event ID 1 records by `ParentProcessGuid → ProcessGuid` builds the directed process ancestry graph. `ProcessGuid` is preferred over `ProcessId` because PIDs are reused across reboots and short-lived processes.

### Event ID 8 — CreateRemoteThread (`CreateRemoteThread`)

Records the creation of a thread in a remote process. In a process tree context, this represents an out-of-band execution relationship that does not appear in normal parent-child process records. Key fields:

- `SourceImage` / `SourceProcessGuid` — the injecting process
- `TargetImage` / `TargetProcessGuid` — the process receiving the thread
- `StartModule` — the DLL containing the thread start address; a null or missing value indicates the thread starts in an unbacked memory region (shellcode)
- `StartFunction` — exported function name, if resolvable

When reconstructing a process tree, Event ID 8 edges must be drawn as injection relationships, not parent-child relationships. Code executing in the target process via remote thread does not generate a new Event ID 1 record.

### Event ID 10 — ProcessAccess (`ProcessAccess`)

Records when a process opens a handle to another process. Relevant to process tree reconstruction primarily for monitoring access against `lsass.exe` and for tracking which processes interact with which targets at the handle level. Key fields:

- `SourceImage` / `SourceProcessGuid` — the process requesting the handle
- `TargetImage` / `TargetProcessGuid` — the process being accessed
- `GrantedAccess` — access mask; `0x1010`, `0x1410`, `0x1fffff` against `lsass.exe` are notable access masks

Event ID 10 does not indicate code execution in the target, but it does extend the process interaction graph beyond parent-child relationships. Pair with Event ID 8 to distinguish handle-only access from injection.

### Event ID 25 — Process Tampering (`ProcessTampering`)

Introduced in Sysmon v13.0. Detects process hollowing and process herpaderping — techniques where a legitimate process is replaced with code in memory after creation. Key field:

- `Type` — the specific tampering technique detected (e.g., `ProcessHollowing`)

In a process tree, Event ID 25 indicates that the process represented by an Event ID 1 record may no longer be executing its original image. The `ProcessGuid` in Event ID 25 links back to the Event ID 1 record for the affected process. This breaks the assumption that `Image` in an Event ID 1 record accurately describes what is executing — a process tree reconstructed without accounting for Event ID 25 may misattribute activity.


### Event IDs 17 & 18 — Named Pipes (`PipeEvent`)

Named pipes are heavily used for Inter-Process Communication (IPC) and lateral movement (via SMB). 
- **Event 17 (Created):** Identifies the process creating the pipe server. Look for anomalous pipe names used by C2 frameworks (e.g., Cobalt Strike default pipe names like `\.\pipe\msagent_*`, `\.\pipe\mojo_*` without the corresponding legitimate Chrome processes).
- **Event 18 (Connected):** Identifies the client connecting to the pipe. When observed across a network, this correlates with SMB lateral movement (PsExec, SMB-based C2 beacons).

### Event IDs 19, 20, & 21 — WMI Persistence (`WmiEvent`)

WMI persistence requires three components, which correspond to these three event IDs:
1. **Event 19 (WMI Event Filter):** The trigger condition (e.g., system startup, time interval).
2. **Event 20 (WMI Event Consumer):** The action to execute (e.g., run a script, execute a command line). Often an `ActiveScriptEventConsumer` or `CommandLineEventConsumer`.
3. **Event 21 (WMI Binding):** The mechanism linking the Filter to the Consumer.

If you see an Event 21, persistence is fully installed. WMI filters and consumers are often encoded or heavily obfuscated. Cross-reference the payload with PowerShell logs (Event 4104) if applicable.

Cross-reference: [`docs/process-tree-construction.md`](process-tree-construction.md)

---

## Further Reading
- [Microsoft Learn: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [MITRE ATT&CK: Data Sources - Process](https://attack.mitre.org/datasources/DS0009/)
