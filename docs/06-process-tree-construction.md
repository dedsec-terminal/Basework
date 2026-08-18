# Process Tree Construction

**Cross-references:** [Windows Event IDs](07-windows-event-ids.md) · [Sysmon Event IDs](08-sysmon-event-ids.md) · [MITRE ATT&CK Quick Map](13-mitre-attack-quick-map.md)

---

## 1. How Process Trees Are Built

A process tree is a directed graph of parent-child relationships reconstructed from PID/PPID pairs recorded at process creation time. The core fields are:

| Field | Description |
|-------|-------------|
| `PID` | Process identifier — unique at any instant, reused after process exit |
| `PPID` | Parent process identifier at the moment of creation |
| `Image` / `Process Name` | Path to the executable on disk |
| `CommandLine` | Full command line including arguments (requires audit policy or Sysmon) |
| `CreateTime` / `UtcTime` | Timestamp of process creation |
| `User` / `IntegrityLevel` | Token context under which the process runs |

> **PID reuse caveat:** PIDs are recycled by the OS. When reconstructing a historical tree, always correlate PID + CreateTime together, not PID alone. A PPID that belongs to a long-dead process will appear orphaned or point to a wrong ancestor if only PID is used.

### Sources for process tree reconstruction

**Sysmon — Event ID 1 (Process Creation)**

The most complete telemetry source when Sysmon is deployed. Key fields:

```
UtcTime          — process creation timestamp
ProcessGuid      — unique GUID stable across PID reuse
ProcessId        — PID
Image            — full path to executable
CommandLine      — full command line with args
ParentProcessGuid — GUID of the parent process
ParentProcessId  — PPID
ParentImage      — full path to the parent executable
ParentCommandLine — parent's own command line
User             — account running the process
IntegrityLevel   — Low / Medium / High / System
Hashes           — configurable (MD5, SHA256, IMPHASH)
```

`ParentImage` and `ParentProcessGuid` are what allow ancestry reconstruction beyond a single parent hop.

**Windows Security Log — Event ID 4688 (New Process Created)**

Available without Sysmon if "Audit Process Creation" is enabled. Key fields:

```
New Process ID      — PID (hex)
New Process Name    — executable path
Creator Process ID  — PPID (hex)
Creator Process Name — parent executable path
Process Command Line — only populated when "Include command line" GPO is enabled
Account Name        — user context
Token Elevation Type — Type 1 (no UAC), Type 2 (elevated), Type 3 (limited)
```

Command-line logging is off by default on 4688. Without it, 4688 gives ancestry but not arguments — Sysmon Event ID 1 is preferable when both are available.

**PowerShell — `Get-WinEvent` for tree reconstruction**

```powershell
# Retrieve all 4688 events from the last 24 hours
Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4688
    StartTime = (Get-Date).AddHours(-24)
} | Select-Object TimeCreated,
    @{N='PID';  E={$_.Properties[4].Value}},
    @{N='Image';E={$_.Properties[5].Value}},
    @{N='PPID'; E={$_.Properties[7].Value}},
    @{N='Parent';E={$_.Properties[13].Value}},
    @{N='CmdLine';E={$_.Properties[8].Value}}
```

**EDR telemetry**

EDR platforms (CrowdStrike, SentinelOne, Microsoft Defender for Endpoint, etc.) expose pre-correlated process trees in their console. Fields vary by platform but always include PID, PPID, Image, CommandLine, User, and Hash. The EDR typically maintains ancestry beyond two hops and handles PID reuse internally.

**Linux — `pstree` / `ps`**

```bash
pstree -p                   # tree with PIDs
pstree -a -p <pid>          # ancestry of a specific PID with args
ps -eo pid,ppid,comm,args   # flat list suitable for manual tree construction
```

**Memory forensics — Volatility**

```bash
vol.py -f memory.dmp --profile=Win10x64 pstree   # live tree from memory
vol.py -f memory.dmp --profile=Win10x64 pslist   # all processes with PPID
vol.py -f memory.dmp --profile=Win10x64 psscan   # pool tag scan (finds hidden/unlinked processes)
```

`psscan` is significant: it finds processes that have been unlinked from the active process list (DKOM — Direct Kernel Object Manipulation) and would not appear in `pslist` or `pstree`. A process appearing in `psscan` but not in `pslist` is a strong indicator of rootkit-level process hiding.

---

## 2. Expected Windows Process Tree

The following describes the canonical parent-child relationships on a healthy Windows 10/11 or Windows Server 2019/2022 system. Any deviation from these is worth investigating — not every deviation is malicious, but every deviation should be explainable.

### Session 0 (system session)

```
System (PID 4)
└── smss.exe  [Session Manager]
    ├── smss.exe  [per-session instance, self-terminates after init]
    │   ├── csrss.exe   [Session 0 Client/Server Runtime]
    │   └── wininit.exe [Windows Initialization]
    │       ├── services.exe  [Service Control Manager]
    │       │   ├── svchost.exe -k <group>  [Service Host — multiple instances]
    │       │   ├── spoolsv.exe
    │       │   └── ... other services
    │       ├── lsass.exe  [Local Security Authority]
    │       └── lsaiso.exe [LSA Isolated — only with Credential Guard]
    └── smss.exe  [per-session instance for Session 1+, self-terminates]
        ├── csrss.exe   [Session 1 Client/Server Runtime]
        └── winlogon.exe [Windows Logon]
```

### Session 1 (interactive user session)

```
winlogon.exe
└── userinit.exe  [runs login scripts, then exits]
    └── explorer.exe  [shell — parent of all user-launched processes]
        ├── chrome.exe / msedge.exe / firefox.exe
        ├── winword.exe / excel.exe / powerpnt.exe
        ├── cmd.exe  [user-opened terminal]
        ├── powershell.exe  [user-opened shell]
        └── ...
```

### Normal parent-child pairs

| Parent | Child | Notes |
|--------|-------|-------|
| `System` (PID 4) | `smss.exe` | Only one legitimate `smss.exe` at startup |
| `smss.exe` | `smss.exe` | Short-lived per-session copy; self-terminates |
| `smss.exe` | `csrss.exe` | One per session |
| `smss.exe` | `wininit.exe` | Exactly one in Session 0 |
| `smss.exe` | `winlogon.exe` | One per interactive session |
| `wininit.exe` | `services.exe` | Exactly one |
| `wininit.exe` | `lsass.exe` | Exactly one |
| `wininit.exe` | `lsaiso.exe` | Only present when Credential Guard is enabled |
| `services.exe` | `svchost.exe` | Multiple instances; always has `-k <group>` argument |
| `services.exe` | Named service executables | `spoolsv.exe`, `msdtc.exe`, etc. |
| `winlogon.exe` | `userinit.exe` | Short-lived; exits after launching shell |
| `userinit.exe` | `explorer.exe` | The user shell |
| `explorer.exe` | User-launched apps | Anything the user opens via the shell |

### Anomalous parent-child pairs — red flags

| Observed pair | Why it is a red flag |
|---------------|----------------------|
| `svchost.exe` spawned by anything **other than** `services.exe` | `svchost.exe` has no reason to be launched outside the SCM; this is a classic masquerading vector (T1036) |
| `lsass.exe` spawned by anything **other than** `wininit.exe` | A process naming itself `lsass.exe` with a different parent is masquerading |
| `services.exe` spawned by anything **other than** `wininit.exe` | Same masquerading concern |
| `smss.exe` spawned by anything **other than** `System` (PID 4) | The real Session Manager is always a direct child of System |
| `csrss.exe` with parent that is not `smss.exe` | CSRSS is a critical system process; an unusual parent is a strong indicator of process injection or masquerading |
| `winlogon.exe` spawned by anything **other than** `smss.exe` | Legitimate winlogon is always a per-session child of smss |
| `explorer.exe` spawned by anything **other than** `userinit.exe` | Legitimate explorer launch path goes through userinit; other parents suggest process injection or tampered session init |
| `wininit.exe` present more than once | Should exist exactly once in Session 0 |
| `lsass.exe` present more than once | Should exist exactly once; a duplicate is either masquerading or process injection into lsass |
| Any of the above processes running from outside `System32` | `services.exe`, `lsass.exe`, `svchost.exe`, `csrss.exe`, `winlogon.exe`, `smss.exe` should all live in `%SystemRoot%\System32` |
| `svchost.exe` without `-k <ServiceGroupName>` argument | Legitimate svchost always carries `-k`; no argument is a masquerading or injection indicator |

---

## 3. Suspicious Process Chains

The following patterns are trained recognition targets for SOC analysts. Each is explained in terms of why it is suspicious — not as a how-to.

### Office application spawning a shell

```
winword.exe
└── cmd.exe
    └── powershell.exe -EncodedCommand ...
```

or

```
excel.exe
└── wscript.exe macro.vbs
```

**Why it matters:** Word and Excel have no legitimate reason to launch `cmd.exe`, `powershell.exe`, `wscript.exe`, or `cscript.exe` in normal use. This chain is the standard footprint of a macro-based initial access payload. The shell is launched by the Office process to execute a second-stage payload — commonly a download cradle retrieving a RAT or beacon. ATT&CK: T1566.001 (Spearphishing Attachment), T1059.001 (PowerShell), T1059.003 (Windows Command Shell).

### Browser spawning a shell

```
chrome.exe (or msedge.exe)
└── cmd.exe / powershell.exe / wscript.exe
```

**Why it matters:** Browsers drive-by or exploit chains can land a shell via renderer exploitation or a malicious download that is auto-executed. A browser directly spawning a command interpreter — especially without a user-visible download event — is a high-confidence indicator of exploitation or malicious file execution. Legitimate browser behavior includes spawning update helpers, crash reporters, and GPU processes, all of which have known paths and signatures.

### `explorer.exe` → `rundll32.exe` with unusual arguments

```
explorer.exe
└── rundll32.exe C:\Users\Public\payload.dll,EntryPoint
```

or

```
explorer.exe
└── rundll32.exe javascript:"..\\mshtml,RunHTMLApplication ";...
```

**Why it matters:** `rundll32.exe` is a legitimate Windows binary, but its argument pattern exposes abuse immediately. Legitimate invocations reference system DLLs in `System32` with known export names (e.g., `rundll32.exe shell32.dll,Control_RunDLL`). Arguments pointing to user-writable paths (`\Users\`, `\Temp\`, `\Public\`, `\AppData\`), using `javascript:` URI handlers, or referencing `.dat`/`.txt`/`.tmp` files as DLLs are all abuse indicators. ATT&CK: T1218.011.

### LOLBin with encoded or obfuscated command line

```
explorer.exe
└── powershell.exe -w hidden -nop -enc <base64 blob>
```

or

```
wmic.exe process call create "cmd /c ..."
```

**Why it matters:** `-EncodedCommand` (`-enc`) is not inherently malicious — it is used by some legitimate automation — but combined with `-WindowStyle Hidden` (`-w hidden`), `-NonInteractive` (`-noi`), and `-NonProfile` (`-nop`), and spawned from a non-administrative parent, it is a strong indicator of payload execution. The base64 blob always decodes to a script; the content of that script is what matters, but the combination of flags alone warrants escalation.

### Orphaned processes (missing parent)

**Why it matters:** If a process appears with a PPID that references a PID that no longer exists and the timestamp implies the parent should still be running, the process may have been injected, spawned from a process that deliberately exited to sever lineage, or the parent exited normally. Context matters: a process spawned by a short-lived installer parent appearing orphaned is normal. A persistent beacon process appearing orphaned with no plausible launch origin is not.

In memory forensics (`psscan`), a process with no `_EPROCESS` entry in the active list but a valid kernel pool allocation is a strong indicator of process hiding via DKOM.

### PPID spoofing

**Why it matters:** Windows allows a process to be created with an arbitrary parent handle via `CreateProcess` with the `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` attribute. A malicious process can claim to be a child of `explorer.exe` or `services.exe` to blend into an expected position in the process tree.

Detection indicators:
- The claimed parent PID does not match the timestamp sequence (parent "created" the child before the parent was started).
- The claimed parent has no other children and no network activity consistent with launching processes.
- Sysmon Event ID 1 `ParentProcessGuid` can be correlated against the actual recorded lifetime of the parent — if the parent GUID has no corresponding creation event, the PPID is fabricated.
- The child process image and integrity level are inconsistent with what the claimed parent would legitimately spawn (e.g., a `System`-integrity process claiming a Medium-integrity `explorer.exe` parent).

ATT&CK: T1134.004 (Access Token Manipulation: Parent PID Spoofing).

---

## 4. Command-Line Argument Analysis

When a process chain is flagged, the command line of each process in the chain is the primary pivot point for determining intent.

### PowerShell indicators

| Argument | What to look for |
|----------|-----------------|
| `-EncodedCommand` / `-enc` / `-e` | Base64-encoded command; always decode and inspect the content |
| `-WindowStyle Hidden` / `-w hidden` | Suppresses PowerShell window; standard in malicious automation |
| `-NonInteractive` / `-noi` | Expected in legitimate scheduled tasks but combined with other flags is suspicious |
| `-NonProfile` / `-nop` / `-NoProfile` | Skips user profile; avoids loading detection-relevant profile scripts |
| `IEX` / `Invoke-Expression` | Executes a string as a command; common in download cradles |
| `(New-Object Net.WebClient).Download...` | Download cradle pattern — retrieves and executes remote content |
| `[System.Reflection.Assembly]::Load` | In-memory assembly loading; fileless execution |
| `Bypass` in `-ExecutionPolicy` | Explicitly overrides execution policy; used in most malicious PowerShell |

Decoded `-enc` content is logged by Sysmon Event ID 4104 (Script Block Logging) even when the original encoding is present. If 4104 is available, the decoded script is captured.

### Working directory indicators

Legitimate system processes run from predictable directories (`System32`, `Program Files`, etc.). The following working directories in a process's context are worth examining:

| Directory | Relevance |
|-----------|-----------|
| `C:\Windows\Temp\` | Writable by all users; common dropper staging location |
| `C:\Users\<user>\AppData\Local\Temp\` | Default temp for user context; frequent dropper location |
| `C:\Users\Public\` | World-writable; used for cross-user payload staging |
| `C:\ProgramData\` | Writable by standard users in some configurations |
| Network paths (`\\server\share\`) | Process executing from a network share may indicate lateral movement or DLL side-loading |

### General command-line red flags

- Paths with double extensions: `invoice.pdf.exe`, `document.docx.lnk`
- Arguments referencing files in temp directories by randomly-generated names
- Long strings of characters consistent with base64 or hex encoding outside of an obvious `-enc` flag (may indicate manual string concatenation to evade simple pattern matching)
- `cmd /c` chaining multiple commands with `&&` or piping through `certutil`, `bitsadmin`, or `mshta`
- Environment variable substitution used for obfuscation: `%COMSPEC%` instead of `cmd.exe`, `%PUBLIC%` instead of `C:\Users\Public`

---

## 5. LOLBin Quick Reference

LOLBins (Living Off the Land Binaries) are legitimate Windows binaries that attackers abuse because they are signed by Microsoft, often whitelisted, and have execution or download capabilities. The goal during triage is not to flag every invocation but to distinguish legitimate use from abuse.

| Binary | ATT&CK ID | Legitimate use | Abuse pattern | Differentiation |
|--------|-----------|----------------|---------------|-----------------|
| `rundll32.exe` | T1218.011 | Load system DLL exports: `rundll32.exe shell32.dll,Control_RunDLL` | Execute arbitrary DLL or script: `rundll32.exe \Temp\payload.dll,Entry`; `rundll32.exe javascript:...` | Legitimate args reference System32 DLLs with known exports; abuse args reference user-writable paths, `.dat`/`.tmp` files, or `javascript:` handler |
| `regsvr32.exe` | T1218.010 | Register/unregister COM DLLs: `regsvr32.exe /s comctl32.dll` | Squiblydoo — load remote scriptlet: `regsvr32.exe /s /u /i:http://... scrobj.dll` | Legitimate use does not involve `/i:` pointing to remote URLs or non-COM DLL files; presence of `scrobj.dll` with a URL is definitive abuse |
| `mshta.exe` | T1218.005 | Open `.hta` application files for Windows administration scripts | Execute remote HTA or inline VBScript/JavaScript: `mshta.exe http://...` or `mshta.exe vbscript:...` | Legitimate invocations reference local `.hta` files; any URL or inline script in the argument is abuse |
| `certutil.exe` | T1105, T1140 | Manage certificates: `certutil -store`, `certutil -verify` | Download files: `certutil -urlcache -split -f http://... output.exe`; decode base64: `certutil -decode encoded.b64 output.exe` | `-urlcache` with `-f` and a URL is unambiguous abuse; `-decode` of a non-certificate file is suspicious; legitimate certutil does not write executables to disk |
| `wmic.exe` | T1047 | Query WMI: `wmic os get caption`, hardware inventory | Remote process execution: `wmic /node:target process call create "cmd.exe /c ..."`; query for AV/EDR evasion; spawn child processes to execute payloads | Legitimate WMIC queries are read-only and local; `process call create` with a command string spawning shells is abuse; also watch for WMIC spawning `cmd.exe` or `powershell.exe` as a child |
| `bitsadmin.exe` | T1197 | Manage BITS transfer jobs for Windows Update | Download and execute: `bitsadmin /transfer job /download /priority normal http://... C:\Temp\out.exe`; set post-job execute commands to persist | Legitimate BITS jobs are created by system components with predictable job names; user-created jobs with external URLs and execution commands are abuse; also consider `Start-BitsTransfer` (PowerShell equivalent) |

---

## 6. Analyst Tier Responsibilities in Process Tree Triage

These are functional descriptions of how process tree work is typically divided. Individual organizations vary.

**L1 — Flag and escalate**

Identifies an anomalous parent-child pair (e.g., `winword.exe` → `cmd.exe`) in EDR or SIEM alert context. Documents: the full process chain as observed, the hostname and user account, the alert source and rule that fired, and the initial timeline. Escalates if the chain matches a known-suspicious pattern (Office→shell, svchost without `-k`, PPID inconsistency) without attempting deep command-line decoding.

**L2 — Pivot and enrich**

Takes the escalated chain and pivots into:
- Full command-line arguments for every process in the chain
- Network connections correlated to the suspicious process (Sysmon Event ID 3, or EDR network telemetry)
- File writes by the suspicious process (Sysmon Event ID 11)
- Registry modifications (Sysmon Event IDs 12/13)
- Hash lookups against threat intelligence (VirusTotal, internal TI)
- Parent process timeline — was the parent legitimate before this chain started?

L2 determines whether the chain is a true positive, a false positive, or requires memory analysis.

**L3 — Full reconstruction**

When L2 confirms a true positive or cannot rule one out:
- Full ancestry reconstruction across the entire investigation window, not just the flagged process
- Timeline correlation across multiple hosts if lateral movement is suspected
- Memory analysis (`psscan`, VAD examination, string extraction from suspicious memory regions) to identify injected code, hollowed processes, or hidden processes
- Attribution of the full attack chain to a tactic/technique sequence
- Containment and evidence preservation recommendations

---

*See also: [Windows Event IDs](07-windows-event-ids.md) for 4688 and 4689 detail · [Sysmon Event IDs](08-sysmon-event-ids.md) for Event ID 1, 8, 10, 25 detail · [MITRE ATT&CK Quick Map](13-mitre-attack-quick-map.md) for all technique IDs referenced here.*
