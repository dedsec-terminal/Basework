# Threads and Processes Reference

**Scope:** Threads and processes reference. No exploit code is included.

---

## Fundamentals
Fundamentally, a process is an isolated container that provides a dedicated virtual address space and resources for executing a program, while a thread is the actual schedulable unit of execution within that process. A process does not execute code itself; instead, it provides the environment for its threads, which execute the instructions and share the process's memory space and handles.

## 1. Process vs Thread Fundamentals

### Process

A process is an isolated execution container managed by the Windows kernel. Each process has:

- Its own **virtual address space** (4 GB on 32-bit, 128 TB user-mode space on 64-bit Windows)
- A **handle table** — open handles to kernel objects (files, events, mutexes, process handles)
- A **primary access token** — the security context under which the process runs; determines what resources it can access
- At least one **thread** (a process with no threads is not executable)
- A **PEB (Process Environment Block)** in user-mode memory — contains the module list (loaded DLLs), environment variables, command-line string, and other process metadata

Process isolation is enforced by the MMU; one process cannot directly read or write another's address space without explicit OS cooperation (e.g., `ReadProcessMemory`/`WriteProcessMemory`).

### Thread

A thread is the schedulable unit of execution within a process. All threads in a process share:

- The process's virtual address space
- The process's handle table
- The process's security token (though a thread can impersonate a different token)

Each thread has its own:

- **Stack** (default 1 MB reserved on 64-bit Windows; committed on demand)
- **Instruction pointer** (`RIP` on x64, `EIP` on x86) — tracks current execution location
- **Register state** (`CONTEXT` structure) — saved and restored on context switches
- **TEB (Thread Environment Block)** — user-mode per-thread metadata; includes stack bounds, TLS slots, and the pointer to the PEB

### Key kernel structures

| Structure | Location | Contents relevant to SOC/forensics |
|-----------|----------|-------------------------------------|
| `EPROCESS` | Kernel memory | Process name (`ImageFileName`), PID, parent PID, token pointer, VAD root, process flags, create/exit times |
| `ETHREAD` | Kernel memory | Thread start address (`StartAddress`), kernel stack, APC queues, thread flags, impersonation token |
| `PEB` | User-mode (per-process) | Module list (`InLoadOrderModuleList`), heap list, command line, image base address |
| `TEB` | User-mode (per-thread) | Stack base/limit, TLS array, last error value, pointer to PEB |

**Forensic relevance:** Injection techniques target the boundary between process address spaces. Remote injection (one process writing into another) generates inter-process telemetry — Sysmon Events 8, 10, 7. In-process techniques (e.g., in-process reflective loading) operate entirely within a single address space and produce minimal inter-process telemetry. The distinction shapes what evidence is available.

The `EPROCESS.ImageFileName` field holds only 15 characters — it may be truncated for long process names. The full image path is in the PEB or the VAD tree. Attackers exploiting this truncation to spoof names (`svchost.exe` vs `svchost32.exe`) may not be detectable from `ImageFileName` alone.

---

## 2. Remote Threads: CreateRemoteThread

`CreateRemoteThread` is a Windows API function that creates a new thread executing within the address space of a **target process** rather than the calling process.

**Required handle rights on the target process:**

| Right | Value | Purpose |
|-------|-------|---------|
| `PROCESS_CREATE_THREAD` | `0x0002` | Create threads in the target |
| `PROCESS_VM_OPERATION` | `0x0008` | Allocate or change memory in the target |
| `PROCESS_VM_WRITE` | `0x0020` | Write memory in the target |

Obtaining a handle with these rights requires either sufficient privilege (typically administrator or `SeDebugPrivilege`) or that the target process has a permissive DACL.

### Detection

**Sysmon Event ID 8 (CreateRemoteThread)**

Fields of interest:

| Field | What to examine |
|-------|----------------|
| `SourceImage` | The process calling `CreateRemoteThread` — is it a process that should be doing this? |
| `TargetImage` | The process receiving the thread — is it a process that should be receiving remote threads? |
| `StartAddress` | The memory address where the new thread begins executing |
| `StartModule` | The module (DLL) containing `StartAddress`. **Null or empty = thread starting in unmapped/unregistered memory** — strong indicator of shellcode. |
| `StartFunction` | The function name at `StartAddress` (if resolvable). `LoadLibraryA` or `LoadLibraryW` = classic DLL injection pattern. |

**Sysmon Event ID 10 (ProcessAccess)**

Fires when one process opens a handle to another. Relevant fields:

| Field | What to examine |
|-------|----------------|
| `SourceImage` | Calling process |
| `TargetImage` | Target process being accessed |
| `GrantedAccess` | Bitmask of access rights granted. A mask including `0x0002` (CREATE_THREAD) + `0x0020` (VM_WRITE) bits on a process that does not normally receive such access is suspicious. `0x1F0FFF` (PROCESS_ALL_ACCESS) is a common catch-all used by injection tools. |
| `CallTrace` | Stack at the time of the open — may reveal if the call originates from a suspicious module or an unexpected address. |

False positive context: debuggers, AV/EDR agents, and crash reporters legitimately open handles to other processes with broad access rights. Baseline your environment and maintain a whitelist of processes expected to hold such handles.

---

## 3. Asynchronous Procedure Call (APC) Injection — T1055.004

### APC mechanics

An **Asynchronous Procedure Call (APC)** is a function queued for deferred execution in a specific thread's context. APCs are a kernel primitive used by the OS for I/O completion, alertable waits, and inter-thread signaling.

A thread executes queued APCs only when it enters an **alertable wait state** — by calling one of:

- `SleepEx(milliseconds, bAlertable=TRUE)`
- `WaitForSingleObjectEx(handle, timeout, bAlertable=TRUE)`
- `WaitForMultipleObjectsEx(..., bAlertable=TRUE)`
- `SignalObjectAndWait`
- `MsgWaitForMultipleObjectsEx` with appropriate flags

This means APC injection requires the target thread to eventually enter an alertable state. Attackers either target threads known to do so (e.g., threads in processes that use alertable waits for I/O) or use early-bird injection to front-run execution.

### Early-bird APC injection

1. A new process is created in suspended state (`CREATE_SUSPENDED`).
2. Memory is allocated in the new process and payload is written (`VirtualAllocEx`, `WriteProcessMemory`).
3. An APC is queued to the primary thread before it has begun executing (`QueueUserAPC`).
4. The process is resumed. The primary thread, on its first alertable operation (or if the runtime enters an alertable state during initialization), executes the queued APC payload.

**Key property:** the payload executes before the process's own entry point runs fully, and before most in-process security hooks (e.g., AV/EDR DLL hooks injected via standard DLL load) have been established.

### Detection

There is no dedicated Sysmon event for APC queuing. Detection relies on correlating indirect indicators:

| Indicator | Source | Notes |
|-----------|--------|-------|
| `PROCESS_VM_WRITE` access on a target process | Sysmon Event ID 10 | Necessary to write the APC payload into the target's address space. Correlate with subsequent unexpected behavior from the target process. |
| Memory allocation in a new or existing process | Sysmon Event ID 10, combined with memory forensics | The allocated region will appear as `MEM_PRIVATE` + executable in the target process. |
| Unexpected network or file activity from the target | Network/file telemetry | A process that was quiescent begins making outbound connections or writing files after an alertable wait — may indicate APC payload execution. |
| Memory forensics: `KAPC` objects | Kernel memory analysis | Unexecuted APCs appear in the `ETHREAD.ApcState` structure. Detectable in a live memory capture or crash dump before the alertable wait fires. |
| Unusual child processes | Sysmon Event ID 1 | A process spawning child processes it would not ordinarily create, following unexplained internal activity. |

The absence of a direct telemetry event for `QueueUserAPC` is a known detection gap. Behavioral correlation (unexpected post-alertable-wait activity) and memory forensics are the primary investigation paths.

---

## 4. Process Hollowing — T1055.012

Covered in detail in [DLL Types and Loading](04-dll-types-and-loading.md). The following summarizes artifacts specific to thread and process analysis.

### Thread context modification

After writing the malicious PE into the hollowed process's address space, the attacker must redirect execution. The primary mechanism is `SetThreadContext`:

1. The suspended primary thread's `CONTEXT` structure is retrieved via `GetThreadContext`.
2. The instruction pointer field (`RIP` for x64, `EIP` for x86) is set to the entry point of the malicious PE.
3. `SetThreadContext` writes the modified context back.
4. `ResumeThread` starts execution at the attacker's entry point.

### Thread-level detection artifacts

| Artifact | How to detect |
|----------|--------------|
| Thread start address outside any loaded module | Live: `GetThreadContext` on the main thread reveals `RIP`/`EIP` inconsistent with any module address range. In memory forensics: `ETHREAD.StartAddress` points to a region with no VAD-backed file. |
| `SetThreadContext` + `ResumeThread` on a self-created process | Sysmon Event ID 10: `PROCESS_VM_WRITE` and `PROCESS_VM_OPERATION` on the target process. No dedicated event for `SetThreadContext`, but the combination of process access + memory write + thread resumption on a `CREATE_SUSPENDED` child is a recognized pattern. |
| PE header in a private memory region | Volatility `malfind`: scans for `MZ`/`PE` signatures in private, executable memory. A hollowed process will show the injected PE headers in a private region, while the original image (if fully unmapped) will not have a file-backed mapping. |
| EPROCESS/PEB mismatch | `EPROCESS.ImageFileName` and PEB module list show the original process name; `malfind` shows a different PE in the process's memory. The PEB's `ImageBaseAddress` may point to the original binary's (now-unmapped) base, while actual code executes from a different address. |
| Process ancestry anomalies | `svchost.exe` with a parent other than `services.exe`; any system process with an unusual parent — warrants memory investigation even before hollowing is confirmed. |

---

## 5. Memory Region Indicators

The following memory region characteristics, observable during live response or memory forensics, warrant investigation. None are individually conclusive, but each narrows the investigation.

| Indicator | What it suggests |
|-----------|-----------------|
| `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` (RWX) | Shellcode or injected code. Legitimate code regions loaded by the Windows loader are typically `PAGE_EXECUTE_READ` with a separate `PAGE_READWRITE` data section. A single region that is simultaneously writable and executable is characteristic of shellcode staging or a reflective loader. |
| Executable `MEM_PRIVATE` region with no mapped file | Code loaded outside the Windows loader — reflective loading, shellcode, or manually mapped PE. The Windows loader always creates file-backed (`MEM_IMAGE`) mappings for legitimately loaded modules. |
| Executable region at an address inconsistent with any loaded module | Injected code or heap-spray artifact. Cross-reference the region's address against `dlllist` output; any executable region not belonging to a listed module is anomalous. |
| VAD path/file mismatch | The VAD entry for a region lists a file path, but the file content on disk does not match the in-memory content. Indicates process hollowing or DLL tampering after load. |
| Thread `StartAddress` in a `MEM_PRIVATE` region | A thread executing from injected or shellcode memory. `StartAddress` is recorded in `ETHREAD` and is set at thread creation — it reflects the original start point, not current instruction pointer, and may be masked by a trampoline. |
| High-entropy executable region | Packed or encrypted code. Legitimate executables have measurable but bounded entropy; a region with entropy near 8.0 (maximum) that also has execute permissions suggests unpacked shellcode or an in-memory decrypted payload. |

### Volatility memory analysis plugins

| Plugin | Purpose |
|--------|---------|
| `malfind` | Scans all processes for private, executable memory regions; optionally flags regions containing PE headers (MZ signature). Primary tool for detecting injected code and reflective DLLs. |
| `vadinfo` | Dumps the Virtual Address Descriptor (VAD) tree for one or all processes. Shows protection flags, type (`MEM_PRIVATE` vs `MEM_IMAGE` vs `MEM_MAPPED`), and file path for each region. Use to identify regions with no file backing. |
| `dlllist` | Lists loaded modules per process as reported by the PEB loader data. Compare against `malfind` output — modules visible in `malfind` but absent from `dlllist` indicate reflective loading or manual mapping. |
| `procdump` | Dumps a process's memory image to disk for offline analysis. Useful for extracting an injected PE from a hollowed process. |
| `hollowfind` | Purpose-built plugin for process hollowing detection; correlates `EPROCESS` image information against in-memory PE headers (availability varies by Volatility version and installed plugin sets). |
| `cmdline` | Reads the command line from each process's PEB. Useful for detecting process hollowing where `ImageFileName` matches a legitimate binary but the command line reveals unusual arguments. |

### Live response: Windows

For live triage without memory forensics tooling, the following approaches provide partial visibility:

```powershell
# List all running processes with their image paths
Get-Process | Select-Object -Property Id, ProcessName, Path | Sort-Object ProcessName

# For a specific PID, enumerate loaded modules
(Get-Process -Id <PID>).Modules | Select-Object -Property ModuleName, FileName, BaseAddress

# Check for unsigned or missing-signature modules in a process
# Requires Sysinternals or a custom script; ProcessHacker/System Informer provides this in-UI
```

Sysinternals **Process Explorer** and **Process Hacker / System Informer** provide GUI-based visibility into module lists, memory maps, and thread start addresses that complement raw memory forensics.

---

## Further Reading
* [About Processes and Threads (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads)
* [MITRE ATT&CK: Process Injection (T1055)](https://attack.mitre.org/techniques/T1055/)
