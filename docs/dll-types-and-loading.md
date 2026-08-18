# DLL Types and Loading Reference

**Scope:** DLL types and loading reference. No injection or exploit code is included.

---

## Fundamentals
A Dynamic-Link Library (DLL) is a module that contains functions and data that can be used by another module (application or DLL). Shared libraries exist to promote code reuse and improve memory efficiency; the OS can load a single copy of a DLL into memory and share its physical pages across multiple processes. A DLL is not a process itself; it is loaded into the virtual address space of a host process and executed by the calling thread.

**Common System DLLs:**
| DLL | Description |
|-----|-------------|
| `kernel32.dll` | Exposes core Windows functions like memory and process management. |
| `ntdll.dll` | The lowest-layer user-mode DLL; acts as the gateway to the Windows kernel. |
| `user32.dll` | Handles user interface components, window management, and input. |
| `gdi32.dll` | Provides Graphics Device Interface functions for rendering graphics and text. |
| `advapi32.dll` | Handles advanced core Windows APIs like Registry, service management, and security. |
| `ws2_32.dll` | Implements the Windows Sockets (Winsock) API for network communication. |

## 1. DLL Types

### Regular DLL

A standard PE binary with the DLL characteristic flag set in the PE optional header (`IMAGE_FILE_DLL`, value `0x2000`). Loaded into the address space of a host process by the Windows loader. Exports functions by name and/or ordinal that the host process can resolve and call. The DLL shares the process's virtual address space, handle table, and security token.

A DLL cannot be executed directly by double-clicking; it requires a host process. The system-provided loader proxy `rundll32.exe` can invoke a named export:

```
rundll32.exe target.dll,ExportedFunctionName [arguments]
```

### COM DLL (in-process COM server)

Implements one or more COM interfaces. COM infrastructure locates and loads the DLL by looking up the CLSID in the registry:

```
HKEY_CLASSES_ROOT\CLSID\{GUID}\InProcServer32
  (Default) = C:\path\to\comserver.dll
  ThreadingModel = Apartment
```

When a client calls `CoCreateInstance` with a CLSID, COM reads the registry path and loads the DLL into the client process. COM DLLs are regular PE DLLs with COM-specific exports (`DllGetClassObject`, `DllCanUnloadNow`).

**Registry persistence relevance:** Attackers register malicious DLLs as COM servers to achieve persistence. Any modification to `HKCR\CLSID\*\InProcServer32` pointing to a non-system path warrants investigation. See also COM Object Hijacking (T1546.015).

### Kernel-mode driver (.sys)

A PE binary loaded into kernel address space (Ring 0). Loaded by the **Service Control Manager** (SCM) when a kernel service starts, or directly via `NtLoadDriver`. Runs with kernel privileges; a compromised or malicious driver can:

- Disable or tamper with security software running in user mode
- Hook system calls (SSDT hooks)
- Intercept I/O at the driver stack level
- Hide processes, files, registry keys, and network connections

Since Windows Vista, kernel-mode code signing (KMCS) is enforced on 64-bit systems; drivers must carry a valid kernel-mode code signature from a trusted CA. Attackers bypass this via:

- **BYOVD (Bring Your Own Vulnerable Driver):** load a legitimately signed but exploitable driver, then exploit it to achieve kernel code execution.
- **Test signing mode:** requires bootloader modification; visible in `bcdedit` output and BCD store.
- **Boot-time loader manipulation** (pre-OS attack).

Detection:
- Sysmon Event ID 6 (DriverLoad): logs driver ImagePath and signature status.
- Event ID `7045` in the System log: a new service (including driver services) was installed.
- Cross-reference loaded drivers against known-good hashes and Microsoft's HVCI driver blocklist.

---

## 2. DLL Search Order

When a PE binary calls `LoadLibrary("example.dll")` (name only, no full path), the Windows loader searches directories in a defined order. The default order with **SafeDllSearchMode enabled** (registry: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\SafeDllSearchMode`, value `1`; default since Windows XP SP2):

1. The directory from which the application was loaded (the application directory)
2. `%SystemRoot%\System32`
3. `%SystemRoot%\System` (16-bit system directory)
4. `%SystemRoot%`
5. The current working directory (CWD)
6. Directories listed in the `PATH` environment variable, in order

With **SafeDllSearchMode disabled** (`SafeDllSearchMode = 0`), the current working directory moves to position 2 — significantly ahead of System32. This expands the attack surface for search order hijacking because any DLL placed in the CWD is found before the legitimate system DLL.

### Known DLLs

A defined set of system DLLs is pre-mapped by the session manager at boot and shared across processes. DLLs listed under:

```
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs
```

are loaded directly from their shared sections, bypassing the search order entirely. This prevents hijacking of DLLs in this list via search order manipulation. However, the KnownDLLs list does not cover all system DLLs — only those explicitly listed.

### DLL redirection and manifests

Applications can override the search order using:

- **Application manifests** (`app.exe.manifest` or embedded manifest in the PE resource section): can specify `dependentAssembly` elements pointing to Side-by-Side (WinSxS) assemblies.
- **`app.exe.local` file or directory:** presence of a `.local` file redirects DLL search to the application directory first for the named DLLs.
- **`SetDllDirectory` API:** alters the search order at runtime by inserting or removing a directory.

---

## 3. DLL Search Order Hijacking — T1574.001

**Mechanism:** An attacker identifies a DLL that a target executable loads by name (not full path) and places a malicious DLL with that name in a directory that appears earlier in the search order than the directory containing the legitimate DLL.

**Common scenario:**
- A service binary in `C:\Program Files\VendorApp\` loads `version.dll` by name.
- `C:\Program Files\VendorApp\` is writable by non-administrative users (a misconfiguration).
- An attacker drops a malicious `version.dll` into `C:\Program Files\VendorApp\`.
- When the service next loads, it finds the malicious `version.dll` before the legitimate `%SystemRoot%\System32\version.dll`.

**Identification methodology:**
1. Use Process Monitor (Sysinternals) filtered on `NAME NOT FOUND` results with `Path` ending in `.dll` — these are failed DLL load attempts that may be exploitable.
2. Verify write permissions on the application directory and all directories in the `PATH` of the service account.
3. Check whether the DLL in question is in the KnownDLLs list (if yes, hijacking this path is not viable via search order).

**Detection:**

- **Sysmon Event ID 7 (ImageLoad):** A known DLL name loaded from an unexpected path. For example, `version.dll` loaded from `C:\Program Files\VendorApp\` instead of `C:\Windows\System32\`.
- **File creation events:** A `.dll` file created in an application directory by a user-mode process or a non-installer process.
- **Hash mismatch:** The loaded DLL's SHA256 hash does not match the known-good hash for that DLL version.
- Baseline: Maintain a whitelist of expected (DLL name -> load path) pairs for critical services; alert on deviations.

---

## 4. DLL Side-Loading — T1574.002

**Mechanism:** Rather than relying on a missing DLL (search order hijacking), side-loading uses a legitimate and often signed application that loads a DLL by name from its own directory. The attacker places both the legitimate application and a malicious DLL (named to match what the application expects) in an attacker-controlled location.

The legitimate application loads the malicious DLL. The malicious DLL's code runs under the cover of the signed, legitimate application.

**Proxy DLL:** To avoid breaking the application's functionality (which might alert the user or cause the process to crash), the malicious DLL typically **forwards calls** to the real DLL:

- The malicious DLL exports the same functions as the legitimate DLL.
- Each export executes attacker code and then calls the corresponding function in the real DLL (loaded from System32 or another location by full path).

This keeps the application functional and reduces behavioral anomaly.

**Common targets:** Applications that load DLLs from their own directory without verification — many legitimate commercial and open-source applications do this. Signed security software, updaters, and bundled runtimes have historically been abused.

**Detection:**

- **Sysmon Event ID 7 (ImageLoad):** A legitimate, signed application loading a DLL from an unexpected path — for example, `C:\Users\user\AppData\Local\Temp\`, `C:\ProgramData\`, or a user-writable directory — when that DLL should come from System32 or the application's own verified install directory.
- **Hash mismatch:** The DLL's hash does not match the vendor-published or known-good hash for that DLL name and version. This is the primary indicator when the path appears plausible.
- **Unexpected network or file activity** from a normally benign, signed application: outbound connections from `acrobat.exe` to an unknown IP, for example, may indicate the application was side-loaded with a malicious DLL establishing C2.
- **Baseline:** Map expected (application -> DLL load paths) pairs. Alert on any application loading a DLL from a path outside its expected set.

---

## 5. Injection Techniques — Detection Reference

The following techniques involve forcing code execution within a target process. No injection code is provided; this section documents detection artifacts only.

---

### Remote Thread Injection — T1055.001

**API sequence (conceptual):**
```
OpenProcess(target PID, PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)
VirtualAllocEx(target process, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
WriteProcessMemory(target process, allocated region, payload)
CreateRemoteThread(target process, start_address = allocated region)
```

The payload is either a DLL path string (in the classic DLL injection variant, `start_address` points to `LoadLibraryA` or `LoadLibraryW`) or shellcode written directly to the allocated region.

**Detection artifacts:**

| Event | What to look for |
|-------|-----------------|
| Sysmon Event ID 8 (CreateRemoteThread) | SourceImage, TargetImage, StartAddress, StartModule, StartFunction. StartModule null or empty = thread starting in unmapped memory (shellcode). StartFunction = `LoadLibraryA` = classic DLL injection pattern. |
| Sysmon Event ID 10 (ProcessAccess) | GrantedAccess mask including `0x1F0FFF` (all access) or specifically `VM_WRITE (0x0020) + CREATE_THREAD (0x0002)` bits on a process that would not normally be accessed this way. |
| Sysmon Event ID 7 (ImageLoad) | Unexpected DLL appearing in the target process's module list — especially from a temp or user-writable path. |
| Memory forensics | RWX (`PAGE_EXECUTE_READWRITE`) private memory region in target process with no backing file on disk. Examine with Volatility `malfind` or live response via `VirtualQueryEx`. |

Legitimate inter-process memory writes do occur (debuggers, AV, instrumentation tools), so correlate with process reputation and network activity following the injection event.

---

### Reflective DLL Loading — T1620

**Mechanism:** A DLL is loaded into memory from a buffer (not from disk via the Windows loader). The DLL contains a custom loader routine (`ReflectiveLoader` or equivalent) that:

1. Locates the DLL's own image in memory.
2. Parses the PE headers.
3. Allocates a new memory region.
4. Copies PE sections into the new region.
5. Resolves imports by walking the PEB's loader data structure.
6. Applies relocations.
7. Calls `DllMain`.

The DLL never requires a file on disk in its final form. The buffer containing it may arrive via network, named pipe, or another in-memory transfer.

**Detection artifacts:**

| Artifact | Details |
|----------|---------|
| No disk file for loaded module | Sysmon Event ID 7 (ImageLoad) may not fire at all, or may fire with an empty/unusual `ImageLoaded` path. In memory forensics, the region has `Type = MEM_PRIVATE` and no VAD-backed file path. |
| VAD analysis | Volatility `malfind`: flags private, executable memory regions with no file mapping. Volatility `vadinfo`: shows VAD entries without corresponding file-backed mappings where code is executing. |
| Sysmon Event ID 8 | If triggered cross-process via `CreateRemoteThread` to start the reflective loader, Event ID 8 will show StartModule as null (thread in unmapped memory). |
| Sysmon Event ID 10 | Cross-process reflective injection: `PROCESS_VM_WRITE` access requested on target process before unexplained behavioral change. |
| Thread behavior | Threads with no associated module visible in `dlllist` output; Volatility `dlllist` showing fewer modules than `malfind` flags executable regions. |

Reflective loading is a deliberate design choice to evade file-based detection. Its strongest indicator is the presence of executable private memory with no backing file.

---

### Process Hollowing — T1055.012

**Mechanism:**

1. A legitimate process (e.g., `svchost.exe`, `explorer.exe`) is created in a suspended state via `CreateProcess` with the `CREATE_SUSPENDED` flag.
2. The legitimate process's image is unmapped from its own address space using `NtUnmapViewOfSection` (or `ZwUnmapViewOfSection`).
3. A malicious PE is written into the now-vacant address space using `VirtualAllocEx` and `WriteProcessMemory`.
4. The thread context of the suspended primary thread is modified via `SetThreadContext` — the instruction pointer (`RIP` on x64, `EIP` on x86) is set to the entry point of the malicious PE.
5. The thread is resumed via `ResumeThread`. The process now executes the malicious PE but appears in process listings as the original, legitimate binary.

**Detection artifacts:**

| Event / Artifact | Details |
|-----------------|---------|
| Sysmon Event ID 25 (ProcessTampering) | Introduced to specifically detect process image tampering, including hollowing and herpaderping. Requires Sysmon 13+. |
| Sysmon Event ID 10 (ProcessAccess) | `NtUnmapViewOfSection` requires a handle with `PROCESS_VM_OPERATION` access. Access to a self-created process immediately after `CREATE_SUSPENDED` with subsequent `VM_WRITE` is a hollowing indicator. |
| PE header mismatch | The PE header in memory does not match the file on disk for the reported image path. The `ImageFileName` field in `EPROCESS` points to the original binary, but the in-memory PE differs. Detectable with Volatility `procdump` + file comparison. |
| Thread instruction pointer | The primary thread's `RIP`/`EIP` (via `GetThreadContext` or `ETHREAD` inspection) points to a memory region inconsistent with the loaded image's entry point. |
| Volatility `malfind` | Flags the injected PE's memory as a private, executable region — particularly visible because the PE headers (MZ/PE signature) are present in a region that has no file mapping. |
| Volatility `hollowfind` | Purpose-built plugin for detecting process hollowing artifacts (availability varies by Volatility version and plugin support). |
| Process ancestry | A hollowed `svchost.exe` spawned by an unusual parent (not `services.exe`) or with unusual command-line arguments is an initial indicator warranting memory analysis. |

---

## Further Reading
* [Dynamic-Link Libraries (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-libraries)
* [Dynamic-Link Library Search Order (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
* [MITRE ATT&CK: Hijack Execution Flow: DLL Search Order Hijacking (T1574.001)](https://attack.mitre.org/techniques/T1574/001/)
