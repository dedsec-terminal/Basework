# 10 - Registry Hives and Persistence

---

## Fundamentals
The Windows Registry is a hierarchical database that stores low-level settings for the operating system and for applications that opt to use the registry. The registry is logically divided into "hives," which are backed by physical files on the disk. It manages hardware configurations, software preferences, and user profiles.

---

## 1. The Five Registry Hives

| Hive | Abbreviation | Backing File | What it stores |
|------|--------------|--------------|----------------|
| HKEY_LOCAL_MACHINE | HKLM | `%SystemRoot%\System32\config\SAM`, `SECURITY`, `SOFTWARE`, `SYSTEM` | System-wide configuration, hardware, installed software, services, security policy |
| HKEY_CURRENT_USER | HKCU | `%UserProfile%\NTUSER.DAT` | Active user's profile settings; loaded at logon, unloaded at logoff |
| HKEY_CLASSES_ROOT | HKCR | Merged view of `HKLM\SOFTWARE\Classes` and `HKCU\SOFTWARE\Classes` | File associations, COM class registrations |
| HKEY_USERS | HKU | All loaded user hive files | All loaded user profiles including SYSTEM (.DEFAULT) and service accounts |
| HKEY_CURRENT_CONFIG | HKCC | Runtime view from `HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current` | Current hardware profile |

> **Note:** HKCR and HKCC are virtual hives (merged or aliased views), not separate backing files on disk.

---

## 2. Persistence Keys — Common Locations

| Key Path | Trigger | Scope | Notes |
|----------|---------|-------|-------|
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | Every user logon | All users | Values execute at each user logon (processed by userinit/explorer); not a boot-time event — requires a user to log on to trigger |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` | Next logon only | All users | Self-deletes after execution |
| `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | Every user logon | Current user only | Per-user; requires the specific user to log on to trigger |
| `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` | Next logon only | Current user only | Self-deletes after execution at the user's next logon |
| `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` | Every user logon | All users (32-bit view) | 32-bit registry redirected path on 64-bit systems |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` | User logon (shell init) | All users | Default value: `explorer.exe`; if changed or augmented, the specified process runs as the user shell on logon |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit` | User logon (userinit phase) | All users | Default value: `C:\Windows\system32\userinit.exe,`; additional executables can be appended with a comma separator |
| `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\ImagePath` | Service start | System (varies by account) | Executable path for a Windows service; verify the binary on disk matches expected service ownership |
| `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\Start` | Service start type | System | Startup type: 0=Boot, 1=System, 2=Automatic, 3=Manual, 4=Disabled |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<executable>\Debugger` | Launch of the named executable | System-wide | If set, the debugger value is launched instead of the target executable |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs` | Load of User32.dll by any process | System-wide | DLLs listed here are injected into every process that loads User32.dll; disabled by Secure Boot in modern Windows |

---

## 3. Connection to Process Tree

Each persistence mechanism has a predictable manifestation in the process tree. Deviations from expected parent-child relationships indicate anomalies.

- **Run key entries** execute as children of `explorer.exe` for user-context keys (HKCU Run, triggered at shell startup) or through session initialization for HKLM keys. Newly activated Run key entries appear in the process tree at the next logon event. Look for unexpected child processes of `explorer.exe` immediately after logon.

- **Winlogon\Shell modification** replaces or augments `explorer.exe` as the user shell. The modified binary appears where `explorer.exe` would normally appear in the tree — as a direct child of `winlogon.exe`. Seeing any binary other than `explorer.exe` in that position is an anomaly.

- **Winlogon\Userinit modification** inserts a process into the `userinit.exe` → `explorer.exe` initialization chain. The binary executes as a child of `userinit.exe` before `explorer.exe` starts. An unexpected child of `userinit.exe` that is not `explorer.exe` is an anomaly.

- **Service persistence** manifests as an unexpected binary in the `services.exe` child process list. Cross-reference the `ImagePath` value in the registry against the actual process image path reported by the OS. Mismatches or unrecognized binaries in non-standard paths are anomalies.

---

## ATT&CK Reference

- **T1547.001** — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

---

## Further Reading
- [Registry Hives (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [T1547.001: Registry Run Keys / Startup Folder (MITRE ATT&CK)](https://attack.mitre.org/techniques/T1547/001/)

*Cross-reference: [06 - Process Tree Construction](06-process-tree-construction.md)*
