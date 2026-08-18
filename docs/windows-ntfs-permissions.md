# Windows NTFS Permissions Reference

---

## Fundamentals

Permission systems exist to isolate users and processes from each other, enforcing the principle of least privilege in multi-user environments. By ensuring that users and applications only have the access they need to perform their duties, permissions prevent unauthorized data access, modification, and accidental or malicious system compromise.

## 1. NTFS Permission Model

NTFS uses an Access Control List (ACL) model. Each secured object (file, directory, registry key, etc.) has a **Discretionary ACL (DACL)** containing zero or more **Access Control Entries (ACEs)**. Each ACE specifies a security principal (user or group SID), an access mask (what operations are permitted), whether the ACE is Allow or Deny, and inheritance flags.

### Standard permission levels

| Level | Applies to | Included rights |
|-------|-----------|-----------------|
| **Full Control** | Files, directories | All rights: read, write, modify, execute, delete, change permissions, take ownership |
| **Modify** | Files, directories | Read, write, execute, delete; cannot change permissions or take ownership |
| **Read & Execute** | Files, directories | Read file/dir contents and attributes; traverse directories; execute files |
| **List Folder Contents** | Directories only | List directory contents; does not imply the ability to read file contents |
| **Read** | Files, directories | Read contents, attributes, and permissions; no write or execute |
| **Write** | Files, directories | Write/append content and attributes; cannot read existing content or execute |

### Special permissions (granular ACE-level rights)

The standard levels above are composed of combinations of granular rights. Key special permissions:

| Special permission | Description |
|-------------------|-------------|
| `Traverse Folder / Execute File` | Enter a directory or run a file |
| `List Folder / Read Data` | List directory contents or read file data |
| `Read Attributes` | Read basic attributes (read-only, hidden, etc.) |
| `Read Extended Attributes` | Read extended (named) attributes |
| `Create Files / Write Data` | Create new files in a directory or write to a file |
| `Create Folders / Append Data` | Create subdirectories or append to a file |
| `Write Attributes` | Modify basic attributes |
| `Write Extended Attributes` | Modify extended attributes |
| `Delete Subfolders and Files` | Delete contents of a directory regardless of child object permissions |
| `Delete` | Delete the object itself |
| `Read Permissions` | Read the object's DACL |
| `Change Permissions` | Modify the object's DACL |
| `Take Ownership` | Take ownership of the object (overrides DACL) |

**Full Control** is the union of all special permissions. **Modify** excludes `Change Permissions`, `Take Ownership`, and `Delete Subfolders and Files`. When auditing, inspect special permissions directly if standard levels appear appropriate but behavior is unexpected.

---

## 2. Comparison with Unix rwx

| Dimension | Unix | NTFS |
|-----------|------|------|
| Structure | Three fixed sets (owner, group, other), 3 bits each | ACL: variable-length list of ACEs, each bound to a SID |
| Principals per object | One owner, one group, one other | Unlimited — any number of users and groups can have distinct ACEs |
| Deny semantics | No explicit deny; absence of permission = denial | Explicit Deny ACEs; deny generally evaluated before allow for the same principal |
| Privilege escalation model | Setuid/setgid bits — process inherits file owner's UID/GID | Token elevation via UAC; no per-file setuid equivalent |
| Tooling | `chmod`, `chown`, `getfacl`, `setfacl` | `icacls`, `cacls` (legacy), `Get-Acl`/`Set-Acl` (PowerShell) |

**Deny ACE precedence:** An explicit Deny ACE in a DACL overrides an Allow ACE for the same principal and right — with one notable exception: the object's owner always retains the right to read and write the object's DACL regardless of Deny ACEs (via the `TakeOwnership` and `ChangePermissions` privileges). Administrators can use the `TakeOwnership` privilege to regain access to any object.

**No NTFS setuid equivalent:** Windows privilege separation relies on access tokens, not executable file metadata. Elevation is handled by UAC (prompts), service accounts, or scheduled task identities — not a flag on a binary.

---

## 3. Inheritance

### How inheritance works

When an ACE on a directory is flagged as inheritable, Windows propagates it to child objects (files and/or subdirectories) at the time they are created. Inheritance also propagates retroactively when explicitly applied. Each child object stores a copy of inherited ACEs in its own DACL, tagged with the `I` flag.

### Inheritance flags

| Flag | Abbreviation | Meaning |
|------|-------------|---------|
| Object Inherit | `OI` | The ACE propagates to files within the directory |
| Container Inherit | `CI` | The ACE propagates to subdirectories within the directory |
| Inherit Only | `IO` | The ACE is not applied to the directory itself; only to its children |
| No Propagate Inherit | `NP` | Inherited ACEs do not propagate beyond the immediate children |

Flags combine. `(OI)(CI)` on a directory ACE means the ACE applies to the directory itself, to files within it, and to subdirectories within it. `(OI)(CI)(IO)` means the ACE applies only to children, not to the directory object itself.

### Identifying inheritance in `icacls` output

```
C:\srv\app (I)(F)    BUILTIN\Administrators:(I)(F)
           NT AUTHORITY\SYSTEM:(I)(F)
           BUILTIN\Users:(I)(RX)
```

The `(I)` flag on an ACE indicates it was **inherited** from a parent object, not set explicitly on this object.

### Breaking inheritance

When an explicit permission is set on a child object via `icacls /inheritance:r` or through the Security tab in Windows Explorer, the child's DACL is converted from inherited to explicit. The object retains a copy of previously inherited ACEs as explicit entries (or they can be removed). After breaking inheritance, changes to the parent's ACL do not propagate to this child.

```
# Remove inherited permissions and convert existing inherited ACEs to explicit
icacls C:\srv\app\sensitive /inheritance:d

# Remove inherited permissions entirely (child retains no inherited ACEs)
icacls C:\srv\app\sensitive /inheritance:r
```

`/inheritance:d` — disable inheritance, copy inherited ACEs as explicit.  
`/inheritance:r` — remove inheritance and remove all inherited ACEs.  
`/inheritance:e` — re-enable inheritance.

---

## 4. `icacls` and `Get-Acl` Basics

### `icacls` command reference

```
icacls <path>                          # Display ACL
icacls <path> /grant <user>:(OI)(CI)F  # Grant Full Control with OI+CI inheritance
icacls <path> /grant:r <user>:(OI)(CI)M # Grant Modify (replace any existing grant for user)
icacls <path> /deny <user>:(W)         # Add a Deny ACE for Write
icacls <path> /remove <user>           # Remove all Allow and Deny ACEs for user
icacls <path> /remove:g <user>         # Remove Allow ACEs only
icacls <path> /remove:d <user>         # Remove Deny ACEs only
icacls <path> /inheritance:r           # Break inheritance, remove inherited ACEs
icacls <path> /inheritance:d           # Break inheritance, convert inherited to explicit
icacls <path> /save acl.txt            # Export ACL to file
icacls <path> /restore acl.txt         # Restore ACL from file
icacls <path> /t                       # Apply recursively to all files and subdirectories
icacls <path> /reset                   # Reset permissions to inherited from parent (recursively with /t)
```

### Permission abbreviations used by `icacls`

| Abbreviation | Right |
|-------------|-------|
| `F` | Full Control |
| `M` | Modify |
| `RX` | Read & Execute |
| `R` | Read |
| `W` | Write |
| `D` | Delete |
| `X` | Execute/Traverse |

### PowerShell (`Get-Acl` / `Set-Acl`)

```powershell
# Display all ACEs on a file
(Get-Acl 'C:\Path\To\File').Access | Format-Table IdentityReference, FileSystemRights, AccessControlType, IsInherited

# Grant a domain user Modify rights on a directory, with full inheritance
$acl  = Get-Acl 'C:\Path\To\Dir'
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    'DOMAIN\User',
    'Modify',
    'ContainerInherit,ObjectInherit',
    'None',
    'Allow'
)
$acl.SetAccessRule($rule)
Set-Acl 'C:\Path\To\Dir' $acl

# Add a Deny ACE for Write to a single file
$acl  = Get-Acl 'C:\Path\To\File'
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    'DOMAIN\User',
    'Write',
    'None',
    'None',
    'Deny'
)
$acl.AddAccessRule($rule)
Set-Acl 'C:\Path\To\File' $acl

# Remove all ACEs for a specific user
$acl = Get-Acl 'C:\Path\To\File'
$acl.Access |
    Where-Object { $_.IdentityReference -eq 'DOMAIN\User' } |
    ForEach-Object { $acl.RemoveAccessRule($_) }
Set-Acl 'C:\Path\To\File' $acl
```

`SetAccessRule` replaces any existing ACE for the same principal and access type. `AddAccessRule` appends. Use `SetAccessRule` when intent is to set a definitive permission; use `AddAccessRule` when adding a distinct right.

---

## 5. Common Misconfigurations Analysts Flag

### `Everyone: Full Control` on a service binary directory

Any authenticated (or unauthenticated, depending on network configuration) user can place or replace files in that directory. If a service loads a binary from this directory, the attacker writes a replacement binary and waits for the service to restart — the replacement executes under the service's account (commonly `SYSTEM` or a privileged service account).

**Detection:**
```powershell
icacls "C:\Program Files\VulnerableService\"
# Look for: Everyone:(OI)(CI)F   or   BUILTIN\Users:(OI)(CI)F
```

**Exploitation path:** Write malicious binary → restart service (or wait for scheduled restart) → code execution as service account.

### `Everyone: Write` or `BUILTIN\Users: Write` on a service binary itself

Direct binary replacement without needing directory-level write. The attacker overwrites the `.exe` or a loaded `.dll` in place. Service DLL search order hijacking (phantom DLL) is a related variant: a missing DLL that the service attempts to load from a writable directory.

### Weak ACLs on scheduled task executables

Same binary replacement path, but triggered on the task's schedule rather than a service restart. Enumerate with:

```powershell
Get-ScheduledTask | ForEach-Object {
    $action = $_.Actions | Where-Object { $_.Execute }
    if ($action) { icacls $action.Execute 2>$null }
}
```

### `CREATOR OWNER: Full Control` with `OI` + `CI` on a shared folder

When a user creates a file in the share, they receive Full Control on that file via the CREATOR OWNER ACE expansion. In a multi-user share, User A can deny User B access to files User A created, or modify ACLs on those files arbitrarily — even if the share was intended to be accessible to all members.

```
CREATOR OWNER:(OI)(CI)F
```

This is often set with good intent (users own their files) but creates inconsistent access within shared spaces.

### Explicit Deny ACEs for Administrators or SYSTEM

An explicit `Administrators: Deny Full Control` can prevent administrators from reading or modifying a file without first taking ownership. This is non-standard and warrants investigation — it may indicate an attacker attempting to protect a planted file from administrative removal. `TakeOwnership` privilege (`SeOwnershipPrivilege`) overrides the DACL and allows an administrator to retake ownership and then reset permissions.

```powershell
# Check for Deny ACEs on a suspicious file
(Get-Acl 'C:\suspicious\file.exe').Access |
    Where-Object { $_.AccessControlType -eq 'Deny' }
```

### Missing inheritance break on sensitive config directories

If a parent directory (e.g., `C:\inetpub\` or `C:\Program Files\App\`) has broad permissions, all child objects inherit those permissions unless inheritance is explicitly broken on the child. Sensitive configuration files placed in such a hierarchy without a broken-inheritance ACL are as permissive as the parent.

**Check:** For any sensitive file, confirm that inherited ACEs (`(I)` flag in `icacls` output) do not include overly permissive grants. If they do, break inheritance and set an explicit, minimal ACL.

```
icacls C:\App\Config\credentials.xml
# Verify no (I) ACEs grant Users or Everyone write/read unexpectedly
```

---

## 6. Security Descriptor Definition Language (SDDL)

Windows often represents DACLs and SACLs natively as SDDL strings (e.g., in event logs, registry keys, and WMI). An SDDL string compactly encodes the owner, primary group, DACL, and SACL.

### SDDL format structure

```text
O:owner_sidG:group_sidD:dacl_flags(ace)(ace)S:sacl_flags(ace)(ace)
```

- **O:** Owner
- **G:** Primary Group (largely legacy for POSIX subsystem)
- **D:** DACL
- **S:** SACL (System Access Control List - used for auditing and Mandatory Integrity Control)

### Reading an ACE string

An ACE within an SDDL string is enclosed in parentheses:
`(ace_type;ace_flags;rights;object_guid;inherit_object_guid;account_sid)`

**Common ACE types:**
- `A` - Allow
- `D` - Deny

**Common Rights:**
- `FA` - File All (Full Control)
- `FR` - File Read
- `FW` - File Write
- `FX` - File Execute

**Common Account SIDs:**
- `BA` - Built-in Administrators
- `SY` - LOCAL SYSTEM
- `WD` - Everyone (World)
- `AU` - Authenticated Users

**Example interpretation:**
`(A;OICI;FA;;;BA)` -> Allow (`A`), Object Inherit & Container Inherit (`OICI`), Full Control (`FA`), for Built-in Administrators (`BA`).

---

## 7. Mandatory Integrity Control (MIC)

Introduced in Windows Vista, MIC operates alongside DACLs to prevent lower-privilege processes from modifying higher-privilege objects.

### Integrity Levels (IL)

1. **System (S-1-16-16384):** `SYSTEM` services.
2. **High (S-1-16-12288):** Elevated administrator processes.
3. **Medium (S-1-16-8192):** Standard user processes.
4. **Low (S-1-16-4096):** Sandboxed processes.

### Write-up policy

The core rule of MIC is **No Write-Up**. A process with a Medium IL cannot write to an object labeled with a High IL, regardless of the DACL permissions. For example, if a file has `Everyone: Full Control` but is labeled with a High IL, a standard user (Medium IL) cannot overwrite it.

### Checking and setting IL

Integrity levels are stored in the object's **SACL**.

```powershell
# View the Integrity Level of a file using icacls
icacls C:\Path\To\File.txt
# Output might show: Mandatory Label\High Mandatory Level:(NW)

# Set an integrity level to Low
icacls C:\Path\To\File.txt /setintegritylevel Low
```

The `(NW)` flag stands for **No Write Up**. Other policies include `(NR)` (No Read Up) and `(NX)` (No Execute Up).

---

## Further Reading

*   [Access Control Lists - Win32 apps | Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control-lists)
*   [icacls | Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls)
*   [Get-Acl (Microsoft.PowerShell.Security) - PowerShell | Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl)
*   [MITRE ATT&CK: File and Directory Permissions Modification](https://attack.mitre.org/techniques/T1222/)
