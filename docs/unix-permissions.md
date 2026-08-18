# Unix Permissions Reference

---

## Fundamentals

Permission systems exist to isolate users and processes from each other, enforcing the principle of least privilege in multi-user environments. By ensuring that users and applications only have the access they need to perform their duties, permissions prevent unauthorized data access, modification, and accidental or malicious system compromise.

## 1. The rwx / Owner-Group-Other Model

Every file and directory has three permission sets applied in order: **owner**, **group**, and **other** (world). Each set contains three bits: **r** (read), **w** (write), **x** (execute). Meaning differs between files and directories.

### Permission semantics

| Bit | On a file | On a directory |
|-----|-----------|----------------|
| `r` | Read file contents | List directory contents (`ls`) |
| `w` | Write or truncate file contents | Create, delete, or rename files within the directory |
| `x` | Execute the file as a program | Traverse (enter) the directory; required to access any path component |

> `w` on a directory controls the ability to modify the directory's entries — not the contents of files within it. A user with `w` on a directory can delete a file they do not own if they can write to that directory.

### Reading `ls -l` output

```
-rwxr-xr--  1 alice  devops  4096 Aug 18 10:00 script.sh
```

| Field | Value | Meaning |
|-------|-------|---------|
| File type | `-` | Regular file (`d`=directory, `l`=symlink, `c`=char device, `b`=block device, `p`=pipe, `s`=socket) |
| Owner perms | `rwx` | Owner (`alice`) can read, write, execute |
| Group perms | `r-x` | Group (`devops`) can read and execute, not write |
| Other perms | `r--` | Everyone else can read only |
| Hard links | `1` | — |
| Owner | `alice` | — |
| Group | `devops` | — |
| Size | `4096` | Bytes |
| Name | `script.sh` | — |

---

## 2. Octal Representation

Each permission set maps to a 3-bit value. The bits are `r=4`, `w=2`, `x=1`. Sum the bits present to get the octal digit for that set.

### Single-digit octal table (0–7)

| Octal | Binary | Symbolic | Meaning |
|-------|--------|----------|---------|
| `0` | `000` | `---` | No permissions |
| `1` | `001` | `--x` | Execute only |
| `2` | `010` | `-w-` | Write only |
| `3` | `011` | `-wx` | Write and execute |
| `4` | `100` | `r--` | Read only |
| `5` | `101` | `r-x` | Read and execute |
| `6` | `110` | `rw-` | Read and write |
| `7` | `111` | `rwx` | Read, write, and execute |

Three digits combine as `[owner][group][other]`.

### Concrete examples

| Octal | Symbolic | Typical use |
|-------|----------|-------------|
| `755` | `rwxr-xr-x` | Executables, web-root directories; owner writes, everyone reads and traverses |
| `644` | `rw-r--r--` | Static files; owner writes, world reads |
| `700` | `rwx------` | Private executables or directories; only owner has any access |
| `600` | `rw-------` | Private files (e.g., SSH private keys, credential stores) |
| `777` | `rwxrwxrwx` | World-writable and world-executable; almost never appropriate |

---

## 3. Special Permissions

Special permission bits occupy a fourth (high) octal digit, prepended to the three standard digits.

| Name | Octal | Bit position |
|------|-------|--------------|
| Setuid | `4000` | Owner execute position |
| Setgid | `2000` | Group execute position |
| Sticky | `1000` | Other execute position |

### Setuid (4000)

When set on an **executable file**, the process runs with the **effective UID of the file's owner**, not the calling user.

`ls -l` representation: lowercase `s` replaces `x` in the owner execute position when the execute bit is also set; uppercase `S` when execute is not set (setuid without execute — effectively inert but worth noting).

```
-rwsr-xr-x  root  root  /usr/bin/passwd
```

`passwd` must write to `/etc/shadow` (root-owned, `640`). Setuid allows any user to invoke it with root EUID.

**Privilege escalation example.** A custom setuid-root binary (`/opt/tools/report`, `rwsr-xr-x`, owned `root`) invokes a shell command via `system()` without sanitizing `PATH` or the command string. An attacker with local user access:

1. Places a malicious binary named `id` (or whatever internal command the binary calls) earlier in their controlled `$PATH`.
2. Executes `/opt/tools/report`.
3. The binary calls `system("id")` with root EUID; the attacker's `id` binary runs as root.

Detection: `find / -perm -4000 -type f 2>/dev/null` enumerates all setuid files. Any non-standard setuid binary warrants investigation.

### Setgid (2000)

**On files:** process runs with the **effective GID of the file's group owner** rather than the calling user's primary group.

**On directories:** files created within the directory inherit the **directory's group** instead of the creator's primary group. Relevant for shared project directories where all members need the same group on new files without requiring users to run `newgrp` or `chgrp`.

```
drwxrwsr-x  root  devops  /srv/shared
```

New files in `/srv/shared` are automatically group-owned by `devops`.

`ls -l`: lowercase `s` in group execute position (same `S`/`s` logic as setuid).

### Sticky bit (1000)

Applies meaningfully to **directories**. When set, only the **file's owner**, the **directory's owner**, or **root** may delete or rename a file within that directory — regardless of the directory's write permission.

```
drwxrwxrwt  root  root  /tmp
```

`ls -l`: `t` in the other execute position (`T` if execute bit for other is not set).

`/tmp` is world-writable (anyone can create files) but sticky (users cannot delete each other's files).

### Combined octal examples

| Octal | Symbolic | Notes |
|-------|----------|-------|
| `4755` | `rwsr-xr-x` | Setuid + standard executable; world can read/execute, runs as owner |
| `2755` | `rwxr-sr-x` | Setgid + standard executable/directory |
| `1777` | `rwxrwxrwt` | World-writable sticky directory; canonical `/tmp` mode |
| `6755` | `rwsr-sr-x` | Both setuid and setgid set; uncommon; elevated scrutiny warranted |

---

## 4. POSIX ACLs

Standard Unix permissions allow exactly one owner, one group, and an other entry. POSIX ACLs extend this by attaching an ordered list of Access Control Entries (ACEs) to a file or directory, each specifying a named user or group and its permissions.

### Identifying ACLs

When a file has an ACL beyond the minimal base entries, `ls -l` appends `+` to the permission string:

```
-rw-r--r--+  1 alice  devops  1024 Aug 18 10:00 report.txt
```

### `getfacl` output format

```
# file: report.txt
# owner: alice
# group: devops
user::rw-          # owner (alice)
user:bob:r--       # named user bob
group::r--         # owning group (devops)
group:audit:rw-    # named group audit
mask::rw-          # effective permission mask
other::r--         # all others
```

| Field | Meaning |
|-------|---------|
| `user::` | Base owner entry |
| `user:<name>:` | Named user entry |
| `group::` | Base group entry |
| `group:<name>:` | Named group entry |
| `mask::` | Upper bound on effective permissions for named users/groups (not owner, not other) |
| `other::` | Base other entry |

The **mask** limits effective permissions: a named user with `rwx` but a mask of `r--` has effective `r--`. The mask is recalculated automatically when ACL entries are modified via `setfacl`.

### `setfacl` syntax

```bash
# Add or modify a named user entry
setfacl -m u:bob:rw report.txt

# Add or modify a named group entry
setfacl -m g:audit:r report.txt

# Remove a named user entry
setfacl -x u:bob report.txt

# Remove all extended ACL entries (revert to base permission model)
setfacl -b report.txt

# Apply recursively to a directory tree
setfacl -R -m u:bob:rX /srv/shared

# Set a default ACL on a directory (inherited by new files created within)
setfacl -d -m u:bob:rw /srv/shared
```

> `X` (capital) in `setfacl` means: set execute only if the target is a directory or already has execute set for some user. Useful in recursive operations to avoid making regular files executable.

Default ACLs (set with `-d`) apply only to the directory itself and propagate to newly created children. They do not retroactively affect existing files.

---

## 5. Extended Attributes (`chattr` / `lsattr`)

`chattr` manages filesystem-level attribute flags on ext2/ext3/ext4 (and some other Linux filesystems). These flags are enforced by the kernel VFS layer — they are not part of the ACL or permission systems and cannot be bypassed via standard file operations, even by root (with the exception of `CAP_LINUX_IMMUTABLE`).

### Key flags

| Flag | `chattr` char | Effect |
|------|--------------|--------|
| Immutable | `i` | File cannot be modified, deleted, renamed, hard-linked, or have its metadata changed. Root cannot do these either without first removing the flag. |
| Append-only | `a` | File can only be opened in append mode. Existing contents cannot be overwritten, truncated, or deleted. Useful for log files. |
| Extents | `e` | File uses extents for block mapping (default on ext4). Informational; normally set automatically. |
| No-dump | `d` | Excluded from `dump` backup utility. |
| Synchronous | `S` | All writes are flushed synchronously to disk. |

### `chattr` syntax

```bash
# Set immutable flag
chattr +i /etc/hosts

# Remove immutable flag
chattr -i /etc/hosts

# Set append-only flag
chattr +a /var/log/auth.log

# Set multiple flags
chattr +ia /var/log/secure

# List attributes
lsattr /etc/hosts
# Output example:
# ----i--------e-- /etc/hosts
```

`lsattr` output is a fixed-width string of attribute characters; `-` denotes an unset attribute.

### Detection and defense relevance

**Attacker use — `+i`:** An attacker with root or `CAP_LINUX_IMMUTABLE` may set `+i` on a backdoor binary or a planted cron entry to prevent removal by defenders. Standard `rm`, `mv`, and `unlink` calls will fail with `Operation not permitted`. Defenders should check `lsattr` on suspicious files; removal requires `chattr -i` first.

**Attacker use — `+i` on log files:** Setting immutable on a log file prevents log rotation, appending new entries, and deletion. Paradoxically this also prevents the attacker from clearing the log — it is more commonly used to freeze a log at a state that serves the attacker (e.g., after wiping relevant entries).

**Defender use — `+a`:** Setting append-only on active log files prevents overwriting or truncation by a process or user that has write permission. An attacker who compromises the web server process can no longer zero out `access.log`. New entries still accumulate normally. Note: `+a` does not prevent a process with `CAP_LINUX_IMMUTABLE` from removing the flag.

**Baseline check:** Include `lsattr -R /etc /var/log /usr/local/bin` in incident response checklists. Unexpected `i` flags on non-system files are a strong indicator of tampering.

---

## 6. Web-Root Permission Baselines

### Why 777 is dangerous in a web root

A world-writable directory (`-w-` for other) allows any local user or any compromised service process to create or overwrite files. When combined with world-executable (`--x`), an attacker who can write to the directory can upload a web shell and have the web server execute it. A single PHP or ASPX file in a world-writable, traversable directory converts a write primitive into remote code execution under the web server's user context.

Specific risk chain: compromised web application with a file-upload feature → uploads `.php` shell → web server (running as `www-data`) reads and executes it → attacker has shell as `www-data` → pivots to further local exploitation.

### Recommended permission defaults

| Path type | Mode | Owner | Group | Notes |
|-----------|------|-------|-------|-------|
| Document root directories | `755` | `root` or deploy user | `www-data` | Web server can read and traverse; world can read but not write |
| Static content files | `644` | `root` or deploy user | `www-data` | Web server can read; no one else writes |
| Upload directories | `750` or `770` | deploy user | `www-data` | Web server can write; world cannot read or write. `750` preferred when possible. |
| Credential/config files | `640` or `600` | `root` or deploy user | `www-data` | `640` if web server must read; `600` if read at startup and cached |
| Application config (PHP, etc.) | `640` | `root` or deploy user | `www-data` | World cannot read; prevents credential exposure via direct file access |
| Executable scripts | `750` | `root` or deploy user | `www-data` | Web server can execute; world cannot |

### Web server user context

Apache (`httpd`) typically runs worker processes as `www-data` (Debian/Ubuntu) or `apache` (RHEL/CentOS). Nginx similarly uses `www-data` or `nginx`. Files should be **owned by a non-web-server account** (root or a dedicated deploy user) with the web server user as the **group**. This ensures the web server can read files but cannot modify them.

Avoid making the web server user the owner of document root files. If the web process is compromised, file ownership grants write access that group membership does not.

```
# Secure layout example
drwxr-xr-x  root    www-data  /var/www/html/
-rw-r--r--  root    www-data  /var/www/html/index.php
drwxrwx---  deploy  www-data  /var/www/html/uploads/
-rw-------  root    root      /etc/app/db.conf
```

---

## Further Reading

*   [chmod(1) - Linux manual page](https://man7.org/linux/man-pages/man1/chmod.1.html)
*   [chattr(1) - Linux manual page](https://man7.org/linux/man-pages/man1/chattr.1.html)
*   [acl(5) - Linux manual page](https://man7.org/linux/man-pages/man5/acl.5.html)
*   [MITRE ATT&CK: File and Directory Permissions Modification](https://attack.mitre.org/techniques/T1222/)
