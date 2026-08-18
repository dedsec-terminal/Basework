# Linux Processes and Logging

## Fundamentals

Process management and logging form the core of Linux system observability. Processes represent executing instances of programs, while logging mechanisms capture historical events across the operating system and applications. (For Windows equivalent concepts, refer to `06-process-tree-construction.md`).

### PID and PPID
Every process is assigned a unique Process ID (PID). Processes are created using the `fork()` or `clone()` system calls, establishing a parent-child relationship. The creating process is the parent, and its PID is recorded as the Parent Process ID (PPID) of the child. Process tree analysis relies on mapping these PID/PPID relationships.

### Process States
A process transitions through various states during its lifecycle:
- **Running/Runnable (R)**: Executing on the CPU or waiting in the run queue.
- **Interruptible Sleep (S)**: Waiting for an event or resource, can be interrupted by signals.
- **Uninterruptible Sleep (D)**: Waiting for hardware/I/O, cannot be interrupted.
- **Stopped (T)**: Execution suspended by a signal (e.g., SIGSTOP).
- **Zombie (Z)**: Process terminated, but parent has not yet reaped its exit status.

### Orphan vs Zombie Processes
- **Orphan Process**: A process whose parent has terminated. It is adopted by the `init` or `systemd` process (PID 1), which assumes responsibility for reaping it upon termination.
- **Zombie Process**: A process that has completed execution but retains an entry in the process table because its parent has not invoked `wait()` to read its exit status.

### /proc/<PID> Contents
The `/proc` filesystem exposes process metadata dynamically. Key artifacts within `/proc/<PID>/` include:
- `cmdline`: The full command line executed, separated by null bytes.
- `environ`: The environment variables provided to the process.
- `exe`: A symbolic link to the executed binary. Useful for recovering deleted binaries from memory.
- `fd/`: Directory containing symbolic links to all open file descriptors (files, sockets, pipes).
- `maps`: Memory mapping information, detailing loaded libraries and executable memory regions.
- `status`: Human-readable summary of process state, memory usage, and privileges.

### Reading Process Command Lines and Environment
Process initiation details can be inspected directly via `procfs`:
```bash
cat /proc/<PID>/cmdline | tr '\0' ' '
cat /proc/<PID>/environ | tr '\0' '\n'
```

### Logging Basics: syslog, rsyslog, journald
- **syslog**: The traditional logging protocol and daemon standard, routing messages based on facility and severity.
- **rsyslog**: An advanced, drop-in replacement for `syslogd`, supporting TCP transport, filtering, and database integration.
- **journald**: A component of `systemd` that collects and manages centralized, binary log data from the kernel, initrd, services, and standard output. Queried via the `journalctl` utility.

### Key Log Locations
Standard log files reside in `/var/log/`:
- `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL/CentOS): Records authentication events, SSH logins, and privilege escalation (`sudo`).
- `/var/log/syslog` (Debian/Ubuntu) or `/var/log/messages` (RHEL/CentOS): General system activity and application messages.
- `/var/log/kern.log`: Kernel-specific messages and `dmesg` output.

### auditd Fundamentals
The Linux Audit Framework (`auditd`) provides detailed tracking of security-relevant events at the kernel level.
- **Capabilities**: Can monitor file access, system call execution, command execution, and network activity.
- **Rules**: Defined in `/etc/audit/audit.rules`. Rules can be configured to watch specific paths or track system calls by architecture.
- **Logs**: Output is typically written to `/var/log/audit/audit.log`. Logs contain comprehensive metadata including user IDs, command lines, and success/failure results.

## Further Reading

- [auditd(8) - Linux manual page](https://man7.org/linux/man-pages/man8/auditd.8.html)
- [ps(1) - Linux manual page](https://man7.org/linux/man-pages/man1/ps.1.html)
- [systemd-journald.service(8) - Linux manual page](https://man7.org/linux/man-pages/man8/systemd-journald.service.8.html)
