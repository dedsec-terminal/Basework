# Linux Filesystem

## Fundamentals

The Filesystem Hierarchy Standard (FHS) defines the directory structure and directory contents in Linux distributions. It ensures predictable locations for system files, executables, configuration, and state data. A standard hierarchical structure facilitates administration, software installation, and system security analysis. While FHS serves as the authoritative baseline standard, it functions somewhat as a trailing standard—modern distributions (especially those adopting systemd, like Arch Linux) may implement structural variations, such as extensive symlinking, while retaining the core hierarchy.

### /etc
- **Purpose**: Contains host-specific, static system configuration files and executable scripts for system initialization. By FHS definition, no binaries may be stored here, and it must not contain variable data (such as logs or state files).
- **Security Relevance**: Essential for auditing system configuration, user accounts, and service parameters.
- **Forensic Artifacts**: 
  - `passwd`, `shadow`, `group`: User account and password hash definitions.
  - `sudoers`: Privilege escalation rules.
  - `ssh/sshd_config`: SSH daemon configuration.
  - `cron.*`: Scheduled tasks.
  - `opt/`: Configuration files for add-on software installed in `/opt`.

### /var
- **Purpose**: Stores variable data files whose size is expected to grow, such as logs, spool files, and transient administrative files.
- **Security Relevance**: Primary repository for system activity records, error logs, and persistent state data.
- **Forensic Artifacts**: 
  - `/var/log/`: System, authentication, and application logs.
  - `/var/spool/`: Queued tasks, such as mail queues and per-user scheduled cron jobs (`/var/spool/cron`).
  - `/var/tmp/`: Temporary files that must be preserved between system reboots (unlike `/tmp`). Often utilized as a persistent staging area for malware.
  - `/var/run/` (or `/run/`): Process ID (PID) files and system state.

### /tmp
- **Purpose**: Temporary file storage accessible by all users. On modern distributions, this is frequently mounted as a memory-backed `tmpfs` and its contents are strictly cleared on system boot.
- **Security Relevance**: Frequently used as a staging directory for malware execution, privilege escalation exploits, and data exfiltration due to world-writable permissions.
- **Forensic Artifacts**: Dropped executables, script outputs, and temporary archives. Because it clears on reboot, artifacts here are highly volatile.

### /proc
- **Purpose**: A virtual filesystem (`procfs`) serving as an interface to internal kernel data structures. It does not exist on disk, instead providing live information about running processes and system resources directly from memory.
- **Security Relevance**: Enables live memory and process analysis without requiring external tools.
- **Forensic Artifacts**: 
  - `/proc/<pid>/exe`: Symlink to the executed binary. Can be used to recover deleted malware binaries still running in memory.
  - `/proc/<pid>/cmdline`: The exact command-line arguments used to invoke the process.
  - `/proc/<pid>/fd/`: Open file descriptors for the process.
  - `/proc/modules`: Loaded kernel modules.

### /sys
- **Purpose**: A virtual filesystem (`sysfs`) formally documented in FHS 3.0 that exports information about various kernel subsystems, hardware devices, and associated drivers.
- **Security Relevance**: Provides visibility into hardware configurations and kernel parameter states.
- **Forensic Artifacts**: Firmware modifications, attached USB devices, and block device configurations.

### /dev
- **Purpose**: Contains special device files representing physical hardware and virtual devices.
- **Security Relevance**: Misconfigured device permissions can lead to arbitrary memory read/write or block device access.
- **Forensic Artifacts**: 
  - Raw block devices (e.g., `sda`), character devices (`null`, `zero`, `random`), and pseudoterminals (`pts/`).
  - `/dev/shm`: POSIX shared memory. Mounted as a world-writable `tmpfs`, it is frequently abused by attackers to store fileless malware payloads entirely in memory.

### /home
- **Purpose**: Standard location for user home directories containing personal data, user-specific configuration, and local executables.
- **Security Relevance**: Contains user behavioral data, credentials, and local persistence mechanisms.
- **Forensic Artifacts**: 
  - `.bash_history`, `.zsh_history`: Shell execution history.
  - `.ssh/`: Authorized keys, private keys, and known hosts.
  - `.config/`: Application-specific configurations.

### /usr
- **Purpose**: Stores read-only, shareable system data, including the majority of user utilities, applications, shared libraries, and documentation. Historically an abbreviation for user home directories, it is now conceptually treated as "User System Resources".
- **Security Relevance**: Target for binary replacement and backdoor injection. On modern systemd-based distributions, root-level directories like `/bin`, `/sbin`, and `/lib` are often simply symlinks pointing to their respective counterparts within `/usr/`.
- **Forensic Artifacts**: 
  - `bin/`, `sbin/`: System executables managed by the distribution's package manager.
  - `local/`: A hierarchy for use by the system administrator when installing software locally. Binaries here take precedence in the `$PATH` and remain safe from package manager overwrites, making it a critical auditing location.
  - `lib/`: Shared object libraries.

### /opt
- **Purpose**: Reserved for the installation of unbundled, third-party add-on application software packages that are not part of the default distribution.
- **Security Relevance**: Third-party software installed here may run with elevated privileges and introduce vulnerabilities. FHS mandates that static files go in `/opt/`, while variable state must map to `/var/opt/` and configurations to `/etc/opt/`.
- **Forensic Artifacts**: Application logs, non-standard binaries, and configuration files tied to custom software.

### /boot
- **Purpose**: Contains static files required for the system boot process, including the Linux kernel, initial RAM disk (initrd/initramfs), and bootloader configuration.
- **Security Relevance**: Modification of boot components can lead to persistent kernel-level rootkits.
- **Forensic Artifacts**: Kernel images (`vmlinuz-*`), bootloader configurations (`grub/grub.cfg`), System.map files, and the EFI System Partition (ESP) typically mounted at `/boot/efi`.

## Further Reading

- [Filesystem Hierarchy Standard (FHS) 3.0](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html)
- [Arch Wiki: Arch filesystem hierarchy](https://wiki.archlinux.org/title/Arch_filesystem_hierarchy)
- [Arch Wiki: File systems](https://wiki.archlinux.org/title/File_systems)
- [hier(7) - Linux manual page](https://man7.org/linux/man-pages/man7/hier.7.html)
