# Linux Filesystem

## Fundamentals

The Filesystem Hierarchy Standard (FHS) defines the directory structure and directory contents in Linux distributions. It ensures predictable locations for system files, executables, configuration, and state data. A standard hierarchical structure facilitates administration, software installation, and system security analysis.

### /etc
- **Purpose**: Contains host-specific system configuration files and executable scripts for system initialization. No binaries are stored here.
- **Security Relevance**: Essential for auditing system configuration, user accounts, and service parameters.
- **Forensic Artifacts**: 
  - `passwd`, `shadow`, `group`: User account and password hash definitions.
  - `sudoers`: Privilege escalation rules.
  - `ssh/sshd_config`: SSH daemon configuration.
  - `cron.*`: Scheduled tasks.

### /var
- **Purpose**: Stores variable data files, such as logs, spool files, and transient administrative files.
- **Security Relevance**: Primary repository for system activity records, error logs, and persistent state data.
- **Forensic Artifacts**: 
  - `/var/log/*`: System, authentication, and application logs.
  - `/var/spool/cron`: Per-user scheduled cron jobs.
  - `/var/run` (or `/run`): Process ID (PID) files and system state.

### /tmp
- **Purpose**: Temporary file storage accessible by all users. Files may be cleared on system boot.
- **Security Relevance**: Frequently used as a staging directory for malware execution, privilege escalation exploits, and data exfiltration due to world-writable permissions.
- **Forensic Artifacts**: Dropped executables, script outputs, and temporary archives.

### /proc
- **Purpose**: A virtual filesystem (procfs) serving as an interface to internal kernel data structures. It provides information about running processes and system resources.
- **Security Relevance**: Enables live memory and process analysis without requiring external tools.
- **Forensic Artifacts**: Process memory mappings, loaded kernel modules (`modules`), network connections (`net/tcp`, `net/udp`), and execution environments.

### /sys
- **Purpose**: A virtual filesystem (sysfs) exporting information about various kernel subsystems, hardware devices, and associated drivers.
- **Security Relevance**: Provides visibility into hardware configurations and kernel parameter states.
- **Forensic Artifacts**: Firmware modifications, attached USB devices, and block device configurations.

### /dev
- **Purpose**: Contains special device files representing physical hardware and virtual devices.
- **Security Relevance**: Misconfigured device permissions can lead to arbitrary memory read/write or block device access.
- **Forensic Artifacts**: Raw block devices (e.g., `sda`), character devices (`null`, `zero`, `random`), and pseudoterminals (`pts/`).

### /home
- **Purpose**: Standard location for user home directories containing personal data, user-specific configuration, and local executables.
- **Security Relevance**: Contains user behavioral data, credentials, and local persistence mechanisms.
- **Forensic Artifacts**: 
  - `.bash_history`, `.zsh_history`: Shell execution history.
  - `.ssh/`: Authorized keys, private keys, and known hosts.
  - `.config/`: Application-specific configurations.

### /usr
- **Purpose**: Stores read-only user data, including the majority of user utilities and applications, shared libraries, and documentation.
- **Security Relevance**: Target for binary replacement and backdoor injection.
- **Forensic Artifacts**: 
  - `bin/`, `sbin/`: System executables.
  - `lib/`: Shared object libraries.

### /opt
- **Purpose**: Reserved for the installation of add-on application software packages that are not part of the default distribution.
- **Security Relevance**: Third-party software installed here may run with elevated privileges and introduce vulnerabilities.
- **Forensic Artifacts**: Application logs, non-standard binaries, and configuration files tied to custom software.

### /boot
- **Purpose**: Contains static files required for the system boot process, including the Linux kernel, initial RAM disk (initrd/initramfs), and bootloader configuration.
- **Security Relevance**: Modification of boot components can lead to persistent kernel-level rootkits.
- **Forensic Artifacts**: Kernel images (`vmlinuz-*`), bootloader configurations (`grub/grub.cfg`), and System.map files.

## Further Reading

- [Filesystem Hierarchy Standard Specification](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html)
- [hier(7) - Linux manual page](https://man7.org/linux/man-pages/man7/hier.7.html)
