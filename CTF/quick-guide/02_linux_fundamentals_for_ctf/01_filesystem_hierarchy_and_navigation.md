## Linux Filesystem Hierarchy and Navigation for CTF

### The Filesystem as an Attack Surface

Before treating the filesystem as just a place to store files, understand it as a structured namespace where every path is a potential information source, privilege boundary, or hiding spot. CTF challenges exploit your knowledge of *where things live* and *why they live there*. A challenge that drops you into a shell is asking: do you know this terrain?

### Underlying Concept: The VFS and Unified Namespace

Linux uses a **Virtual Filesystem Switch (VFS)** — a kernel abstraction layer that presents all storage devices, pseudo-filesystems, and kernel data structures under a single rooted tree starting at `/`. There is no concept of drive letters. Everything is mounted into this tree.

This means:
- `/proc` is not a disk directory — it is the kernel exposing process state as files
- `/dev` is not stored on disk — it is `devtmpfs`, managed by `udev`
- `/tmp` may be `tmpfs` — residing entirely in RAM

**Why this matters in CTF:** Files you find may not be on disk at all. A "file" in `/proc/[pid]/mem` is live process memory. Understanding what is *real* versus *virtual* changes how you approach reading, writing, and exploiting.

### The FHS: Filesystem Hierarchy Standard

The FHS defines the expected layout. Internalize this — CTF flags, config leaks, and credentials follow these conventions.

```
/
├── bin/       → Essential user binaries (now often symlink to /usr/bin)
├── sbin/      → System binaries (root-level tools)
├── etc/       → System-wide configuration files
├── home/      → User home directories (/home/username)
├── root/      → Root user's home directory
├── var/       → Variable data: logs, spools, runtime state
├── tmp/       → Temporary files, world-writable, cleared on reboot
├── proc/      → Virtual FS: kernel and process information
├── sys/       → Virtual FS: device and kernel subsystem state
├── dev/       → Device files (block, character devices)
├── lib/       → Shared libraries for /bin and /sbin
├── usr/       → Secondary hierarchy: most installed software
│   ├── bin/   → Non-essential user binaries
│   ├── lib/   → Libraries for /usr/bin
│   └── share/ → Architecture-independent data, man pages
├── opt/       → Optional/third-party software
├── mnt/       → Temporary mount points
├── media/     → Removable media mount points
├── run/       → Runtime data since last boot (PID files, sockets)
└── boot/      → Bootloader and kernel images
```

### CTF-Critical Paths: Where Flags and Secrets Hide

These are the locations most frequently targeted in CTF challenges — either as the location of the flag itself or as a source of pivoting information.

#### `/etc/` — Configuration and Credential Leaks

| File | What it Contains | CTF Relevance |
|---|---|---|
| `/etc/passwd` | User accounts (no passwords in modern systems) | Enumerate users, find service accounts |
| `/etc/shadow` | Hashed passwords | Requires root; crack with hashcat/john |
| `/etc/hosts` | Static DNS mappings | Internal hostnames not in public DNS |
| `/etc/crontab` | Scheduled tasks | Privilege escalation via writable scripts |
| `/etc/cron.d/` | Additional cron jobs | Same |
| `/etc/sudoers` | sudo permissions | Who can run what as root |
| `/etc/ssh/sshd_config` | SSH daemon config | AuthorizedKeysFile paths, PermitRootLogin |
| `/etc/passwd` + `/etc/group` | UID/GID mappings | Correlate file ownership to users |

**Example:** Reading `/etc/passwd` to enumerate users:

```bash
cat /etc/passwd | awk -F: '{print $1, $3, $7}'
# Field 1: username, Field 3: UID, Field 7: shell
# UID 0 = root equivalent, /bin/bash = interactive shell
```

#### `/proc/` — Live Kernel and Process State

`/proc` is a goldmine. Every running process has a directory `/proc/[pid]/`.

| Path | Contents |
|---|---|
| `/proc/[pid]/cmdline` | Full command line that launched the process (null-separated) |
| `/proc/[pid]/environ` | Environment variables at process start (null-separated) |
| `/proc/[pid]/maps` | Memory map: addresses, permissions, mapped files |
| `/proc/[pid]/mem` | Raw process memory (readable with ptrace or as root) |
| `/proc/[pid]/fd/` | Open file descriptors (symlinks to actual files) |
| `/proc/[pid]/exe` | Symlink to the executable binary |
| `/proc/self/` | Refers to the current process |
| `/proc/version` | Kernel version string |
| `/proc/net/tcp` | Active TCP connections (hex-encoded) |

**Example — reading environment variables of a running process:**

```bash
cat /proc/1/environ | tr '\0' '\n'
# tr replaces null bytes (variable separators) with newlines for readability
# Flags are sometimes passed as environment variables to challenge processes
```

**Example — finding an open file deleted from disk:**

```bash
ls -la /proc/self/fd
# If a process opened a file and it was deleted, /proc/[pid]/fd/[n] still links to it
# The file content remains accessible through the fd symlink even after unlink()
```

This is a classic CTF pattern: a flag file is created, opened by the challenge binary, then deleted. The inode persists until the file descriptor is closed.

```bash
cat /proc/[pid]/fd/3
# Reads fd 3 of the target process — may be the deleted flag file
```

#### `/tmp/` and `/dev/shm/` — World-Writable Staging Areas

- `/tmp/` is world-writable (`rwxrwxrwt` — the sticky bit prevents others from deleting your files)
- `/dev/shm/` is shared memory backed by `tmpfs` — also world-writable, lives in RAM

In CTF: scripts left here, sockets created here, race condition targets, and files written by SUID binaries.

#### `/var/` — Logs, Mail, and Spools

| Path | Contents |
|---|---|
| `/var/log/auth.log` | SSH logins, sudo usage, PAM events |
| `/var/log/syslog` | General system events |
| `/var/mail/[user]` | Local mail (cron job output lands here) |
| `/var/www/html/` | Default web root for Apache/nginx |
| `/var/lib/` | Persistent application state (databases, package info) |

#### `/home/[user]/` and `/root/` — User Artifacts

```
~/.bash_history      → Command history (often contains passwords, flag paths)
~/.ssh/              → SSH keys: id_rsa (private), authorized_keys, known_hosts
~/.gnupg/            → GPG keys
~/.bashrc / .profile → Environment setup, aliases (may reveal paths)
~/.config/           → Application configs
```

**Example — always check bash history:**

```bash
cat ~/.bash_history
cat /root/.bash_history   # if you have root
# People run commands like: curl http://internal/flag.txt or mysql -uroot -pSECRET
```

### Navigation Commands: Precision Usage

#### `find` — The Filesystem Search Engine

`find` is the most powerful navigation tool in CTF contexts.

```bash
find / -name "flag.txt" 2>/dev/null
# /          → search root (entire filesystem)
# -name      → match by filename (case-sensitive)
# 2>/dev/null → suppress permission denied errors (stderr → /dev/null)
```

```bash
find / -perm -4000 2>/dev/null
# -perm -4000 → find files with SUID bit set (setuid)
# These run as the file owner (often root), core privesc vector
```

```bash
find / -perm -2000 2>/dev/null
# -perm -2000 → SGID bit set (runs as group owner)
```

```bash
find / -writable -type f 2>/dev/null
# -writable  → files the current user can write to
# -type f    → regular files only (excludes directories)
```

```bash
find /etc -readable -type f 2>/dev/null
# Find readable files in /etc — useful when you're a low-priv user
```

```bash
find / -newer /tmp/reference_file 2>/dev/null
# -newer     → files modified more recently than reference_file
# Useful for finding recently written flag files
```

```bash
find / -user root -type f -perm /o+r 2>/dev/null
# -user root     → owned by root
# -perm /o+r     → readable by others (world-readable)
# Finds root-owned files you can actually read
```

```bash
find / -size +1M -size -10M -type f 2>/dev/null
# +1M / -10M → between 1 MB and 10 MB
# Useful in forensics challenges to locate non-trivial files
```

#### `ls` — Reading Directory Metadata

```bash
ls -la
# -l → long format: permissions, link count, owner, group, size, timestamp
# -a → include hidden files (dotfiles: .bashrc, .flag, etc.)
```

```bash
ls -lai
# -i → show inode number
# Two files with identical inodes are hard links to the same data
```

```bash
ls -laR /some/path
# -R → recursive listing
# Reveals nested directory structures at a glance
```

#### `stat` — Full File Metadata

```bash
stat flag.txt
# Shows: inode, size, blocks, permissions (octal), UID/GID,
#        atime (last access), mtime (last modify), ctime (last status change)
# In forensics: timestamps can be clues or evidence of manipulation
```

#### `file` — Identify Type Without Extension

```bash
file suspicious_binary
# Reads magic bytes (first bytes of file) to identify type
# Output: "ELF 64-bit LSB executable", "PNG image", "ASCII text", "Zip archive"
# Never trust extensions in CTF — always run file first
```

#### `readlink` — Resolve Symlinks

```bash
readlink -f /proc/self/exe
# -f → canonicalize: resolve all symlinks, return absolute path
# Reveals what /proc/self/exe actually points to
```

### Understanding Permissions: The Permission Model

Every file has three permission triplets: **owner**, **group**, **others** (world).

```
-rwxr-xr--  1  alice  staff  4096  Jun 12 10:00  script.sh
│└──┴──┴──     └───┘  └───┘
│ u   g   o     user   group
│
└── file type: - = regular, d = directory, l = symlink,
                s = socket, p = pipe, b = block dev, c = char dev
```

Each triplet: `r` (read=4), `w` (write=2), `x` (execute=1)

Octal `755` = `rwxr-xr-x`:
- Owner: 7 = 4+2+1 = rwx
- Group: 5 = 4+0+1 = r-x
- Others: 5 = r-x

**Special bits:**

| Bit | Octal | On file | On directory |
|---|---|---|---|
| SUID | 4000 | Executes as file owner | [Rarely used] |
| SGID | 2000 | Executes as file group | New files inherit group |
| Sticky | 1000 | [Historical] | Only owner can delete their files |

```bash
chmod u+s binary        # Set SUID
chmod 4755 binary       # Set SUID + rwxr-xr-x
```

**CTF SUID Exploitation Pattern:**

```bash
find / -perm -4000 -type f 2>/dev/null
# Found: /usr/bin/custom_tool owned by root with SUID
# This runs as root regardless of who invokes it
# Check: what does it do? Does it call system()? Does it read files?
```

### Inodes, Hard Links, and Deleted Files

An **inode** stores all file metadata (permissions, timestamps, pointers to data blocks) except the filename. The directory entry maps filename → inode number.

```
Directory entry:  "flag.txt" → inode 12345
Inode 12345:      permissions, size, timestamps, data block pointers
Data blocks:      actual content
```

A **hard link** creates a second directory entry pointing to the same inode. The file is only deleted (inode freed) when the link count reaches zero *and* no process has the file open.

```
"flag.txt" → inode 12345   (link count: 2)
"flag2.txt" → inode 12345
```

**CTF implication:** Even after `rm flag.txt`, if a process still has inode 12345 open, the data is accessible via `/proc/[pid]/fd/[n]`.

```bash
# Find processes with deleted files open:
ls -la /proc/*/fd 2>/dev/null | grep deleted
# "(deleted)" suffix on a symlink means the path was unlinked
# But the fd still points to the inode
```

### Mount Points and Alternative Filesystems

```bash
mount
# or
cat /proc/mounts
# Lists all mounted filesystems: device, mount point, type, options
# Look for unusual mounts: NFS, CIFS, tmpfs in unexpected places
```

```bash
df -h
# -h → human-readable sizes
# Shows mounted filesystems and usage
# A 100% full filesystem may indicate log flooding (DoS) or hidden large files
```

```bash
lsblk
# Lists block devices in tree form
# Shows all disks and partitions, whether mounted or not
# In forensics: unmounted partitions may contain evidence
```

### Navigation Patterns for Shell CTF Challenges

When you land in a shell, execute this mental checklist:

**Step 1 — Orient:**

```bash
pwd           # Where am I?
id            # Who am I? UID, GID, groups
uname -a      # Kernel version and architecture
cat /etc/os-release   # Distribution
```

**Step 2 — Enumerate users and environment:**

```bash
cat /etc/passwd | grep -v nologin | grep -v false
# Filter out service accounts with no shell
env           # Current environment variables
cat ~/.bash_history 2>/dev/null
```

**Step 3 — Find interesting files:**

```bash
find / -name "*flag*" 2>/dev/null
find / -name "*.txt" 2>/dev/null | head -50
find / -name "*.conf" 2>/dev/null
find / -perm -4000 2>/dev/null    # SUID binaries
```

**Step 4 — Check writable paths:**

```bash
find / -writable -not -path "/proc/*" -type f 2>/dev/null
# -not -path "/proc/*" → exclude /proc to reduce noise
```

**Step 5 — Check running processes and network:**

```bash
ps aux
# a → all users, u → user-oriented format, x → include processes without tty
cat /proc/net/tcp    # Active TCP connections (hex format)
ss -tlnp             # Modern replacement for netstat: TCP, listening, numeric, processes
```

### Navigating `/proc/net/tcp` — Decoded

`/proc/net/tcp` stores connections in hex. This is useful when `netstat` or `ss` are unavailable.

```
sl  local_address rem_address   st  ...
0:  0100007F:1F90 00000000:0000 0A  ...
```

- `0100007F` → IP in little-endian hex: `127.0.0.1`
- `1F90` → port in hex: `0x1F90` = `8080`
- State `0A` = `0x0A` = 10 = `LISTEN`

```bash
awk 'NR > 1 {print $2}' /proc/net/tcp | while read hex; do
  ip=$(echo $hex | cut -d: -f1)
  port=$(echo $hex | cut -d: -f2)
  printf "%d.%d.%d.%d:%d\n" \
    $((16#${ip:6:2})) $((16#${ip:4:2})) $((16#${ip:2:2})) $((16#${ip:0:2})) \
    $((16#$port))
done
# Manually decode hex IPs and ports when tools are stripped
```

### Worked CTF Scenario: Jailed Shell, Find the Flag

**Challenge setup:** You SSH into a box as user `ctf`. The flag is somewhere on the filesystem. No hints.

```bash
# Step 1: Where am I, who am I?
pwd && id
# /home/ctf   uid=1001(ctf) gid=1001(ctf)

# Step 2: Home directory artifacts
ls -la ~
cat ~/.bash_history

# Step 3: Broad flag search
find / -name "*flag*" 2>/dev/null
# /var/lib/lxc/container1/rootfs/flag.txt — interesting path

# Step 4: Can we read it?
cat /var/lib/lxc/container1/rootfs/flag.txt
# Permission denied

# Step 5: SUID binaries
find / -perm -4000 -type f 2>/dev/null
# /usr/local/bin/reader — unusual, not a standard binary

# Step 6: What does reader do?
file /usr/local/bin/reader
strings /usr/local/bin/reader | head -30
# Strings output contains: "Usage: reader <filename>" and "fopen"

# Step 7: Exploit SUID reader to read root-owned file
/usr/local/bin/reader /var/lib/lxc/container1/rootfs/flag.txt
# Runs as root → can open the file → prints contents
# FLAG{inode_awareness_wins}
```

### Key Distinctions: Real Files vs. Virtual Files

| Location | Backed By | Persists on Disk | Notes |
|---|---|---|---|
| `/etc/`, `/home/` | Physical FS (ext4, xfs) | Yes | Standard files |
| `/proc/` | procfs (kernel) | No | Regenerated each boot |
| `/sys/` | sysfs (kernel) | No | Hardware/kernel state |
| `/dev/` | devtmpfs | No | Device nodes |
| `/tmp/` | tmpfs (often) | No (RAM) | Cleared on reboot |
| `/dev/shm/` | tmpfs | No (RAM) | Shared memory |
| `/run/` | tmpfs | No | Runtime state |

### Mermaid: FHS Navigation Decision Tree for CTF

```mermaid
flowchart TD
    A[Land in shell] --> B{Goal?}
    B --> C[Find flag file]
    B --> D[Escalate privileges]
    B --> E[Enumerate environment]

    C --> C1["find / -name '*flag*' 2>/dev/null"]
    C --> C2[Check /tmp, /var/www, /opt]
    C --> C3[Check /proc/PID/fd for deleted files]

    D --> D1["find / -perm -4000 2>/dev/null (SUID)"]
    D --> D2[cat /etc/sudoers]
    D --> D3[cat /etc/crontab + cron.d]
    D --> D4[find / -writable -type f]

    E --> E1[cat /etc/passwd]
    E --> E2[cat ~/.bash_history]
    E --> E3[env]
    E --> E4[ps aux]
    E --> E5[cat /proc/net/tcp]
```

### Common CTF Filesystem Patterns and What They Signal

| Observation | What to Try |
|---|---|
| SUID binary in `/usr/local/bin` | Run strings, ltrace, strace on it; does it read files? |
| World-writable script in `/etc/cron.d` | Write a reverse shell or flag reader into it |
| `/proc/[pid]/fd/` with `(deleted)` entries | `cat /proc/[pid]/fd/[n]` to read deleted file |
| `/var/mail/root` exists | `cat /var/mail/root` — cron job output often lands here |
| `/opt/` has unusual directory | Third-party app with config files, often has hardcoded creds |
| `/home/user/.ssh/id_rsa` readable | Copy it, `chmod 600`, `ssh -i id_rsa user@host` |
| `/etc/shadow` readable | Extract hashes, crack with hashcat |
| `/dev/shm/` has files | Another process is using shared memory — inspect contents |

---

**Related Topics**

- Linux file permissions deep dive: ACLs, `getfacl`, `setfacl`, capability bits (`getcap`)
- `/proc` internals: reading process memory, `/proc/[pid]/maps` and address space layout
- Cron job abuse and writable path privilege escalation
- SUID/SGID binary exploitation patterns
- `strace` and `ltrace` for dynamic binary tracing on unknown SUID binaries
- Filesystem forensics: inode analysis, deleted file recovery, `debugfs`
- Linux capabilities: `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` — elevated access without full root
- `/etc/ld.so.conf` and library hijacking via `LD_PRELOAD`
- Namespace isolation and container escapes: `/proc/1/ns/`, pivot_root, chroot jails
- `tmpfs` and shared memory exploitation in race condition attacks