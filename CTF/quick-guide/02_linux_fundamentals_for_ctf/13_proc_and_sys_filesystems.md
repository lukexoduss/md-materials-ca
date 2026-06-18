## Linux Fundamentals for CTF — /proc and /sys Filesystems

### Underlying Concept: Virtual Filesystems

`/proc` and `/sys` are **virtual filesystems** — they exist entirely in kernel memory and expose no data on physical disk. When you read from `/proc/self/maps`, the kernel dynamically generates that content on demand. When you write to `/sys/kernel/randomize_va_space`, the kernel immediately applies the change to a live kernel variable.

The mount type is `procfs` for `/proc` and `sysfs` for `/sys`. Both are mounted automatically at boot by the init system.

```bash
mount | grep -E 'proc|sys'
# proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
# sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
```

They are readable and writable through standard POSIX file I/O — `open()`, `read()`, `write()` — making them accessible to any tool that handles files: `cat`, `echo`, Python's `open()`, C's `fopen()`.

---

### /proc — Process and Kernel Information

`/proc` has two layers:

- **Per-process directories:** `/proc/<PID>/` — one directory per running process
- **System-wide files:** `/proc/cpuinfo`, `/proc/meminfo`, `/proc/kallsyms`, etc.

`/proc/self` is a symlink that always resolves to the directory of the **currently reading process** — critically useful in CTF exploitation.

---

### Per-Process Directory Structure

```
/proc/<PID>/
├── cmdline       Raw argv, NUL-separated
├── environ       Raw environment, NUL-separated
├── maps          Virtual memory map (address ranges, perms, backing files)
├── mem           Direct read/write interface to process memory
├── exe           Symlink to the executable binary
├── fd/           Directory of symlinks, one per open file descriptor
├── fdinfo/       Metadata for each fd (position, flags)
├── status        Human-readable process state, UIDs, memory stats
├── stat          Machine-readable scheduler stats (used by ps/top)
├── wchan         Kernel function the process is sleeping in
├── stack         Kernel stack trace of the process
├── syscall       Currently executing syscall and arguments
├── smaps         Per-mapping memory stats (RSS, PSS, dirty pages)
├── pagemap       Physical page frame mapping for each virtual page
├── cgroup        Cgroup membership
├── ns/           Namespace symlinks (mnt, net, pid, user, uts, ipc)
├── root          Symlink to the process's filesystem root (chroot target)
└── cwd           Symlink to current working directory
```

---

### /proc/self/maps — Memory Layout

This is the most important file for binary exploitation CTF work. It shows the full virtual address space of the reading process, which in an exploitation context means the target process (when read via `mem` or SUID tricks).

```
55a3c1200000-55a3c1201000 r--p 00000000 08:01 123456  /usr/bin/target
55a3c1201000-55a3c1202000 r-xp 00001000 08:01 123456  /usr/bin/target
55a3c1202000-55a3c1203000 r--p 00002000 08:01 123456  /usr/bin/target
55a3c1203000-55a3c1204000 rw-p 00003000 08:01 123456  /usr/bin/target
7f9a3c000000-7f9a3c200000 r--p 00000000 08:01 654321  /lib/x86_64-linux-gnu/libc.so.6
7ffea1b00000-7ffea1b21000 rw-p 00000000 00:00 0       [stack]
7ffea1bfe000-7ffea1c01000 r--p 00000000 00:00 0       [vvar]
7ffea1c01000-7ffea1c03000 r-xp 00000000 00:00 0       [vdso]
```

**Columns:** start address — end address — permissions (`r`ead/`w`rite/e`x`ecute/`p`rivate or `s`hared) — file offset — device — inode — pathname

**Key Points:**

- `[stack]` label identifies the stack region
- `[heap]` appears after `brk()` is called
- Library base addresses leak here — critical for defeating ASLR once you have a read primitive
- Regions with no pathname are anonymous mappings (`mmap(MAP_ANONYMOUS)`)
- The `offset` column shows where in the backing file this mapping begins — useful for computing symbol addresses

```bash
cat /proc/self/maps           # Read your own process's map
cat /proc/<PID>/maps          # Read another process's map (requires same UID or root)
```

---

### /proc/self/mem — Direct Memory Access

`/proc/<PID>/mem` is a file that represents the entire virtual address space of the process. Seeking to a virtual address and reading/writing directly accesses process memory — no `ptrace` required (though permissions still apply).

```python
# Read 8 bytes from a known virtual address in the current process
import os

pid = os.getpid()
addr = 0x7ffea1b10000   # obtained from /proc/self/maps

with open(f"/proc/{pid}/mem", "rb") as mem:
    mem.seek(addr)
    data = mem.read(8)
    print(data.hex())
```

**CTF relevance:** If a challenge gives you arbitrary file read (e.g., LFI), reading `/proc/<victim_PID>/mem` at addresses extracted from `/proc/<victim_PID>/maps` yields live heap/stack/library data including secrets held in memory.

**Writing** through `/proc/self/mem` to a mapped address effectively patches live process memory — usable in CTF sandbox escapes where `mprotect` is unavailable but file write is not blocked.

---

### /proc/self/fd — Open File Descriptors

Each entry is a symlink to the file the descriptor refers to.

```bash
ls -la /proc/self/fd
# lrwx------ 1 user user 64 Jun 12 10:00 0 -> /dev/pts/0   (stdin)
# lrwx------ 1 user user 64 Jun 12 10:00 1 -> /dev/pts/0   (stdout)
# lrwx------ 1 user user 64 Jun 12 10:00 2 -> /dev/pts/0   (stderr)
# lr-x------ 1 user user 64 Jun 12 10:00 3 -> /proc/self/fd (this dir)
```

**CTF Application — Deleted File Recovery:**

If a process opens a file then the file is deleted from the filesystem, the inode persists as long as any fd holds it open. The content remains readable through `/proc/<PID>/fd/<N>`.

```bash
# Find the PID of the process holding the deleted file open
lsof | grep deleted

# Read the deleted file through its fd symlink
cat /proc/<PID>/fd/<N>

# Copy it out
cp /proc/<PID>/fd/<N> /tmp/recovered_file
```

This is a standard forensics CTF pattern: a flag is written to a file, the file is unlinked, and the process holds it open. The fd entry survives.

---

### /proc/self/environ — Environment Variables

```bash
cat /proc/self/environ | tr '\0' '\n'
# tr translates NUL bytes (\0) to newlines for readability
# Raw format is KEY=VALUE\0KEY=VALUE\0...
```

**CTF relevance:** In LFI or SSRF challenges, reading `/proc/self/environ` of a web server process may expose `SECRET_KEY`, `DATABASE_URL`, `AWS_SECRET_ACCESS_KEY`, or other credentials injected at deploy time via environment variables. This is a high-value target when you have arbitrary file read.

---

### /proc/self/cmdline — Process Command Line

```bash
cat /proc/self/cmdline | tr '\0' '\n'
# Shows argv[0], argv[1], ... separated by NUL bytes
```

Reveals full command line including arguments. A web server started with `--config /path/to/secret.conf` or `--password supersecret` leaks that here.

---

### /proc/self/exe — Binary Symlink

```bash
readlink /proc/self/exe
# /usr/bin/python3

# Copy the running binary even if the original has been deleted from disk
cp /proc/<PID>/exe /tmp/recovered_binary
```

**CTF Application:** If a challenge deletes its binary after launch to prevent reverse engineering, `/proc/<PID>/exe` still holds the symlink to the open inode. Copy it out and analyze.

```bash
# Extract and disassemble
cp /proc/<PID>/exe /tmp/target
file /tmp/target
objdump -d /tmp/target | less
```

---

### /proc/self/root and /proc/self/cwd

```bash
readlink /proc/<PID>/root   # Filesystem root (chroot jail path visible from outside)
readlink /proc/<PID>/cwd    # Current working directory
```

**CTF Application — Chroot Escape Detection:**

From outside a chroot, you can see what directory the jailed process thinks is `/`. From inside, `/proc/self/root` is a symlink — and if you can follow it via a path traversal, you can escape:

```bash
# Inside chroot, if /proc is mounted:
ls /proc/self/root/../../etc/passwd
# Attempts to traverse above the chroot's "/" via the symlink
# Success means /proc is mounted from the real root namespace
```

[Inference: whether this traversal succeeds depends on kernel version, mount propagation, and whether `/proc` inside the jail is the real procfs or a bind mount. Behavior may vary.]

---

### System-Wide /proc Files

#### /proc/kallsyms — Kernel Symbol Table

```bash
cat /proc/kallsyms | grep ' T ' | head -20
# T = text (code) section symbol
# Format: address type name [module]
```

Exposes **kernel function addresses**, including `commit_creds`, `prepare_kernel_cred`, `__alloc_skb` — functions targeted in kernel exploitation CTF challenges. Reading requires root on modern systems with `kptr_restrict=2`, but many CTF kernels set `kptr_restrict=0`.

```bash
cat /proc/sys/kernel/kptr_restrict
# 0 = addresses shown to everyone
# 1 = addresses shown only to privileged processes
# 2 = addresses always hidden (shown as 0000000000000000)

grep 'commit_creds' /proc/kallsyms
# ffffffff81234567 T commit_creds
```

#### /proc/modules — Loaded Kernel Modules

```bash
cat /proc/modules
# module_name size refcount deps state address
```

Shows base load address of each module. Combined with `/proc/kallsyms` and a module's symbol table, compute the runtime address of any exported function — needed for kernel ROP chain construction.

#### /proc/iomem and /proc/ioports

```bash
cat /proc/iomem     # Physical memory map (MMIO regions, RAM ranges)
cat /proc/ioports   # I/O port allocation
```

Used in hardware-level CTF challenges and kernel driver exploitation.

#### /proc/net/ — Network State

```bash
cat /proc/net/tcp     # Active TCP connections (hex addresses and ports)
cat /proc/net/tcp6    # IPv6 TCP
cat /proc/net/udp
cat /proc/net/unix    # Unix domain sockets
```

**Decoding /proc/net/tcp:**

```
sl  local_address rem_address   st tx_queue rx_queue ...
0:  0100007F:1F90 00000000:0000 0A ...
```

Addresses are **little-endian hex**: `0100007F` = `127.0.0.1`, port `1F90` = `8080` (decimal). The `st` field `0A` = listening.

```python
import socket, struct

def decode_addr(hex_addr):
    addr, port = hex_addr.split(':')
    ip = socket.inet_ntoa(struct.pack('<I', int(addr, 16)))
    # '<I' = little-endian unsigned 32-bit int
    port = int(port, 16)
    return f"{ip}:{port}"

print(decode_addr("0100007F:1F90"))  # 127.0.0.1:8080
```

**CTF relevance:** In a blind SSRF or post-exploitation scenario where `netstat` and `ss` are unavailable, `/proc/net/tcp` reveals open ports and active connections.

#### /proc/version and /proc/cpuinfo

```bash
cat /proc/version
# Linux version 6.1.0-ctf (gcc 12.2.0) ...
# Reveals kernel version, compiler, and build flags — essential for selecting kernel exploits

cat /proc/cpuinfo
# Shows CPU flags: sse4_2, avx2, smep, smap, etc.
# SMEP/SMAP presence affects kernel exploitation technique selection
```

---

### /sys — Kernel and Device Configuration

`/sys` exposes the **kernel object model**: devices, drivers, buses, power management, and tunables. It is more structured than `/proc` — each file typically holds a single value.

```
/sys/
├── kernel/           Kernel tunables
│   ├── randomize_va_space    ASLR setting
│   ├── perf_event_paranoid   perf access control
│   └── unprivileged_userns_clone  user namespace creation
├── class/            Device classes (net, block, input...)
├── bus/              Bus types (pci, usb, platform...)
├── devices/          Device tree
├── module/           Loaded module parameters
└── fs/               Filesystem-specific settings
```

#### /sys/kernel/randomize_va_space

```bash
cat /sys/kernel/randomize_va_space
# 0 = ASLR disabled
# 1 = randomize stack, VDSO, mmap
# 2 = also randomize heap (full ASLR)

echo 0 > /sys/kernel/randomize_va_space   # Disable ASLR (requires root)
```

**CTF relevance:** On CTF VMs where you have root, disabling ASLR simplifies exploit development. Confirming ASLR is on or off before attacking shapes your exploit strategy.

#### /sys/kernel/perf_event_paranoid

```bash
cat /sys/kernel/perf_event_paranoid
# -1 = all perf events accessible to unprivileged users
#  0 = allow CPU events for unprivileged
#  1 = only user-space measurements (default on many systems)
#  2 = disallow all perf for unprivileged

echo -1 > /sys/kernel/perf_event_paranoid   # Needed for some side-channel CTF challenges
```

#### /sys/class/net/ — Network Interfaces

```bash
ls /sys/class/net/
# eth0  lo  docker0 ...

cat /sys/class/net/eth0/address   # MAC address
cat /sys/class/net/eth0/mtu       # MTU
cat /sys/class/net/eth0/statistics/rx_bytes   # Receive byte count
```

#### /sys/module/ — Module Parameters

```bash
ls /sys/module/
# Each loaded module has a directory

cat /sys/module/tcp/parameters/tcp_timestamps
# Shows runtime parameter value

cat /sys/module/nf_conntrack/parameters/hashsize
```

---

### CTF Pattern: LFI to Full Compromise via /proc

**Scenario:** Web challenge has a Local File Inclusion vulnerability — `?file=../../../../etc/passwd` works.

**Escalation path:**

```
Step 1: Read /proc/self/environ
        → Leak SECRET_KEY, DATABASE_URL, API credentials

Step 2: Read /proc/self/cmdline
        → Reveal config file path or startup flags

Step 3: Read /proc/self/maps
        → Identify loaded libraries and base addresses
          (useful if the LFI can be chained with a code execution primitive)

Step 4: Read /proc/<PID>/fd/* (enumerate by number 0-50)
        → Recover open log files, database socket, or temp files

Step 5: Read /proc/net/tcp
        → Discover internal services on localhost not exposed externally

Step 6: Use internal service addresses for SSRF pivoting
```

```bash
# Automate fd enumeration through LFI
for i in $(seq 0 20); do
    curl -s "http://target/?file=../../../../proc/self/fd/$i" 2>/dev/null
done
```

---

### CTF Pattern: Deleted Binary Recovery

```bash
# 1. Find PID of the running challenge binary
ps aux | grep challenge
# or
ls /proc | grep -E '^[0-9]+$' | while read pid; do
    readlink /proc/$pid/exe 2>/dev/null | grep -q challenge && echo $pid
done

# 2. Copy the binary from the proc fd or exe symlink
cp /proc/<PID>/exe /tmp/recovered

# 3. Verify it's intact
file /tmp/recovered
sha256sum /tmp/recovered

# 4. Analyze
strings /tmp/recovered
objdump -d /tmp/recovered
ltrace /tmp/recovered   # Trace library calls
```

---

### CTF Pattern: Kernel Exploit Preparation via /proc

```bash
# 1. Confirm kernel version and build
cat /proc/version

# 2. Check ASLR state
cat /proc/sys/kernel/randomize_va_space

# 3. Check SMEP/SMAP (affects user-to-kernel pointer execution)
grep -E 'smep|smap' /proc/cpuinfo

# 4. Get commit_creds and prepare_kernel_cred addresses
grep -E 'commit_creds|prepare_kernel_cred' /proc/kallsyms

# 5. Check kptr_restrict
cat /proc/sys/kernel/kptr_restrict

# 6. Check dmesg access
cat /proc/sys/kernel/dmesg_restrict
# 0 = anyone can read dmesg (useful for kernel address leaks from printk)
```

---

### /proc Filesystem Traversal in Containerized CTF

In Docker-based CTF challenges, `/proc` is often the real host procfs mounted into the container. Other container PIDs are visible.

```bash
# Enumerate all visible PIDs
ls /proc | grep -E '^[0-9]+$'

# Read environment of a privileged co-process
cat /proc/<host_PID>/environ | tr '\0' '\n'

# Check if you share a PID namespace with the host
readlink /proc/self/ns/pid
readlink /proc/1/ns/pid
# If identical strings, you are in the host PID namespace
```

[Inference: visibility of host processes depends on whether the container was started with `--pid=host` or a shared PID namespace. Not guaranteed in all CTF container setups.]

---

### Namespace Files Under /proc/self/ns/

```bash
ls -la /proc/self/ns/
# lrwxrwxrwx cgroup -> cgroup:[4026531835]
# lrwxrwxrwx ipc    -> ipc:[4026531839]
# lrwxrwxrwx mnt    -> mnt:[4026531840]
# lrwxrwxrwx net    -> net:[4026531992]
# lrwxrwxrwx pid    -> pid:[4026531836]
# lrwxrwxrwx user   -> user:[4026531837]
# lrwxrwxrwx uts    -> uts:[4026531838]
```

The number in brackets is the **namespace inode**. Comparing this number between two processes tells you whether they share a namespace — the foundation of container escape detection.

```bash
# Are we in the same mount namespace as PID 1 (init)?
diff <(readlink /proc/self/ns/mnt) <(readlink /proc/1/ns/mnt)
# No output = same namespace = likely not containerized
```

---

**Related Topics**

- `ptrace` and process memory manipulation — alternative to `/proc/mem` for dynamic analysis
- `/proc/kcore` — kernel memory as an ELF core dump (kernel exploitation read primitive)
- `seccomp` filters via `/proc/<PID>/status` — detecting sandboxed syscall restrictions
- Linux namespaces and container escape — leveraging `/proc/self/ns/` comparisons
- Kernel address leaks — `dmesg`, `kallsyms`, KASLR bypass techniques
- `/dev/mem` and physical memory access — related privileged memory interface
- LFI to RCE escalation chains — chaining `/proc` reads with log poisoning or deserialization
- `cgroups` via `/sys/fs/cgroup` — resource limits visible in CTF container challenges

===END_SYLLABOT_RESPONSE_fc13c08eb9c3422f===