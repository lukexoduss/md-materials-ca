## Linux Fundamentals for CTF — Symbolic and Hard Links

### Underlying Concept: Inodes and the Filesystem

Every file on a Linux filesystem is represented internally by an **inode** — a data structure stored by the filesystem that holds metadata: permissions, ownership, timestamps, and crucially, pointers to the actual data blocks on disk. The filename you see in a directory listing is not stored in the inode itself. Instead, a **directory** is a special file that maps human-readable names to inode numbers.

This separation between name and inode is the foundation of both link types.

```
Directory Entry        Inode Table         Disk Blocks
┌─────────────┐       ┌──────────┐        ┌──────────┐
│ "notes.txt" │──────▶│ inode 42 │───────▶│ data...  │
│  inode: 42  │       │ nlinks:1 │        │          │
└─────────────┘       │ perms..  │        └──────────┘
                      └──────────┘
```

Inspect an inode number directly:

```bash
ls -i filename.txt
# -i  show the inode number of each file
```

```bash
stat filename.txt
# Shows full inode metadata: inode number, link count, block allocation, timestamps
```

---

### Hard Links

A hard link is an additional **directory entry pointing to the same inode**. Both the original name and the hard link are equally valid references to the same inode — there is no "original" and no "copy." The inode maintains a **link count** tracking how many directory entries point to it.

```
Directory Entry A      Directory Entry B
┌──────────────┐       ┌──────────────┐
│  "notes.txt" │       │ "notes_hlink"│
│  inode: 42   │──┐ ┌─│  inode: 42   │
└──────────────┘  │ │ └──────────────┘
                  ▼ ▼
              ┌──────────┐        ┌──────────┐
              │ inode 42 │───────▶│ data...  │
              │ nlinks:2 │        └──────────┘
              └──────────┘
```

```bash
ln target.txt hardlink.txt
# ln without -s creates a hard link
# target.txt and hardlink.txt now share inode 42
# nlinks becomes 2
```

Deleting one name (`unlink`/`rm`) decrements the link count. The inode and data blocks are only freed when the link count reaches zero.

**Key constraints of hard links:**

- Cannot cross filesystem boundaries (inode numbers are per-filesystem)
- Cannot link to directories (by default — prevents filesystem graph cycles)
- Both names appear identical in `ls -la`; only inode number reveals they are linked

Verify two files share an inode:

```bash
ls -li notes.txt hardlink.txt
# Both lines will show the same number in the first column
```

---

### Symbolic Links (Symlinks)

A symbolic link is a **separate file with its own inode** whose data payload is simply a path string — the target path. The kernel dereferences this path at access time.

```
Directory Entry        Inode 99 (symlink)     Inode 42 (file)
┌─────────────┐       ┌──────────────────┐   ┌──────────┐
│  "link.txt" │──────▶│ type: symlink     │──▶│ data...  │
│  inode: 99  │       │ data: "notes.txt" │   └──────────┘
└─────────────┘       └──────────────────┘
```

```bash
ln -s target.txt symlink.txt
# -s  create a symbolic link instead of a hard link
# symlink.txt is a new file (new inode) whose content is the string "target.txt"
```

```bash
ls -la symlink.txt
# lrwxrwxrwx 1 user user 9 Jun 12 10:00 symlink.txt -> notes.txt
# 'l' prefix indicates symlink; arrow shows the stored path string
```

Symlinks can point to directories, cross filesystem boundaries, and point to nonexistent targets (a **dangling symlink**).

```bash
readlink symlink.txt
# Prints the raw stored path string without dereferencing it
# Output: notes.txt

readlink -f symlink.txt
# -f  resolve all intermediate symlinks; print the canonical absolute path
# Fails if the final target does not exist
```

---

### Comparison Table

|Property|Hard Link|Symbolic Link|
|---|---|---|
|Own inode|No (shares target inode)|Yes (new inode)|
|Crosses filesystems|No|Yes|
|Links to directories|No (default)|Yes|
|Survives target deletion|Yes (data persists)|Becomes dangling|
|Visible as link in `ls`|No|Yes (`l` prefix, `->`)|
|`stat` shows link target|No|Yes (`readlink`)|

---

### CTF Application 1: Path Traversal via Symlink

Many CTF web or file-based challenges involve a service that follows symlinks without validation. If you can write a symlink inside a directory the service reads from, you can redirect reads to arbitrary paths.

**Pattern:**

```bash
# You control /tmp/uploads/ and the service reads files you place there
ln -s /etc/passwd /tmp/uploads/myfile.txt
# When the service reads "myfile.txt" it dereferences the symlink and reads /etc/passwd
```

**Why it works:** The kernel transparently dereferences symlinks during path resolution unless the process explicitly uses `O_NOFOLLOW` or `lstat()` instead of `stat()`. Most naive file readers do not opt out.

In archive-based challenges (zip, tar), symlinks are often preserved inside the archive. Extracting a crafted archive can plant a symlink before a subsequent extraction writes through it.

```bash
# Craft a malicious tar
mkdir evil
ln -s /etc/passwd evil/innocent.txt
tar -czf evil.tar.gz evil/
# When victim extracts and then reads innocent.txt, they read /etc/passwd
```

---

### CTF Application 2: Jail / Sandbox Escape via Symlink

In restricted shell or chroot challenges, symlinks can sometimes escape the jail if the chroot was set up sloppily.

**Pattern — chroot escape via symlink:**

If a process inside a chroot follows an absolute symlink stored on the host filesystem (e.g., a backup service running as root reads from inside the chroot), the kernel resolves the absolute path relative to the real root, not the chroot root. [Inference: this depends on whether the process has changed its own root; behavior may vary by kernel and configuration.]

**Pattern — inode reuse race:**

Some CTF binary exploitation or filesystem challenges involve a TOCTOU (Time-of-Check to Time-of-Use) race:

```
1. Service checks: "is /tmp/safe/file a regular file?" (lstat)
2. Attacker replaces /tmp/safe/file with a symlink to /etc/shadow
3. Service opens: /tmp/safe/file  (now dereferences symlink)
```

```bash
# Rapid replacement loop to win the race
while true; do
    rm /tmp/safe/file
    ln -s /etc/shadow /tmp/safe/file
    rm /tmp/safe/file
    touch /tmp/safe/file
done
```

---

### CTF Application 3: Forensics — Detecting Symlinks and Hard Links

In disk image forensics, identifying unexpected hard links or symlinks reveals hidden data, persistence mechanisms, or attacker artifacts.

```bash
# Find all symbolic links in a directory tree
find /mnt/image -type l
# -type l  match only symbolic links

# Find all symbolic links and show their targets
find /mnt/image -type l -exec readlink -f {} \;

# Find all files sharing the same inode as a suspicious file
find /mnt/image -inum 42
# -inum N  match files whose inode number is N

# Find all hard-linked files (link count > 1)
find /mnt/image -type f -links +1
# -links +1  more than one directory entry points to this inode
```

**Key Points:**

- A file with link count > 1 that is not a directory means a hard link exists somewhere
- Symlinks to unusual absolute paths (e.g., `-> /proc/self/fd/3`) indicate runtime tricks
- Dangling symlinks (target does not exist) may indicate cleaned-up attacker staging

---

### CTF Application 4: Privilege Escalation via Writable Symlink Target

If a privileged script reads or writes a file, and you can replace that file with a symlink to a privileged path, you influence what the script reads or corrupts.

```bash
# Privileged cron job runs: cat /tmp/report.txt >> /var/log/system.log
# You control /tmp/report.txt

rm /tmp/report.txt
ln -s /etc/sudoers /tmp/report.txt
# Next cron run: the privileged process reads /etc/sudoers content
# OR if it writes: it appends to /etc/sudoers
```

This is a **symlink following privilege escalation** — a common CTF privesc pattern, also present in real CVEs. [Inference: success depends on the process running with privileges that can read/write the target; not guaranteed in all configurations.]

---

### Working Example Walkthrough

**Scenario:** A CTF challenge runs a setuid binary that reads `/tmp/ctf_user_input` and prints it. You need to read `/flag`.

```bash
# Step 1: Confirm the binary reads the file with privilege
strace ./vuln_binary 2>&1 | grep open
# Look for: openat(AT_FDCWD, "/tmp/ctf_user_input", O_RDONLY)

# Step 2: Check if it uses stat() before open() — TOCTOU window
# If not, proceed directly

# Step 3: Replace the target with a symlink
rm /tmp/ctf_user_input
ln -s /flag /tmp/ctf_user_input
# ln -s TARGET LINK_NAME

# Step 4: Run the binary
./vuln_binary
# If the binary does not validate with O_NOFOLLOW, it reads /flag through the symlink
```

**Why it works at the kernel level:** `open(path, O_RDONLY)` triggers VFS path resolution. For each component, the kernel calls `follow_link()` if the dentry has type `DT_LNK`, substituting the symlink's stored path and restarting resolution. The process never explicitly requests to skip this. Only `O_NOFOLLOW` causes `open()` to return `ELOOP` when the final component is a symlink.

---

### Relevant Commands Reference

```bash
ln target linkname          # Hard link
ln -s target linkname       # Symbolic link (-s = symbolic)
ln -sf target linkname      # -f = force overwrite existing linkname

readlink linkname           # Print stored path string (no resolution)
readlink -f linkname        # Resolve fully to canonical path (-f = canonicalize)
readlink -e linkname        # Like -f but fails if any component missing (-e = existing)

stat filename               # Full inode metadata including link count and type
ls -li                      # -l long format, -i show inode number

find . -type l              # Find symlinks
find . -type f -links +1    # Find hard-linked regular files
find . -inum N              # Find all names sharing inode N
```

---

**Related Topics**

- `/proc` filesystem — symlinks under `/proc/self/` expose live process state exploitable in CTF
- TOCTOU race conditions — symlink races in binary exploitation and privilege escalation
- `chroot` and container escape — symlink behavior at filesystem boundaries
- Tar/zip symlink injection — archive extraction attacks in web and forensics challenges
- `inotify` and filesystem events — monitoring-based challenge patterns
- Hardened `open()` flags — `O_NOFOLLOW`, `O_PATH`, `openat2()` and how defenses fail
- Linux VFS internals — dentry cache, inode lifecycle, path resolution pipeline

