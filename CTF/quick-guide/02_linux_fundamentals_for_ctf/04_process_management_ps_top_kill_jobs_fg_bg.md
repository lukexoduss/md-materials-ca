## Linux Process Management for CTF — ps, top, kill, jobs, fg, bg

Process management is a foundational skill across multiple CTF categories. In binary exploitation, you monitor target processes and their memory layout. In machine exploitation, you identify running services, find vulnerable daemons, and check for privilege escalation vectors. In forensics, process listings from memory dumps reveal attacker persistence mechanisms. In sandbox/jail escape, understanding job control and process relationships is often the mechanism of escape itself.

---

### Underlying Concept: The Unix Process Model

Every running program is a **process** — a kernel-managed instance of an executable with its own:

- **PID** (Process ID) — unique integer identifier
- **PPID** (Parent Process ID) — PID of the process that spawned it
- **UID/GID** — the user and group the process runs as (real, effective, saved)
- **File descriptor table** — open files, sockets, pipes
- **Virtual address space** — code, stack, heap, mapped regions
- **State** — running, sleeping, stopped, zombie

Processes form a **tree** rooted at PID 1 (`systemd` or `init`). Every process except PID 1 has a parent. When a parent dies before its child, the child is **reparented** to PID 1 (or a subreaper). When a child dies before its parent calls `wait()`, it becomes a **zombie** — an entry in the process table with no live execution.

**Process states:**

|State|Symbol|Meaning|
|---|---|---|
|Running|`R`|On CPU or in run queue|
|Interruptible sleep|`S`|Waiting for event (most processes)|
|Uninterruptible sleep|`D`|Waiting for I/O, cannot be killed|
|Stopped|`T`|Suspended by signal (SIGSTOP/SIGTSTP)|
|Zombie|`Z`|Exited, waiting for parent to reap|

**Signals** are the IPC mechanism for process control. Key ones:

|Signal|Number|Default Action|
|---|---|---|
|`SIGHUP`|1|Terminate (hangup)|
|`SIGINT`|2|Terminate (Ctrl+C)|
|`SIGQUIT`|3|Terminate + core dump (Ctrl+\)|
|`SIGKILL`|9|Terminate immediately (uncatchable)|
|`SIGTERM`|15|Terminate gracefully (catchable)|
|`SIGSTOP`|19|Suspend (uncatchable)|
|`SIGTSTP`|20|Suspend (catchable, Ctrl+Z)|
|`SIGCONT`|18|Resume a stopped process|
|`SIGUSR1/2`|10/12|User-defined (program-specific)|

`SIGKILL` and `SIGSTOP` cannot be caught, blocked, or ignored — they are handled directly by the kernel. This is why `kill -9` always terminates a process (unless it is in uninterruptible `D` state).

---

### ps — Process Snapshot

#### Concept

`ps` (process status) reads from the `/proc` virtual filesystem and prints a snapshot of currently running processes. It does not update — it is a point-in-time view.

`ps` has two syntax styles that coexist confusingly:

- **BSD style** — flags without dashes: `ps aux`
- **POSIX/Unix style** — flags with dashes: `ps -ef`
- **GNU long options** — double dashes: `ps --forest`

Both styles can be mixed on Linux.

#### CTF Application

Identifying running services and daemons, finding processes owned by other users, spotting unusual processes in a compromised system, mapping parent-child relationships, and locating process memory regions for exploitation.

#### Syntax and Key Flags

```bash
ps [OPTIONS]
```

|Flag|Style|Meaning|
|---|---|---|
|`a`|BSD|Show processes for all users (not just current)|
|`u`|BSD|User-oriented format (shows USER, %CPU, %MEM, etc.)|
|`x`|BSD|Include processes without a controlling terminal|
|`-e`|POSIX|Show every process (equivalent to `ax`)|
|`-f`|POSIX|Full-format listing (shows PPID, UID, CMD)|
|`-u USER`|POSIX|Show processes for specific user|
|`-p PID`|POSIX|Show specific PID|
|`--forest`|GNU|Show process tree with ASCII art|
|`-o FORMAT`|POSIX|Custom output columns|
|`--sort=KEY`|GNU|Sort by column|
|`-L`|POSIX|Show threads (LWP column)|
|`k KEY`|BSD|Sort key (e.g., `k -%mem` = sort by memory descending)|

**Common output columns:**

|Column|Meaning|
|---|---|
|`PID`|Process ID|
|`PPID`|Parent PID|
|`USER` / `UID`|Owner|
|`%CPU`|CPU usage percentage|
|`%MEM`|RAM usage percentage|
|`VSZ`|Virtual memory size (KB)|
|`RSS`|Resident set size — actual RAM used (KB)|
|`STAT`|Process state code|
|`TTY`|Controlling terminal (`?` = none)|
|`TIME`|Cumulative CPU time consumed|
|`CMD` / `COMMAND`|Command name or full command line|

#### Why It Works

`ps` reads from `/proc/[pid]/status`, `/proc/[pid]/cmdline`, `/proc/[pid]/stat`, and related pseudofiles. This means it reflects the kernel's live process table. In forensics challenges involving memory dumps, `volatility`'s `pslist` plugin performs the same enumeration against a captured memory image.

#### Worked Example

```bash
# Standard wide view — all processes, all users, including daemon processes
ps aux
```

- `a` — all users
- `u` — human-readable format with CPU/MEM columns
- `x` — include processes without a terminal (daemons)

```bash
# Full format with parent PIDs — essential for tracing process trees
ps -ef
```

- `-e` — every process
- `-f` — full format including PPID, UID, STIME

```bash
# Process tree — visualize parent-child relationships
ps --forest -eo pid,ppid,user,stat,cmd
```

- `--forest` — draw tree with ASCII
- `-eo` — custom columns: PID, PPID, user, state, full command

```bash
# Show all processes owned by www-data (web server account)
ps -u www-data
```

```bash
# Find processes with a specific name
ps aux | grep sshd | grep -v grep
```

- `grep -v grep` — exclude the grep process itself from results

```bash
# Custom output: PID, PPID, effective UID, command, sorted by memory
ps -eo pid,ppid,euid,cmd --sort=-%mem | head -20
```

- `-o pid,ppid,euid,cmd` — custom columns
- `--sort=-%mem` — sort by memory descending (% prefix = descending)

```bash
# Show threads for a specific process
ps -L -p 1234
```

- `-L` — list threads (shows LWP = Light Weight Process ID)
- `-p 1234` — target PID

**CTF pattern — check for unusual SUID processes or processes running as root:**

```bash
ps aux | awk '$1 == "root" {print}' | grep -v '\[' | sort -k3 -rn
```

- `awk '$1 == "root"'` — filter to root-owned processes
- `grep -v '\['` — exclude kernel threads (shown in brackets)
- `sort -k3 -rn` — sort by %CPU descending

---

### top — Live Process Monitor

#### Concept

`top` provides a continuously updating view of process activity — CPU, memory, load average, and per-process statistics. It reads `/proc` on each refresh cycle (default: 3 seconds).

#### CTF Application

Monitoring a running exploit or service, watching a process consume memory (heap growth during exploitation), identifying CPU-intensive processes on a compromised machine, and observing process state changes during debugging.

#### Key Interactive Commands

Once `top` is running, these single-key commands control it:

|Key|Action|
|---|---|
|`q`|Quit|
|`h`|Help|
|`k`|Kill a process (prompts for PID, then signal)|
|`r`|Renice a process (change priority)|
|`P`|Sort by CPU (default)|
|`M`|Sort by memory|
|`T`|Sort by cumulative CPU time|
|`N`|Sort by PID|
|`u`|Filter by user (prompts for username)|
|`f`|Field management (add/remove columns)|
|`d`|Change refresh delay|
|`1`|Toggle per-CPU breakdown|
|`H`|Toggle thread view|
|`c`|Toggle between command name and full command line|
|`V`|Tree view (like `--forest`)|
|`z`|Toggle color|
|`x`|Highlight sort column|
|`W`|Write current configuration to `~/.toprc`|

#### Syntax and Flags (Non-Interactive)

```bash
top [OPTIONS]
```

|Flag|Meaning|
|---|---|
|`-b`|Batch mode — output to stdout (for scripting)|
|`-n N`|Run N refresh iterations then exit|
|`-d N`|Set refresh delay to N seconds|
|`-p PID[,PID]`|Monitor specific PIDs only|
|`-u USER`|Show only a specific user's processes|
|`-H`|Show threads|

**Header section breakdown:**

```
top - 14:32:01 up 2:14,  2 users,  load average: 0.52, 0.41, 0.38
Tasks: 183 total,   1 running, 182 sleeping,   0 stopped,   0 zombie
%Cpu(s):  2.3 us,  0.7 sy,  0.0 ni, 96.8 id,  0.1 wa,  0.0 hi,  0.1 si
MiB Mem :  15928.5 total,   8432.1 free,   4291.2 used,   3205.2 buff/cache
MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.  10814.3 avail Mem
```

|Field|Meaning|
|---|---|
|`load average`|1, 5, 15-minute CPU queue depth. Values above CPU count indicate saturation|
|`us`|User space CPU time|
|`sy`|Kernel (system) CPU time|
|`id`|Idle percentage|
|`wa`|I/O wait — CPU idle while waiting for disk/network|
|`buff/cache`|Memory used for filesystem cache (reclaimable)|
|`avail Mem`|Estimated memory available without swapping|

#### Why It Works

`top` polls `/proc/stat` for global CPU counters and `/proc/[pid]/stat` for per-process data. The CPU percentages are computed as deltas between polls, not absolute values. This is why `top` shows 0% for idle processes — it reflects activity since the last refresh.

#### Worked Example

```bash
# Single snapshot of top 10 processes by memory (batch mode, 1 iteration)
top -b -n 1 | head -20
```

- `-b` — batch mode, stdout-friendly
- `-n 1` — one iteration only
- `head -20` — first 20 lines (header + top processes)

```bash
# Monitor a specific PID continuously
top -p 4242
```

```bash
# Capture 5 refreshes of process data to file for analysis
top -b -n 5 -d 2 > top_capture.txt
```

- `-d 2` — 2-second delay between refreshes

---

### kill — Signal Sender

#### Concept

`kill` sends a signal to a process by PID. Despite the name, it can send any signal — termination is just the most common use. The default signal when none is specified is `SIGTERM` (15).

`killall` sends signals by process name. `pkill` sends signals using pattern matching.

#### CTF Application

Terminating runaway processes, sending `SIGHUP` to reload daemon configurations, stopping and resuming processes during debugging, and in some CTF scenarios, sending specific signals that trigger behavior in challenge binaries.

#### Syntax

```bash
kill [-SIGNAL] PID [PID...]
kill -l                        # List all signal names and numbers
```

```bash
killall [-SIGNAL] PROCESSNAME
pkill [-SIGNAL] PATTERN
```

|Command|Meaning|
|---|---|
|`kill PID`|Send SIGTERM to PID (graceful terminate)|
|`kill -9 PID`|Send SIGKILL (force kill, uncatchable)|
|`kill -SIGSTOP PID`|Suspend process|
|`kill -SIGCONT PID`|Resume suspended process|
|`kill -l`|List all signal numbers and names|
|`kill -0 PID`|Test if process exists (no signal sent, checks permission)|
|`killall firefox`|Kill all processes named `firefox`|
|`pkill -u www-data`|Kill all processes owned by `www-data`|
|`pkill -f "python.*exploit"`|Kill by full command line pattern|

#### Why It Works

`kill(2)` is a system call. The kernel validates that the sending process has permission (same UID, or root) before delivering the signal to the target. The target process's signal handler runs in the target's context — for catchable signals, the process can intercept and handle them. `SIGKILL` and `SIGSTOP` bypass signal handlers entirely and are processed by the scheduler.

`kill -0` is useful in scripts: it returns exit code 0 if the process exists and you have permission to signal it, without actually sending any signal.

#### Worked Example

```bash
# Graceful terminate
kill 1234
# or equivalently:
kill -15 1234
kill -SIGTERM 1234
```

```bash
# Force kill (use when process ignores SIGTERM)
kill -9 1234
```

```bash
# Suspend a process (pause without killing)
kill -SIGSTOP 1234
# Resume it:
kill -SIGCONT 1234
```

```bash
# Check if a process is alive from a script
if kill -0 "$PID" 2>/dev/null; then
    echo "Process $PID is running"
fi
```

- `2>/dev/null` — suppress "permission denied" or "no such process" errors

```bash
# Kill all processes matching a pattern (useful on a compromised machine)
pkill -f "nc -lvp"
```

- `-f` — match against full command line, not just process name

```bash
# Send SIGUSR1 to a challenge binary (may trigger special behavior)
kill -SIGUSR1 $(pgrep challenge_binary)
```

- `pgrep challenge_binary` — find PID by name, returns PID(s) matching

---

### jobs, fg, bg — Job Control

#### Concept

**Job control** is a shell feature (not the kernel) that lets you manage multiple processes from a single terminal. A **job** is a pipeline launched by the shell. Jobs have a **job ID** (an integer prefixed with `%`) distinct from their PID.

When you press `Ctrl+Z`, the shell sends `SIGTSTP` to the foreground process group, suspending it and returning control to the shell. The process is now a **stopped background job**.

**Process groups** and **sessions** are the kernel-level mechanism:

- Every process belongs to a **process group** (PGID)
- A terminal has a **foreground process group** — signals from keyboard go to this group
- A **session** groups related process groups under one controlling terminal
- `setsid()` creates a new session (detaches from terminal) — what `nohup` and `&` daemons use

#### CTF Application

Running long exploits or scans in the background while interacting with a shell, managing multiple connections or listeners simultaneously in a single terminal, and in jail-escape challenges, understanding job control may reveal escape vectors (e.g., `Ctrl+Z` out of a restricted shell).

#### jobs

```bash
jobs [OPTIONS]
```

Lists active jobs in the current shell session.

|Flag|Meaning|
|---|---|
|`-l`|Include PIDs in output|
|`-p`|Print only PIDs|
|`-r`|Show only running jobs|
|`-s`|Show only stopped jobs|

**Output format:**

```
[1]-  Stopped    nc -lvp 4444
[2]+  Running    ./long_scan.sh &
```

- `[1]` — job number
- `+` — current default job (target of `fg`/`bg` with no argument)
- `-` — previous job
- State: `Running`, `Stopped`, `Done`, `Terminated`

#### fg — Foreground

```bash
fg [%JOBID]
```

Brings a background or stopped job to the foreground. Sends `SIGCONT` to the process group.

```bash
fg         # Bring current job (+) to foreground
fg %1      # Bring job 1 to foreground
fg %nc     # Bring job whose name starts with "nc" to foreground
```

#### bg — Background

```bash
bg [%JOBID]
```

Resumes a stopped job in the background. Sends `SIGCONT` but keeps the job detached from the terminal's foreground. The process continues running but output still goes to the terminal (stdout is not redirected).

```bash
bg         # Resume current stopped job in background
bg %2      # Resume job 2 in background
```

#### The & Operator

Appending `&` to a command launches it directly as a background job without needing `Ctrl+Z` + `bg`.

```bash
./long_exploit.sh &
# [1] 5678   <- job number and PID printed
```

#### Why It Works

The shell maintains a job table mapping job IDs to process groups. `fg` calls `tcsetpgrp()` to transfer the terminal's foreground process group, then sends `SIGCONT`. `bg` sends `SIGCONT` without transferring the terminal. A background process that tries to read from the terminal receives `SIGTTIN`, suspending it automatically.

#### Worked Example

**Scenario:** You're running a netcat listener while also enumerating a target.

```bash
# Start listener in background
nc -lvp 4444 &
# [1] 5891

# Run enumeration in foreground
nmap -sV 10.10.10.5

# Check jobs status
jobs -l
# [1]+  5891 Running   nc -lvp 4444 &

# Bring listener to foreground to interact with a connection
fg %1
```

**Scenario:** A command is running and taking too long. Suspend it, do something else, resume it.

```bash
# Running a large strings operation
strings -n 6 /mnt/huge_binary > output.txt
# (Ctrl+Z)
# [1]+  Stopped    strings -n 6 /mnt/huge_binary > output.txt

# Do something else
cat /etc/passwd

# Resume strings in background
bg %1
# [1]+ strings -n 6 /mnt/huge_binary > output.txt &

# Or bring it back to foreground
fg %1
```

**Referencing jobs by name:**

```bash
jobs
# [1]   Stopped    vim notes.txt
# [2]-  Running    ./scan.sh &
# [3]+  Stopped    python3 exploit.py

fg %py     # Bring the python job to foreground (prefix match)
kill %vim  # Kill the vim job
```

---

### /proc — The Process Filesystem

Understanding `/proc` ties all of the above together. Every piece of data that `ps`, `top`, and `kill` use comes from here.

```
/proc/[pid]/
├── cmdline       # Full command line (null-separated)
├── status        # Human-readable process info (PID, PPID, State, UID, etc.)
├── stat          # Machine-readable stats (used by ps/top)
├── maps          # Virtual memory map (address ranges, permissions, mapped files)
├── mem           # Process memory (readable with correct permissions)
├── fd/           # Directory of open file descriptors (symlinks)
├── environ       # Environment variables (null-separated)
├── exe           # Symlink to the executable file
├── cwd           # Symlink to current working directory
└── net/          # Network state (TCP/UDP connections)
```

**CTF usage of /proc:**

```bash
# Read a process's full command line
cat /proc/1234/cmdline | tr '\0' ' '
```

- `tr '\0' ' '` — replace null bytes with spaces for readability

```bash
# View memory map (find libc base, stack, heap for exploitation)
cat /proc/1234/maps
```

```
7f8a3c000000-7f8a3c021000 r--p 00000000 fd:00 1234567  /usr/lib/libc.so.6
7f8a3c021000-7f8a3c17b000 r-xp 00021000 fd:00 1234567  /usr/lib/libc.so.6
```

- Columns: address range, permissions (`r`ead `w`rite e`x`ecute `p`rivate/`s`hared), offset, device, inode, pathname

```bash
# View open file descriptors
ls -la /proc/1234/fd/
```

```bash
# Read environment variables of a process
cat /proc/1234/environ | tr '\0' '\n'
```

- May reveal secrets, tokens, or passwords passed via environment in CTF scenarios

```bash
# Find the executable even if it was deleted after launch
ls -la /proc/1234/exe
file /proc/1234/exe
cp /proc/1234/exe /tmp/recovered_binary
```

- A running process's executable can be recovered from `/proc/[pid]/exe` even if the original file was deleted — common in incident response and memory forensics CTF challenges

---

### Practical CTF Scenarios

#### Privilege Escalation — Spotting Vulnerable Services

```bash
# Find processes running as root that are also listening on network
ps aux | grep root | grep -v '\[' > /tmp/root_procs.txt
ss -tlnp | grep -oP 'pid=\K[0-9]+' | while read pid; do
    grep "^root" /proc/$pid/status 2>/dev/null && cat /proc/$pid/cmdline | tr '\0' ' '
done
```

#### Forensics — Recovering a Deleted Binary from a Running Process

```bash
# List processes
ps aux | grep suspicious

# Recover the binary
cp /proc/$(pgrep suspicious)/exe /tmp/recovered

# Analyze it
file /tmp/recovered
strings /tmp/recovered | grep -i flag
```

#### Jail Escape — Testing Job Control

In a restricted shell (rbash, lshell, custom Python jail), test:

```bash
# Can you background a process?
sleep 100 &

# Can you access /proc?
ls /proc/$$     # $$ = current shell PID

# Can you read your own cmdline?
cat /proc/$$/cmdline
```

[Inference] Access to `/proc/self` in a jail may allow environment variable leakage or binary recovery that assists in escape. Behavior depends on the specific jail implementation and is not guaranteed.

#### Binary Exploitation — Attaching to a Running Process

```bash
# Find the PID of the challenge server
ps aux | grep chall

# Attach gdb to a running process
gdb -p 1234

# Or with pwndbg/peda
gdb --pid=1234
```

---

**Related Topics**

- **`/proc` deep dive** — memory maps, file descriptor enumeration, and process introspection for exploitation and forensics
- **`pgrep` and `pstree`** — ergonomic alternatives to `ps | grep` and `ps --forest`
- **`strace` and `ltrace`** — tracing syscalls and library calls of running processes; critical for reverse engineering and binary exploitation
- **`lsof`** — list open files and network connections per process; complements `ps` for network forensics
- **`ss` and `netstat`** — correlating processes with their open network sockets
- **`nice` and `renice`** — process priority manipulation (relevant in resource-constrained CTF environments)
- **`nohup` and `disown`** — detaching processes from terminal sessions; relevant for persistence mechanisms in machine exploitation
- **`systemctl` and service enumeration** — identifying running services in Linux machine exploitation challenges
- **`cron` and scheduled tasks** — persistence and privilege escalation via scheduled process execution
- **GDB process attachment** — attaching a debugger to a live process for dynamic binary exploitation

===END_SYLLABOT_RESPONSE_cd24ab757a3e40a9===