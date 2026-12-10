## Login Records: auth logs, journald, wtmp/btmp

### Advance Organizer

**Where you are.** Chapter 6 moves from Windows evidence (registry, event logs, USN journal) to Linux servers. This unit covers the first question an investigator asks of a server: *who logged in, from where, and when?*

**Prerequisites, one sentence each:**

- *ext4 inodes and journal (ch02.it03):* deleting a file unlinks its name, and the old data may survive on disk. This matters because log rotation deletes old log files.
- *Hexdump and struct layout (CTF 01):* a binary record is bytes at fixed offsets, and you decode them by offset, width, and byte order.
- *Read-level Python:* you only need to read a 12-line script, not write one.

**New concepts (three):**

1. **Text log vs binary log.** A text log stores one event per line, so you can `grep` it. A binary log stores structured bytes that need a parser.
2. **The utmp record.** `wtmp` and `btmp` are arrays of identical 384-byte records.
3. **Rotation and retention.** Old logs are renamed and eventually deleted, so every log has a *coverage window*, the span of time it can actually speak about.

**Problem solved.** You must produce claims of the form "alice logged in at 09:14:02" and also say when silence in a log means "no login" versus "log not kept."

> [!warning] Provenance (read this first)  
> **Observed** items come from commands I ran in this session. The sandbox was **Ubuntu 24.04.5**, not Debian or Kali, with `util-linux 2.39.3` (`last`, `lastb`) and `python3 3.12.3`. Everything here is free software.
>
> - The worked-example files are **synthetic training files I built and executed**. They are not extracted from an archived image, because my sandbox has no network.
> - [Unverified] I did not run this on Debian stable. [Inference] The record layout should match, since it is defined by the C library on x86-64, but confirm with the size check below.
> - Real archived practice targets are listed at the end. [Unverified] I cannot confirm what login records each one retains.

> [!question] Entry Prediction  
> A server's `wtmp` begins on March 5. The only `auth.log` you have starts on March 7. You `grep` it for a March 5 login by `alice` and find nothing. Can you write "alice did not log in on March 5"? Commit to yes or no and give one reason.
>
> > [!check]- Answer & Why  
> > **No.** The file's first line is March 7, so it cannot speak about March 5 at all. Nothing matched because the file's coverage window starts after the event, not because the event didn't happen. You will see this exact failure reproduced below.

### Concrete-to-Abstract Model

**Concrete case.** Two kinds of evidence record the same SSH login, and they are written by different programs:

| Source | Form | Time stored as | Answers |
| --- | --- | --- | --- |
| `/var/log/auth.log` | text, one line per event | local time, no year, second resolution | what authentication happened |
| systemd journal (journald) | binary, read with `journalctl` | microsecond timestamp | same events plus metadata |
| `/var/log/wtmp` | binary array of records | epoch seconds (UTC) | who was logged in, when, from where |
| `/var/log/btmp` | binary, same layout as wtmp | epoch seconds | failed login attempts |

[Inference] Debian stable may ship no `auth.log` at all if rsyslog isn't installed, and rely on the journal instead. [Unverified] The journal may also live only in RAM unless a `/var/log/journal` directory exists, which would leave nothing on a disk image. Check each image rather than assuming.

**Representational step: one 384-byte record.** I verified these offsets by building a file with them and confirming that `last` decoded it correctly.

| Offset | Width | Field | Meaning |
| --- | --- | --- | --- |
| 0 | 2 | `ut_type` | 2 = boot, 7 = login, 8 = logout |
| 2 | 2 | padding | ignore |
| 4 | 4 | `ut_pid` | process ID of the session |
| 8 | 32 | `ut_line` | terminal, e.g. `pts/0` |
| 40 | 4 | `ut_id` | short terminal ID |
| 44 | 32 | `ut_user` | username |
| 76 | 256 | `ut_host` | remote host |
| 332 | 4 | exit status | two 2-byte halves |
| 336 | 4 | session | session ID |
| 340 | 4 | `tv_sec` | **epoch seconds** |
| 344 | 4 | `tv_usec` | microseconds |
| 348 | 16 | `ut_addr_v6` | address; an IPv4 address fills the first 4 bytes |
| 364 | 20 | unused | padding to 384 |

```mermaid
flowchart LR
  A["wtmp record type 7<br/>user, pid, host, tv_sec"] -->|"match user + source IP + time"| C{"Claim: alice logged in"}
  B["auth.log line 'Accepted ...'<br/>local time, sshd pid"] -->|"same second, same IP"| C
  D["coverage window<br/>of each source"] -->|"bounds what silence means"| C
  E["rotation / retention policy"] -->|"sets the window"| D
```

**Invariant.** `file size ÷ 384` must be a whole number of records. Each source has a coverage window set by rotation. A claim needs a supporting artifact, a falsifying artifact, and a window statement.

### Worked → Faded Practice + Misconception Repair

**Worked example.** The claim is: *alice logged in over SSH from 203.0.113.50 at 09:14:02 UTC on 2024-03-05 and left at 09:41:30.* Addresses use the reserved documentation range, and the files are synthetic.

**Step 1: cheapest discriminating artifact first, the size check.** Alternatives rejected: parsing first, which could mislead on a truncated file.

```bash
# Ubuntu 24.04.5 (Debian not tested), coreutils
s=$(stat -c \%s wtmp); echo ''size=$s mod384=$((s%384))"
```

Observed: `size=1152 mod384=0`. That is 3 records, so we proceed.

**Step 2: parse the binary yourself.** Alternative rejected: trusting only `last`, because two independent parsers catch decoding errors.

```python
# parse.py — python3 3.12.3, stdlib only
import struct,sys,time,socket
FMT='<h2xi32s4s32s256shhiii4I20x'; N=struct.calcsize(FMT)   # N = 384
d=open(sys.argv[1],'rb').read()
print("size",len(d),"rec",N,"mod",len(d)%N)
for i in range(0,len(d),N):
    t,pid,line,idf,user,host,et,ex,sess,sec,usec,a0,a1,a2,a3=struct.unpack(FMT,d[i:i+N])
    c=lambda b:b.split(b'\0')[0].decode()
    print(i//N,t,pid,c(line),c(user),c(host),
          time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(sec)),
          socket.inet_ntoa(struct.pack('<I',a0)))
```

`<` means little-endian with no hidden padding. `h` is a 2-byte integer, `i` a 4-byte integer, `32s` 32 raw bytes, and `2x` two skipped bytes. Observed output of `python3 parse.py wtmp`:

```
0 2 0 ~ reboot 6.1.0-18-amd64 2024-03-05 08:00:00 0.0.0.0
1 7 1234 pts/0 alice 203.0.113.50 2024-03-05 09:14:02 203.0.113.50
2 8 1234 pts/0   2024-03-05 09:41:30 0.0.0.0
```

Record 1 is the login (type 7). Record 2 is the logout (type 8) with the **same pid 1234**, which is how a logout pairs to its login.

**Step 3: second parser.**

```bash
TZ=UTC last -f wtmp -F -a      # util-linux 2.39.3
```

Observed: `alice pts/0 Tue Mar 5 09:14:02 2024 - Tue Mar 5 09:41:30 2024 (00:27) 203.0.113.50`, and the last line `wtmp begins Tue Mar 5 08:00:00 2024`. `last` converts to your local zone, so `TZ=UTC` matters.

**Step 4: correlate to the text log.** Observed in my synthetic `auth.log.1`: `Mar 5 09:14:02 host sshd[1234]: Accepted password for alice from 203.0.113.50 port 51234 ssh2`. The time, user, IP, and pid all match. [Inference] On real systems the pid in the log line and in `wtmp` often match but are not guaranteed to, so treat time + user + IP as the key and pid as a bonus.

**Step 5: state the window.** `wtmp begins 08:00:00 on Mar 5`, so `wtmp` covers the login.

| Claim | Supported by | Would be falsified by | Status |
| --- | --- | --- | --- |
| alice logged in from 203.0.113.50 at 09:14:02 | wtmp record 1 + auth.log line | a wtmp type 7 with a different IP, or no matching log line while the log covers that second | **observed** |
| session lasted 27 min | wtmp record 2, same pid | an unpaired or mismatched logout | **observed** |
| alice used the password | "Accepted password" line | a different method in the log | **observed** (text-log level) |

Stop and re-triage if `size mod 384 ≠ 0`, or the first record's date is implausible. Novice timebox for this procedure: 75 minutes (10 orient, 20 parse, 15 correlate, 15 coverage, 15 write claims).

> [!question] Faded Step  
> Without running anything, compute the byte offset of record 2's `tv_sec` (the logout time) in `wtmp`. Then say what the 4 bytes mean, given that `xxd` shows `cae8 e665` there.
>
> > [!check]- Answer & Why  
> > Record 2 starts at $2 \times 384 = 768$. `tv_sec` sits 340 bytes into a record, so the offset is $768 + 340 = 1108$. The bytes are little-endian, so reverse them to `65 e6 e8 ca`, which is 1709631690, or 2024-03-05 09:41:30 UTC. I checked this: `xxd -s 1108 -l 4 wtmp` printed `cae8 e665`. Reading little-endian backwards is the step people forget.

**The failed path: "no login line means no login."** The hypothesis is that no `Accepted ... alice` line proves no login. I ran the test in two states:

```bash
grep -h "Accepted.*alice" auth.log auth.log.1     # both files present
```

Observed: it prints the 09:14:02 line. After deleting `auth.log.1` (simulating retention dropping the oldest file), the same `grep` on `auth.log` printed nothing, with `exit=1`, and `head -1 auth.log` showed a `Mar 7` line. The login is still in `wtmp`. The hypothesis dies because the log's window starts on Mar 7. Recoverable deleted files fall back to your ext4 inode skills, but [Speculation] recovery is not guaranteed, so scope the absence: "no match in files present, window Mar 7 onward."

**Misconception repair: "wtmp and auth.log always agree."** They are written by different programs at different moments, so disagreement is itself evidence. I zeroed record 1 (`dd if=/dev/zero ... seek=1 count=1 conv=notrunc`) and re-ran. Observed:

```
1 0 0    1970-01-01 00:00:00 0.0.0.0
```

`last -f wtmp.edit` then showed only the reboot, with no error, and the size check still passed (`mod 384 = 0`). Record 2, the logout for pid 1234, remains as an **orphan with no login**.

**Misconception repair: "Linux text logs are tamper-proof."** I only demonstrated editing `wtmp`, not `auth.log`. [Inference] Root can edit any plain-text file with an ordinary editor, so a missing or altered line is possible, and the cross-check is what exposes it. Disagreement between sources, such as an orphan logout or a log line with no `wtmp` record, is an indicator, not proof of tampering.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> Using the zeroed-record result, explain why `last` showed no login and why the size check did not catch it. Then write one claim about alice with a status, and name the artifact that would falsify it.
>
> > [!check]- Answer & Why  
> > A zeroed record has `ut_type` 0, which `last` does not treat as a login, so it silently drops it. Zeroing doesn't change file length, so the 384-multiple check passes. A defensible claim is: *"alice logged in from 203.0.113.50 at 09:14:02 UTC on Mar 5"* with status **observed** from the `auth.log.1` line, plus the **inferred** note that `wtmp` was altered, because an orphan type-8 record for pid 1234 has no login partner. The falsifying artifact would be a surviving type-7 record, or a second log source showing no such login. The size check proves nothing about content.

> [!question] Exit Check 2: Novel application  
> On a different image, `lastb` shows no failed attempts. Write the absence statement and list the three checks that decide whether it means anything.
>
> > [!check]- Answer & Why  
> > A scoped statement: *"No failed-login records in the `btmp` present at [path], covering [first record date] to [file end]."* The checks are: (1) does `btmp` exist at all and pass the size-multiple check; (2) what is its earliest timestamp, i.e. its coverage window; (3) was an older `btmp` rotated away. Check the rotation policy on the image (logrotate's `rotate` directive) rather than assuming. [Inference] Silence is only meaningful *inside* the window.

### Retention Anchors

- **Primitives:** `wtmp`/`btmp` are arrays of 384-byte records; type 7 is login, type 8 is logout; `tv_sec` is little-endian epoch UTC; auth.log is local time with no year.
- **Causal edges:** rotation → shorter window → silence is ambiguous; separate programs write separate logs → disagreement is data; same size is not same content.
- **Boundary conditions:** [Inference] the 384-byte layout applies to x86-64 glibc; other platforms differ, so re-triage when `size mod 384 ≠ 0`. Timebox 75 minutes for this procedure.
- **Rule:** every finding needs a claim, a supporting artifact, a falsifying artifact, and a window.

**Practice artifacts (retired and public).** Dr. Ali Hadi's HDFS Cluster Breach image was presented at OSDFCon 2019 and ships as an EnCase (E01) image. Attach it read-only (for example with `ewfmount`) before you mount anything. The Sleuth Kit case studies include the Honeynet Scan of the Month #29 Linux VMware challenge from September 2003. [Unverified] I could not confirm which of these retain `wtmp`, `btmp`, or `auth.log`, so each needs the size check and the coverage statement first. [blogspot](https://digitalinvestigator.blogspot.com/2023/09/linux-server-forensics-dr-ali-hadi-hdfs_13.html)[sleuthkit](https://wiki.sleuthkit.org/Case-Studies)

**Next:** ch06.it02, Shell History and Persistence Traces.
