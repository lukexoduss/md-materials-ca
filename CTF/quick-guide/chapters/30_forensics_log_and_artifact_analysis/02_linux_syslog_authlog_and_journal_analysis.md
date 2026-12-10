## Log and Artifact Analysis — Linux Syslog, auth.log, and Journal Forensics

### Underlying Concept

Linux logging is decentralized by design. Historically, `syslog` (via `syslogd` or `rsyslogd`) collected messages from the kernel, daemons, and applications into flat text files under `/var/log/`. Modern distributions layer `systemd-journald` on top, which captures structured, binary-indexed logs and can either replace or feed into traditional syslog.

Two architectures matter for forensic analysis:

- **Traditional syslog**: Plaintext files (`/var/log/syslog`, `/var/log/auth.log` on Debian/Ubuntu; `/var/log/secure`, `/var/log/messages` on RHEL/CentOS). Each line is a discrete, human-readable event with a timestamp, hostname, process name, PID, and message body.
- **systemd-journal**: Binary format stored in `/var/log/journal/` (persistent) or `/run/log/journal/` (volatile, cleared on reboot). Queried exclusively through `journalctl`, since the format is not plaintext-parseable.

In a CTF, the "artifact" is almost always a static log file or a journal snapshot handed to you — not a live system. This changes the workflow: you are not monitoring, you are reconstructing a timeline from a fixed dataset.

### What the Challenge Looks Like

Common presentation patterns:

- A zipped `/var/log/` directory or a single `auth.log` / `secure` file, with a prompt like "how did the attacker gain access?" or "what was the attacker's IP?"
- A `journal` binary blob (often named `system.journal` or a directory of `.journal` files) requiring `journalctl --file=` to read.
- A disk or filesystem image (E01, raw `.dd`) where log files must first be extracted via forensic imaging tools before analysis.
- Logs deliberately truncated, rotated (`.gz`), or partially wiped — requiring reconstruction across `auth.log`, `auth.log.1`, `auth.log.2.gz`, etc.

### How to Recognize It

- File names matching `auth.log*`, `secure*`, `syslog*`, `messages*`, `wtmp`, `btmp`, `lastlog`, or a `journal/` directory.
- Challenge description mentioning "compromised server," "brute force," "privilege escalation," "persistence," or "who logged in."
- Binary files that `file` identifies as `Systemd Journal` format rather than plaintext.

### Core Log Files and What They Record

| File | Content |
|---|---|
| `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) | Authentication events: SSH logins, `sudo` usage, PAM events, `su`, failed passwords |
| `/var/log/syslog` or `/var/log/messages` | General system messages: kernel, cron, systemd unit activity |
| `/var/log/wtmp` | Binary record of successful logins/logouts, read via `last` |
| `/var/log/btmp` | Binary record of **failed** login attempts, read via `lastb` |
| `/var/log/lastlog` | Last login time per user, read via `lastlog` |
| `/var/log/journal/` | systemd's unified structured log, read via `journalctl` |
| `/var/log/audit/audit.log` | SELinux/auditd records, if auditd is installed — very granular syscall-level events |

### Technique: auth.log Analysis

`auth.log` lines follow this general structure:

```
Mar 15 02:14:33 hostname sshd[1234]: Failed password for root from 192.168.1.50 port 54321 ssh2
```

Fields: timestamp, hostname, process name and PID, message. Key patterns to grep for:

- **Brute force detection**: repeated `Failed password for` lines from the same source IP in a short window.
- **Successful compromise after brute force**: a `Failed password` sequence immediately followed by `Accepted password for` or `Accepted publickey for` from the same IP.
- **Invalid user enumeration**: `Failed password for invalid user <name>` indicates username guessing, not just password guessing — distinguishes a dictionary attack on usernames from a targeted attack on a known account.
- **sudo/privilege escalation**: `sudo: <user> : TTY=... ; PWD=... ; USER=root ; COMMAND=...` shows exactly what command was escalated and when.
- **Session artifacts**: `pam_unix(sshd:session): session opened for user X by (uid=0)` marks session start; `session closed` marks end — useful for building a dwell-time window.

Useful commands:

```bash
grep "Failed password" auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
```

This extracts the source IP field (position depends on exact log format — verify field offset before trusting output) from every failed-password line, counts occurrences per IP, and sorts descending — surfacing the most aggressive brute-force source. [Inference: field position `$(NF-3)` is correct for the standard OpenSSH log format shown above, but format can vary by OpenSSH version and distro; verify against the actual file before relying on it.]

```bash
grep "Accepted" auth.log
```

Isolates every successful authentication (password or key-based), which combined with the brute-force IP list identifies whether the attacker's guessing eventually succeeded.

```bash
awk '/Failed password/{f++} /Accepted/{print "Success after", f, "failures"; f=0}' auth.log
```

This tracks a running failure counter per source and prints how many failures preceded each success — a direct signal of brute-force success. [Inference: this script does not separate by IP, so on a log with multiple concurrent attackers the counts will be conflated; for CTF-scale logs with a single attacker IP this is usually adequate, but confirm no interleaving exists first.]

### Technique: wtmp/btmp Analysis

These are binary structured files (not plaintext), each record following the `utmp` C struct format containing username, terminal, host, and timestamp.

```bash
last -f wtmp
```

Reads the binary `wtmp` file and prints successful login sessions with login/logout times, replicating what `last` shows for the live system's default file but pointed at the extracted artifact.

```bash
lastb -f btmp
```

Same mechanism applied to `btmp`, listing failed login attempts — this is often the more revealing artifact in a brute-force CTF scenario since it captures every guess, including ones that never appear in `auth.log` if syslog itself was rotated or tampered with.

If `last`/`lastb` are unavailable or the file is corrupted, the raw `utmp` struct can be parsed manually with a Python script using the `struct` module against the known struct layout — a common escalation when the binary file has been partially wiped by an attacker attempting anti-forensics.

### Technique: journalctl Analysis

For journal artifacts:

```bash
journalctl --file=./system.journal --no-pager
```

`--file=` points `journalctl` at a specific journal file rather than the live system's journal — required when working with an extracted artifact rather than the local machine. `--no-pager` disables interactive paging so output can be piped or redirected.

```bash
journalctl --file=./system.journal -u sshd.service
```

`-u` filters to a specific systemd unit, isolating SSH daemon events from the unified log — analogous to grepping `auth.log` but for journal-native data.

```bash
journalctl --file=./system.journal --since "2024-03-15 02:00:00" --until "2024-03-15 03:00:00"
```

`--since`/`--until` bound the query to a time window, essential once an approximate compromise time is known from another artifact (e.g., a file modification timestamp) and you need to correlate journal events to that window.

```bash
journalctl --file=./system.journal -o json-pretty
```

`-o json-pretty` outputs each entry as formatted JSON, exposing all structured fields (`_PID`, `_UID`, `_COMM`, `MESSAGE`, `_SOURCE_REALTIME_TIMESTAMP`) — useful when the human-readable line omits a field the challenge is asking about, such as the exact UID that performed an action.

### Why It Works at a Low Level

`auth.log` entries are generated by PAM (Pluggable Authentication Modules) and the SSH daemon calling `syslog()`, which hands the message to `rsyslogd`. `rsyslogd` matches the message's facility (e.g., `auth`, `authpriv`) and severity against rules in `/etc/rsyslog.conf` / `/etc/rsyslog.d/*.conf`, which determine which file it's written to. Understanding this routing matters when logs appear "missing" — the event may have been generated but routed to a different file than expected, or the relevant facility may have been filtered out entirely (a known anti-forensic technique: modifying rsyslog rules to silently drop authentication events before they touch disk).

`systemd-journald` instead receives structured log entries directly via its socket API (or by intercepting `syslog()` calls when configured to do so) and stores them with cryptographic sealing support (Forward Secure Sealing, FSS) if enabled — meaning in some configurations tampering with the binary journal is theoretically detectable, though this is rarely tested in CTFs and depends entirely on whether FSS was active before the artifact was captured. [Unverified: whether a given CTF artifact has FSS enabled must be checked per-challenge; do not assume tamper-evidence is present.]

### Worked Example Pattern

1. **Identify the artifact**: `file auth.log` confirms plaintext; `file system.journal` confirms `Systemd Journal` binary format — this determines your toolchain (`grep`/`awk` vs `journalctl`).
2. **Establish attacker IP**: `grep "Failed password" auth.log | grep -oP '(\d{1,3}\.){3}\d{1,3}' | sort | uniq -c | sort -rn` extracts and ranks all IPv4 addresses appearing on failed-password lines.
3. **Confirm compromise**: `grep "<attacker_ip>" auth.log | grep "Accepted"` checks whether that specific IP eventually succeeded, and at what timestamp.
4. **Pivot to sudo abuse**: `grep "sudo" auth.log | grep "<compromised_user>"` reveals any post-compromise privilege escalation, often the actual flag location if the challenge asks "what command did the attacker run as root."
5. **Cross-reference journal if present**: repeat the equivalent `journalctl -u sshd.service --since <timestamp>` query against any journal artifact to corroborate or fill gaps left by rotated/truncated syslog files.
6. **Build a timeline**: combine timestamps from `auth.log`, `wtmp`/`btmp`, and journal entries into a single ordered sequence — the flag is frequently the answer to "what time did X happen" or "how many failed attempts preceded success," both of which require this cross-source correlation rather than a single file.

### Anti-Forensic Patterns to Watch For

- **Log rotation exploitation**: attacker waits for `logrotate` to archive the active log, then acts, hoping analysts only check the current file. Always check `.1`, `.2.gz`, etc.
- **Selective deletion**: individual lines removed from `auth.log` (breaks file integrity subtly — checking for non-monotonic timestamps or PID gaps can reveal this) versus `journal`, where individual entry deletion is harder due to the append-only binary structure. [Inference: journal tampering resistance depends on configuration (sealing, immutable storage) and is not a property of the format alone.]
- **journald volatile storage**: if `Storage=volatile` was set, journal data does not survive reboot — meaning its absence from an artifact is not itself suspicious and may simply reflect default configuration on some systems.

**Related Topics**
- Forensics: Windows Event Log analysis (`.evtx`) and comparative artifact structure
- Forensics: Filesystem timeline analysis with `mactime`/`Sleuth Kit`
- Forensics: Memory forensics with Volatility for live-session reconstruction
- Investigation: Correlating log timestamps with network traffic captures (PCAP)
- Miscellaneous: Anti-forensic technique recognition and log integrity verification
- Machine Exploitation: Post-exploitation persistence mechanisms visible in cron/systemd logs