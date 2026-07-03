## Bash History and Shell Artifact Recovery

### Underlying Concept

Interactive shells maintain a history buffer of executed commands, held in memory during the session and flushed to a per-user history file on exit (or periodically, depending on configuration). For `bash`, this is `~/.bash_history`; for `zsh`, `~/.zsh_history`; for `fish`, `~/.local/share/fish/fish_history`. This file is plaintext (or lightly encoded, in zsh's case) and represents one of the highest-value artifacts in a compromised-host investigation, because it is a direct, first-person record of attacker intent — not an inferred side effect like a log line, but the literal command the operator typed.

The mechanism matters because it explains both why the artifact is so revealing and why it is so easily manipulated. History is written by the shell process itself, under the control of the user running it. An attacker with shell access controls their own history file the same way they control any other file they own — meaning it can be edited, truncated, disabled, or redirected before or during the session. Recovery, therefore, is not just "read the file" but "determine whether the file is complete, and reconstruct what's missing from secondary artifacts."

### What the Challenge Looks Like

- A `~/.bash_history` file provided directly, sometimes with the flag command still present but disguised, encoded, or requiring reconstruction of environment variables used in the command.
- A disk/filesystem image where `.bash_history` must be located and extracted, sometimes from an unexpected home directory (a service account, not just `root` or a named user).
- A deliberately cleared or emptied history file (`0 bytes`, or containing only `history -c` as its last visible entry), requiring recovery from unallocated disk space, swap, or memory artifacts.
- Multiple shell history files for different shells or users, where the actual attacker activity is split across sessions or hidden in a less-obvious shell's history format.
- `HISTFILE` environment manipulation, where the attacker redirected history to `/dev/null` or a nonstandard path for part of the session — meaning the "real" activity is absent from the expected file and must be found elsewhere.

### How to Recognize It

- Challenge artifact literally named `.bash_history`, `.zsh_history`, or similar.
- A disk image challenge with a prompt like "what command did the attacker run to exfiltrate data" or "recover the deleted history."
- A memory dump (`.mem`, `.raw`, `.vmem`) paired with a forensics prompt implying live-session reconstruction rather than a static file.

### Technique: Reading Standard bash_history

The file is plaintext, one command per line, in chronological order (oldest first, appended at the bottom as new commands run):

```bash
cat ~/.bash_history
```

This is the baseline read. No flags needed — it is a flat text file.

If `HISTTIMEFORMAT` was set during the session, timestamps may be embedded as comment lines preceding each command:

```
#1710489273
sudo useradd backdoor
```

The `#<epoch>` line is a Unix timestamp in seconds since epoch, written immediately before the command it precedes. This only appears if `HISTTIMEFORMAT` was exported before the shell recorded history — its absence does not indicate tampering, only that the variable was never set. [Inference: I cannot verify from the file alone whether the absence of timestamps in a specific artifact is due to configuration or removal; this must be checked against other evidence in that challenge.]

To convert an embedded epoch timestamp to human-readable form:

```bash
date -d @1710489273
```

`-d @<epoch>` tells `date` to interpret the argument as a Unix timestamp rather than a natural-language date string, and print it in local (or system-configured) time.

### Technique: zsh_history Decoding

Zsh's history format differs from bash's. Each line is typically prefixed with metadata:

```
: 1710489273:0;sudo useradd backdoor
```

Structure: `: <start_timestamp>:<elapsed_seconds>;<command>`. The colon-prefixed metadata is only present if `EXTENDED_HISTORY` was enabled in that zsh session — a plain `zsh_history` without this option looks identical to bash's format. [Inference: this is standard zsh documented behavior; I have not verified this against the specific artifact you may be working with, since none has been provided in this conversation.]

To strip the metadata and extract raw commands:

```bash
sed -E 's/^: [0-9]+:[0-9]+;//' zsh_history
```

`-E` enables extended regex syntax. The pattern matches the literal `: `, one or more digits (start time), a colon, one or more digits (elapsed time), and a semicolon — removing that prefix and leaving only the command text.

### Technique: Detecting Tampering or Gaps

- **Zero-byte or missing file**: indicates either the attacker ran `history -c` (clear in-memory history) followed by an explicit file truncation, or `HISTFILE` was unset/redirected before any commands were typed. I cannot distinguish between these two causes from the empty file alone — [Unverified] which occurred in any specific case without additional corroborating artifacts (e.g., process accounting logs, auditd records).
- **Suspiciously short history for a long session**: compare shell session start/end times (from `auth.log`, `wtmp`, or journal data covered in the prior topic) against the timestamp range in the history file. A large time gap with no corresponding commands is a signal of partial clearing, but is not proof by itself — [Inference] a user may simply have been idle.
- **`unset HISTFILE` or `export HISTFILE=/dev/null` as the first recorded command**: this is a directly observable, high-confidence indicator the attacker intended to suppress further logging, since the command itself is still visible even though it disables recording of what follows.
- **History file timestamp inconsistent with file modification time on disk**: if forensic imaging preserved file metadata (mtime, ctime), a `.bash_history` whose last modification time predates the session's known end time (from login artifacts) suggests the file was not being actively written during later commands — consistent with redirection or a switch to a different shell/history mechanism. This is an inference from correlated timestamps, not a direct observation, and should be labeled as such in any writeup.

### Technique: Recovery from Deleted or Unallocated Space

When the history file has been deleted or truncated at the filesystem level (not just emptied by the shell), the underlying data may still exist in unallocated disk blocks until overwritten. Standard approach on a raw disk image:

```bash
strings -a disk.img | grep -E "^(sudo|wget|curl|nc|chmod|useradd)" 
```

`strings -a` scans the entire raw image (not just allocated files) for printable ASCII/Unicode sequences — `-a` (equivalent to the default behavior in most modern `strings` implementations, but explicit here) ensures the whole file is scanned rather than just recognized sections, which matters because deleted file content sits outside any filesystem-recognized structure. The `grep -E` pattern filters for lines starting with commands commonly seen in attacker activity, as a heuristic starting point — not a guarantee that all relevant commands begin with these tokens.

For a more structured recovery attempt, file-carving tools such as `photorec` or `foremost` can attempt to reconstruct deleted files based on filesystem journal remnants or known file signatures, though plain history files (no fixed header/footer signature) are poorly suited to signature-based carving and are more reliably recovered via `strings`-style raw scanning or filesystem-journal analysis (e.g., ext4 journal replay with `debugfs`).

```bash
debugfs -R "logdump -a" /dev/sdX1
```

`debugfs` is an ext2/3/4 filesystem debugger; `-R` executes a single command non-interactively. `logdump -a` dumps the filesystem's internal journal, which on ext3/ext4 may retain recently deleted or modified inode data (including small text files like `.bash_history`) for a limited window before being overwritten — this depends entirely on filesystem type, journal mode, and how much subsequent disk activity has occurred, so success is not something I can predict for any given artifact. [Inference, contingent on filesystem configuration not stated in this conversation]

### Technique: Memory-Resident History Recovery

If a shell session is still active in RAM at the time of memory acquisition (a memory dump challenge), the in-memory history buffer may contain commands not yet flushed to disk — including commands run in a session where `HISTFILE` was disabled, since the in-process buffer still exists regardless of whether it's ever written out.

```bash
volatility3 -f memory.dmp linux.bash.Bash
```

This Volatility 3 plugin walks the bash process's memory structures to reconstruct its in-memory command history buffer directly, independent of whatever ended up on disk. This is the standard technique for recovering commands from a session where the attacker disabled history logging but did not (or could not) terminate the process before memory acquisition. [Unverified — I have not been given a memory image in this conversation, and plugin availability/behavior can vary by Volatility version and target OS/bash build; do not assume this command will succeed unmodified against an arbitrary artifact.]

### Why It Works at a Low Level

Bash appends to its history file (or updates the in-memory list, later flushed by `history -a`/`-w` or on shell exit) using the readline library's history API. The write is a standard buffered file write — no special protection, no append-only flag by default — meaning any process running with the same file permissions (i.e., the user themselves) can freely rewrite or truncate it. This is a direct consequence of Unix file permission semantics, not a bash-specific weakness: the shell trusts the filesystem's access control entirely.

The in-memory buffer recoverable via Volatility exists because bash maintains the history list as a linked structure in its own process heap for the duration of the session (to support up-arrow recall, `history` command output, and eventual disk flush). A memory acquisition tool that captures the full process address space captures this structure along with everything else in the process's heap — it is not a special "hidden log," simply ordinary program state that happens to be forensically valuable.

### Worked Example Pattern

1. **Locate all history files** across every user home directory on the artifact, not just the obvious compromised account — `find / -name "*history*" -type f` (or equivalent on a mounted image) surfaces `.bash_history`, `.zsh_history`, `.mysql_history`, etc.
2. **Check file size and last-modified time** for each — a zero-byte or anomalously old file is a flag for further investigation rather than immediate dismissal.
3. **Read and timestamp-correlate** the file contents against login session windows established from `auth.log`/`wtmp` (per the prior topic) to check for coverage gaps.
4. **If gaps or emptiness are found**, proceed to raw-disk `strings` scanning or journal-based recovery (`debugfs`) if a disk image is available, or Volatility's bash plugin if a memory image is available.
5. **Reconstruct the command sequence** in chronological order across all recovered sources, explicitly noting which commands came from the intact file versus recovered/carved sources, since carved data has lower confidence of completeness or correct ordering.
6. **Identify the flag or key command** — commonly the command containing an exfiltration attempt (`curl`/`wget`/`nc` to an external host), a persistence mechanism (`crontab`, `useradd`, SSH key insertion), or a directly base64/hex-encoded payload requiring decoding as a follow-up step.

I cannot verify the specific tool versions, bash/zsh build configurations, or filesystem states in whatever artifact you are working with, since none has been provided in this conversation — the commands and behaviors above reflect documented, standard mechanisms and should be validated against your actual challenge file before being trusted as-is.

**Related Topics**
- Forensics: Log and Artifact Analysis — Linux syslog, auth.log, and journal analysis (prior topic)
- Forensics: Memory forensics with Volatility — process and network artifact extraction
- Forensics: Filesystem timeline analysis and deleted file recovery
- Investigation: Environment variable and dotfile analysis for persistence detection
- Miscellaneous: Base64/hex/URL encoding recognition in recovered command strings
- Machine Exploitation: Post-exploitation command-and-control patterns visible in shell history