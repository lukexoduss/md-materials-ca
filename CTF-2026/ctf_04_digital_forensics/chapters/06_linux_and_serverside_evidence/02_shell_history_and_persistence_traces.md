## Shell History and Persistence Traces

### Advance Organizer

**Where you are:** Chapter 6, Linux and Server-Side Evidence. In ch06.it01 you read login records (auth.log, journald, wtmp/btmp) to learn *who was logged in and when*. This unit asks the next question: *what did they do, and did they leave anything that survives a reboot?*

**The problem:** An investigator opens `~/.bash_history`, sees no `scp` line, and writes "no exfiltration". That sentence is a claim the file cannot support. You will learn exactly what a missing history line can and cannot mean, and which other places to check for the same time window.

**New terms, defined once:**

- **bash history:** bash keeps typed commands in memory and, by default, writes them to `~/.bash_history` only when the shell exits.
- **HISTSIZE / HISTFILESIZE:** caps on how many lines bash keeps in memory and in the file. Lines beyond the file cap are deleted from the file.
- **HISTCONTROL:** a setting that makes bash skip some lines, such as ones that start with a space.
- **cron:** the scheduler that runs commands on a timetable.
- **systemd unit:** a small config file telling the init system to start a program at boot or on demand.
- **authorized_keys:** a file listing SSH public keys that may log in as that user without a password.

**Build environment:** Ubuntu 24.04.5 container, bash 5.2.21, coreutils 9.4, findutils 4.9.0. Debian 12 ships bash 5.2.15 [Inference: same behavior, re-run on your own Debian to confirm].

> [!question] Entry Prediction  
> A user opens a terminal and types three commands. The terminal process is then killed with `kill -9` (an uncatchable signal). Before this session `~/.bash_history` did not exist. How many of the three commands will it contain, and why?
>
> > [!check]- Answer & Why  
> > **Zero, and the file will not exist at all.** bash holds the three lines in memory and writes them at exit. SIGKILL cannot be caught, so the exit code path never runs. Observed in the lab below (case B). A missing file here is therefore compatible with a session in which commands were run.

---

### Concrete-to-Abstract Model

**Concrete case: the lab.** Every command below was run in this unit's build container; the output is pasted as observed. Setup: `bash --norc -i` reads piped lines as an interactive shell, with `HISTFILE` pointed at a scratch file.

```bash
# Debian-family base; bash 5.2.21. Observed output follows each block.
printf 'echo one\necho two\nexit\n' | HISTFILE=/tmp/lab/hA bash --norc -i >/dev/null 2>&1; cat /tmp/lab/hA
# echo one
# echo two
# exit

printf 'echo one\necho two\nkill -9 $$\n' | HISTFILE=/tmp/lab/hB bash --norc -i >/dev/null 2>&1; ls /tmp/lab/hB
# ls: cannot access '/tmp/lab/hB': No such file or directory

printf 'echo one\necho two\nkill -HUP $$\n' | HISTFILE=/tmp/lab/hC bash --norc -i >/dev/null 2>&1; cat /tmp/lab/hC
# echo one
# echo two
# kill -HUP $$
```

**Reading the result:** a clean `exit` (A) and a hangup signal (C, what usually happens when a terminal window closes) both save the history. SIGKILL (B) saves nothing.

**Structural model (diagram):**

```mermaid
flowchart TD
  T["User types command"] --> M["In-memory history list (capped by HISTSIZE)"]
  M --> F{"HISTCONTROL filter"}
  F -- "dropped: leading space / duplicate" --> X["Never stored anywhere"]
  F -- "kept" --> M
  M --> E{"How does the shell end?"}
  E -- "exit, EOF, SIGHUP" --> W["Write to HISTFILE, then trim to HISTFILESIZE"]
  E -- "SIGKILL, crash, power loss" --> L["Memory lost, file unchanged"]
  M --> O{"HISTFILE unset or /dev/null?"}
  O -- "yes" --> L
  W --> D["File mtime = time of last write at exit"]
```

**The invariant:** `.bash_history` is *a record of what survived to a clean-ish exit, filtered by settings the user controls*. It is evidence of what was run. It is never evidence of what was *not* run.

---

### Worked -> Faded Practice + Misconception Repair

**Step 1: Test every way a line can go missing.** Each row is a separate observed run in the same container.

| Case | What was done | Observed result |
| --- | --- | --- |
| D | `HISTCONTROL=ignoreboth`; typed `echo visible`,  `echo hidden-leading-space`, `echo dup` twice | File holds `echo visible`, `echo dup`, `exit`. The space-led line and the second duplicate are absent. |
| E | Pre-seeded 5 lines, `HISTFILESIZE=3`, ran 1 command + exit | File now holds only `old5`, `echo new`, `exit`. Four old lines destroyed. |
| F | Ran `unset HISTFILE` mid-session | No file created. |
| F2 | Seeded file (mtime 2020-01-01), set `HISTFILE=/dev/null` mid-session | File unchanged, mtime still 2020-01-01. |
| G | `HISTTIMEFORMAT='%F %T '` | File gains `#1796409418` lines before each command, which is 2026-12-04T18:36:58Z. |
| J | `bash -c 'echo noninteractive'` | No history file created. |
| H | Two overlapping sessions | Lines appear in **exit order**, not start order. |

**Why it matters (the decision):** each row is a different *way a command can be absent*. Row G is the only case where the file carries its own timestamps, and only if `HISTTIMEFORMAT` was set *before* the commands ran. Without it, the file has no per-command times, so the file's mtime is your only clock, and it records only the *last* write.

**Rejected alternative:** reading the file as a complete command log. Rows B, D, E, F, F2 and J each kill that reading.

**Failed path, named:** *"Not in .bash_history, so never run."* This is killed by any single row above. It is also killed by evidence outside the file: a `.bash_history` whose mtime predates the incident window cannot describe that window at all.

> [!question] Faded Step  
> The file `/home/alice/.bash_history` has mtime `2026-11-18 09:02:00 UTC` and contains one line, `ls`. The incident window is `2026-11-20 14:00–15:00 UTC`. Write **one claim sentence** you *can* defend about alice's shell activity in the window, and say whether its status is observed, inferred, or unsupported.
>
> > [!check]- Answer & Why  
> > **Defensible:** "The history file was last written on 2026-11-18 09:02 UTC, before the window; it contains no record of any command in the window." Status: **observed**, with scope "this file, this image".  
> > **Not defensible:** "alice ran nothing in the window." Status: **unsupported**. The last write predates the window, so any session in it either has not been flushed, was killed, or bypassed the file (rows B, F2, J). Failing to find a record is a result about the *file*, not about the *user*. This is the re-triage trigger.

---

**Step 2: Sweep persistence locations for the same window.** If history cannot speak for the window, look at what the user could have *left behind*. On Debian-family systems, the usual places are:

| Mechanism | Location (Debian) |
| --- | --- |
| cron, system | `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}/` |
| cron, per user | `/var/spool/cron/crontabs/<user>` |
| systemd, admin units | `/etc/systemd/system/` |
| systemd, user units | `~/.config/systemd/user/` |
| SSH keys | `~/.ssh/authorized_keys` (verify `AuthorizedKeysFile` in `/etc/ssh/sshd_config`) |

**Lab fixture, labelled as such:** I built a small tree under `/tmp/lab/root` and set file times with `touch -d`. This is **a teaching fixture, not the case image**. It mirrors the layout above so the command is runnable now.

```bash
# Debian-family base; findutils 4.9.0; TZ=UTC set so output is not silently local time.
export TZ=UTC
find root -type f -newermt '2026-11-20 14:00:00' ! -newermt '2026-11-20 15:00:00' \
     -printf '%TY-%Tm-%Td %TTZ  %p\n' | sort
# 2026-11-20 14:22:10.0000000000Z  root/etc/cron.d/sysstat-x
# 2026-11-20 14:22:10.0000000000Z  root/home/alice/.ssh/authorized_keys
# 2026-11-20 14:23:41.0000000000Z  root/etc/systemd/system/updater.service
```

**Decision rationale:** `find -newermt` is the cheapest discriminating step (it needs no parser and finishes in seconds). It is the time-window pivot you already know from the timeline units, applied to *directories chosen by mechanism* instead of the whole disk.

**Rejected alternative:** building a full super-timeline first. That is the right tool when you have no suspect location; here you have five named ones.

**Negative evidence, with scope:**

```bash
ls -A root/var/spool/cron/crontabs | wc -l
# 0
```

Entry: "No per-user crontab files exist in `/var/spool/cron/crontabs` in this fixture." The scope is one directory in one tree. It does not say "no cron persistence". Cron has other locations (see the table), so this absence remains scoped.

**Fixture limitation, stated plainly:** `ssh-keygen` was not installed in the build container, so I did **not** run a key-fingerprint step and `authorized_keys` here is an empty file. On a real image, `ssh-keygen -lf authorized_keys` (package `openssh-client`) prints each key's fingerprint, which you can pivot against sshd "Accepted publickey" lines in the auth log from ch06.it01 [Unverified here: not run in this lab].

---

**Step 3: Put each finding in the ledger (spiral to ch00.it04).**

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| `updater.service` was written or modified at 14:23:41Z | `find` output, file mtime | `-printf '%C'` ctime or `$FILE_NAME` time disagreeing with mtime (mtime is user-settable) | observed |
| `updater.service` **ran** | none yet | absence of any journald record of the unit starting | unsupported |
| `updater.service` was **enabled** for boot | none yet | no symlink under `multi-user.target.wants/` | unsupported |
| alice ran no command in the window | none | the history file's own mtime predates the window | unsupported |

**Stated for the lab itself:** I created these mtimes with `touch -d`. That demonstrates the point in your concept list that timestamps are writable from user-mode, so an mtime alone is the weakest form of support. Cross-check ctime (the kernel updates it when metadata changes) and the journal.

> [!question] Faded Step 2  
> The sweep shows `/etc/cron.d/sysstat-x` and `authorized_keys` both modified at exactly `14:22:10Z`, the same second. Name one inference this supports and one it does not.
>
> > [!check]- Answer & Why  
> > **Supports (inferred):** the two files were probably touched by one actor, script or session in one operation. Identical-second mtimes on two unrelated files are unlikely to be coincidence.  
> > **Does not support:** that the actor was *alice*, or that the content is malicious. Neither mtime names a user. That needs the auth record for the matching session (ch06.it01) plus the file contents.

---

**Misconception repair.**

| Misconception | Evidence that kills it |
| --- | --- |
| "bash_history records every command" | B (SIGKILL), D (HISTCONTROL), E (truncation), F/F2 (HISTFILE override), J (non-interactive) |
| "No history file means no shell access" | B and F: a session ran commands and **no file exists afterward** |

**Procedure card (timebox for a novice: 60 min):**

1. History file: `stat` mtime, read contents, check for `#epoch` lines. (10 min)
2. Persistence sweep of the five locations with `find -newermt`. (15 min)
3. Open each hit and read it; record the fingerprint or `ExecStart` target. (10 min)
4. Pivot to the ch06.it01 auth records for the same window. (15 min)
5. Write ledger rows; mark unsupported ones as unsupported. (10 min)

**Stop and re-triage if:** the history mtime predates the window (go straight to step 2, do not keep reading history), or step 1 has used 15 minutes.

---

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (causal):** Explain in two sentences why a session that runs `scp` can leave no `scp` line in `.bash_history`, naming two independent mechanisms.
>
> **Part 2 (transfer):** On a different retired Linux image, the question is "what was exfiltrated between 02:00 and 03:00 UTC?". You find `.bash_history` last modified at 01:10 UTC, with no `scp`, `curl` or `rsync` lines, and `/var/spool/cron/crontabs/` contains a file modified at 02:31 UTC. Write the one claim you may state about shell history, and the next artifact you check.
>
> > [!check]- Answer & Why  
> > **Part 1:** bash writes history only at clean exit, so a killed or crashed shell (SIGKILL, power loss) never flushes its memory list. Separately, `HISTCONTROL=ignorespace` or `HISTFILE=/dev/null` (or unsetting it) can stop the line ever reaching the file. Non-interactive `bash -c` sessions never create history at all.  
> > **Part 2:** State: "The history file was last written at 01:10 UTC, before the window, and holds no transfer command; it cannot speak to 02:00–03:00." Status: observed, scoped to that file. Do **not** write "no exfiltration via shell". Next, open the crontab file and read its command, then check the auth records from ch06.it01 for the session around 02:31 UTC. The 02:31 crontab is a persistence trace with an unknown payload. Its content, not its existence, decides whether it relates to exfiltration.

---

### Retention Anchors

**Core primitives**

- History is in memory first and reaches `.bash_history` at exit, filtered and trimmed by user-controlled settings.
- File mtime = last write, not each command's time. Per-command times exist only if `HISTTIMEFORMAT` was set beforehand.
- Persistence lives in named places: cron, systemd units, `authorized_keys`.

**Causal edges**

- SIGKILL, crash or override of `HISTFILE` → memory lost → *no line, no file*.
- `HISTFILESIZE` smaller than the file → old lines destroyed on the next write.
- Two overlapping sessions → file order = exit order, not start order.
- History mtime predates window → pivot to persistence + auth, not more history reading.

**Boundary conditions**

- Observed on bash 5.2.21 / Ubuntu 24.04.5; re-run on your target's bash version.
- The persistence times above come from a constructed fixture; on a real image, record your own output and cross-check mtime against ctime.
- `ssh-keygen` fingerprinting and SSH remote-command history were **not tested** here.
- Absence is always scoped: "not in this file, this directory, this image".
