## Negative Evidence and Coverage Statements

### Advance Organizer

**Where you are:** Chapter 9, the reporting chapter. You have spent eight chapters learning where evidence lives. This unit is about what to write when a search comes back empty.

**What you already hold (one line each):**

- *Anti-forensics residue (ch05.it04):* wiping and log clearing leave traces, and every log has a coverage window, the span of time it actually holds.
- *Deletion and carving (ch02.it04):* deleting a file changes metadata, not content, so absence of a directory entry does not mean absence of data.
- *Memory timelines (ch08.it04):* a RAM image is a snapshot, and its capture time is the upper bound for everything in it.

**The problem this unit solves:** "Nothing found" is not a result. It is silence, and silence has at least five different causes, which support very different conclusions. Today you learn to write an absence so a reviewer can tell which cause you mean.

**Three new ideas (budget: 4):**

1. **Absence taxonomy:** five causes of an empty search.
2. **Coverage window statement:** the earliest and latest time the source can actually speak about.
3. **Scoped "nothing found" entry:** the fixed form that carries (1) and (2).

**Timebox:** 45 minutes for the full unit, including both labs. Per-step limits are in the procedure. **Re-triage if** you cannot assign one of the five causes to an absence within 10 minutes. Write it as unclassified and move on.

> [!question] Entry Prediction  
> You parse the NTFS change journal (the USN journal, a log of file create/delete/rename events) from a Windows disk. You search for any record mentioning `secret.docx` and get **zero rows**. The user's suspected deletion happened on a day you will call Day 5. What single piece of information, which you have not looked at yet, decides whether "zero rows" means "never deleted"? Commit to a one-sentence answer before opening the check.
>
> > [!check]- Answer & Why  
> > The **earliest record the journal still holds** (its coverage start). The journal is a fixed-capacity log that discards its oldest entries as new ones arrive. If its first surviving record is dated *after* Day 5, the deletion could have been recorded and later discarded, so zero rows says nothing about Day 5. If the journal starts before Day 5 and runs past it, zero rows is meaningful. The search result is identical in both cases. Only the window separates them.

### Concrete-to-Abstract Model

**Concrete case.** Three real, public practice artifacts anchor this unit:

- The **NIST CFReDS "Data Leakage Case"** Windows 7 disk image (NIST's public forensic-training corpus, scenario year 2015).
- The **cridex.vmem** Windows XP memory sample, listed on the Volatility Foundation "Memory Samples" wiki page.

Both are retired training artifacts, not live competitions. Hash each download and record the hash before you start (the integrity-witness habit from earlier chapters).

**Representational model.** Every empty search passes four gates, in this order. The first gate that fails names the cause.

```mermaid
flowchart TD
  S[Search returned nothing] --> G1{Did I acquire the source that would hold this?}
  G1 -- no --> C1[NOT COLLECTED]
  G1 -- yes --> G2{Did my tool read that data completely and correctly?}
  G2 -- no --> C2[NOT PARSED]
  G2 -- yes --> G3{Was this event type being recorded at all? auditing on, feature enabled}
  G3 -- no --> C3[NOT RECORDED]
  G3 -- yes --> G4{Does the surviving window cover the event time?}
  G4 -- no --> C4[OVERWRITTEN]
  G4 -- yes --> C5[NOT PRESENT in this source and window]
```

The five causes, with one plain example each:

| Cause | Plain meaning | Example from earlier chapters |
| --- | --- | --- |
| **Not collected** | The source exists but you do not have it | No RAM image was taken; only the disk was imaged |
| **Not parsed** | The data is in your hands but your tool did not read it | Registry hive with unreplayed `.LOG1/.LOG2` transaction logs; a tool that fails with missing symbols |
| **Not recorded** | The system never wrote this event down | Audit policy off; access times suppressed; bash history written only at clean session exit |
| **Overwritten** | It was recorded, then destroyed or aged out | Journal wrap-around; log rotation; reused clusters; wiped records |
| **Not present** | Source collected, read fully, recording was on, window covers the time, and the record is still absent | The only cause that supports "it did not happen here" |

**Invariant.** Absence supports non-occurrence only to the degree that the source would have recorded the event if it happened. Let $m = P(\text{no record} \mid \text{event occurred})$ be the source's miss rate for this event. A small $m$ makes absence strong evidence. A large $m$ makes it nearly worthless. The coverage window and the taxonomy together estimate $m$ without pretending to compute it.

### Worked Example: A Memory Absence (cridex.vmem)

**Question to test:** *"No command shell (`cmd.exe`) was running when RAM was captured."* This is a claim in the form you already know, one testable sentence.

- **Supporting artifact:** `cmd.exe` absent from both process listings.
- **Falsifying artifact:** any process record named `cmd.exe`, live or exited.

**Environment.** Kali rolling. The sample is Windows XP SP2 x86. Volatility 3 may fail to identify it, because it needs matching symbol tables (ISF) that must be fetched online or supplied. A failure there is a *not parsed* result, not an empty one. The free equivalent is Volatility 2.6, which needs Python 2 and is best run from a container or a pinned release. Record the version from `--info`. I did not execute these commands while writing this unit, so the run-log below leaves the observed fields blank on purpose. Fill them in yourself.

```bash
# Step 1 (3 min): integrity witness, then work read-only
sha256sum cridex.vmem | tee cridex.sha256

# Step 2 (5 min): cheapest discriminating artifact first: the linked-list walk
vol.py -f cridex.vmem --profile=WinXPSP2x86 pslist | tee pslist.txt
wc -l pslist.txt            # MUST be > 2 (header lines) or the tool failed
grep -ci 'cmd.exe' pslist.txt

# Step 3 (5 min): pool scan for unlinked or exited processes
vol.py -f cridex.vmem --profile=WinXPSP2x86 psscan | tee psscan.txt
wc -l psscan.txt
grep -ci 'cmd.exe' psscan.txt
```

**Run-log (fill with your own observations):**

| Step | Observed output | Your value |
| --- | --- | --- |
| `wc -l pslist.txt` | line count above header | ______ |
| `grep -ci` on pslist | match count | ______ |
| `wc -l psscan.txt` | line count | ______ |
| `grep -ci` on psscan | match count | ______ |

**Expected shape [Unverified against your copy; compare with public walkthroughs of this sample]:** an ordinary XP process set (System, `smss.exe`, `csrss.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, several `svchost.exe`, `explorer.exe`, `reader_sl.exe`, and others). Your own counts decide the entry.

**Why each decision:**

1. **`wc -l` before `grep`:** `grep -c` prints `0` for "no match" and also for "the upstream tool crashed and printed nothing". Without the line count, a tool failure looks identical to a clean negative.
2. **`psscan` after `pslist`:** `pslist` follows a linked list, which malware can unlink from. `psscan` scans raw memory for process structures, so it also catches unlinked and exited processes. One method is not enough to state absence.
3. **Rejected: `strings cridex.vmem | grep cmd.exe`.** Text hits in freed pages and cached files are residue, not processes. A hit proves the text existed, not that a shell ran.

**The scoped entry (assuming both counts are 0):**

```text
LOOKED FOR : A running or exited cmd.exe process
WHERE      : cridex.vmem, process structures (list walk + pool scan)
HOW        : Volatility 2.6 pslist, then psscan; each output confirmed non-empty
WINDOW     : Capture instant only. A snapshot has no history before it.
RESULT     : 0 matches in both
CLASS      : NOT PRESENT in live/recoverable structures at capture.
             Cannot exclude OVERWRITTEN: a shell that exited long before
             capture may have had its structure reused.
STRENGTH   : Supports "no shell was live at capture." Does not support
             "no shell ever ran."
```

> [!question] Faded Step: The Disk Side (symbols, not invented output)  
> On the CFReDS Windows 7 image you extract the USN journal's data stream and parse it. A search for the filename in question returns 0 rows. Schematically: the lowest surviving record number is $N > 0$, its time is $T_{first}$, and the event you care about happened at $T_{event} < T_{first}$. The tool ran without errors and printed rows for other files. Fill in each field of the entry: CLASS, WINDOW, and STRENGTH. Also say what extra artifact could tell you whether older records once existed.
>
> > [!check]- Answer & Why  
> > **WINDOW:** $T_{first}$ to the last surviving record's time. $T_{event}$ lies *before* it, outside coverage.  
> > **CLASS:** **Overwritten** (or, if no earlier records ever existed, *not recorded*). The tool read the data fine, so it is not "not parsed", and the journal exists, so it is not "not collected".  
> > **STRENGTH:** None for the claim "the file was not deleted at $T_{event}$."  
> > **Distinguishing artifact:** an NTFS journal record's number is its offset in the journal stream. A first surviving record at $N > 0$ means the journal had already written past that point, which is consistent with earlier space being discarded **[Inference]**. A brand-new journal would start near 0. Neither proves what happened to the file. They tell you whether the gap is aging out or a late start.

### Misconception Repair and the Failed Path

**Failed hypothesis (named and killed):** *"Nothing in the journal, so the file was never deleted."*

**Evidence that kills it:** the coverage start is after the event ($T_{event} < T_{first}$ in the fade above). The journal cannot testify about a period it no longer holds.

| Misconception | Why it fails | Repair |
| --- | --- | --- |
| "Absence of evidence is evidence of absence." | Only true when $m$ is small, meaning the source would very likely have recorded the event. A source that was off, truncated, unread, or never acquired is blind to the event. | Run the four gates before you let absence support anything. |
| "A negative result needs no scope." | An unscoped "nothing found" cannot be rechecked or falsified. A reviewer cannot tell a thorough search from a typo in a grep. | Every absence names where, how, and over what window. |

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two or three sentences, explain why "zero matches" can mean five different things, and why the coverage window changes the strength of the conclusion without changing the search result.
>
> > [!check]- Answer & Why  
> > A search only reports matches against whatever the source still holds and your tool successfully read. The cause of an empty result may be that the source was never acquired, was read badly, never logged the event, lost the record, or truly never contained it. The window sets the range of time the source can speak about. An event outside the window cannot be confirmed or denied, however clean the search. So the same zero rows is strong evidence inside coverage and no evidence outside it.

> [!question] Novel application  
> You hold a Linux server image. A user's `~/.bash_history` has no `scp` command, and you are asked whether the user copied data out with `scp`. List every reason from the five-cause taxonomy that the empty result might arise, name the artifact that would help you tell each apart, and say which single cause is the only one that would support "no `scp` was typed in a logged shell."
>
> > [!check]- Answer & Why
> >
> > - **Not recorded:** bash writes history at *session exit*. A shell that was killed, or one still open at acquisition, never flushed. Also check for `HISTSIZE=0`, `HISTCONTROL=ignorespace` with leading-space commands, or `unset HISTFILE` in the shell's rc files.
> > - **Overwritten:** the history file is truncated at `HISTSIZE`, so old lines drop off. Look at the line count against the configured limit, and at file timestamps.
> > - **Not collected:** `scp` may have run from a different account, host, or a cloud shell whose history you do not hold. Check other users' home directories and other devices in scope.
> > - **Not parsed:** history may sit in a non-default file (`HISTFILE` set elsewhere) or be shell-specific (zsh uses its own file). Confirm you read the right file.
> > - **Not present:** only if the right file was read, the shell would have flushed and kept the line, no truncation applies, and the history simply lacks `scp`. Even then it supports only "not typed in this logged shell", not "no copy happened", since `scp` can run from a script or a different tool.
> >
> > Timebox: 10 minutes. Re-triage if two of the five stay unresolved. Write the entry anyway and mark those causes as unexcluded.

### Retention Anchors

**Core primitives:**

- **Absence taxonomy:** not present, not recorded, overwritten, not collected, not parsed.
- **Coverage window statement:** the earliest and latest time the source can speak about.
- **Scoped "nothing found" entry:** looked for, where, how, window, result, class, strength.

**Causal edges:**

- Source never acquired leads to not collected.
- Tool error or missing symbols or unreplayed logs lead to not parsed.
- Feature or auditing off leads to not recorded.
- Log capacity and age-out lead to overwritten, and move the coverage start past the event.
- All four gates passed leads to not present, the only class that supports non-occurrence, and only within scope.

**Boundary conditions:**

- A memory snapshot has no history before capture time, so its absences are always window-bounded.
- A clean search over unread data is a failed search, not a negative result. Always confirm the tool printed rows first.
- A classification you cannot make within the timebox is written as unclassified, not guessed.

**Next:** ch09.it03 puts entries like these into a written timeline.
