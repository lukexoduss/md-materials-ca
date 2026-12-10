## Process Enumeration: pslist vs psscan vs pstree

### Advance Organizer

**Where you are.** Unit 28 of 38, Memory Forensics I. In the last unit you captured a memory image and matched it to the right symbol tables (ISF), so Volatility 3 can read kernel structures. Now you ask the first real question of any memory case: **which programs were running?**

**New words, defined before use:**

- **Process:** one running instance of a program. It has a **PID** (process ID) and a **PPID** (the PID of the process that started it).
- **EPROCESS:** the kernel's own record for one process. Every plugin below is a different way of finding these records.
- **Linked-list walking:** Windows chains EPROCESS records together, each pointing to the next. `pslist` starts at the list head and follows the pointers.
- **Pool scanning:** the kernel allocates records from a region called the pool, and each allocation carries a short tag. `psscan` ignores the pointers and sweeps memory looking for that tag.
- **ExitTime:** a timestamp in the record, set when the process ends. An empty ExitTime means the record never saw an exit.

**Problem solved.** Two plugins can disagree, and the disagreement has more than one cause. You will learn to read that disagreement, plus one more signal, the parent-child edge in `pstree`, without jumping to "malware."

> [!question] Entry Prediction  
> `psscan` lists a process that `pslist` does not. Name **two different explanations**, and one **field in that record** that separates them. Commit before opening the answer.

> [!check]- Answer & Why  
> Explanation A: the process **terminated**, but its record had not been freed yet. Explanation B: the record was **unlinked or hidden** from the list while the process was still live. The field is **ExitTime**. Set means A. Empty is a candidate for B, and needs a second artifact.  
> The Volatility reference says `psscan` can find processes that previously terminated as well as ones hidden or unlinked by a rootkit. It also says a non-empty exit time is a sign a process may no longer be active. Since one plugin output has two causes, you need a field that separates them. Otherwise "not in pslist" proves nothing. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

### Concrete-to-Abstract Model

**Provenance, read first.** The checks below are what I did and did not do.

- *Verified by me:* I installed `volatility3` from PyPI in a sandbox, not Kali. `vol -h` printed `Volatility 3 Framework 2.28.2`. In that version's source, `windows.pslist`, `windows.psscan` and `windows.pstree` all expose PID, PPID, ImageFileName, CreateTime and ExitTime. I also read this docstring in the pslist code: it warns that terminated processes can remain in the process list because of smear or handle leaks.
- *Not verified by me:* I could not download `cridex.vmem`, so I never ran Volatility 3 on it. Every "observed output" below is **published third-party output** (mostly Volatility 2.6.1) with its source named. Record your own run in your notes before trusting mine.

**Concrete case: cridex.vmem.** This is a public RAM image of a Windows XP machine infected with the Cridex banking trojan, acquired 2012-07-22. The dataset card gives its size as 536,870,912 bytes and its SHA-256 as 02a63be2…7e8d, and traces it to the Volatility Foundation samples. Run `sha256sum` and compare, using the hash as your integrity witness. [huggingface](https://huggingface.co/datasets/jhenning/dfir-validation-data)

Published `pslist` rows, tail of the listing, columns trimmed. Source: a TryHackMe writeup running Volatility 2.6.1 with profile WinXPSP2x86. [github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

| Name | PID | PPID | Thds | Start (UTC) |
| --- | --- | --- | --- | --- |
| svchost.exe | 1220 | 652 | 15 | 2012-07-22 02:42:35 |
| explorer.exe | 1484 | 1464 | 17 | 2012-07-22 02:42:36 |
| spoolsv.exe | 1512 | 652 | 14 | 2012-07-22 02:42:36 |
| reader_sl.exe | 1640 | 1484 | 5 | 2012-07-22 02:42:36 |
| alg.exe | 788 | 652 | 7 | 2012-07-22 02:43:01 |
| wuauclt.exe | 1136 | 1004 | 8 | 2012-07-22 02:43:46 |

**Representational model.** Two finders look at the same kernel memory by different routes.

```mermaid
flowchart TD
  A[Run pslist and psscan, compare PID sets] --> B{Same PIDs in both?}
  B -- same --> C[No list-level difference. Re-triage: evidence beyond the lists]
  B -- psscan-only row --> D{ExitTime set on that record?}
  D -- set --> E[Terminated, record not yet freed]
  D -- empty --> F[Candidate hidden or unlinked. Needs a second artifact]
  B -- pslist-only row --> G[Pool tag damaged or smear. Inference: verify]
  B -- pslist row with ExitTime --> H[Terminated but still linked]
```

**Invariant.** `pslist` answers "what does the kernel's chain say?" `psscan` answers "what record-shaped objects remain in memory?" Neither answers "what was running?" ExitTime is what turns a difference into a decision.

### Worked → Faded Practice + Misconception Repair

> **Decision card (Kali rolling, Volatility 3).** *Triggering artifact:* you need the process inventory of an unknown image. *Chosen:* `psscan` compared against `pslist`, then an ExitTime check on every disagreement. *Rejected:* `pslist` alone. Reason: the Volatility reference says `pslist` does not detect hidden or unlinked processes, so one plugin cannot show you its own blind spot. *Timebox:* 60 minutes for a novice. *Stop and re-triage if:* both lists agree and a process still seems suspicious. Then move to network and command-line evidence (later units). Also stop at 15 minutes if the symbol step from ch07.it02 fails. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

```bash
# Base image: Kali rolling (assumed). I did NOT run this on Kali or on the sample.
python3 -m venv ~/v3 && . ~/v3/bin/activate && pip install volatility3
vol -h | head -1      # observed by me (sandbox): Volatility 3 Framework 2.28.2
sha256sum cridex.vmem # compare with the dataset card's hash above
vol -f cridex.vmem windows.pslist  > pslist.txt
vol -f cridex.vmem windows.psscan  > psscan.txt
vol -f cridex.vmem windows.pstree  > pstree.txt
for f in pslist psscan; do awk '$1 ~ /^[0-9]+$/ {print $1}' $f.txt | sort -n > $f.pids; done
comm -3 pslist.pids psscan.pids   # empty output = identical PID sets
```

The `awk` line assumes PID is the first column, which I believe is true but have not checked on this image. The `comm` result for cridex is **[Unverified by me]**. The published expectation is an empty diff. One writeup reports no False flags in the pslist or psscan columns of `psxview`. Free equivalent if Volatility 3 cannot read this XP image: Volatility 2 (archived May 2025, needs Python 2). Label any output from it as Volatility 2. [hawaii](https://westoahu.hawaii.edu/cyber/?p=10167)

**Worked example, step by step.**

1. *Observe:* the lists agree, so the diff is empty (published). Hypothesis "a hidden process exists" gets no support at the list level.
2. *Read the parent edge:* `reader_sl.exe` (1640) has PPID 1484, which is `explorer.exe`. Explorer is the normal parent of programs a user or the desktop launches, so the edge is **plausible** [Inference: general Windows knowledge].
3. *Check timing:* parent and child start in the same second (02:42:36). A child cannot start before its parent, and this fits.
4. *Write the ledger line:* "`reader_sl.exe` is a child of `explorer.exe`" is *observed*. "This process is malicious" is *unsupported*.

**The failed path, with evidence.** One published writeup claims `psxview` showed `reader_sl.exe` hidden from the standard process list. That is the claim. But the same process is a row in `pslist` (PID 1640), and the published `psxview` row shows True in every column. A process that appears in the list is, by definition, not hidden from it. The suspicion came from reading the name, not the evidence. [medium](https://medium.com/@dorathychristopher/memory-forensics-investigation-4a438971addd)[github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

**Claim, support and falsifier ledger** (spiral from ch00.it04):

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| `reader_sl.exe` is linked in the active list | pslist row, PID 1640 | row absent in your own run | observed (published) |
| psscan finds no process that pslist lacks | `comm` diff empty | any PID printed by `comm` | observed within scope: these two plugins, this image |
| No process in the image is hidden | none | a record with its pool tag overwritten | unsupported |

The last row is a scoped absence. The Volatility reference notes that a rootkit can still evade pool-tag scanning by overwriting the tag values. "psscan found nothing extra" is a result. "Nothing is hidden" is not. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

> [!question] Faded step (published rows, Volatility 2.4, `win7_trial_64bit.raw`, columns trimmed)  
> `regsvr32.exe`, PID 1180, PPID 1652, Thds 0, Start `2012-02-22 20:03:05`, Exit `2012-02-22 20:03:08`. It is **in `pslist`**. Is it running? What does the Exit field tell you, and what does it do to the claim "in pslist means running"?

> [!check]- Answer & Why  
> It is not running. The Exit field is set, so it ran about 3 seconds (compare two times in the **same row** only). Its thread count is 0. The reference page uses this very row as an example of a terminated process that is still in the "active" list. Presence in `pslist` is a statement about the chain, not about whether the process is alive. Use ExitTime, not list membership, to decide. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

> [!question] Faded step 2 (lab, you record the result)  
> `explorer.exe` (1484) has PPID 1464, and 1464 is not among the published rows. Before writing "parent missing," run `windows.psscan` and search for PID 1464. State what each outcome (found with ExitTime, found without, not found) would let you claim. I have not seen this output; the result is yours.

> [!check]- Answer & Why  
> Found with ExitTime set: the parent exited before capture (supports "terminated parent"). Found with empty ExitTime: a live-looking record missing from the chain, which is a hidden-candidate and needs a second artifact. Not found: you may write only "no record of PID 1464 found by pslist or psscan," scoped to those two plugins. The record could have been overwritten, which is a different cause than never existing. Treating a missing parent as automatic evidence of malice is the same error as the name-based suspicion above.

**Misconceptions repaired.**

- *"Absence from pslist proves a process was hidden."* False twice over. Terminated processes can be unlinked, and terminated ones can stay linked.
- *"A suspicious process name proves malice."* False. Parent-child reading **raises a question**. It never answers it. Compare a published edge from the same wiki image: `rundll32.exe` 2016 under `svchost.exe` 568. That is worth a ledger line, not a verdict [Inference].

### Exit Check (Production & Transfer)

> [!question] Production  
> In your own words, why can `pslist` and `psscan` disagree, and why is ExitTime the tie-breaker? Then: in an image you have never seen, `pslist` and `psscan` return identical PID sets, yet one process still looks wrong. State two things you may claim and one thing you may not.

> [!check]- Answer & Why  
> They disagree because one follows pointers (editable by a rootkit, left stale by terminated processes) and the other recognizes record shapes (finds leftovers and unlinked records, but can be fooled by overwritten tags). ExitTime separates "ended" from "still live but missing."  
> You may claim: (1) the two enumeration methods agree on the PID set; (2) the parent-child edge and start times as observed facts. You may **not** claim "nothing is hidden" or "this process is benign or malicious." Then re-triage to evidence beyond the lists, per the timebox rule.

> [!question] Transfer  
> A new image gives a `psscan` row `svchost.exe`, PID 3300, with empty ExitTime, absent from `pslist`. Its PPID is a PID that appears in neither list. List the two ledger claims you can write now, and the artifact that would falsify the more serious one.

> [!check]- Answer & Why  
> Claims: (1) "PID 3300 appears in psscan but not pslist" (observed). (2) "PID 3300's record shows no exit" (observed). A serious claim, "PID 3300 was hidden while running," is only *inferred*. Falsifier: a second artifact showing that the record is stale. A missing parent also fits a harmless story. The empty ExitTime makes it a candidate, not a finding.

### Retention Anchors

- **Primitives:** pslist = walk the chain. psscan = scan memory for process records. pstree = the same chain data, arranged by PPID. ExitTime = the record's own statement that the process ended.
- **Causal edges:** a terminated process may stay linked (pslist shows it with ExitTime). It may be unlinked but still scannable (psscan shows it). A hidden live process is the candidate that remains after both checks.
- **Boundary conditions:** identical lists prove list agreement, not absence of hiding. A plausible parent edge proves nothing about intent. Every ledger line needs both a supporting and a falsifying artifact, plus a status of observed, inferred or unsupported.
- **Time rule:** 60 minutes. If both lists agree and the process still seems suspicious, go to network and command-line evidence (next unit onward).
