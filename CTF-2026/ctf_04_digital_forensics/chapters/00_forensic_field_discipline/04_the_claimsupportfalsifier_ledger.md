## The Claim–Support–Falsifier Ledger

### Advance Organizer

**Goal.** You are given a disk image and a question: "what did the user exfiltrate (secretly move out of the organization), and when?" By the end you can turn your findings into a timeline where every line is a ledger row, and you can list the conclusions the evidence cannot support, unaided.

**Refreshers.**

- *Time as Data (ch00.it02):* a timestamp is a number plus an encoding plus a zone, and a clock can be off by a bounded, measurable amount, so every time you record carries its zone.
- *Forensic CTF Mechanics (ch00.it03):* you triage by checking the cheapest artifact that separates your hypotheses, inside a timebox with a re-triage trigger.

**Three new ideas.**

1. A **claim** is one sentence saying one specific thing happened. Tool output is raw material for a claim, not a claim.
2. An **artifact** is a stored trace you can point to by path or offset, such as a file, a log line, or a registry value. A **supporting artifact** backs the claim. A **falsifying artifact** is a trace that, if it existed, would prove the claim wrong.
3. **Status** is one of *observed*, *inferred*, or *unsupported*.

**Evidence used.** The NIST CFReDS Data Leakage Case is a retired, publicly archived 2015 scenario: a Windows 7 PC plus USB sticks and CD-Rs. Its published answer sheet (dated 2018-07-23, `cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf`) has numbered questions about the PC. We use those questions as a source of claims. **I did not run forensic tools on the images.** Cells that would need the image say "not re-run" and "checked: no". That is an honest ledger state, not a gap to hide.

**Timebox and re-triage.** Allow 45 minutes for the exercises as a novice. **Stop and re-triage if any row still has no falsifier after 5 minutes.** Split the claim or drop it.

> [!question] Entry Prediction  
> A junior analyst reads the answer to Q22 ("external storage devices attached to PC"): a SanDisk Cruzer Fit, serial `4C530012450531101593`, first connected `2015-03-23 14:31:10`. They write: "Informant copied confidential data to a USB stick at 14:31 on 23 March." Which words in that sentence does the Q22 row not support?

> [!check]- Answer & Why  
> Unsupported: **"copied"**, **"confidential data"**, **"to"** (direction), and **"at 14:31"** as the copy time. The row supports only that a device with that serial was attached, and that 14:31:10 is its first attachment. It contains no file names, no direction, and no write event. Attachment and copying are different events, each needing its own artifact.

### Conceptual Why + Worked Example

#### Why the falsifier is named first

If you search for "evidence of exfiltration," you will find some, because to a motivated reader every artifact looks like evidence. A confirmation search always finds something. So you write down what would prove you wrong before the search runs. If you cannot name a falsifying artifact, your sentence is a story, not a claim.

| Status | Meaning | Wording rule |
| --- | --- | --- |
| **observed** | A named artifact shows it, and the claim says no more than the artifact shows. | Quote the path and tool. |
| **inferred** | It follows from observed rows by one step you can state. | Write the step, and mark it `[Inference]` if it could be wrong. |
| **unsupported** | No artifact in hand supports it, or its falsifier is unchecked. | It is a result, not a failure. It means "not shown," not "did not happen." |

**Alternatives rejected.** (a) Pasting tool output as the finding, because output has no scope or meaning attached. (b) Collecting supporting hits only, because it cannot fail.

#### Worked example: from the question to a chain of claims

**Step 1: split the question into a chain.** "Exfiltrated to USB" is really five claims in order, and each needs its own artifact. Plain-word glossary for the artifacts used:

- *Registry:* Windows' settings database, stored in files called hives.
- *`setupapi.dev.log`:* a text log Windows writes while installing device drivers. The first time a USB stick is plugged in, it leaves a line.
- *ShellBag:* registry entries recording folders a user browsed in Windows Explorer. They record that a folder was viewed, not that anything was copied.
- *JumpList:* per-application "recent items" files.

```mermaid
flowchart LR
  A["1. Drive attached<br/>setupapi.dev.log + USBSTOR<br/>OBSERVED"] --> B["2. Folders browsed, path starts E:<br/>ShellBag<br/>OBSERVED"]
  B --> C["3. File opened on E:<br/>JumpList + ShellBag<br/>INFERRED (E: letter, file open)"]
  C -.->|no artifact in hand| D["4. Files written to drive<br/>UNSUPPORTED"]
  D -.->|no artifact in hand| E["5. Drive left the building<br/>UNSUPPORTED"]
```

The solid arrows have artifacts behind them. The dotted arrows are where a conclusion would outrun the evidence.

**Step 2: write each row, falsifier first.** All sources are the NIST sheet, not re-run.

| Row | Claim (zone stated) | Supporting artifact | Falsifier (named before searching) | Checked? | Status |
| --- | --- | --- | --- | --- | --- |
| R1 | USB serial `4C530012450531101593` was first attached 2015-03-23 14:31:10 local (Q22) | `C:\Windows\inf\setupapi.dev.log`; `HKLM\SYSTEM\ControlSet###\Enum\USBSTOR\` | An earlier log line for the same serial, or proof the log was cleared (then 14:31:10 is only the earliest surviving line) | no | observed |
| R2 | A file was opened on the drive labelled `IAMAN $_@` at about 2015-03-24 10:01 local (Q25, Q26) | ShellBag and JumpList entries under `E:\Secret Project Data\design\` | `E:` belonged to a different volume at 10:01 | yes, against Q22's device list only | inferred |
| R3 | Confidential files were written to that drive | none in hand | The drive's own image holds none of those file names | no | unsupported |

**Zone handling in R1 (spiral link).** Q22 does not label its zone. Q4 gives the machine's setting: Eastern, UTC−5, with a +1 daylight bias. On 2015-03-23 that is UTC−4, because US daylight saving began 2015-03-08. So 14:31:10 local is **18:31:10 UTC** `[Inference]`. The sheet's Google Drive log lines for that day carry `-0400`, which agrees (Q30). Also, "observed" means what the PC's own clock recorded, not true time.

**Why R2 is only inferred.** NIST's own note on Q26 says the list actually shows *directories*, and that a file open is inferred. The `E:` letter is also inferred from Q22. NIST adds that these timestamps "may not be accurate."

#### Failed path: "USB seen, therefore data copied"

**Hypothesis.** "Drive RM#1 was attached at 14:31, so Informant copied data onto it."

**What kills it.** Q22 gives serials and attach times, nothing else. The file-activity rows (Q25, Q26) are scoped to the drive labelled `IAMAN $_@`, and none of Q22–Q28 lists files on RM#1. So the hypothesis has no supporting artifact for writes. Its ledger status is **unsupported**.

**Reveal.** The scenario's behaviour table (Section 3) is an answer key. A real analyst would not have it, and a row may never cite it as support. It shows the files went the *opposite* way: copied from RM#1 *to the PC* at 14:39. Section 2 labels RM#1 "Authorized USB" and says it holds company files. The attach record was genuine support, yet the conclusion drawn from it would have been backwards. This corrects both misconceptions: a finding is a scoped claim about output, and having support does not excuse skipping the falsifier.

**Runnable: the ledger checker.** The checker enforces the 5-minute rule and a "report-ready" gate. Environment: Debian-family. I ran it on Ubuntu 24.04.5 LTS with `mawk` 1.3.4 20240123, the default `awk` on Debian-family systems `[Unverified on Kali's exact build]`. No hardware or licence is needed.

```bash
cat > ledger.psv <<'EOF'
id|claim|artifact|tool_version|falsifier|checked|status
R0|Image analysed is identical to the image NIST acquired|local hash of the image vs NIST sheet Q1|not run|local hash differs from the sheet value|no|unsupported
R1|USB serial 4C530012450531101593 first attached 2015-03-23 14:31:10 local|setupapi.dev.log; Enum\USBSTOR|NIST Q22 sheet, not re-run|earlier setupapi entry for same serial, or log cleared|no|observed
R2|A file was opened on the drive labelled IAMAN $_@ at about 2015-03-24 10:01 local|ShellBag + JumpList (Q25,Q26)|NIST Q25-26 sheet, not re-run|E: assigned to another volume at 10:01 (checked vs Q22 list only)|yes|inferred
R3|Confidential files were written to that drive|none in hand|none|that drive own image holds none of those file names|no|unsupported
R4|Informant tried to hide the leak||||no|unsupported
EOF
awk -F'|' 'NR==1{next} {v="OK for report"; if($5=='''') v=''STOP: no falsifier, re-triage''; else if($7=="unsupported") v="HOLD: unsupported"; else if($6!=''yes'') v=''HOLD: falsifier unchecked''; printf ''\%s\t\%s\n'',$1,v}' ledger.psv
```

**Output** (observed):

```text
R0	HOLD: unsupported
R1	HOLD: falsifier unchecked
R2	OK for report
R3	HOLD: unsupported
R4	STOP: no falsifier, re-triage
```

**Key Points.**

- R0 holds because a hash printed in a PDF is NIST's claim about its image. The hash *you compute* is the observation. Q1 lists the PC image MD5 as `A49D1254C873808C58E6F1BCD60B5BDE`.
- R4 trips the 5-minute rule because "tried to hide the leak" bundles many events (searching, installing, wiping), each with different artifacts. Split it, for example into "Eraser 6.2.0.2962 was executed on 2015-03-25."
- The checker tests presence, not truth. It cannot tell a good falsifier from a weak one. That judgment is yours.

### Faded Example

Use Q10 (installed-programs list) and Q15 (web history). Both say "timezone is applied."

- Q10: Google Chrome 41.0.2272.101 installed `2015-03-22 10:11:51`.
- Q15: the Google installer URL was fetched at `11:11:06`, and Chrome's first welcome page loaded at `11:11:58`, same day.

Claim: "Chrome was installed on 2015-03-22 at 10:11:51."

| Step | Your turn |
| --- | --- |
| 1. Claim | Given above. |
| 2. Falsifier (name it first) | ___ |
| 3. Check against Q15 | ___ |
| 4. Status and surviving claim | ___ |

> [!question] Fill in steps 2–4.

> [!check]- Answer & Why  
> **2.** Any artifact showing the cause (the installer fetched) *after* the claimed effect (the install). An effect cannot precede its cause. **3.** Q15's installer fetch at 11:11:06 and first-run page at 11:11:58 both come an hour *after* 10:11:51, so the claim as written is falsified. **4.** The status is unsupported as written. The surviving claim is: "Chrome was installed after 11:11:06 local on 2015-03-22." The one-hour gap equals the daylight-saving offset, so Q10 may be shown without daylight saving, while Q15 is in daylight time `[Inference]`; the sheet does not say. The fix is to read the raw values and their stored zone, not to guess. This is a zone trap of the kind ch00.it02 taught.

### Boundary Conditions & Failure Modes

| Condition | What breaks | What to do |
| --- | --- | --- |
| You cite the answer key (Section 3, or the "possible answer" column) as support | It is someone's claim, not an artifact | Cite only artifact paths or offsets. |
| The falsifier is "nothing contradicts it" | It names no artifact, so it can never fail | Name a path or artifact type. If you can't within 5 min, re-triage. |
| Compound claim (R4) | One row, many artifacts, no single falsifier | Split into one sentence per event. |
| Zones unlabeled or mixed (Q3 is GMT, Q8 is Eastern with daylight saving, Q10 vs Q15) | Rows sort in the wrong order | Convert, label, and cap the status at *inferred* until the stored zone is read. |
| The falsifying artifact does not exist in this image (log cleared, device absent) | The check can never complete | Leave "checked: no." The row stays out of the report as supported. |
| Everything marked unsupported | Over-correction hides real findings | Use *inferred* when you can state the one step. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem. Q8 gives the last recorded shutdown as `2015-03-25 11:31:05` (Eastern with daylight saving), from the registry value `ShutdownTime`. Q12's event log lists a Logoff at `11:30:57` and a Shutdown event (ID 1100) at `11:31:00`, same day. Write one ledger row for "the PC last shut down at 11:31:05," naming its falsifier and status, and decide whether the 5-second difference contradicts it.

> [!check]- Answer & Why  
> **Claim:** "The PC last shut down at 2015-03-25 11:31:05 EDT (15:31:05 UTC)." **Supporting artifacts:** `HKLM\SYSTEM\ControlSet###\Control\Windows`, value `ShutdownTime`, plus the Event ID 1100 line. **Falsifier:** any logon or startup event stamped *after* 11:31:05. **Checked:** against the Q12 list only, and Q12 covers only 09:00–18:00, so the check has limits. **Status:** observed. The 5-second gap is not a contradiction. The two artifacts timestamp two different moments, the service stopping and the shutdown time being written, and the difference is small and bounded (the clock-skew idea from ch00.it02).

> [!question] Transfer. Q37 asks how and when the suspect printed the resignation letter. The sheet says it was printed to XPS format at `2015-03-25 11:28:34`, producing `\Users\informant\Desktop\Resignation_Letter_(Iaman_Informant).xps`. NIST notes there are no real printer devices, and the registry lists only Fax and Microsoft XPS Document Writer. A colleague writes: "A paper copy of the letter was printed." Rule on that sentence.

> [!check]- Answer & Why  
> The claim is falsified by the printer list. With only a virtual XPS writer and Fax installed, "printing" produced a file, not paper. Surviving claim: "The letter was 'printed' to an XPS file on the Desktop at 11:28:34 local." The falsifier was the registry's printer list, found by asking what would have to be true for paper to exist. The word "printed" is the same trap as "copied" in the entry prediction: a familiar verb carrying more than the artifact shows.

### Retention Anchors

**Decision triggers.**

- About to write a verb (copied, printed, deleted, exfiltrated)? Find the artifact for *that verb*, not a neighbouring one.
- Can't name the falsifier in 5 minutes? Split the claim or re-triage.
- Two timestamps from different artifacts? Label both zones before comparing.

**Invariants.**

- Falsifier named *before* the search.
- Status never exceeds what the weakest link in the chain shows.
- "Unsupported" means not shown, never "did not happen."

**Error traps.**

- Treating tool output as the finding.
- Citing an answer key as an artifact.
- Letting a real supporting artifact stand in for a conclusion it doesn't reach.

**Next Steps.** Every row's "artifact path or offset" assumes you can locate bytes inside an image. Next unit, ch01.it01 (*LBA Arithmetic and Parsing an MBR by Hand*, in *Disks as Byte Arrays: Sectors and Partitions*), shows how to turn a sector number into a byte position and read a partition table by hand.

**Related Topics.** ch00.it02 (*Time as Data: Epochs, Zones, and Skew*), ch00.it03 (*Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing*).
