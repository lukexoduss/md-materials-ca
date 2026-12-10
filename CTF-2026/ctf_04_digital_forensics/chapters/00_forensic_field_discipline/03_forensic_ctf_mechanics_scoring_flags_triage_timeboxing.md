## Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing

### Advance Organizer

In earlier units you learned what an image is, how to attach one read-only, how to hash it, and how time is stored. Those units covered the evidence. This unit covers the game and the clock around it.

Three new ideas:

1. **Jeopardy scoring and flag format.** What a CTF scoreboard accepts as an answer.
2. **Triage: cheapest discriminating artifact first.** Run the check that costs least and whose result changes your plan the most.
3. **Timebox and re-triage trigger.** A time budget per question, plus a rule that forces a change of approach.

Shell refresher: `|` feeds one command's output into the next, and `grep 'text'` keeps only the lines containing `text`.

> [!question] Entry Prediction  
> You get a 2 GB disk image and the instruction "find the flag." You have 30 minutes. List the first three things you would do, in order. Which would you try first: mount the image and browse it, open a full forensic suite, or run `file` on it? Commit to an order before you open the answer.
>
> > [!check]- Answer & Why  
> > A good order is `file` (seconds), then "does it have a partition table?", then one targeted search tied to the question. Mounting and opening a suite cost minutes and give no hint where to look. `file` costs about a second, and its result decides your next step: decompress, treat as a whole disk, or treat as a single filesystem. If you ranked tools by power, you were thinking "which tool is strongest?" The better question is "which check cheaply tells me where not to look?"

### Chunked Structure & Dual Coding

**Chunk A: Jeopardy scoring and flag format**

| Term | Plain meaning | What it means for you |
| --- | --- | --- |
| Jeopardy board | Independent challenges in categories (Forensics, Web, …), each worth points | You pick which to attempt, so time allocation is your decision |
| Flag | A secret string. Submitting it proves you solved the challenge | It is a receipt for answering a question, not the answer itself |
| Flag format | A fixed shape such as `prefix{body}` | The prefix is a search key you can grep for before you understand anything else |
| Points | The organizers' difficulty signal (some platforms lower them as more teams solve) | A weak hint about effort, not a promise of how long it takes |

Submission is an exact string match. Keep the braces, the case, and any leetspeak spelling (digits swapped for letters). Anything that looks like a flag is a *candidate* until you confirm where it came from.

**Chunk B: The triage ladder (cheapest first)**

| Order | Check | Typical cost | Why it discriminates |
| --- | --- | --- | --- |
| 1 | `file` on the download: type and wrapper layers (gzip, E01, raw) | seconds | Decides whether to decompress or open as an image |
| 2 | Partition table present? (`mmls`) | about a minute | A whole-disk image has one and a single-filesystem image does not, so this chooses the branch |
| 3 | The cheapest artifact that bears on the question (a flag-prefix string search, or a time-bearing file for "when") | minutes | Gives your first evidence, and it is what you will cite |
| Skipped on purpose | Mounting, full-suite ingest, carving everything | tens of minutes | Costs most before you have any hypothesis |

**Chunk C: Timebox and re-triage trigger**

| Term | Rule |
| --- | --- |
| Timebox $T$ | A time budget you set per question *before* starting |
| Re-triage trigger | At $0.25\,T$ with no supported claim, stop and choose a different cheap check |
| Supported claim | Something you have learned *about the answer* and can point to saved output for. "It's a gzip file" is setup, so it does not count |
| Planning drill | 30 minutes: read the statement, list three checks, set $T$, write the trigger |

For a 20-minute box, $0.25 \times 20 = 5$ minutes.

```mermaid
flowchart TD
  S["Read statement: question? flag format?"] --> B["Set timebox T"]
  B --> C1["Check 1: file type and wrapper"]
  C1 --> C2["Check 2: partition table present?"]
  C2 --> C3["Check 3: cheapest artifact for the question"]
  C3 --> D{"Clock at 0.25 T: any supported claim?"}
  D -- yes --> E["Stay on this branch, keep notes"]
  D -- no --> R["Re-triage: choose a different cheap check"]
  R --> C3
  E --> F{"T spent?"}
  F -- no --> C3
  F -- yes --> G["Stop. Write what is known and what was ruled out"]
```

#### Worked Example: picoCTF 2021 "Disk, disk, sleuth!"

This is a retired challenge in picoGym, which needs a free account. Confirm the event is over before you attempt it. The statement is the first artifact. It is worth 110 points, names `srch_strings` from The Sleuth Kit, and has a hint asking whether you have used `file` to learn what a file is. The image is `dds1-alpine.flag.img.gz`. The flag format is `picoCTF{...}`. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Disk,%20disk,%20sleuth!)

**Box:** 20 minutes for a novice, so the trigger is at 5 minutes.

```bash
# Base image: debian:12 (bookworm) or kalilinux/kali-rolling
# Packages:   file, gzip, sleuthkit (provides srch_strings, mmls), binutils (provides strings)
# Versions:   record yours with the dpkg line below. I did not verify bookworm's versions [Unverified].
apt-get update && apt-get install -y file gzip sleuthkit binutils
dpkg -s file gzip sleuthkit | grep -E '^(Package|Version):'

# Artifact: dds1-alpine.flag.img.gz
sha256sum dds1-alpine.flag.img.gz | tee notes.txt     # integrity witness for the as-downloaded file
chmod a-w dds1-alpine.flag.img.gz

# CHECK 1 (<= 2 min). Stop and re-triage if the type is one you cannot name.
file dds1-alpine.flag.img.gz
gunzip -k dds1-alpine.flag.img.gz                      # -k keeps the original .gz
file dds1-alpine.flag.img

# CHECK 2 (<= 3 min). An error is a result: record it and move on.
mmls dds1-alpine.flag.img

# CHECK 3 (until the 5-minute mark). The statement itself names this tool.
srch_strings -t d dds1-alpine.flag.img | grep 'picoCTF{' | tee -a notes.txt
# Free equivalent if sleuthkit is unavailable: strings -a -t d dds1-alpine.flag.img | grep 'picoCTF{'
```

> [!warning] Output status  
> I did not run these commands while writing this unit, so I am not printing "observed" output, because that would mean inventing it. Paste your own output into `notes.txt`. Expectations below are marked [Inference].
>
> - Step 1: a write-up of another picoCTF disk challenge shows `file` identifying the download as gzip-compressed. Expect the same here [Inference].
> - Step 2: a write-up of a different picoCTF disk challenge shows `mmls` opening with a line that names the partition-table type. Do not decode the columns yet. That comes later.
> - Step 3: expect lines made of a decimal byte offset followed by a flag-shaped string [Inference]. [github](https://amirh32.github.io/portfolio/misc/pico-disk-forensics/)[github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/Operation-Oni.html)

**Decisions and rejected alternatives**

| Decision | Triggering artifact | Chosen | Rejected | Why |
| --- | --- | --- | --- | --- |
| How to open | `.gz` extension | `file`, then `gunzip -k` | Guessing from the name | Extensions can lie, and the file's own header does not |
| How to look inside | Statement names `srch_strings` and gives the flag prefix | Search for the prefix | Mount and browse; ingest into a full suite | Both cost minutes before you have any hypothesis |
| Handling the original | Integrity matters | Hash first, keep the `.gz`, remove write permission | Plain `gunzip` (deletes the `.gz`) | You keep an untouched original to compare against |

A hit is a candidate. A search with no hit means only that this one search found nothing. Record the exact command you ran, because "nothing found" is a result too. Formal rules for writing it down come in ch00.it04.

#### Failed Path (and the misconception it corrects)

| Wrong hypothesis | Why it is attractive | What kills it | Misconception corrected |
| --- | --- | --- | --- |
| "The flag is hidden in the first file I open." | Mounting and browsing feels like real forensics | In this challenge's sibling, the statement gives a target file name, so the first file you open is unlikely to be it [Inference]. Also, the DISKO 1 write-up author describes about an hour spent mounting and examining partitions when a two-second `strings | grep` would have worked. By rule the hypothesis is dead at 5 minutes with no supported claim, and with no notes you cannot even say what it ruled out | "Forensics rewards running more tools." It rewards answering a specific question cheaply [dev](https://dev.to/rudycandy/disko-1-picoctf-writeup-561d) |

The flag is also not the whole point. Two public write-ups of this same challenge print different trailing characters in the flag, so a copied flag may be rejected [Inference: per-account flags]. The string is a receipt for work you did on your own copy. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Disk,%20disk,%20sleuth!)[ctftime](https://ctftime.org/writeup/26971)

#### Faded Example: "Disk, disk, sleuth! II"

This sibling challenge is worth 130 points. The statement says only that the target file is named `down-at-the-bottom.txt`, and the hints point to Sleuth Kit documentation. The image is `dds2-alpine.flag.img.gz`. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Disk,%20disk,%20sleuth!%20II)

> [!question] Fill the blanks, step 1  
> (a) Set a timebox for a novice. (b) Compute the re-triage trigger. (c) Name the first check and what its result decides.
>
> > [!check]- Answer & Why  
> > (a) 25 to 30 minutes, because the harder statement gives you less direct guidance than the first. (b) $0.25 \times 25 = 6.25$ minutes, or about 7.5 minutes for a 30-minute box. (c) `file`: it tells you whether to decompress, and it costs a second. Fixing the trigger before you start matters because you will not judge your progress honestly in the middle of a hunt.

> [!question] Fill the blanks, step 2  
> The statement gives you two usable search keys. Name them. Then predict: does a flag-prefix string search earn two minutes here, and what does each outcome change?
>
> > [!check]- Answer & Why  
> > The keys are the file name `down-at-the-bottom.txt` and the `picoCTF{` prefix. The search earns two minutes because both outcomes change your plan. A hit gives you a candidate to confirm against the named file later. No hit tells you that this search found nothing and sends you to a name-based approach taught in later chapters. A hit does *not* prove the file is the right one, and no hit does not prove the flag is absent from the image [Inference].

### Discriminative Contrast

| Twin A | Twin B | The tell |
| --- | --- | --- |
| Flag (scoreboard token) | Defensible answer (what an incident question needs) | A string earns points, but "what was exfiltrated, and when" needs the reasoning behind it, so this course asks for both |
| Cheapest check | Most powerful tool | Ask "what does this result change?", not "what can this tool do?" |
| Timebox | Event deadline | You set the timebox per question, and the event clock is not yours to set |
| Re-triage | Giving up | Re-triage keeps your notes and changes the next check. Giving up discards both |

### Exit Check (Retrieval & Discrimination)

> [!question] 1. Compute and act  
> Your box is 40 minutes. At what minute does the trigger fire, and what must be in your notes at that moment?
>
> > [!check]- Answer & Why  
> > $0.25 \times 40 = 10$ minutes. Your notes need the commands you ran and the output of each, plus any supported claim. If there is no claim, the rule forces a switch, and the notes tell you which checks are already spent so you do not repeat them.

> [!question] 2. Produce a plan  
> The question is "what did the user exfiltrate, and when?" and you have a Linux disk image. Write your first three cheap checks, each with the result that would change your plan.
>
> > [!check]- Answer & Why
> >
> > 1. `file` on the download, to decide whether to decompress or treat it as a whole disk.
> > 2. A partition-table check, to choose the whole-disk or single-filesystem branch.
> > 3. Locate the cheapest time-bearing artifact (a log, a shell history file, a name listing) and confirm it exists before parsing it.
> >
> > You rank these by cost and by what each result changes. Parsing the timestamps is later work.

> [!question] 3. Diagnose  
> A teammate pastes a flag from a public write-up of your challenge, and the scoreboard rejects it. Give two explanations and a check that separates them.
>
> > [!check]- Answer & Why  
> > Either the flag is per-account and your copy produces a different string, or the paste has a format error such as lost braces, extra whitespace, or wrong case. Run your own prefix search on your own image. If your hit differs from the pasted string in its body, the flag is per-account. If the bodies match and only the wrapper differs, it is a format error.

> [!question] 4. Spot the failure  
> At minute 8 of a 20-minute box you have opened five files and logged nothing. Which rule did you break, and what is the real failure?
>
> > [!check]- Answer & Why  
> > The trigger fires at minute 5, so you are three minutes past it. The deeper failure is the empty log. With no record you cannot say which checks are spent, so you cannot re-triage deliberately and you will probably repeat work.

### Retention Anchors

- **Cheapest discriminating first:** low cost, and the result changes the plan.
- **Flag prefix = search key.** A hit is a candidate, not an answer.
- **Trigger:** $T_{re} = 0.25\,T$, with no supported claim.
- **"It's a gzip file" is setup, not a supported claim.**
- **Hash the download, keep the original, remove write permission.**
- **Contrast pairs:** flag vs defensible answer; cheapest vs most powerful; re-triage vs giving up.
- **Failed path:** "the flag is in the first file I open" is killed by the clock and an empty log.
