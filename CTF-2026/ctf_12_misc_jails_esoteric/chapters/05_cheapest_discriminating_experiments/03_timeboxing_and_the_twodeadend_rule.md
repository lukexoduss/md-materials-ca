## Timeboxing and the Two-Dead-End Rule

### Advance Organizer

**Goal.** You have a ranked list of hypotheses for a challenge with no category label. This unit teaches you to fix a time budget for each hypothesis before you start, and to commit in advance to what happens after two failures: you stop and rebuild the whole list, not just move to the next line.

**Refresher (ch05.it02).** You already know how to design one experiment whose possible outcomes eliminate several hypotheses at once. This unit governs what happens when experiments keep coming back negative.

**Spiral link (ch05.it01).** There you ranked hypotheses by elimination power per unit cost. That ranking was made at one moment, before the evidence arrived. This unit asks what to do when the evidence disagrees with it.

**New terms.**

- **Timebox:** a number of minutes you write down *before* running an experiment. When it expires you must stop and record a verdict.
- **Dead end:** a hypothesis you stop pursuing, in one of two ways. Either it is *killed* (the experiment ran correctly and the signal was absent), or it is *parked* (the box expired without a decisive answer). Both count as one dead end. This is the default used throughout the unit.
- **Re-triage trigger:** the pre-committed event that forces a full rebuild of the hypothesis list. Here it is the second dead end.

**Lab-log convention.** The commands below use `debian:12`. Pin versions in your own log with the `dpkg-query` line in the setup block. This unit does not print tool output it did not observe, so each command carries a *decision rule* (what observation keeps or kills the hypothesis) instead of a transcript. Write your actual output next to each rule. Details recalled from public write-ups are marked `[Unverified]`; confirm them against the public archive entry.

**Procedure card (novice timeboxes).**

| Step | Action | Budget |
| --- | --- | --- |
| 1 | For each hypothesis, write the experiment, an estimated cost, a kill condition, and a box: $\text{box} = \max(5,\ 3 \times \text{cost})$ minutes, capped at 30. The 3× factor is a rule of thumb for novice underestimation `[Inference]`. | 5 min |
| 2 | Start a timer and run the top item. | its box |
| 3 | At the decisive result or box expiry, write one evidence line: "killed because…" or "parked because… (not confirmed)". | 1 min |
| 4 | After dead end 1, spend 30 seconds checking whether the new evidence changes the ranking, then continue. | 0.5 min |
| 5 | **Stop and re-triage if** dead ends reach 2. Rebuild the whole set (see below). The count restarts at zero for the new set. | 10 min |

A box may be renewed once, for half its length, but only if you can state a *new observation* that raises the hypothesis's odds. A new feeling does not count.

```mermaid
flowchart TD
    A["Ranked hypothesis list"] --> B["Take top item. Write box in minutes BEFORE starting"]
    B --> C["Run its cheapest discriminating experiment"]
    C --> D{"Decisive result inside box?"}
    D -- "Confirms" --> E["Resolve: extract, verify"]
    D -- "Kills it" --> F["Dead end +1. Write evidence line"]
    D -- "Box expired" --> F
    F --> G{"Dead ends = 2?"}
    G -- "No" --> H["30-second glance: did evidence change ranking?"]
    H --> B
    G -- "Yes" --> I["RE-TRIAGE: rebuild WHOLE set from evidence and residuals"]
    I --> A
```

### Entry Prediction

> [!question] Entry Prediction  
> You receive one file, `dolls.jpg`, with no category label. Triage gives this ranked list: (1) text hidden in metadata or readable strings, (2) data hidden inside the image by a steganography tool (software that conceals data in an innocent-looking file), (3) faint shapes visible only after adjusting contrast. Test #1 finds nothing. You spend 20 minutes on #2, find nothing, and feel "it must be close". It is now #3's turn.
>
> Predict how the next 40 minutes are most likely wasted, and what you should do at minute 25 instead.

> [!check]- Answer & Why  
> **Prediction:** you work through #3 and then start inventing #4-style variants of stego, because "everything else on the list is dead."
>
> **Why:** the list was built before any evidence existed, so its order is a guess, not a proof chain. Two failures are new evidence, and they say something about the list itself: both hypotheses assumed the answer lives *inside the image data*. Treating the list as exhaustive is the trap. The 20 minutes on #2 is the second trap: "feels close" is a sensation, not an observation.
>
> **Instead:** at the box limit, stop and re-triage the whole set. Sweep the dimensions again (representation, encoding, state, timing, semantics) and ask which facts about the file you never examined.

### Conceptual Why + Worked Example

**Why the rule works.** Each hypothesis has a prior, your belief before testing. The ranking encodes those priors, and a failed experiment changes them. Moving mechanically to the next line ignores that update. Two dead ends is the threshold because one failure is ordinary (your top guess was wrong), while two suggest the whole list shares a hidden assumption. The box exists because a promising-feeling hypothesis can absorb unlimited time without ever producing a decisive result.

**Artifact:** `dolls.jpg`, picoCTF 2019 "Matryoshka doll" (retired, public in picoGym). `[Unverified: year and category recalled from memory; confirm in the archive.]` For this exercise, hide the category tag. The category-less framing is what makes the dimension sweep necessary.

**Setup (Debian 12, `debian:12`).**

```bash
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y file unzip binutils xxd libimage-exiftool-perl steghide
dpkg-query -W -f='${Package} ${Version}\n' file unzip binutils xxd libimage-exiftool-perl steghide
```

Record the `dpkg-query` output in your log; it is your version pin. All packages are free. Nothing here needs hardware or a licence.

**Step 1: Triage (10-minute budget).**

```bash
file dolls.jpg
ls -l dolls.jpg
exiftool dolls.jpg
strings -n 8 dolls.jpg | head -n 40
```

Decision: you have a static file, so the **state** and **timing** dimensions are rejected immediately (no process to reset or time). That leaves three dimensions:

| # | Hypothesis | Dimension | Experiment | Cost | Box | Kill condition |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | Plain text in metadata or strings | representation | the `exiftool` and `strings` output above | 2 min | 5 min | no field or line beyond tool boilerplate |
| H2 | Data hidden in the image data with a stego tool | encoding | `steghide extract -sf dolls.jpg -p ""` | 5 min | 15 min | extraction succeeds, or box expires |
| H3 | Faint shapes in the picture | semantics | channel and contrast inspection in an image viewer | 10 min | 30 min, capped at 30 | nothing found after systematic channel passes |

Rejected for H2: `zsteg`, which handles PNG and BMP rather than JPEG, so it fails on format grounds. `stegseek` wordlist cracking is also rejected, because it has no natural stopping point and invites an open-ended time sink.

**Step 2: Dead end 1 (H1).** *Decision rule:* look in EXIF fields such as Comment, Artist and Description for anything that is not camera or software boilerplate. If none, record "H1 killed: no non-boilerplate fields". Public write-ups recall nothing useful here `[Unverified]`, so confirm with your own output.

**Step 3: Dead end 2 (H2).** The empty-passphrase `steghide` run has a built-in weakness. As I recall, its failure message is the same whether there is no payload or the passphrase was wrong `[Unverified: wording]`, so a failure cannot *kill* H2, only *park* it. Log it as "H2 parked at box expiry: negative result ambiguous". **Dead ends = 2. Stop.** Do *not* open H3.

**Step 4: Re-triage (10 minutes).**

1. **List what both dead ends assumed:** the payload lives inside the image data.
2. **Name what you never examined:** the file's true structure beyond its first bytes. Your `strings … | head` only showed the beginning.
3. **Sweep the representation dimension for a file-within-a-file:** extra bytes after the image's end marker (a JPEG declares where the image stops; a reader ignores whatever follows).
4. **Add at least one hypothesis not on the old list.** If you only reshuffled, you have not re-triaged. New list: **H4**, a container appended after the image.

**Step 5: Cheapest discriminating experiment for H4.**

```bash
unzip -l dolls.jpg
```

Why `unzip`: ZIP readers locate the archive's table of contents (the *central directory*) at the **end** of the file, so a JPEG with a ZIP appended still lists. *Decision rule:* a member listing confirms H4. Unzip may warn about extra bytes at the start (exact wording `[Unverified]`), but listing members is the signal. "End-of-central-directory signature not found" kills H4 in one command. Rejected: `binwalk`, which is heavier and prone to false-positive signatures in compressed image data. `unzip` does a strict parse.

**Step 6: Resolve.** Extract with `unzip -o dolls.jpg -d L1`, then run `find L1 -type f`. Triage each extracted file as a *new* artifact. Per public write-ups, the extracted images repeat the same structure for several layers before a text file appears `[Unverified: layer count and filenames]`. Repeat `unzip -l` until it fails; that failure is your stopping condition. Writing a loop for ≤5 layers is a Tier-3 job (30-minute box) and is not worth it `[Inference]`.

**The wrong hypothesis (H2) and its lesson.** H2 was never directly killed. It stopped mattering when H4 accounted for the file. **Misconception corrected:** "H1 and H3 or H2 dead, so the remaining one is right." The truth was not on the list at all.

### Faded Example

**Artifact:** `tftp.pcapng`, picoCTF 2021 "Trivial Flag Transfer Protocol" (retired, public in picoGym) `[Unverified: year recalled]`. A pcap is a recorded network capture.

```bash
DEBIAN_FRONTEND=noninteractive apt-get install -y tshark
tshark -r tftp.pcapng -q -z io,phs
tshark -r tftp.pcapng --export-objects tftp,out
```

| # | Hypothesis | Experiment | Cost | Box |
| --- | --- | --- | --- | --- |
| H1 | Flag-shaped text is visible in the raw bytes | `strings` on the capture | 1 min | 5 min |
| H2 | An HTTP or TLS session holds the flag | first look at which protocols appear | 3 min | 9 min |
| H3 | Payload bytes need decoding (base64 or XOR) | script a decoder | 10 min | **(a) ___** |

Suppose H1 and H2 both die inside their boxes.

> [!question] Faded Example  
> (a) Fill H3's box using the formula.  
> (b) State the residual fact the dead ends leave unexplained.  
> (c) Name the single cheapest experiment from the commands above and the decision rule it gives.  
> (d) What do you do with each file the experiment yields?

> [!check]- Answer & Why  
> **(a)** $\max(5, 3 \times 10) = 30$ minutes, which is already at the cap. But the rule says you should not reach H3 at all, because dead ends = 2.
>
> **(b)** Something *was* transmitted, since the capture is not empty, yet no flag-shaped text and no web session appeared. The dead ends assumed the flag is visible content rather than a transferred *object*.
>
> **(c)** `tshark -r tftp.pcapng -q -z io,phs` prints the protocol hierarchy in one command. If a file-transfer protocol appears, that confirms H4 ("files were transferred; reassemble them"). If the capture holds only protocols you already ruled out, the new hypothesis is dead too and the new list needs another sweep.
>
> **(d)** Treat each exported file as a new artifact with its own triage. Do not guess contents. Public write-ups recall a rotation cipher and a stego step `[Unverified]`; verify against your own output. This is the same move as Matryoshka: new structure, same procedure.

### Boundary Conditions & Failure Modes

- **No list exists.** The rule needs a hypothesis set. With one idea, run the artifact triage checklist first.
- **Re-triage that only reshuffles.** If your rebuilt list contains no hypothesis you did not hold before, the 10 minutes were wasted. Go back to the residual facts and sweep the dimensions again.
- **Unconfirmable negatives.** Passphrase-protected or probabilistic tests (like the `steghide` run) can only *park*. Log them honestly and do not claim a kill.
- **Interactive or rate-limited targets.** A box in minutes is wrong when each attempt changes state or burns a limited allowance. Box in *attempts* instead, set before you start.
- **Box renewal creep.** Renewing more than once, or without a named observation, restores the problem the box was meant to solve.
- **Parked ≠ killed.** A parked hypothesis can return in re-triage with a new experiment. Do not delete it.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check  
> **Part A (unassisted).** A constructed scenario (no archive entry; decision practice only): a remote service prints a prompt, accepts one line, and answers either "Illegal" or a number. Your list: (H1) it is a restricted Python `eval` jail, box 15 min; (H2) it applies a hidden numeric transform to your input, box 10 min; (H3) its response time depends on the input. You spent 25 minutes on jail-bypass tricks (H1). Then you spent 10 minutes on H2 and got no pattern. Decide your next move and what the new list must contain.
>
> **Part B (transfer).** At minute 14 of H1's 15-minute box, a teammate says "give it ten more, I have a good feeling." What do you ask, and what are the allowed outcomes?

> [!check]- Answer & Why  
> **Part A.** H1 overran its box by 10 minutes, which is a process failure to log. Count it as dead end 1 (parked). H2's expiry is dead end 2. **Stop and re-triage.** Do not move to H3 by default. First review the evidence: the "Illegal" responses are themselves data about *which inputs are rejected*. Per the boundary-probe-before-bypass discipline from CTF06, you skipped mapping that boundary before attempting bypasses. The new list must include at least one hypothesis not previously held, for example: the service filters on character set, so classify rejected inputs first (a minimal-pair probing design); or the answers are stateful. H3 may stay, but only because it is cheap, not because it is next.
>
> **Part B.** Ask: "What new observation, not a feeling, raises H1's odds?" If your teammate can name one, for example an input that changed the response class in a way the jail hypothesis predicts, allow one renewal of half the box (7.5 minutes). If not, the box expires on schedule and you log a verdict. Feelings fail because they cannot distinguish a near miss from a dead end, and that is exactly what boxes are for.

### Retention Anchors

**Decision triggers**

- Before any experiment: write the box. After any box: write the verdict (killed or parked).
- Two dead ends: stop, and rebuild the *whole* set, not the next line.
- Box renewal only with a named new observation, once, at half length.

**Invariants**

- A ranked list is a set of guesses made before evidence; it is not exhaustive and not a chain.
- A re-triage that produces no new hypothesis has not happened.
- Every extracted artifact is a new triage, not a continuation of the old one.

**Common error traps**

- "Everything above it failed, so the next one must be right" (treating the list as exhaustive).
- "Feels close" as a reason to exceed the box.
- Logging a parked, ambiguous negative as a kill.
- Triage that never checks the *end* of the file or the *true* format.

**Next:** ch05.it04 walks one full cold-artifact-to-resolution case under these rules.
