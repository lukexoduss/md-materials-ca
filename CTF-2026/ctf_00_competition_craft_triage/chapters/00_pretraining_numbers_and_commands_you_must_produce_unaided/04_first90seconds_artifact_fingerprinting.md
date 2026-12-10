## First-90-Seconds Artifact Fingerprinting

### Advance Organizer

**Goal.** Take an unknown downloaded file, which we'll call an *artifact*, and say what it is and what it is not in about 90 seconds. You do this with three probes that never open the file as a picture or program, and one listing step that never writes to disk. The output is a one-line fingerprint and a scored go/no-go.

**Refresher (Read a terminal and edit a file).** You can `cd` into a directory, run a command, read its output, and save a note in a text file.

**New terms, defined once:**

| Term | Meaning |
| --- | --- |
| **Magic bytes** | The first few bytes a file format starts with, like a signature. PNG begins `89 50 4E 47 0D 0A 1A 0A`. A ZIP entry begins with `50 4B 03 04` (the letters `PK`). |
| **Hex dump** | A view of raw bytes as hexadecimal pairs next to their text characters. `xxd` makes one. |
| **Offset** | How many bytes from the start of the file a thing sits. Offset 0 is the first byte. |
| **Archive** | A file that holds other files, such as ZIP or TAR. |

**When this applies.** Any time you hold a downloaded file and don't yet know what it is. Do it before you open, run, or extract anything.

**Safety.** Work in a throwaway directory such as `~/ctf/ch00-it04/`, ideally inside a VM. These probes only read bytes. They never execute the file.

> [!question] Entry Prediction  
> You download a file named `dolls.jpg`. The naive plan is to double-click it, see a picture, and conclude "it's a JPEG photo." Name two things that could be wrong with that plan, and one command that would show it.

> [!check]- Answer & Why
>
> 1. **The extension is a label someone typed, not a measurement.** A name can be changed in one second, and the bytes inside don't change when it is. `file dolls.jpg` reads the bytes and reports what they say.
> 2. **A picture that opens fine tells you nothing about what comes after it.** Viewers draw the image and ignore anything beyond where the image data ends. Extra data can sit there unseen. Looking at the end of the file (`strings`, `unzip -l`) is the only way to learn about it.
>
> Opening the file answers "does it display?" The probes answer "what is it made of?"

### Conceptual Why + Worked Example

**Why three cheap probes work.** Each one asks a different question of the same bytes, so a lie in one place is caught by another.

- `file` asks what the header *claims* the file is.
- `xxd | head` shows you the header bytes yourself, so you can check that claim.
- `strings` prints runs of readable characters, which exposes names and text the format stores in plain view.
- `unzip -l` and `tar -tf` list what an archive contains without extracting it.

> [!warning] Provenance of this example (read before running)
>
> - **Artifact.** The "Matryoshka doll" image from picoCTF, file `dolls.jpg`. Your packet labels it picoCTF 2019, but the public writeups I found file it under **picoCTF 2021**. One writeup links to a repository path dated 2021-03-picoCTF. [Inference] The 2019 label looks like an error, so treat it as unconfirmed.
> - **Output.** This stage **did not download or run anything on the artifact**. The numbers below come from published writeups, each cited and attributed. Lines labelled "predicted" follow from the file-format specifications. I did not capture them, so run the commands yourself and record what you see.
> - **Flags.** I print none. [Confirmed] Published writeups disagree on the final text, so don't copy flag strings from anywhere. Two writeups report different final values for what looks like the same challenge.
> - **Hosting.** [Unverified] I didn't check whether picoCTF still hosts the file. [ctftime.org +2](https://ctftime.org/writeup/28926)

**Setup (Debian or Kali, all free, no hardware).**

```bash
# Base image: Debian/Kali (current stable or rolling). Versions NOT captured by this stage:
sudo apt install -y file binutils unzip xxd     # `strings` ships in binutils; on older Debian, xxd ships in vim-common [Unverified]
dpkg-query -W file binutils unzip xxd           # record the four version strings in your notes
mkdir -p ~/ctf/ch00-it04 && cd ~/ctf/ch00-it04  # put dolls.jpg here; never run it
```

**Probe 1: what does the header claim?**

```bash
file dolls.jpg
```

A 2026 writeup reports that `file` called this artifact a PNG image, 594 x 1104, 8-bit/color RGBA, in a WSL environment. That is a second-hand report, not my capture. It already contradicts the name. [ithome](https://ithelp.ithome.com.tw/articles/10416086)

**Probe 2: do the first bytes agree?**

```bash
xxd dolls.jpg | head -n 2
```

Predicted first line, from the PNG specification [Confirmed for any valid PNG, not captured from this file]:

```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
```

`89 50 4E 47` is the PNG signature. A JPEG would instead begin `ff d8 ff`. The header bytes and `file` agree, so the extension is the odd one out.

**Probe 3: is anything readable near the end?** The head of a file can look ordinary while the interesting part sits further in. Sample both ends:

```bash
strings -n 8 dolls.jpg | head -n 5
strings -n 8 dolls.jpg | tail -n 5
```

[Inference] The head shows PNG chunk names. The tail may show a file name stored inside a ZIP, because ZIP stores entry names as plain text. Compressed data can also produce random junk strings, so treat anything you see as a lead to check, not an answer.

#### Where the lead is

A writeup that scanned this file reported a ZIP archive starting at offset 272492 (0x4286C), holding one entry named `base_images/2_c.jpg`. It gave that entry a compressed size of 378954 bytes and an uncompressed size of 383940. It reported the end-of-ZIP marker at offset 651612. That tool was `binwalk`, which this unit does not teach. You can reproduce the same finding with tools you do know. [ctftime](https://ctftime.org/writeup/28926)

**Probe 4: list before extracting.**

```bash
unzip -l dolls.jpg
```

[Inference] Info-ZIP `unzip` locates a ZIP by searching from the end of the file. It should list one entry, `base_images/2_c.jpg`. It will probably warn about extra bytes at the beginning, which are the PNG. Record the warning verbatim.

To check the boundary, dump the bytes where the PNG should end and the ZIP begin. `xxd -s` starts at an offset (in decimal here), and `-l` limits how many bytes to show:

```bash
xxd -s 272480 -l 20 dolls.jpg
```

Predicted: `0000 0000 4945 4e44 ae42 6082` (the PNG's final `IEND` chunk, whose checksum is a fixed constant) followed by `504b 0304` (`PK`). The 12 bytes before the ZIP offset are the whole `IEND` chunk. [Inference] The offset comes from the writeup, so verify yours.

> [!info] Mermaid: probe order and the stop rule
>
> 
>
```mermaid
flowchart TD
  A[Unopened downloaded file] --> B[file: what does the header claim?]
  B --> C[xxd head: do the first bytes agree?]
  C --> D[strings head and tail: readable names?]
  D --> E[unzip -l or tar -tf: listable archive?]
  E --> F{Do all four probes agree?}
  F -->|yes| G[Write one-line fingerprint, then score it]
  F -->|no| H[Record the disagreement, stop, re-triage]
```

#### Decision, not just action

| Observation | Rules out | Leaves open |
| --- | --- | --- |
| `file`: PNG, 594 x 1104 (reported) | "It's a JPEG"; trusting the extension | Whether anything else is inside |
| `xxd`: starts `89 50 4E 47` (predicted) | A faked `file` result; JPEG | Data placed after the image |
| `strings` tail: names near the end (predicted) | "Just a plain picture" | Whether names are real or noise |
| `unzip -l`: one entry, `base_images/2_c.jpg` (predicted) | "No hidden archive" | What that inner file is, and whether it nests further |

**Alternatives rejected.**

- *Open it in an image viewer:* it displays fine and shows nothing about the tail.
- *Extract immediately:* it writes unknown files to disk before you know what they are. That is slower to undo and riskier.

**One wrong hypothesis, killed.** *"It's a JPEG because the name says so."* Probes 1 and 2 kill it with two independent signals. It is the misconception the extension-trust trap produces.

**Second trap: strings is not the answer.** A readable string such as a file name feels like progress. It is a lead that tells you where to look, not a result. `base_images/2_c.jpg` names the next step. It does not complete anything.

**Fingerprint, one line:**

```text
dolls.jpg = PNG (594x1104) + ZIP appended from offset 272492; inner entry base_images/2_c.jpg; NOT a JPEG; inner contents unknown.
```

#### Score and timebox

**Timebox.** The four probes take about 90 seconds once practised. Allow **5 minutes** the first few times. **Stop and re-triage if** 90 seconds pass with no fingerprint (at novice speed, 5 minutes), or if any two probes disagree (for example `file` says PNG but `xxd` shows `ff d8 ff`). Write the disagreement in your notes and do not chase it.

**Scored decision.** Use the expected-value arithmetic you already know, with a made-up value of $V = 100$ (a stand-in unit, not this challenge's real worth). Before probing, you can only say "unknown file": $p = 0.1$. The fingerprint is a cue that the next step is clear and cheap, so adjust one coarse step to $p = 0.5$. With 20 minutes budgeted:

$$
\text{rate} = \frac{p \times V}{\text{minutes}} = \frac{0.5 \times 100}{20} = 2.5 \text{ per minute}
$$

**Go** if no other item on your list beats 2.5 per minute. **Kill criterion:** drop it if the next 20 minutes yield no new named artifact.

### Faded Example

Use the reported numbers from the second layer. The writeup scanned `2_c.jpg` and reported a ZIP at offset 187707 (0x2DD3B) with entry `base_images/3_c.jpg`, compressed size 196045 and uncompressed size 201447. It reported end-of-ZIP markers at offsets 383807 and 383918. The first layer reported `2_c.jpg` at 383940 bytes uncompressed. [ctftime](https://ctftime.org/writeup/28926)

Fill the blanks:

1. File size of `2_c.jpg` ≈ last marker offset + 22 = **___**.
2. Tail length from the ZIP start = size − 187707 = **___**.
3. Gap versus the compressed size 196045 = **___** bytes, which is **___** % of the tail.
4. What does that gap say about hidden extras, and what do you write as the fingerprint?

> [!question] Fill in the four blanks, then open the answer.

> [!check]- Answer & Why
>
> 1. $383918 + 22 = 383940$. It matches the 383940 reported for the layer-1 entry, so the numbers agree.
> 2. $383940 - 187707 = 196233$ bytes.
> 3. $196233 - 196045 = 188$ bytes, and $188 / 196233 \approx 0.096\%$.
> 4. The tail is almost exactly one compressed entry plus a small amount of ZIP bookkeeping, so nothing large hides beside it. [Inference] The same 188-byte overhead appears in layer 1, because $651634 - 272492 - 378954 = 188$ (using 651612 + 22 as the file end). The fingerprint is: *`2_c.jpg` = image + ZIP appended from 187707; entry `base_images/3_c.jpg`; same shape as layer 1.*
>
> **Why this matters.** Arithmetic on offsets and sizes checks your fingerprint without any more tools. Mismatches would be a re-triage signal. I don't explain the 188 bytes, and I don't claim to.

### Boundary Conditions & Failure Modes

- **Probes disagree.** `file` says one thing and `xxd` shows another. Stop, record both outputs, and re-triage. Do not spend minutes on which is right.
- **`strings | head` is blind to the tail.** In this example the ZIP starts about 42% of the way in ($272492 / 651634$). That is why Probe 3 samples the tail as well.
- **`file` says only "data".** The format has no recognised signature. The fingerprint becomes "unrecognised header", and you move on if the rate isn't worth it.
- **Compressed archives.** For `.tar.gz`, `file` reports a gzip header. `tar -tf archive.tar.gz` still lists the contents. [Inference] Check the command against your own sample.
- **Listing is not extraction.** Before extracting, read the names. Look for paths starting `/` or containing `../`, and check total uncompressed size against the compressed size. A huge ratio is a warning sign.
- **Password-protected archives.** Listing may still work while extraction asks for a key. That is a different problem for a later unit.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Your probes on a downloaded file report: `file` → PNG image; `xxd | head` → `89 50 4e 47`; `unzip -l` → lists `base_images/2_c.jpg` (with an extra-bytes warning). Write the fingerprint line, name what the probes ruled out and what they left open, and state the stop condition and score decision using $V = 100$, $p = 0.5$, 20 minutes.

> [!check]- Answer & Why  
> **Fingerprint:** PNG + appended ZIP, entry `base_images/2_c.jpg`, inner contents unknown.  
> **Ruled out:** trusting the extension; "plain image only."  
> **Left open:** what is inside the inner file, and whether it nests further.  
> **Stop condition:** probes disagree, or more than 90 seconds (5 minutes at novice pace) without a fingerprint.  
> **Score:** $0.5 \times 100 / 20 = 2.5$ per minute. Go if nothing better beats it.
>
> The key habit is separating "named" from "solved."

> [!question] Transfer (constructed premise; this is not a captured output)  
> Suppose `file thing.pdf` reports *POSIX tar archive*. Which listing command do you run before extracting, what do you check in the listing, and what would count as "probes disagree"?

> [!check]- Answer & Why  
> Run `tar -tf thing.pdf`. Check for absolute paths, `../` segments, and suspicious sizes. A disagreement would be, for example, `xxd` showing a `%PDF` header while `file` says tar. Record it and re-triage. The extension is a label, so the bytes decide.

### Retention Anchors

**Decision triggers**

- New file → `file`, then `xxd | head -n 2`, then `strings` at both ends, then list the archive. Do all of it before opening anything.
- Probes disagree → write it down and stop.
- A readable string → a lead, not the answer.

**Invariants**

- The extension is a label. The first bytes are a measurement.
- List before you extract.
- Every procedure ends in a score: $\text{rate} = (p \times V)/\text{minutes}$.

**Error traps**

- Trusting `.jpg` in the name.
- Treating a name you found in `strings` as completion.
- Running `strings | head` only and never looking at the tail.
- Copying flag strings from public writeups. They disagree with each other, and they aren't your result.