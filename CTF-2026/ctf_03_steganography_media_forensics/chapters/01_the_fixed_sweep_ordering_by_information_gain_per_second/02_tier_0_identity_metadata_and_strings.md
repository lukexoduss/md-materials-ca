## Tier 0: Identity, Metadata, and Strings

### Advance Organizer

**Goal.** Take any unknown media file and, within 10 minutes, run four probes in a fixed order: `file`, `sha256sum`, `exiftool`, `strings`. Write a reason before each one, and say in advance which result would change your plan.

**Quick refreshers.**

- *Magic bytes* (CTF01): the first few bytes of a file name its real format.
- *Evidence-safe lab* (ch00.it01): the sample sits on a read-only mount, and you record its sha256 before and after.
- *Cost/yield ordering* (ch01.it01): run cheap probes that could settle a question first. A tool run with no stated reason is "roulette".

**New words, defined once.**

- **Metadata** is data *about* the file, not the picture or sound itself (camera model, author, comment). It lives in labelled fields.
- **ASCII text** stores one byte per character.
- **UTF-16LE** stores two bytes per character, low byte first. For plain English letters the second byte is `00`.
- A **minimum length** tells `strings` to print only runs of at least *N* readable characters in a row.

**Lab record.** I ran everything below on Ubuntu 24.04.5 LTS, on copies of the samples rather than through a read-only mount. On a pinned Debian/Kali image the packages are `file`, `binutils`, and `libimage-exiftool-perl`. I observed `file-5.45`, GNU `strings` 2.42, and `exiftool` 12.76 (`libimage-exiftool-perl 12.76+dfsg-1`). Versions on your image may differ, so put `exiftool -ver` in your transcript. All tools are free.

**Retired samples (picoCTF 2019, public writeup repo `s4lm0n-m4k1/picoCTF2019_writeup`, folder `Forensics/`):**

| Challenge | File | sha256 (as I observed) |
| --- | --- | --- |
| Glory of the Garden | `garden.jpg` | `f562d5fb39e62ffc7fc574ea3832b906cb85ddbdb9c3ff2e6c1fc5c73d39eb1f` |
| So Meta | `pico_img.png` | `5170fb84a31a706e351a48483559885adbc3ca1203bcb3c566dc8697ef0091f5` |
| What Lies Within | `buildings.png` | `9f5f284e29a89d2ccf112795490ea635acc9fd1e1f6999324142e4e93a77655a` |
| unzip | `flag.zip` | `01458267c840a087904142c0c3358ceca70179debe723b6f40e0ae0fc000342a` |

`[Unverified]` I did not download these from the official picoGym page. `buildings.png` has the same hash in two independent repos, but compare all four hashes with your own download.

---

> [!question] Entry Prediction  
> A teammate says: "I ran `exiftool` on `garden.jpg`. It printed dozens of fields, nothing suspicious, so the file is clean." Is that conclusion safe? If not, what single cheap command comes next, and what reason would you write before running it?

> [!check]- Answer & Why  
> It is not safe. `exiftool` only reports *labelled fields* it knows how to read. Text sitting anywhere else in the file never appears in its output. `strings` makes no assumptions about format. It prints any run of readable characters wherever it is, so it covers what `exiftool` cannot see. Reason to write: "exiftool showed only standard fields. strings is a 0.02 s probe that can find text outside any field."

---

### Conceptual Why + Worked Example

Each probe answers one question, and the order comes from cost and from what each answer unlocks.

```mermaid
flowchart TD
  A[file: what does the content say this is?] --> B[sha256sum: record identity before anything else]
  B --> C[exiftool: are there labelled metadata fields with free text?]
  C --> D[strings: is there readable text anywhere, in any field or none?]
  D --> E{Flag-shaped or plausible text found?}
  E -- yes --> F[Plausibility check, then record in hypothesis ledger]
  E -- "no: file, exiftool, strings all empty or consistent" --> G[Stop at timebox: re-triage, go to Tier 1]
```

| Step | Time on 2.3 MB `garden.jpg` (single run) | Why it sits here |
| --- | --- | --- |
| `file` | 0.00 s | Its type verdict decides how you read every later result |
| `sha256sum` | 0.01 s | Costs nothing and gives a baseline, so you can prove no tool changed the evidence |
| `exiftool` | 0.10 s | Labelled output is quick for a human to read and tells you where text lives |
| `strings` | 0.02 s | Faster to run, but noisy to read, so it comes last, after you know the type and have chosen a length |

The ordering is a judgement call: human reading time dominates machine time. That is why the fastest-running tool goes last.

#### Worked example: `garden.jpg` (Glory of the Garden)

**Step 1: `file`.** *Reason:* near-zero cost, and it checks the extension against the content.

```bash
file garden.jpg
```

```
garden.jpg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 2999x2249, components 3
```

*Decision:* the content matches `.jpg`, so there is no mismatch and no re-route. *Rejected:* trusting the extension (see the misconception below).

**Step 2: `sha256sum`.** *Reason:* record the baseline now.

```bash
sha256sum garden.jpg
# f562d5fb39e62ffc7fc574ea3832b906cb85ddbdb9c3ff2e6c1fc5c73d39eb1f  garden.jpg
```

**Step 3: `exiftool`.** *Reason:* `file` says JPEG, and JPEG files can carry labelled fields, so check them in 0.1 s.

```bash
exiftool garden.jpg
```

Trimmed excerpt (dozens of fields were printed):

```
File Type                       : JPEG
JFIF Version                    : 1.01
Profile Copyright               : Copyright (c) 1998 Hewlett-Packard Company
Profile Description             : sRGB IEC61966-2.1
Image Size                      : 2999x2249
Megapixels                      : 6.7
```

Every text-valued field was a standard HP/IEC sRGB colour-profile string. *Decision:* nothing here sends you anywhere new, and it does not clear the file either.

**Step 4: `strings`.** *Reason:* look for text outside any field. First choose a minimum length. These counts come from the same file:

| Minimum length `-n` | 4 | 8 | 16 | 32 | 57 | 58 |
| --- | --- | --- | --- | --- | --- | --- |
| Lines printed | 28584 | 594 | 12 | 8 | 1 | 0 |

At 28,584 lines you would be reading noise. At 12 lines you can read everything in seconds, so choose 16. Do not tune toward one line, because you cannot know the payload's length in advance.

```bash
strings -n 16 garden.jpg | tail -3
```

```
.IEC 61966-2.1 Default RGB colour space - sRGB
,Reference Viewing Condition in IEC61966-2.1
%&'()*456789:CDEFGHIJSTUVWXYZcdefghijstuvwxyz
Here is a flag "picoCTF{more_than_m33ts_the_3y3b7FBD20b}"
```

Where does it sit?

```bash
grep -abo 'Here is a flag' garden.jpg   # 2295134:Here is a flag
stat -c %s garden.jpg                   # 2295192
```

The text starts 58 bytes before the end of a 2,295,192-byte file.

*Plausibility check (established):* flag shape `picoCTF{…}` ✓, printable ✓, a sentence around it ✓.

**Hypothesis ledger.**

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| H1: exiftool showed nothing odd, so there is no readable text payload | `exiftool garden.jpg`: only standard colour-profile fields | `strings -n 16`: the flag line at offset 2295134 **kills H1** |

> [!tip] Misconception killed  
> *"Boring or empty `exiftool` output means no hidden text"* is false. The text here lives in a place `exiftool` does not report from.

---

#### Concept 1: extension is a label; the bytes are the truth

I made `notes.txt` by copying the real `pico_img.png` under a new name. This is a lab-built rename, not a challenge file.

```bash
cp pico_img.png notes.txt
file notes.txt
exiftool -FileType -FileTypeExtension -MIMEType notes.txt
xxd -l 16 notes.txt
```

```
notes.txt: PNG image data, 600 x 600, 8-bit/color RGB, non-interlaced
File Type                       : PNG
File Type Extension             : png
MIME Type                       : image/png
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
```

Both tools read the content, so the `.txt` name changed nothing. A retired challenge built on this idea is picoCTF 2019 "extensions". `[Unverified]` I did not have its file in this session, so I cannot show its output.

#### Concept 2: metadata carriers

| Carrier | Where it lives | Typical fields |
| --- | --- | --- |
| EXIF | Camera-style fields in JPEG/TIFF | Make, orientation, date |
| XMP | An XML text block in images and PDFs | Creator tool, document IDs |
| ID3 | Tags in MP3 audio | Title, Artist, Comment |
| Document properties | Word/PDF info fields | Author, Title, Comments |

`exiftool` reads all four. It prints the label and value, so one glance tells you which field holds free text.

#### Concept 3: `strings` flags that matter

`-n N` sets the minimum length. `-e l` and `-e b` read UTF-16 little-endian and big-endian. `-t d` prints byte offsets in decimal. Why `-e l` exists is easiest to see on a real file.

This is **not a CTF sample**. It is `pip` 24.0's bundled Windows launcher `w64.exe`, public software chosen because it holds real UTF-16LE text. Its sha256 is `7a319ffaba23a017d7b1e18ba726ba6c54c53d6446db55f92af53c279894f8ad`.

```bash
strings -n 8 w64.exe     | grep -c 'CRT not initialized'   # 0
strings -n 8 -e l w64.exe | grep -c 'CRT not initialized'  # 1
```

```
0000e3d6: 2d00 2000 4300 5200 5400 2000 6e00 6f00  -. .C.R.T. .n.o.
```

The `00` after every letter breaks the ASCII "run of readable characters", so plain `strings` misses it.

The flag can mislead you in the other direction. `strings -n 8 -e l garden.jpg` printed one line, `#(-27;@EJOTY^chmrw|`, which is punctuation soup with no words. It fails the plausibility check, so you do not chase it.

---

### Faded Example

Sample: `pico_img.png` (So Meta). Steps 1 and 2 are done for you.

```bash
file pico_img.png
# pico_img.png: PNG image data, 600 x 600, 8-bit/color RGB, non-interlaced
sha256sum pico_img.png
# 5170fb84a31a706e351a48483559885adbc3ca1203bcb3c566dc8697ef0091f5  pico_img.png
```

> [!question] Fill in Steps 3 and 4  
> (a) Write your reason for running `exiftool`, and name the one field you would read first for free text.  
> (b) Write the `strings` command you would run and your reason. How many lines of `strings -n 8` output would you expect to read, and what would you check on any hit?

> [!check]- Answer & Why  
> (a) Reason: PNG can carry labelled fields, and `exiftool` prints them in 0.1 s. Observed (trimmed):
>
> 
>
```
Software                        : Adobe ImageReady
Creator Tool                    : Adobe Photoshop CS6 (Windows)
Artist                          : picoCTF{s0_m3ta_9a16fd1d}
```
>
> `Software` and `Creator Tool` are ordinary production fields, so do not chase them. `Artist` is the free-text field that holds the flag shape. To pull just it, run `exiftool -Artist pico_img.png`. I removed one `Warning` line about the file's internal layout from this transcript. Reading it is Tier 1 material.
>
> (b) `strings -n 8 pico_img.png | tail -1`. Reason: it confirms the same text from a second, independent probe. `strings -n 8` printed 79 lines, mostly noise, so use `tail` or `grep` rather than reading it all. Observed last line: `picoCTF{s0_m3ta_9a16fd1d}`. Check flag shape, printable ratio, and magic-bytes consistency. Here the payload came from the *second* probe type, so no further tools were needed.

---

### Boundary Conditions & Failure Modes

**1. All probes consistent: `buildings.png` (What Lies Within).**

```
buildings.png: PNG image data, 657 x 438, 8-bit/color RGBA, non-interlaced
```

`exiftool` printed only structural fields (width, height, bit depth, colour type) and no text fields. `strings` at the default length printed 8,365 lines of noise, and `grep -ci pico` found 0 hits. **Decision:** stop at the timebox and go to Tier 1. This does not mean "nothing is hidden". It means Tier 0 has nothing to offer. Writeups in the repo name an LSB (least-significant-bit) technique, and it even ships a `zsteg_result.png`, but I did not reproduce that extraction here.

**2. Wrong ratio of reading to value.** Too-short minimum lengths flood you. Raise `-n` before you read.

**3. Text that exists but is not flag-shaped.** Record it in the ledger anyway as a supporting artifact for a later tier.

**4. `file` printing only `data`.** No signature matched. Use the hexdump skills from CTF01 before running any other probe.

**5. Compressed or archived wrappers.** `flag.zip` in the exit check is one example.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A: unassisted  
> Retired sample `flag.zip` (picoCTF 2019 "unzip"). Observed output, trimmed:
>
> 
>
```
flag.zip: Zip archive data, at least v2.0 to extract, compression method=deflate
File Type                       : ZIP
MIME Type                       : application/zip
Zip Compression                 : Deflated
Zip File Name                   : flag.png
```
>
> `strings -n 8` printed 9 lines: `flag.png` twice plus 7 lines of byte-noise. `strings -n 4 -e l` printed 0 lines.  
> (1) What did `file` change about your plan? (2) Is the `strings` output a payload? (3) Name the next action and the stop condition.

> [!check]- Answer & Why  
> (1) `file` revealed a Zip wrapper, not a media file, so unwrapping (CTF01 compression layers) comes before any further probing. (2) No. `flag.png` is a filename record inside the archive, and the rest is compressed noise. A name is a lead, not a payload. (3) Unzip it, then restart Tier 0 on the inner file. I did exactly that: it was `PNG image data, 1697 x 608`, sha256 `4a2590c8969363a454b3cdbad884d6282fcbd2904fae221b925f9582b74fc7d0`. Stop condition: if all three outputs on the inner file are empty or consistent, re-triage to Tier 1.

> [!question] Part B: transfer  
> You receive an unknown file `clip.mp3`. Write the four commands in order, with a one-line reason for each. Then say: why might an ID3 comment be invisible to plain `strings`, and what extra command would you run?

> [!check]- Answer & Why  
> `file clip.mp3` (does the content say audio?), `sha256sum clip.mp3` (baseline), `exiftool clip.mp3` (it reads ID3 tags as labelled fields), `strings -n 8 clip.mp3` (text outside any tag). ID3v2 allows several text encodings including UTF-16, so a comment stored that way has `00` bytes between letters and is invisible to plain `strings`. Run `strings -n 8 -e l clip.mp3` and `strings -n 8 -e b clip.mp3`, since the byte order is unknown in advance.

---

### Retention Anchors

**Decision triggers.**

- New file → `file` first. If the type does not match the extension, follow the type.
- Zip/tar/gzip verdict → unwrap first, then restart Tier 0 on the inner file.
- A hit that looks flag-shaped → run the plausibility check, then log the supporting artifact.
- 10 minutes spent, or `file`, `exiftool`, and `strings` all empty or consistent → stop and go to Tier 1. Do not linger.

**Invariants.**

- A reason is written before each tool runs. No reason means roulette.
- Hash the evidence before probing it.
- A missing field is not a missing payload.

**Common error traps.**

- Concluding "clean" because `exiftool` was boring (`garden.jpg` kills this).
- Reading 28,584 lines instead of raising `-n`.
- Forgetting `-e l`, so UTF-16 text is missed (`w64.exe` shows this).
- Chasing a UTF-16 hit that is punctuation soup, as in `garden.jpg`.
