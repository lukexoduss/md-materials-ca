# CTF 03 — Steganography & Media Forensics

## Syllabus

### Pretraining: Lab, Bits, Headers, Entropy, Frequency, Ledger
- Evidence-Safe Forensic Lab
- Bit Masks, Shifts, and Bit Planes (Produced, Not Read)
- Reading a Binary Header by Offset
- Entropy and Observed-vs-Expected Counting
- Frequency Intuition: Sampling, Sines, Spectrograms
- Hypothesis Ledger and Timebox Discipline

### The Fixed Sweep: Ordering by Information Gain per Second
- Why Roulette Fails: Cost/Yield Ordering
- Tier 0: Identity, Metadata, and Strings
- Tier 1: Structure and Size Consistency
- Reading Null Results and Choosing the Next Branch

### Container Anatomy: Data Hidden in File Structure
- PNG Chunks and the IEND Boundary
- JPEG Marker Segments and the EOI Trap
- Polyglots: ZIP Read From the End
- Carving by Offset and Validating by Re-parse
- Tampered Headers: IHDR Dimensions and CRC Repair

### Image Pixel Domain: LSB in Lossless Carriers
- LSB Embedding Mechanics and a Self-Written Extractor
- Bit-Plane Inspection
- Statistical Detection of LSB Replacement
- Bounded Parameter Search with a Plausibility Oracle
- Palette and Alpha Carriers

### JPEG and the Lossy Domain
- Why Pixel LSB Does Not Survive JPEG
- Coefficient-Domain Embedding Families and Their Signals
- Passphrase-Gated Extraction Within a Timebox
- Error Level Analysis: What It Can and Cannot Tell You

### Audio Carriers: Structure, Spectrogram, Samples, Signals
- WAV/RIFF Structure and Sample Encoding
- Reading a Spectrogram
- Sample-LSB, Channel Difference, and Playback Transforms
- Encoded Signals: DTMF, Morse, and SSTV

### Documents: PDF, OOXML, and Text-Level Hiding
- PDF Object Model and Incremental Updates
- Hidden Content in PDFs: Revisions, Invisible Text, Attachments
- OOXML Documents as ZIP of Parts
- Whitespace and Zero-Width Unicode Channels

### Integrated Sweep: Dispatch, Recursion, and Unaided Production
- Writing the Fixed Sweep Table
- Branch Dispatch and Nested Carriers
- Timed Unassisted Sweep on Retired Material
- Unaided Production Check: Rebuild the Extractors

---

# Pretraining: Lab, Bits, Headers, Entropy, Frequency, Ledger

## Evidence-Safe Forensic Lab

## Evidence-Safe Forensic Lab

### Advance Organizer

**Goal.** Build a repeatable analysis lab and prove that it never changes the evidence. By the end you can:

- build a container from a pinned base image
- mount a sample read-only
- show with a hash that the sample's bytes are identical before and after
- keep a transcript that someone else can replay

**Prerequisite refresher (shell and containers).** `docker run` starts a throwaway isolated Linux environment (a *container*) from a saved template (an *image*). A pipe `|` feeds one command's output into the next. A redirect `>` writes output to a file. Every command ends with an *exit code*, where `0` means success and anything else means failure.

**Three new ideas, each defined where it first appears:**

1. A pinned base image with versioned package installs
2. A read-only evidence mount with a sha256 before and after
3. A command-and-output transcript as the unit of record

**When this applies.** Use it before touching any media file in this course. Every later technique runs inside this lab.

**Timebox.** 25 minutes for a novice. **Stop and re-triage if** the build is not working after 10 minutes. Check the mirror (the server `apt` downloads packages from) and your network or proxy settings *before* you change tools or distro.

---

> [!question] Entry Prediction  
> A teammate installs forensic tools straight onto their laptop with `apt install`, runs a "read-only" tool on `~/Downloads/sample.bin`, and writes "found it" in the team chat. Two weeks later you try to reproduce their result. Name at least **two** different things that could make your run differ from theirs, or make their evidence invalid.

> [!check]- Answer & Why
>
> 1. **Their tool versions are unknown.** `apt install` takes whatever version the mirror serves that day. Tool output can change between versions, so you cannot tell whether a difference is real.
> 2. **The sample may have been modified.** Some tools write files next to their input, or repair a file in place. Without a hash taken before the first tool ran, nobody can show the bytes are still the original.
> 3. **The command history is gone.** Shell history on a laptop is incomplete and holds no outputs.
>
> The lab is built so that each of these three problems has a recorded, checkable answer.

---

### Conceptual Why + Worked Example

#### Why each piece exists

| Piece | What it is | The failure it prevents |
| --- | --- | --- |
| **sha256** | A *hash*: a 64-character fingerprint computed from every byte of a file. Change one byte and the whole fingerprint changes. | You cannot prove "unchanged" by looking at a file. You can prove it by comparing fingerprints. |
| **Pinned base image** | The starting template, named by its *digest* (a sha256 of the image itself) rather than a name like `latest` that moves over time. | Two people building "the same" lab get different tool versions. |
| **Versioned package installs** | `apt-get install file=<version>` instead of `apt-get install file`. | Silent version drift between builds. |
| **Read-only mount (`:ro`)** | The kernel refuses every write to the mounted folder. | A tool damaging the evidence by accident. |
| **Transcript** | A text file with the image digest, package versions, and for each command its reason, command line, and observed output. | "It worked on my machine" claims nobody can check. |

#### Structure of the lab

```mermaid
flowchart LR
  H["Host: evidence/ (original) + work/sha256.before"] -->|"mounted :ro"| C["Container from pinned image digest"]
  C -->|"writes only here"| W["Host: work/ (transcript, outputs)"]
  H --> V{"sha256sum -c after the run"}
  V -->|"OK"| P["Evidence unchanged: keep going"]
  V -->|"FAILED"| X["Stop: restore from the original download, note which command wrote"]
```

Evidence goes in through a door that only opens inward. Anything the tools produce goes out through a different folder.

> [!note] Provenance of this example  
> I built the sample below with a shell command instead of downloading a retired challenge file, because the lab, not the sample, is what is being learned. **Every hash and `xxd`/`file` output shown was produced by actually running the command**, on an Ubuntu 24.04 machine with coreutils 9.4. Hash values depend only on the bytes, so they are identical on Debian. I could **not** pull a Debian image here, so the base-image digest and package versions are marked `<yours>`. You must run those commands and paste what you see. Never copy a version string from someone else's transcript. To practise on a real artifact, drop any retired, publicly archived sample (for example from a retired picoCTF challenge) into `evidence/` and repeat the same steps. Nothing below changes.

#### Worked example, step by step

**Step 1. Create the evidence and fingerprint it on the host, before any tool touches it.**

*Why first:* the "before" hash must come from the original bytes, outside the container, so no container tool could have affected it.

```bash
# Host shell. Needs: docker, coreutils (sha256sum).
mkdir -p evidence work
printf 'DRILL-SAMPLE-0001\n' > evidence/sample.bin
( cd evidence && sha256sum sample.bin ) | tee work/sha256.before
```

Observed output (run, not invented):

```
5d7fb98b2ca78baed10ab2eace18a5feccfd310775d6723c7049e7f0fe6964e9  sample.bin
```

*Why `cd evidence` first:* the hash line stores the file name. Using a bare name means the later check works from any place the file is mounted.

**Step 2. Find the base image's digest.**

*Alternatives rejected:*

- `FROM debian:latest` moves over time.
- `FROM debian:bookworm-slim` also moves, because a tag can be re-pointed at a new build.
- A digest names exactly one image forever.

```bash
# Host shell.
docker pull debian:bookworm-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:bookworm-slim
```

Observed output: `debian@sha256:<yours: 64 hex characters>` — **[Unverified here: run it and record yours]**.

For a Kali lab, substitute `kalilinux/kali-rolling`. Kali rolls forward daily, so the digest is the *only* thing that makes it reproducible.

**Step 3. Discover the package versions that digest offers, then pin them.**

*Why discover first:* a pin is only valid if that exact version exists in the image's package index.

```bash
# Host shell. Base: debian@sha256:<yours>
docker run --rm debian@sha256:<yours> sh -c \
  'apt-get update -qq && apt-cache policy file xxd'
```

Observed output: for each package, a line `Candidate: <version>` — **[Unverified here: record yours]**.

**Step 4. Build the image with those versions.**

```dockerfile
# Dockerfile. Base: Debian (pinned by digest).
FROM debian@sha256:<yours>
RUN apt-get update \
 && apt-get install -y --no-install-recommends file=<version-from-step-3> xxd=<version-from-step-3> \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t forensic-lab:ctf03 .
```

Both `file` and `xxd` are free and open source. If you later meet a licensed hex editor such as 010 Editor, the free equivalent is `xxd` (command line) or ImHex (graphical).

**Step 5. Run the analysis with the evidence read-only and the network off.**

*Why `--network none`:* analysis never needs the internet. This also stops any tool from phoning home with your sample.

```bash
docker run --rm --network none \
  -v "$PWD/evidence:/evidence:ro" \
  -v "$PWD/work:/work" \
  forensic-lab:ctf03 \
  sh -c 'sha256sum /evidence/sample.bin; file /evidence/sample.bin; xxd -l 32 /evidence/sample.bin'
```

Observed output (hashes and bytes are byte-determined):

```
5d7fb98b2ca78baed10ab2eace18a5feccfd310775d6723c7049e7f0fe6964e9  /evidence/sample.bin
/evidence/sample.bin: ASCII text
00000000: 4452 494c 4c2d 5341 4d50 4c45 2d30 3030  DRILL-SAMPLE-000
00000010: 310a                                     1.
```

You know hexdumps from CTF01. Here `44 52 49 4c 4c` spells `DRILL`, and the final `0a` is the newline. The exact wording of `file`'s answer comes from a rules database that can change between releases. **[Inference]** This is one reason the image is pinned.

**Step 6. Prove the evidence did not change.**

```bash
( cd evidence && sha256sum -c ../work/sha256.before )
```

Observed output:

```
sample.bin: OK
```

**Step 7. Write the transcript.** This is the unit of record. Save it in `work/transcript.txt`.

```
IMAGE:    debian@sha256:<yours>   (tag forensic-lab:ctf03)
PACKAGES: <output of: dpkg-query -W -f='${Package} ${Version}\n' file xxd>
SAMPLE:   sample.bin  sha256 5d7fb98b2ca78baed10ab2eace18a5feccfd310775d6723c7049e7f0fe6964e9

WHY:     confirm the container sees the same bytes I fingerprinted on the host
CMD:     sha256sum /evidence/sample.bin
OUTPUT:  5d7fb98b...64e9  /evidence/sample.bin

WHY:     identify the file type from its signature (CTF01 skill)
CMD:     file /evidence/sample.bin
OUTPUT:  /evidence/sample.bin: ASCII text

AFTER:   sha256sum -c  ->  sample.bin: OK
```

The `WHY` line is mandatory. If you cannot write a reason for a command, do not run it yet.

---

### The wrong hypothesis this unit kills

> **Wrong hypothesis:** "A tool that only *reads* a file cannot change it, so hashing is paperwork."
>
> **Evidence that kills it:** some tools have repair or extract modes that write output beside their input (for example `binwalk -e` creates a `_<name>.extracted` folder in the directory where it is run), or modify the input in place. You cannot tell which tool misbehaves by reading its name. You can only tell by comparing hashes.

Here is what a modified file looks like. I simulated an "auto-repair" by appending one byte:

```bash
cp sample.bin tampered.bin && printf 'X' >> tampered.bin
sha256sum tampered.bin
xxd tampered.bin | tail -1
```

```
c1fd33dd412db0d6d7e3ee4a19e2bce8858aee96dfe351ca94a00a28a12fb147  tampered.bin
00000010: 310a 58                                  1.X
```

One extra byte (`58` is `X`) turned `5d7fb98b…` into `c1fd33dd…`, so nothing about the fingerprint resembles the original. Checking against the original hash gives:

```
sample2.bin: FAILED
exit=1
```

An exit code of `1` is what a script can test. The `:ro` flag is the first guard (the kernel refuses writes). The hash is the second guard, which catches anything the first one did not cover.

---

### Faded Example

Same lab, new sample `evidence/capture.bin`. Fill the two blanks.

```bash
# 1. fingerprint on the host
( cd evidence && sha256sum capture.bin ) > work/sha256.before

# 2. run the analysis
docker run --rm --network none \
  -v "$PWD/evidence:/evidence:____(A)____" \
  -v "$PWD/work:/work" \
  forensic-lab:ctf03 sh -c 'file /evidence/capture.bin'

# 3. ____(B)____
( cd evidence && sha256sum -c ../work/sha256.before )
```

> [!question] Faded Step  
> What goes in blank **(A)**, and what is the purpose of step **(B)**? Then answer this: the output of step 3 is `capture.bin: FAILED`. What do you do next?

> [!check]- Answer & Why  
> **(A)** is `ro`, so the kernel refuses writes to the evidence folder. **(B)** is "re-hash and compare against the before-hash", which proves the bytes are unchanged.
>
> On `FAILED`, treat the working copy as contaminated:
>
> 1. Stop running tools.
> 2. Restore `evidence/capture.bin` from the original download.
> 3. Re-check it against the hash you recorded at first download.
> 4. Note in the transcript which command ran last.
>
> Do not "fix" the file by hand. The hash only has value if it is checked against a copy you trust.

---

### Boundary Conditions & Failure Modes

| Situation | What you see | What to do |
| --- | --- | --- |
| Pinned version has left the mirror | `apt-get` prints `E: Version '…' for 'file' was not found` | Use Debian's archive at snapshot.debian.org to get that exact version, or re-pin to the current candidate and record the new version. Do **not** switch tools. |
| Name or version differs across distros | Same tool, different package name or version. Example: Debian ships ExifTool as `libimage-exiftool-perl`. A tool bundled in one release may be a separate package in another. | Run `apt-cache policy <name>` in *your* image. Never copy install lines from another distro's write-up. |
| `apt-get update` fails at build | Network or mirror error | **Stop and re-triage at 10 minutes.** Check DNS, proxy settings, and the mirror before changing anything else. If you are blocked, build once without pins, mark the transcript `PROVISIONAL`, and record versions afterwards. |
| Hash says OK but you doubt the analysis | The hash covers **file contents only** | It says nothing about timestamps or permissions, and it does not prove your conclusions are correct. It proves the evidence bytes were not altered. |
| `work/` placed inside `evidence/` | Output files appear in the hashed folder | Keep them as two separate sibling folders. |
| Hash taken *after* the first tool ran | A mismatch could never be detected | Always take the hash on the host, from the original download, first. |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You have a downloaded file `evidence/clip.wav` and a pinned image `forensic-lab:ctf03`. Write the **sequence of actions** (not every flag) that produces a valid transcript, in order. A teammate's transcript says only: `ran binwalk -e clip.wav, found 2 files`. List **three** specific things missing from it.

> [!check]- Answer & Why  
> **Sequence:**
>
> 1. Hash on the host and save to `work/sha256.before`.
> 2. Record the image digest and package versions.
> 3. For each command, write a `WHY` line, run it in the container with the evidence mounted `:ro` and `--network none`, and paste the command and its output into the transcript.
> 4. Re-check with `sha256sum -c`.
> 5. Record the result.
>
> **Missing from the teammate's transcript:**
>
> 1. The image digest and package versions, so the run cannot be replayed.
> 2. The before and after hashes. Because `binwalk -e` writes extraction output beside the input, the original may have been touched.
> 3. The observed output and a reason. "Found 2 files" is a claim, not a recorded output.

> [!question] Transfer  
> The next file is a PDF, then a 3 GB disk image, then a short MP3. Which steps of the lab change, and which do not?

> [!check]- Answer & Why  
> **Nothing about the lab changes.** A hash works on bytes, and `:ro` works on any file, whatever the format or size. Only the tools you choose to run *inside* the container change. A 3 GB file only makes the hashing step take longer.
>
> What you must still check each time is that every tool you add is installed at a pinned version and written into the transcript header.

---

### Retention Anchors

**Decision triggers**

- About to run any tool on a sample → hash first, on the host, from the original.
- About to build an image → pin by digest, then pin package versions found with `apt-cache policy`.
- About to run a command → write the `WHY` line first.
- Setup past 10 minutes → check mirror and network settings before changing tools.

**Invariants**

- The `sha256` before and after must be identical, with evidence mounted `:ro`.
- Evidence and output live in separate folders.
- A transcript holds image digest, package versions, reason, command, and observed output.

**Common error traps**

- Believing "read-only tool" means "cannot change the evidence".
- Copying package names or versions from another distro or release.
- Treating a matching hash as proof your analysis is right.
- Recording a "version" you never saw on screen.

Next unit (ch00.it02): bit masks, shifts, and bit planes, which you will produce yourself rather than read.

## Bit Masks, Shifts, and Bit Planes (Produced, Not Read)

## Bit Masks, Shifts, and Bit Planes (Produced, Not Read)

### Advance Organizer

**Goal.** Take one byte, say which bit sits at position $k$, and write Python that packs a list of bits back into bytes in either direction. These are the two moves behind every "hidden in the low bits" technique. Later units ask where to look. This one is only about the arithmetic you will use once you get there.

**Refresher.** An image is a grid of pixels (Images are pixel grids). In an 8-bit grayscale image each pixel is one byte, a whole number from 0 to 255. You also need to follow Python at audit level, meaning you can read a short loop and say what it does. This unit asks you to write one.

**New words, defined now:**

- **Bit:** one binary digit, 0 or 1. A byte is 8 of them.
- **Bit position $k$:** counted from the right, starting at 0. The rightmost bit is position 0 and the leftmost is position 7.
- **Weight:** the value a bit adds to the byte when it is 1. Position $k$ has weight $2^k$.
- **LSB / MSB:** least and most significant bit, the rightmost (weight 1) and leftmost (weight 128).
- **Mask:** a number with 1s only at the positions you care about. Combining it with a byte using AND (`&`) zeroes everything else.
- **Shift (`>>`):** slide all bits right, dropping the ones that fall off the end.
- **Bit plane:** bit $k$ of every pixel, collected into one grid. "Plane 0" is the LSB of every pixel.

**Where this applies.** You have a pixel grid or a run of sample bytes, and you need to read one bit from each value. You also need it when a tool's output is a stream of bits that must become bytes.

**Timebox: 30 minutes for a novice.** Stop and re-triage if your packing function still fails the known-answer test after 3 attempts. Do not keep editing code. Re-derive a 2-byte case on paper first (see Boundary Conditions).

**Working rule for the whole unit.** Before every command, write one sentence saying what you expect and why you are running it. A line you cannot justify is a line you do not run.

**Artifacts used.** Every artifact here is a real, public format artifact, not a made-up one. The PNG signature bytes come from the PNG specification (W3C / ISO 15948). The `%PDF-1.7` header comes from the PDF specification (ISO 32000). The characters come from ASCII. There is no retired challenge file in this unit, because locating the pixel data inside a real challenge image needs header reading. That is the next unit, and it would break the depth-over-coverage rule here.

---

> [!question] Entry Prediction  
> The byte `0b10110101` is 181 in decimal. Count positions from the right, starting at 0. Without running anything, what is bit 4? Then say what you expect `181 & 16` to print. Why might a naive approach fail?

> [!check]- Answer & Why  
> Written with positions labeled, the byte is `1 0 1 1 0 1 0 1` for positions 7 down to 0. Bit 4 is **1**.
>
> `181 & 16` prints **16**, not 1. The mask for position 4 is $2^4 = 16$, so a 1 at that position survives as the value 16. A naive reader who expects 0 or 1 will mistake 16 for "true, but weird". The fix is to shift the bit down to position 0 before masking, or to compare the result with 0. Both appear in the worked example.

---

### Conceptual Why + Worked Example

**Why masks work.** AND (`&`) keeps a bit only where both inputs have a 1. A mask with a single 1 at position $k$ throws away all other positions. Shifting right by $k$ then slides the survivor down to position 0, so the answer is exactly 0 or 1.

$$
\text{bit}_k(x) = (x \gg k)\ \&\ 1
$$

**Weights explain why the LSB is quiet.** Position $k$ adds $2^k$ when set. The LSB contributes 1 and the MSB contributes 128. Changing the LSB moves a value by 1 and changing the MSB moves it by 128.

```
(svg_diagram)
```

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 200" role="img" aria-label="(svg_diagram) Byte 0b10110101 with bit positions, values, weights, and the mask for bit 4" font-family="monospace" font-size="14" fill="currentColor" stroke="currentColor">  
<title>(svg_diagram) Byte 0b10110101: bit positions, values, weights, and the mask for bit 4</title>  
<text x="40" y="18" stroke="none">MSB (most significant)</text>  
<text x="600" y="18" text-anchor="end" stroke="none">LSB (least significant)</text>  
<g fill="none" stroke-width="1.5">  
<rect x="40" y="60" width="60" height="40" /><rect x="110" y="60" width="60" height="40" />  
<rect x="180" y="60" width="60" height="40" /><rect x="250" y="60" width="60" height="40" />  
<rect x="320" y="60" width="60" height="40" /><rect x="390" y="60" width="60" height="40" />  
<rect x="460" y="60" width="60" height="40" /><rect x="530" y="60" width="60" height="40" />  
</g>  
<g text-anchor="middle" stroke="none">  
<text x="70" y="52">pos 7</text><text x="140" y="52">pos 6</text><text x="210" y="52">pos 5</text><text x="280" y="52">pos 4</text>  
<text x="350" y="52">pos 3</text><text x="420" y="52">pos 2</text><text x="490" y="52">pos 1</text><text x="560" y="52">pos 0</text>  
<text x="70" y="87" font-size="20">1</text><text x="140" y="87" font-size="20">0</text><text x="210" y="87" font-size="20">1</text><text x="280" y="87" font-size="20">1</text>  
<text x="350" y="87" font-size="20">0</text><text x="420" y="87" font-size="20">1</text><text x="490" y="87" font-size="20">0</text><text x="560" y="87" font-size="20">1</text>  
<text x="70" y="124">128</text><text x="140" y="124">64</text><text x="210" y="124">32</text><text x="280" y="124">16</text>  
<text x="350" y="124">8</text><text x="420" y="124">4</text><text x="490" y="124">2</text><text x="560" y="124">1</text>  
<text x="70" y="160">0</text><text x="140" y="160">0</text><text x="210" y="160">0</text><text x="280" y="160" font-weight="bold">1</text>  
<text x="350" y="160">0</text><text x="420" y="160">0</text><text x="490" y="160">0</text><text x="560" y="160">0</text>  
</g>  
<text x="40" y="190" stroke="none" font-size="12">row 1: bit value · row 2: weight (2^pos) · row 3: mask 1&lt;&lt;4 = 0b00010000</text>  
</svg>

The diagram encodes three things: position (right to left), weight (doubling leftward), and a mask (a single 1 selecting one column). 181 is $128 + 32 + 16 + 4 + 1$, which matches the 1s in row 1.

---

**Worked example 1: reading one bit of a real byte.**

*Reason before running:* the first byte of every PNG is `0x89`. I want to see how I isolate bit 3 of it, one step at a time, so I can trust the one-line formula later.

```python
# Base image: debian:bookworm-slim   Package: python3 (apt-get install -y python3)
# Authoring capture: Ubuntu 24.04.5, Python 3.12.3. This code uses only integer
# operations, so your pinned Debian python3 should print identical output [Inference].
# Record your own `python3 --version` in your transcript.
b = 0b10110101
print("value", b, hex(b))
for k in range(7, -1, -1):
    print("bit", k, "=", (b >> k) & 1)

p = bytes.fromhex("89504e470d0a1a0a")   # PNG signature, public spec
x = p[0]                                  # 0x89 = 0b10001001
mask = 1 << 3
print("mask", f"{mask:08b}", "x&mask", f"{x & mask:08b}", "shifted", (x & mask) >> 3)
```

Observed output:

```
value 181 0xb5
bit 7 = 1
bit 6 = 0
bit 5 = 1
bit 4 = 1
bit 3 = 0
bit 2 = 1
bit 1 = 0
bit 0 = 1
mask 00001000 x&mask 00001000 shifted 1
```

**Why each step.**

- `1 << 3` builds the mask `00001000`, a single 1 at position 3.
- `x & mask` zeroes every other position and leaves `00001000` because `0x89` has a 1 there.
- `>> 3` slides that survivor to position 0, so the result is 1.
- The loop confirms the diagram: bit 4 of 181 is 1, as predicted in the Entry Prediction.

**Alternative rejected.** `format(b, '08b')[k]` also works, but string index 0 is the *leftmost* bit, which is position 7. It reverses the numbering and invites off-by-one errors. Arithmetic keeps position 0 on the right, consistent with the weights.

---

**Worked example 2: packing bits into bytes, in two orders.**

A hidden message arrives as a long stream of bits, one from each pixel. To read it you must group 8 bits into a byte. **Which of the 8 bits is the most significant?** That choice is a parameter of whoever wrote the embedding tool. It is not a law of nature.

- **MSB-first:** the first bit you read becomes position 7. Each new bit shifts the running value left.
- **LSB-first:** the first bit you read becomes position 0. Each new bit goes one position further left.

*Reason before running:* the ASCII letter `H` is `0x48 = 0b01001000`. If I feed those exact 8 bits through both packers, the one that returns `0x48` shows me what each order does, and the known-answer test tells me my code is right.

```python
# Same base image and package as above.
def pack_msb_first(bits):
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for bit in bits[i:i+8]:
            v = (v << 1) | bit        # make room on the right, drop bit in
        out.append(v)
    return bytes(out)

def pack_lsb_first(bits):
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for j, bit in enumerate(bits[i:i+8]):
            v |= bit << j             # j-th bit read lands at position j
        out.append(v)
    return bytes(out)

H  = [0,1,0,0,1,0,0,0]
hi = [0,1,0,0,1,0,0,0, 0,1,1,0,1,0,0,1]      # 'H' then 'i' (0x69), written MSB-first
print("H msb", pack_msb_first(H).hex(), "H lsb", pack_lsb_first(H).hex())
print("Hi msb", pack_msb_first(hi), "lsb", pack_lsb_first(hi).hex())
assert pack_msb_first(hi) == b"Hi"           # known-answer test
```

Observed output:

```
H msb 48 H lsb 12
Hi msb b'Hi' lsb 1296
```

**Reading the result.** The same 16 bits give `Hi` under one order and `0x12 0x96` under the other. `0x12` is 18, which is not a letter you would read as text. `0x96` is also outside ASCII's 0–127 range. The two functions agree on nothing, so a wrong order does not give *slightly* wrong text. It gives garbage.

**Decision rule you can state:** if you do not know the embedder's order, pack both and compare against a known answer. Do not pick one and hope.

---

### Faded Example

*Reason before running:* the second byte of `Hi` is `i = 0x69 = 0b01101001`. Fill the three blanks, then predict the byte from each packer before you check.

```python
bits = [0,1,1,0,1,0,0,1]

# Step 1: read position 5 of the byte 0x69 (use arithmetic, not string slicing)
pos5 = (0x69 >> ____) & ____

# Step 2: MSB-first packing, loop body
v = 0
for bit in bits:
    v = (v << 1) | ____

# Step 3: LSB-first packing, loop body
v = 0
for j, bit in enumerate(bits):
    v |= bit << ____
```

> [!question] Fill in the blanks, then predict  
> (a) What are the blanks in Steps 1–3? (b) What does Step 2 produce? (c) What does Step 3 produce?

> [!check]- Answer & Why  
> (a) Step 1: `(0x69 >> 5) & 1`. Shift right by the position, then keep only the bottom bit. Step 2: `| bit`. Shift the running value left to make room, then put the new bit in position 0. Step 3: `bit << j`. The j-th bit read lands at position $j$.
>
> (b) **0x69, the letter `i`.** This matches the bits written MSB-first, so Step 2 reconstructs the original byte.
>
> (c) **0x96 (150).** The bits `0,1,1,0,1,0,0,1` read LSB-first land at positions 0 through 7, so the set bits are at positions 1, 2, 4, and 7, which is $2 + 4 + 16 + 128 = 150$. This matches the `1296` you saw earlier (the second byte is `96`).
>
> Position 5 of `0x69` is 1 (`0x69` is `0b01101001`).

---

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| Result is 16 or 128 instead of 1 | Masked without shifting | Add `>> k` before `& 1`, or compare with `!= 0` |
| Reads the *wrong* bit | Counted positions from 1, or from the left | Positions start at 0 on the right |
| Output is garbage text | Wrong packing order for this embedder | Pack both orders, compare with a known answer |
| Last bits are missing | Total bit count is not a multiple of 8 | The code above drops the leftover bits. Pad or record how many were dropped |
| Packer passes `H` but fails a longer test | Bug only visible with a second byte | Test at least 2 bytes, not 1 |

**Failed path (wrong hypothesis): "flipping the LSB visibly changes a pixel."**  
Test it with arithmetic. An 8-bit pixel can hold 256 values, so the largest change is 255. Flipping the LSB changes a value by 1:

$$
\frac{1}{255} \approx 0.0039 = 0.39\%
$$

Take pixel 200 (`0b11001000`). Flipping its LSB gives 201, which you cannot see. Flipping its MSB gives $200 \oplus 128 = 72$, a change of $128/255 \approx 50\%$, which is obvious. *Evidence that kills the hypothesis:* the LSB flip is 128 times smaller than the MSB flip. **Consequence:** you cannot find LSB-hidden data by looking, so you must read the plane numerically. That is why this unit exists.

**Misconception 2: "bit order is a universal convention."** The `H` test above showed that both orders are valid and give different bytes. Whoever wrote the embedding tool chose one. Treat the order as a parameter you test, not an assumption you inherit.

**Stop-and-re-triage trigger.** Your packing function still fails a known-answer test after 3 attempts. **Do this, not another tweak:** on paper, take two bytes, say `0x48` and `0x69`. Write their 16 bits in a row, then write what each packer should do to the first 8 of them, one bit at a time. Compare to your code line by line.

**Limits of this unit.** Reading a plane is mechanical. Whether a plane contains a message is a separate question for later units. This unit does not tell you *which* bytes of a file are pixels or in what order the channels sit.

---

### Exit Check (Unassisted Problem & Transfer)

*Reason before running:* the PDF header `%PDF-1.7` is 8 ASCII bytes. Working by hand first checks that you can predict before you compute.

> [!question] Unassisted problem  
> Take the 8 bytes of `%PDF-1.7` (`25 50 44 46 2D 31 2E 37`). Extract bit 0 of each byte to form a list of 8 bits (this is plane 0 of those bytes). **By hand,** predict the byte you get packing it MSB-first and the byte you get packing it LSB-first. Then write a Python function from scratch (no copying) that does both, and confirm your predictions.

> [!check]- Answer & Why  
> The low bits are the final binary digit of each byte. `0x25` is `00100101` so 1; `0x50` is `01010000` so 0; `0x44` is `01000100` so 0; `0x46` is `01000110` so 0; `0x2D` is `00101101` so 1; `0x31` is `00110001` so 1; `0x2E` is `00101110` so 0; `0x37` is `00110111` so 1.
>
> The bit list is `[1,0,0,0,1,1,0,1]`.
>
> - **MSB-first:** `10001101` = **0x8D** (141).
> - **LSB-first:** positions 0, 4, 5, 7 are set, so $1 + 16 + 32 + 128 =$ **0xB1** (177).
>
> Observed output when run (Ubuntu 24.04.5, Python 3.12.3; your Debian image should match [Inference]): `pdf lsb plane [1, 0, 0, 0, 1, 1, 0, 1] 8d b1`.
>
> The two answers differ, which is the point: the order is a parameter. Note that this byte is not a message. It only exercises the mechanics.

> [!question] Transfer  
> The byte sequence is now the 8 PNG signature bytes `89 50 4E 47 0D 0A 1A 0A`, and you want **plane 1** (bit position 1), not plane 0. Predict the packed byte for both orders. Would the same code also work on the sample bytes of an 8-bit audio file? What would change?

> [!check]- Answer & Why  
> Bit 1 of each byte: `0x89` (`...1001`) gives 0; `0x50` (`...0000`) gives 0; `0x4E` (`...1110`) gives 1; `0x47` (`...0111`) gives 1; `0x0D` (`...1101`) gives 0; `0x0A` (`...1010`) gives 1; `0x1A` (`...1010`) gives 1; `0x0A` gives 1. The bit list is `[0,0,1,1,0,1,1,1]`.
>
> - **MSB-first:** `00110111` = **0x37** (55).
> - **LSB-first:** positions 2, 3, 5, 6, 7 are set, so $4 + 8 + 32 + 64 + 128 =$ **0xEC** (236).
>
> Yes, the same code works on audio. Audio is amplitude sampled over time, and in an 8-bit file each sample is one byte. The code reads bits from bytes and does not care whether those bytes are pixels or samples. What changes is **where the bytes come from** and which bytes in the file hold samples. Finding that boundary requires reading the file's header, which is the next unit.

---

### Retention Anchors

**Decision triggers**

- You need bit $k$ of a byte: use `(x >> k) & 1`.
- You are converting a bit stream to bytes with no known order: pack both and compare to a known answer before trusting either.
- A command is about to run: write one sentence saying why, first.
- Packing fails 3 times: stop, go to paper with 2 bytes.

**Invariants**

- Positions are counted from 0 at the right. Weight at position $k$ is $2^k$.
- `x & mask` gives $0$ or $2^k$, never "1" unless $k=0$.
- Same bits plus a different order gives a different byte.
- LSB change $= 1$, MSB change $= 128$, on a 0–255 scale.

**Common error traps**

- Counting positions from the left, or starting at 1.
- Forgetting the shift and reading 16 or 128 as "something is wrong".
- Assuming an order because "that's how everyone does it".
- Testing the packer on 1 byte only, so a shift bug in the second byte never shows.
- Concluding that a plane holds a message just because you can extract it.

**Next:** ch00.it03, *Reading a Binary Header by Offset*, which tells you where in a real file those pixel and sample bytes begin.

## Reading a Binary Header by Offset

## Reading a Binary Header by Offset

### Advance Organizer

**Goal.** Turn a hexdump into integers, then use those integers to jump from one record to the next. You do this *before* any tool decides for you.

**You already have.** Hexadecimal and byte-level reading of a hexdump: two hex digits are one byte, and `xxd` prints the offset of each row on the left.

**Three new ideas** (each is defined where it first appears):

| Idea | One-line meaning |
| --- | --- |
| Fixed-offset field | A value that always sits at the same distance from the start of its record |
| Endianness | Which end of a multi-byte number is stored first |
| Length-prefixed record | A record that starts by saying how long it is, so you can compute where the next one starts |

**When this applies.** The first bytes match a magic signature you already know (PNG `89 50 4E 47`, WAV `52 49 46 46`), and you need to know what is inside before trusting any viewer.

**Timebox: 25 minutes for a novice.** **Stop and re-triage if** your predicted next-record offset is wrong twice. Recheck endianness before anything else.

**Environment for every transcript below.** Observed in an Ubuntu 24.04 container (Debian family), Python 3.12.3 standard library only, `xxd` from the base image. No extra packages are needed. The pinned Debian/Kali lab image should behave the same way, but I did not run it there `[Unverified]`. Compare the `sha256sum` line first, because that hash is the identity of your evidence. Mount evidence read-only and re-hash it afterward, as in CTF 01.

These are public package files, not CTF challenges, and they contain no flag:

- `git-logo.png`, from the `git` package, version `1:2.43.0-1ubuntu7.4`.
- `apert.wav`, from the `libreoffice-common` package, version `4:24.2.7-0ubuntu0.24.04.7`.

> [!question] Entry Prediction  
> This is the first row of a real PNG, from byte `0x08`. After the 8-byte signature, the next four bytes are `00 00 00 0d`.
>
> 
>
```
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
```
>
> 1. Is that four-byte number 13 or 218,103,808?
> 2. If a record "length" of 13 means "13 bytes counting everything in this record," where would you expect the next record to start?

> [!check]- Answer & Why
>
> 1. It is **13**. PNG stores multi-byte integers **big-endian**, with the most significant byte first, so `00 00 00 0d` reads left to right as $13$. Reading the same four bytes the other way gives $0x0d000000 = 218{,}103{,}808$. Nothing in the bytes tells you which reading is right. The format specification does.
> 2. If length meant "everything," the next record would start at $8 + 13 = 21$. That is wrong. PNG's length counts **only the data** and excludes the 4 length bytes, the 4 type bytes, and the 4 CRC (checksum) bytes. The next record starts at $8 + 4 + 4 + 13 + 4 = 33$. Both traps are corrected in the worked example.

### Conceptual Why + Worked Example

#### Why a record walk works

A **record** is one self-contained block of bytes inside a file. Many media formats chain records head to tail. Each record starts with a small fixed-size header, and that header contains a length. Two facts make the walk possible:

- The header is at a **fixed offset** from the record start, so you can read it without parsing anything else.
- The length tells you where the *next* header begins, so you never need to understand the data in between.

That is why a hexdump plus arithmetic is enough. Writing the prediction down first is what makes this a skill and not a ritual. When your prediction fails, the failure tells you which assumption was wrong.

```mermaid
flowchart LR
  A["start at offset o"] --> B["read the fixed-size header at o: length L and type"]
  B --> C["PREDICT: next = o + header + L + trailer"]
  C --> D["run walker: does the printed next match?"]
  D -->|match| E["advance o to next"]
  D -->|mismatch| F["recheck endianness, then which bytes L counts"]
  E --> B
```

#### Struct format strings

Python's `struct.unpack(fmt, bytes)` converts raw bytes to integers. The format string is a compact description of the fields:

| Symbol | Meaning |
| --- | --- |
| `>` | big-endian, no padding |
| `<` | little-endian, no padding |
| `I` | unsigned 4-byte integer |
| `H` | unsigned 2-byte integer |
| `B` | unsigned 1-byte integer |
| `4s` | 4 raw bytes (a text tag) |

Always write the `>` or `<` prefix. Without it, Python uses the machine's own byte order and may insert padding bytes, so the same code can give different answers on different machines.

#### Worked example 1: PNG, big-endian

```bash
# Base: Ubuntu 24.04 (Debian family) | package: git 1:2.43.0-1ubuntu7.4 | python3 3.12.3
f=/usr/share/gitweb/static/git-logo.png
sha256sum $f; xxd -l 64 $f
```

```
803d4dfe059798472af725666dcce1212d0240bdcc58999e26985f0cb95bcc08  /usr/share/gitweb/static/git-logo.png
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0048 0000 001b 0803 0000 00e8 2939  ...H..........)9
00000020: 2c00 0000 1850 4c54 45ff ffff 6060 5db0  ,....PLTE...``].
00000030: afaa 0080 00ce cdc7 c000 00e8 e8e6 f7f7  ................
```

**Step 1: choose the tool and say why.** The signature `89 50 4E 47` triggers the PNG layout. The rejected alternatives and the reasons:

- **An image viewer.** It shows pixels but hides unusual records.
- **`file`'s one-line summary.** It gives width and height but not the record layout.
- **A PNG library.** It stops at the first thing it cannot parse and does not tell you where.

`xxd` plus `struct` shows every byte, so that is the choice.

**Step 2: split the first record by offset.**

| Offset | Bytes | Meaning | Value |
| --- | --- | --- | --- |
| 0–7 | `89504e470d0a1a0a` | signature | PNG |
| 8–11 | `0000000d` | length (data only) | 13 |
| 12–15 | `49484452` | type tag | `IHDR` |
| 16–19 | `00000048` | width | 72 |
| 20–23 | `0000001b` | height | 27 |
| 24 | `08` | bits per sample | 8 |
| 25 | `03` | color type | 3 |
| 26–28 | `00 00 00` | compression, filter, interlace | 0, 0, 0 |
| 29–32 | `e829392c` | CRC (checksum), not checked here | — |

The four 1-byte and 4-byte fields after the tag total 13 bytes, which matches the length.

**Step 3: predict, then run.**

$$
\text{next} = 8 + \underbrace{4}_{\text{length}} + \underbrace{4}_{\text{type}} + \underbrace{13}_{\text{data}} + \underbrace{4}_{\text{CRC}} = 33
$$

```python
# python3 3.12.3, stdlib only
import struct
d = open('/usr/share/gitweb/static/git-logo.png','rb').read()
print(struct.calcsize('>IIBBBBB'))
print(struct.unpack('>IIBBBBB', d[16:29]))
print(d[16:20].hex(), struct.unpack('>I', d[16:20]), struct.unpack('<I', d[16:20]))
```

```
13
(72, 27, 8, 3, 0, 0, 0)
00000048 (72,) (1207959552,)
```

The same four bytes `00 00 00 48` give 72 under `>` and 1,207,959,552 under `<`. A 72-pixel-wide logo is plausible and a 1.2-billion-pixel one is not, which is the evidence that kills "numbers always read left to right as printed."

**Spiral link (ch00.it02).** The color type byte `03` is a small bit-field: bit 0 means "uses a palette" and bit 1 means "color." You can check $3 \mathbin{\&} 1 = 1$ with the AND mask you produced earlier. This time you are reading the mask, not building it.

#### Worked example 2: walk the whole PNG

The walker script reads the length, prints the next offset, and jumps. The WAV mode is explained after the next example.

```python
# walk.py (python3 3.12.3, stdlib only); usage: python3 walk.py FILE png|wav
import struct, sys
path, kind = sys.argv[1], sys.argv[2]
d = open(path, 'rb').read()
if kind == 'png':
    off, fmt, head, tail = 8, '>I4s', 8, 4     # length BE; 4 CRC bytes
else:
    off, fmt, head, tail = 12, '<4sI', 8, 0    # size LE; no CRC
while off + head <= len(d):
    a, b = struct.unpack(fmt, d[off:off+head])
    length, ctype = (a, b) if kind == 'png' else (b, a)
    nxt = off + head + length + tail + (length & 1 if kind == 'wav' else 0)
    print(f"off={off:<6} type={ctype!r:<8} len={length:<7} next={nxt}")
    off = nxt
```

```
off=8      type=b'IHDR'  len=13      next=33
off=33     type=b'PLTE'  len=24      next=69
off=69     type=b'IDAT'  len=113     next=194
off=194    type=b'IEND'  len=0       next=206
```

The first line matches the prediction of 33. The hexdump row at `0x21` confirms it independently, with `0000 0018 504c 5445` meaning length 24 and tag `PLTE`.

#### Worked example 3: WAV, little-endian

```bash
# Base: Ubuntu 24.04 (Debian family) | package: libreoffice-common 4:24.2.7-0ubuntu0.24.04.7
f=/usr/lib/libreoffice/share/gallery/sounds/apert.wav
sha256sum $f; xxd -l 48 $f
```

```
066cbdc9bda100212487ff2b3acebf104989d053f5c3c88cfaa422045444be3e  /usr/lib/libreoffice/share/gallery/sounds/apert.wav
00000000: 5249 4646 88ba 0000 5741 5645 666d 7420  RIFF....WAVEfmt 
00000010: 1000 0000 0100 0100 2256 0000 44ac 0000  ........"V..D...
00000020: 0200 1000 6461 7461 64ba 0000 fffe 0100  ....datad.......
```

The `fmt`  record starts at offset 12. Its header is the 4-byte tag `fmt`  (with a trailing space) and a 4-byte size, so its body starts at offset 20.

| Offset | Bytes | Format | Value |
| --- | --- | --- | --- |
| 16–19 | `10000000` | `<I` | 16 (body size) |
| 20–21 | `0100` | `<H` | 1 (format tag) |
| 22–23 | `0100` | `<H` | 1 (channels) |
| 24–27 | `22560000` | `<I` | 22050 (samples per second) |
| 28–31 | `44ac0000` | `<I` | 44100 (bytes per second) |
| 32–33 | `0200` | `<H` | 2 (bytes per sample frame) |
| 34–35 | `1000` | `<H` | 16 (bits per sample) |

**Self-check from the numbers alone.** $22050 \times 1 \times 16 / 8 = 44100$, which matches the byte-rate field. If your endianness were wrong, this check would fail.

**Contrast with PNG.** The WAV size bytes `10 00 00 00` give 16 under `<` and 268,435,456 under `>`. The same format-string symbols apply, but the byte order is the opposite. The prediction rule also differs, because WAV has no CRC and no length bytes inside the count. The next record starts at $12 + 8 + 16 = 36$, and the walker agrees:

```
off=12     type=b'fmt '  len=16      next=36
off=36     type=b'data'  len=47716   next=47760
```

### Faded Example

You are given the next row of the same WAV hexdump, with some steps already done for you.

```
00000020: 0200 1000 6461 7461 64ba 0000 fffe 0100
```

1. The record at offset 36 starts with the tag bytes `64 61 74 61`, which spell `____`. *(done for you: `data`)*
2. The size bytes are `64 ba 00 00`. The byte order for WAV is `____`, so the value is `____`.
3. Predict the next-record offset before running anything.

> [!question] Fill in steps 2 and 3  
> Convert `64 ba 00 00` using the correct byte order, then compute $36 + 8 + \text{size}$. Is a padding byte needed?

> [!check]- Answer & Why
>
> 1. `data`, as given.
> 2. WAV is little-endian, so the bytes reverse to `0x0000ba64`, which is $186 \times 256 + 100 = 47716$. Under `>` you would get $0x64ba0000 = 1{,}689{,}583{,}616$, an impossible position.
> 3. $36 + 8 + 47716 = 47760$. The size 47716 is even, so no pad byte is added. The walker's output `next=47760` confirms it. The pad rule matters only when a WAV record size is odd, and PNG has no pad rule at all.

### Boundary Conditions & Failure Modes

**The wrong hypothesis, killed by evidence.** "Multi-byte numbers read left to right as printed." Run the PNG walker with `<I` for the length:

```python
import struct
d = open('/usr/share/gitweb/static/git-logo.png','rb').read()
print('wrong:', struct.unpack('<I', d[8:12])[0] + 8 + 8 + 4)
```

```
wrong: 218103828
```

A "next record" at offset 218,103,828 in a 206-byte file cannot be a real position. That is the stop signal: do not hunt for a second bug before rechecking endianness. The second misconception is the length trap. Using $8 + 13 = 21$ points inside the dimensions, at bytes `00 00 1b 08 03 00 00 00`. Read as a length that gives 6920 (derived by hand from the hexdump above), followed by a type of three non-text bytes. Garbage type bytes are a second sign that you landed mid-record.

**Where the procedure breaks.**

| Situation | What goes wrong | What to do |
| --- | --- | --- |
| The signature does not match PNG or WAV | The offsets above do not apply | Go back to magic-byte triage (CTF 01), not to a guess |
| Length is huge but the endianness check passes | The file may be damaged or crafted | Note it and stop walking; report the offset |
| WAV record with odd size | Next record is 1 byte later (pad) | Add `length & 1` |
| Native `struct` format with no prefix | Machine-dependent padding | Always write `>` or `<` |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem  
> From the real PNG, the row at offset `0x21` reads:
>
> 
>
```
00000021: 0000 0018 504c 5445 ffff ff60 605d b0af
```
>
> 1. State the byte order and the record length, and predict the next-record offset before running the walker.
> 2. **Transfer (hypothetical arithmetic, not a real file).** A WAV-style record starts at offset 100 with size bytes `05 00 00 00`. Where does the next record start?

> [!check]- Answer & Why
>
> 1. PNG is big-endian, so `00 00 00 18` is 24. The tag is `PLTE`. The prediction is $33 + 8 + 24 + 4 = 69$. This matches the walker line `off=33 type=b'PLTE' len=24 next=69`. If you got 57, you forgot the 4 CRC bytes. If you got 41, you forgot that length counts only data.
> 2. Little-endian `05 00 00 00` is 5, which is odd, so one pad byte follows: $100 + 8 + 5 + 1 = 114$. Skipping the pad would put you at 113, in the middle of the padding.

### Retention Anchors

**Decision triggers.**

- A known signature appears: write the field layout from the format, then read integers with an explicit `>` or `<`.
- A predicted offset is wrong once: recheck the byte order. Wrong twice: stop and re-triage.

**Invariants.**

- PNG is big-endian, and its length counts data only, excluding length, type, and CRC.
- WAV is little-endian, and its size counts data only, plus a pad byte when odd.
- Sanity-check a header with arithmetic from its own fields, such as the WAV byte rate.

**Error traps.**

- Reading numbers as printed instead of choosing the format's byte order.
- Counting the header or CRC bytes inside the length.
- Running the walker before writing the prediction, which removes the only feedback signal you have.

## Entropy and Observed-vs-Expected Counting

## Entropy and Observed-vs-Expected Counting

### Advance Organizer

**Where you are.** You can already read a hexdump, identify a file by its magic bytes (CTF01), and unwrap nested gzip/zip layers. What you cannot yet do is look at a 35 KB or 3 MB file and say anything about its *contents* without reading it byte by byte. A hexdump of the 35,149-byte sample below is about 2,197 rows of 16 bytes. Nobody reads that in a competition.

**The problem this unit solves.** You need one cheap measurement, taking seconds, that needs no knowledge of the file format and tells you which family of explanations to chase first. That measurement is **byte-frequency counting**, summarized as **Shannon entropy**.

**Jargon, pre-trained:**

- **Byte value**: a number 0–255, so there are 256 possible values.
- **Histogram**: for each of the 256 values, a tally of how many times it appears in the file.
- **Entropy (bits per byte)**: one number, 0 to 8, saying how evenly spread the tallies are. 0 means one value repeated forever. 8 means all 256 values are equally common.

**Rule for this whole course.** No tool runs without a written reason line:

```text
REASON:    what I do not know yet
PREDICT:   what I expect to see, as a number or ordering
FALSIFIER: the observation that would prove my call wrong
```

**Timebox: 20 minutes** for a novice, including the prediction. **Stop and re-triage if** your predicted ordering below is wrong. A wrong ordering means your model of compression is the problem, not the tool, so go back to "Concrete-to-Abstract Model" before running anything else.

> [!question] Entry Prediction  
> Take one plain English text file (about 35 KB), a zip archive of that same file, a PNG image, and 32 KB straight from `/dev/urandom`. **Before reading further**, write down two things:
>
> 1. Rank the four from lowest to highest entropy, with a guess of the bits-per-byte for each (the scale is 0 to 8).
> 2. Which pair do you think entropy will have the *hardest* time telling apart?
>
> > [!check]- Answer & Why  
> > Expected ordering: text far below the other three, then zip and PNG near the top, with random at or just above them. Plain text uses few byte values (letters, space, newline), and a handful dominate, so the histogram is lopsided and entropy is low (about 4.6 observed below). A compressor's job is to squeeze out exactly that lopsidedness, so its output has a flat histogram, which is the same flat histogram random bytes have. The hardest pair is therefore **compressed vs random**, not text vs anything. If you ranked the zip *below* the text, you were likely thinking "zip is a container, so it keeps the text's patterns". That is the model of compression to repair.

### Concrete-to-Abstract Model

**Concrete: counting by hand.** Take four-byte inputs.

| Input | Counts | Most common share | Entropy |
| --- | --- | --- | --- |
| `aaaa` | a:4 | 100% | 0 bits |
| `abab` | a:2, b:2 | 50% each | 1 bit |
| 256 distinct bytes once each | every value: 1 | 1/256 each | 8 bits |

**Representational: the formula.** Let $n$ be the file length and $c_v$ the count of byte value $v$. Then

$$
p_v = \frac{c_v}{n}, \qquad H = -\sum_{v=0}^{255} p_v \log_2 p_v
$$

Values with $c_v = 0$ contribute nothing. Check the table: for `abab`, $H = -(0.5\cdot(-1) + 0.5\cdot(-1)) = 1$. For the flat case, $p_v = 1/256$ gives $H = 8$, the maximum for bytes.

**Observed-vs-expected counting.** If a file were perfectly flat, every value would appear $n/256$ times. That is the **expected count**. The **observed count** is what you tally. Entropy is a compact way of saying how far observed strays from expected. Large gaps (some values hundreds of times over expectation, others at zero) mean low entropy. Small gaps mean near 8.

**Abstract invariant.** Compression removes the gaps between observed and expected counts, because those gaps are the redundancy a compressor exploits. Therefore:

> *Output that has been compressed well looks flat, whatever it was before.*

This is why entropy can say "something compressed or random-like is here" but not "what kind".

### The Instrument

Everything below was run in the authoring sandbox. Treat the numbers as observations from this environment, with the caveats stated in the next block.

```text
Environment (observed, not Debian/Kali):
  Ubuntu 24.04.5 LTS container
  python3 3.12.3-0ubuntu2.1   zip 3.0-13ubuntu0.2   base-files 13ubuntu10.5
```

**Honest status.** The brief's pinned Debian/Kali image was not available where this unit was authored. The script uses only the Python standard library. [Unverified] on Kali, expect identical numbers for `text.txt`, and possibly third-decimal differences for `text.zip`/`text.txt.gz` if the zip or zlib build differs. `rand.bin` differs on every run by design.

```python
# entropy.py  -- stdlib only
import sys, math
from collections import Counter

def entropy(data):
    n = len(data)
    counts = Counter(data)                      # byte value -> how many times it appears
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

path = sys.argv[1]
start = int(sys.argv[2]) if len(sys.argv) > 2 else 0
end   = int(sys.argv[3]) if len(sys.argv) > 3 else None
data = open(path, "rb").read()[start:end]
n = len(data)
counts = Counter(data)
print(f"{path} bytes={n} distinct_values={len(counts)} "
      f"expected_per_value_if_uniform={n/256:.1f} "
      f"min_seen={min(counts.values())} max_seen={max(counts.values())} "
      f"entropy={entropy(data):.4f} bits/byte")
```

**Reading it (audit level).** `Counter(data)` builds the histogram. The `entropy` function applies the formula above. The `start`/`end` arguments slice the file by **byte offset**, the same offsets you used reading headers in ch00.it03. The printed `expected_per_value_if_uniform` is $n/256$. Note that `min_seen` is the minimum over values that *appear*, so absent values are not counted in it.

### Worked Example: Four Artifacts, Six Numbers

**Samples.** Public, reproducible files only:

- `text.txt`: `/usr/share/common-licenses/GPL-3`, shipped by the `base-files` package (the GNU General Public License v3 text). `sha256 = 3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`.
- `text.zip` and `text.txt.gz`: `zip -q -9 text.zip text.txt` and `gzip -k -9 text.txt`.
- `rand.bin`: `head -c 32768 /dev/urandom > rand.bin`.
- `grad.png`: a PNG built with the standard library only (script below).
- `icon.png`: a 512×512 icon that happened to exist in this sandbox (`libreoffice-base.png`). It is **container-specific and optional**; skip it if you lack it.

```python
# make_grad.py -- exact code that produced grad.png (stdlib only)
import zlib, struct, random
random.seed(7)
W=H=256
raw=b''.join(b'\x00'+bytes(((x+random.randint(0,15))&255, (y+random.randint(0,15))&255, ((x+y)//2+random.randint(0,15))&255)[i] for x in range(W) for i in range(3)) for y in range(H))
def ch(t,d): 
    c=struct.pack('>I',len(d))+t+d
    return c+struct.pack('>I',zlib.crc32(t+d)&0xffffffff)
png=b'\x89PNG\r\n\x1a\n'+ch(b'IHDR',struct.pack('>IIBBBBB',W,H,8,2,0,0,0))+ch(b'IDAT',zlib.compress(raw,9))+ch(b'IEND',b'')
open('grad.png','wb').write(png)
```

`grad.png` observed `sha256 = 7a1a4f61bb90ed0a0c215bc64d87d03e9615d8125224a54c98cb1f4cbbe37ca2`. The PNG's pixel data is stored compressed by the same deflate method as gzip and zip, which matters in a moment. This script is only a way to get a PNG without downloading one; you do not need to understand its internals yet.

**Reason line for the run.**

```text
REASON:    I have four files and no idea what is inside the compressed ones; I need a format-independent split.
PREDICT:   text ~4-5; zip and PNG ~7.9+; random ~8.0
FALSIFIER: zip or PNG landing near text's number means my compression model is wrong.
```

**Observed (Ubuntu 24.04.5 / Python 3.12.3):**

```text
text.txt     bytes=35149   distinct=76   expected=137.3  min_seen=1    max_seen=5835  entropy=4.5733
text.txt.gz  bytes=12133   distinct=256  expected=47.4   min_seen=30   max_seen=68    entropy=7.9811
text.zip     bytes=12272   distinct=256  expected=47.9   min_seen=31   max_seen=97    entropy=7.9791
icon.png     bytes=22285   distinct=256  expected=87.1   min_seen=25   max_seen=1621  entropy=7.3285
grad.png     bytes=182541  distinct=256  expected=713.1  min_seen=581  max_seen=856   entropy=7.9971
rand.bin     bytes=32768   distinct=256  expected=128.0  min_seen=104  max_seen=154   entropy=7.9957
```

**Reading the evidence, step by step.**

1. `text.txt`: only 76 of 256 values appear, so 180 values have observed count 0 against an expected 137.3. The top value (byte 32, the space character) appears 5835 times, about 42.5× its expected count. Both gaps lower entropy to 4.5733.
2. `text.zip` and `text.txt.gz`: all 256 values appear and the biggest count is about 1.4–2× expected. Same 35,149 bytes of text underneath, yet entropy rose from 4.57 to about 7.98. The compressor consumed the lopsidedness.
3. `grad.png` and `rand.bin`: 7.9971 vs 7.9957. By this measurement alone they are indistinguishable.
4. `icon.png` at 7.3285 breaks the "compressed means about 8" shortcut. Byte `0x00` accounts for 1621 of 22285 bytes (about 7.3%), far above its expected 87.1. The cause is not established here. [Inference] the encoder left redundancy in the pixel data, or other content sits in the file. The lesson stands without the cause: **a PNG's number is a range, not a constant**.

**Decision and rejected alternatives.**

| Option | Why rejected here |
| --- | --- |
| Read the hexdump | About 2,197 rows for the 35 KB text file, and the information is in the *distribution*, which eyes cannot tally. |
| Pick a tool by file name or hunch | No stated reason, so no way to know what the result excludes. |
| Entropy first | Seconds to run, no format knowledge needed, splits the world into structured vs flat. |

**Stop and re-triage if:** the zip or gz lands below about 6, or text above about 6. Either means the file is not what you assumed, so re-identify it by magic bytes (CTF01) before continuing.

### Worked -> Faded Practice + Misconception Repair

**Wrong hypothesis (named and killed).**

> *"This file has entropy 7.98, so it is an encrypted payload."*

**Evidence that kills it.** `text.zip` scored 7.9791 and is plainly not encrypted. `file text.zip` reports `Zip archive data, at least v2.0 to extract, compression method=deflate`, and `unzip -p text.zip` prints the license text starting with `GNU GENERAL PUBLIC LICENSE`; piping it through the script gives 35149 bytes at 4.5733, identical to the original. High entropy is what the PNG pixel data and ZIP data are *supposed* to look like. The hypothesis fails because entropy cannot distinguish "compressed" from "encrypted".

**What entropy *can* license.** High entropy rules out plain readable content at that location. It does not name the cause. The residual question ("compressed, random, or encrypted?") is answered by format identification and unwrapping from CTF01, not by a second entropy run.

**Setting a threshold, with its limit.** From the six observations, a working convention: on a sample of at least 4 KiB, **≥ 7.9 means "compressed or random-like"**, and **≤ 6 means "structured or plain"**. The gap between 6 and 7.9 means "mixed or lightly compressed; make no call yet". This is [Inference] drawn from six observations, not a universal law.

**Sample size is a boundary.** Entropy of the first $m$ bytes of the *same* random file (`rand.bin`):

| Slice length | Entropy | Largest possible |
| --- | --- | --- |
| 64 | 5.6639 | 6.0 ($\log_2 64$) |
| 256 | 7.1480 | 8.0 |
| 1024 | 7.8306 | 8.0 |
| 4096 | 7.9600 | 8.0 |

A slice of $m$ bytes cannot exceed $\log_2 m$, and small samples sag below 8 even when the data is random.

```mermaid
flowchart TD
  A["Run entropy on a slice of 4 KiB or more"] --> B{"Bits per byte?"}
  B -->|"6 or below"| C["Structured or plain content: read it, count repeated values"]
  B -->|"between 6 and 7.9"| D["Mixed or lightly compressed: no call yet"]
  B -->|"7.9 or above"| E["Compressed or random-like"]
  E --> F["Cannot separate compressed from encrypted by entropy"]
  F --> G["Next: magic bytes and unwrapping from CTF01"]
```

**Second misconception: entropy belongs to the whole file.** It belongs to *the bytes you hand the script*. `mix.bin` is `text.txt` followed by 8192 bytes of `rand.bin` (43,341 bytes):

```text
mix.bin  0 .. 43341   entropy=5.7249     <- whole file
mix.bin  0 .. 35149   entropy=4.5733     <- text region
mix.bin  35149 ..     entropy=7.9799     <- random tail
```

The whole-file 5.7249 sits in the gray zone and describes *neither* region. The same effect appears in `icon.png`: its first 64 bytes (PNG magic and header, the offset-0 structure from ch00.it03) score 4.8116 while the whole file scores 7.3285. That 64-byte figure is also capped at 6.0, so it is only a hint here.

**Faded step 1.**

> [!question]  
> You run the script on the first 256 bytes of an unknown file and get 7.15. Using the threshold above, what do you write in your notes, and what do you run next?
>
> > [!check]- Answer & Why  
> > Write "no call": a 256-byte slice has too little data, and the same random file scored 7.1480 at this size. Next, re-run on a slice of at least 4096 bytes (`python3 entropy.py FILE 0 4096`) before applying the 7.9 / 6 threshold. The failure mode is declaring "mostly random" because 7.15 sits "under 7.9" when the cause is sample size.

**Faded step 2.**

> [!question]  
> A file's whole-file entropy is 5.72. Give two different internal layouts that could produce that number, and the single next measurement that tells them apart.
>
> > [!check]- Answer & Why  
> > Layout 1: part plain, part compressed (like `mix.bin`: text then random bytes). Layout 2: everything uniformly "middling", such as lightly compressed data or text with a very uneven alphabet. The next measurement is entropy on separate slices by byte offset (for instance the first and second halves). A split into very different values supports layout 1, and two equal halves supports layout 2. One number cannot distinguish them.

### Exit Check (Production & Transfer)

> [!question]  
> **Part A (causal).** Explain in two or three sentences why a zip of a 4.57-bits-per-byte text file has entropy near 7.98, using the words *observed count* and *expected count*.
>
> **Part B (transfer).** A teammate hands you `notes.dat` (6 KB, unknown type) and says: "Whole-file entropy is 7.99, so it's encrypted; we need a key." Write the reason line you would use for your next step and name one observation that would falsify "this is a compressed container".
>
> > [!check]- Answer & Why  
> > **Part A.** Text has observed counts far from expected (180 values at zero, the space character at about 42.5× expected). Deflate compression exploits exactly those gaps, so its output has observed counts close to the expected $n/256$ for every value. Flat counts mean entropy near 8, no matter how lopsided the input was.
> >
> > **Part B.** One acceptable reason line: `REASON: entropy cannot tell compressed from encrypted; I need the format. PREDICT: magic bytes or a successful unwrap identifies a container. FALSIFIER: no recognizable magic bytes and every CTF01 unwrap attempt fails.` What kills "compressed container" is that falsifier. Even then the data is only *unexplained high-entropy data*, not proven encrypted. At 6 KB the sample is above 4 KiB, so the 7.99 itself is trustworthy. Skipping straight to "find the key" replaces an inference with a hope.
> >
> > **Timebox check.** If this took you more than 20 minutes in total, or your Entry Prediction ordering was wrong, re-read "Concrete-to-Abstract Model" before moving on.

### Retention Anchors

**Core primitives**

- Byte-frequency histogram: 256 tallies, one per byte value.
- Expected count under a flat file: $n/256$. Observed count: your tally.
- $H = -\sum p_v\log_2 p_v$ with $p_v = c_v/n$, range 0–8 bits per byte.
- Working threshold (a convention): on at least 4 KiB, ≥ 7.9 = compressed or random-like, ≤ 6 = structured, between = no call.

**Causal edges**

- Redundancy (lopsided counts) → low entropy.
- Compression removes redundancy → flat counts → entropy near 8, so compressed data looks like random data.
- Sample size caps the number: at most $\log_2 m$ for $m$ bytes, and small samples sag.

**Boundary conditions**

- High entropy cannot separate compressed from encrypted. Do not call "encrypted" from this number alone.
- Entropy belongs to the slice you measured, not the file as a whole.
- A PNG may sit anywhere from about 7.3 to about 8 (observed 7.3285 and 7.9971).
- Observations here come from one Ubuntu 24.04.5 sandbox, not Debian/Kali. Re-run and record your own numbers in your transcript.

**Next:** ch00.it05, Frequency Intuition.

## Frequency Intuition: Sampling, Sines, Spectrograms

## Frequency Intuition: Sampling, Sines, Spectrograms

### Advance Organizer

**Where this sits.** You already know that audio is a list of amplitude numbers taken at regular moments (CTF01 and Chapter 0). This unit adds the *frequency lens*: a way to ask "how much of each pitch is in this slice of sound?" The waveform can't answer that, because it adds all the pitches into one wiggly line.

**What problem it solves.** In a media-forensics sweep, an audio file needs a reason-backed step that exposes structure the waveform hides. The spectrogram is that step. By the end you will be able to say *why* it is in the sweep, *what* its axes mean, and *what range* it can possibly cover.

**The audio sweep so far, with the reason for each step:**

| Order | Step | Reason it runs now |
| --- | --- | --- |
| 1 | Confirm it is a WAV by its magic bytes (`RIFF....WAVE`) | Cheap, and every later step assumes the format. |
| 2 | Read the sample rate from the header | It sets the top of the frequency axis (this unit). |
| 3 | Render a spectrogram at two window sizes | The waveform can't separate pitches; listening can't read shapes. |

The general ordering rule for any file type is not taught here. The next unit formalizes how you write these reasons down.

**Timebox: 30 minutes** (10 predict and read, 10 run the scripts, 10 exit check). **Stop and re-check axis units if** your predicted line positions are off by more than a factor of 2 from the confirmed ones. Hz versus kHz, bin index versus Hz, and axis maximum versus sample rate are the usual culprits.

---

> [!question] Entry Prediction  
> A script builds 2 seconds of audio at **8000 samples per second** by adding two sine waves. A sine wave is a smooth up-and-down wiggle. Its *frequency*, in hertz (Hz), is wiggles per second. One wave wiggles 1000 times per second, the other 3000 times per second.
>
> You will view the result as a **spectrogram**: time runs left to right, frequency runs bottom to top. On paper, commit to: **(a)** where each line sits on the vertical axis, in Hz; **(b)** the highest frequency that vertical axis can possibly show; **(c)** whether the lines are horizontal, vertical, or diagonal. If you can't guess (b), write "unknown".

> [!check]- Answer & Why  
> **(a)** 1000 Hz and 3000 Hz. A spectrogram's vertical position *is* frequency, so each steady tone sits at its own height.  
> **(b)** 4000 Hz, which is half the sample rate. You will see why below.  
> **(c)** Horizontal. A tone that doesn't change pitch stays at the same height for as long as it plays.  
> If (a) or (c) were wrong by more than 2×, you probably read the vertical axis as time or as a bin number. Re-read the axis labels before going on.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: filming a pendulum

Film a swinging pendulum with a camera that takes 8 frames per second. Each frame is one *sample*. If the pendulum swings 1 time per second, the film shows it swinging 1 time per second. Now speed it up to 7 swings per second. The film *looks like* a slow swing in the opposite direction. The camera does not have enough frames per swing to tell the two apart. The same thing happens to sound.

#### Representational: the same 8 samples, two different pitches

Here are the sample values (rounded) of a sine at 1 Hz and at 7 Hz, both sampled 8 times per second. This is plain arithmetic, not tool output.

| sample $n$ | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 Hz | 0 | 0.71 | 1 | 0.71 | 0 | −0.71 | −1 | −0.71 |
| 7 Hz | 0 | −0.71 | −1 | −0.71 | 0 | 0.71 | 1 | 0.71 |

The 7 Hz row is the 1 Hz row with every sign flipped. The same magnitudes in the same places mean a magnitude-only frequency view cannot tell them apart.

#### Abstract: three rules

1. **A signal is a sum of sines.** Any sound is $x[n]=\sum_k A_k \sin(2\pi f_k n / sr)$, where $A_k$ is how strong tone $k$ is, $f_k$ its frequency, and $sr$ the sample rate. An **FFT** (fast Fourier transform) is a routine that takes a block of samples and reports each $A_k$.
2. **Nyquist ceiling.** Frequencies from 0 up to $sr/2$ can be represented. Anything higher *folds back*: $f_{\text{apparent}} = |f - sr\cdot\mathrm{round}(f/sr)|$.
3. **Spectrogram.** Slice the samples into short windows of $N$ samples. FFT each slice to get one column. Put columns side by side: x is the slice's time, y is frequency, brightness is energy (how large that frequency's reported strength is).

#### Worked example (every step, with the reason)

*Question: a pure 5000 Hz tone is stored at $sr = 8000$. Where does it show up?*

1. Ceiling: $sr/2 = 4000$ Hz. Since $5000 > 4000$, the file cannot hold 5000 Hz as 5000 Hz.
2. Nearest multiple of the sample rate: $5000/8000 = 0.625$ rounds to 1, so subtract 8000.
3. Apparent frequency: $|5000 - 8000| = 3000$ Hz.
4. Confirm against the observed run below: `true 5000 Hz sampled at 8000 -> appears at 3000.0 Hz`. ✔

> [!question] Faded example  
> Same method, steps 2–4 left to you: a pure **6500 Hz** tone stored at $sr = 8000$. Where does it show up?

> [!check]- Answer & Why  
> $6500 > 4000$, so it folds. $6500/8000 = 0.8125$ rounds to 1, so $|6500 - 8000| = 1500$ Hz. (Derived by the rule, not run.) The key move is subtracting from the *nearest* multiple of $sr$, not just "subtract 4000".

---

### First-Principles Mechanism & Misconceptions

#### The causal chain

```mermaid
flowchart LR
  A["WAV file: header (sample rate) + sample values"] --> B["Take N samples (one window)"]
  B --> C["FFT: how much of each frequency is in this window"]
  C --> D["One column: rows = frequency bins, brightness = strength"]
  D --> E["Slide window forward and repeat"]
  E --> B
  D --> F["Columns side by side = the spectrogram"]
  G["YOUR choices: N, overlap, axis range, brightness scale"] --> B
  G --> F
```

**Why the ceiling is $sr/2$.** To tell a wiggle's rate, you need at least 2 samples per wiggle, one near each swing direction. A wiggle faster than that has many candidate rates that produce identical samples (the 1 Hz and 7 Hz table). The file stores only the samples, so the extra rates are lost.

**Why the axis has a limit you can read off the header.** In a standard 44-byte WAV header, the sample rate sits at offset 24 (0x18), as a little-endian 32-bit integer. Here is the real header of the file this unit generates (hexdump from my run):

```
00000010: 1000 0000 0100 0100 401f 0000 803e 0000
```

Bytes 0x18–0x1B are `40 1f 00 00`. Little-endian reads that as `0x00001f40` = **8000** ✔. The next field, `80 3e 00 00` = `0x3e80` = 16000, is bytes per second (8000 × 2 bytes per sample). So the sample rate is a fixed-offset field you can read in a hexdump, and it tells you the ceiling before you open any viewer.

**The 30 kHz question.** At $sr = 44100$ the ceiling is 22050 Hz. A "30 kHz" tone synthesized directly into the samples has $30000 > 22050$, so it folds: $|30000 - 44100| = 14100$ Hz. The observed run below confirms it.

#### Observed: folding and window size (real output)

Environment for all outputs: Ubuntu 24.04.5 sandbox, Python 3.12.3, NumPy 2.5.4, SciPy 1.18.1, Matplotlib 3.11.2 (see the Docker note below for the Debian equivalent).

```
true  3000 Hz sampled at 8000 -> appears at  3000.0 Hz
true  3900 Hz sampled at 8000 -> appears at  3900.0 Hz
true  4100 Hz sampled at 8000 -> appears at  3900.0 Hz
true  5000 Hz sampled at 8000 -> appears at  3000.0 Hz
true  7000 Hz sampled at 8000 -> appears at  1000.0 Hz
true 30000 Hz sampled at 44100 -> appears at 14100.0 Hz
window N=  256 (  32.0 ms)  bin width= 31.250 Hz  lines seen=1  at [1000.0]
window N= 1024 ( 128.0 ms)  bin width=  7.812 Hz  lines seen=2  at [1000.0, 1023.4]
window N= 4096 ( 512.0 ms)  bin width=  1.953 Hz  lines seen=2  at [1000.0, 1019.5]
```

The window rows used two tones 20 Hz apart (1000 Hz and 1020 Hz). **Bin width** (the frequency gap between neighboring rows) is $\Delta f = sr/N$. Window duration is $N/sr$.

---

#### Misconception 1: "A spectrogram is an image stored in the file"

> [!question] Predict  
> You render the *same* WAV twice, once with $N=256$ and once with $N=4096$. Are the two PNGs pixel-identical? Does the WAV change?

> [!check]- Answer & Why  
> The PNGs differ; the WAV does not. See the refutation below. The picture is computed from the samples using your settings, so changing the settings changes the picture.

**Refute (observed).** I rendered `twotone.wav` at both sizes with the script in the next section. Output: `identical pixels: False`, and `cmp twotone.wav twotone.wav` plus the unchanged `sha256` (`d4504d50…ed64c` in my environment) show rendering never touched the file. In the table above, the *same* samples gave 1 visible line at $N=256$ and 2 lines at $N=1024$. Different windows, different picture, same bytes.

**Repair.** The file stores samples only. A "hidden picture in the spectrogram" exists because someone *computed samples* whose spectrogram, at suitable settings, draws that picture. Aphex Twin's "Windowlicker" (1999) is widely cited as an example of this idea [Unverified: I did not render it here]. The forensic consequence is that a picture can be invisible at default settings, so you vary the window and the axis range before concluding anything.

#### Misconception 2: "A higher sampling rate means louder or clearer audio"

> [!question] Predict  
> You re-save a file at a higher sample rate. What did the number actually change: how loud it is, how detailed it sounds, or something else?

> [!check]- Answer & Why  
> It changes the *ceiling* ($sr/2$) and how many samples are taken per second. Loudness lives in the sample *values*, such as the `0.5 *` in the script, not in $sr$. A rate above what the content needs just adds empty headroom. In the 44100 run, content above 22050 Hz still cannot exist; a higher $sr$ would raise that ceiling and nothing else.

---

### Contrasting Cases

#### Run it yourself (provided code; you edit numbers, not write code)

**Base image:** `debian:bookworm-slim`. **Packages:** `python3-numpy python3-scipy python3-matplotlib`. Pin the image by digest and record versions in your transcript. I have not verified Debian's exact package versions, so capture them yourself.

```bash
docker run --rm -it -v "$PWD/lab:/lab" debian:bookworm-slim bash
# inside the container:
apt-get update && apt-get install -y --no-install-recommends \
    python3-numpy python3-scipy python3-matplotlib
dpkg-query -W python3-numpy python3-scipy python3-matplotlib   # paste into transcript
cd /lab && python3 twotone.py
```

`twotone.wav` is *generated*, so it lives in the writable `/lab`. For a real downloaded challenge file, mount it read-only (`-v "$PWD/evidence:/evidence:ro"`) and run `sha256sum` before and after, as in your lab setup.

**`twotone.py`** (observed output below it, from my sandbox):

```python
import numpy as np, wave
SR, DUR = 8000, 2.0
t = np.arange(int(SR * DUR)) / SR                 # seconds, one entry per sample
x = 0.5*np.sin(2*np.pi*1000*t) + 0.5*np.sin(2*np.pi*3000*t)   # two tones added
pcm = np.int16(x * 20000)                          # to 16-bit integers
with wave.open("twotone.wav", "wb") as w:
    w.setnchannels(1); w.setsampwidth(2); w.setframerate(SR)
    w.writeframes(pcm.tobytes())
spec  = np.abs(np.fft.rfft(x))                     # strength per frequency bin
freqs = np.fft.rfftfreq(len(x), d=1/SR)            # bin centres in Hz
print("sample rate      :", SR, "Hz")
print("highest freq bin :", freqs[-1], "Hz   (= SR/2, the Nyquist ceiling)")
print("two strongest bins:", np.sort(freqs[np.argsort(spec)[-2:]]), "Hz")
```

```
sample rate      : 8000 Hz
highest freq bin : 4000.0 Hz   (= SR/2, the Nyquist ceiling)
two strongest bins: [1000. 3000.] Hz
```

My `twotone.wav` was 32044 bytes with sha256 `d4504d501f7f9d0141c3c8a3f2250e5f3e8de0f89335bb1ccc77c184577ed64c`. Your hash may differ across NumPy builds (floating-point sine details), so record your own. The printed frequencies are deterministic.

**`render.py`** (free equivalent of a viewer GUI; run as `python3 render.py twotone.wav 256 spec_256.png`):

```python
import sys, wave, numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
path, nfft, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
with wave.open(path, "rb") as w:
    sr = w.getframerate()
    x  = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(float)
fig, ax = plt.subplots(figsize=(6, 3))
ax.specgram(x, NFFT=nfft, Fs=sr, noverlap=nfft//2)
ax.set_xlabel("time (s)"); ax.set_ylabel("frequency (Hz)")
ax.set_ylim(0, sr/2)            # whole range, up to the Nyquist ceiling
fig.savefig(out, dpi=100); print("wrote", out, "sr =", sr, "Hz, y-axis 0 ..", sr/2)
```

Observed: `wrote spec_256.png sr = 8000 Hz, y-axis 0 .. 4000.0`. Sonic Visualiser and Audacity (both free) draw the same kind of picture interactively. Set their maximum frequency to $sr/2$ and vary the window size, as with `ax.set_ylim` and `NFFT` above.

#### Case B: the time axis (observed)

A 1000 Hz tone for the whole 2 s; a 3000 Hz tone that switches on at $t = 1.0$ s. Using `scipy.signal.spectrogram` with 1024-sample windows and 50% overlap:

```
S shape (freq rows, time columns): (513, 30)
freq axis: 0 .. 4000 Hz in steps of 7.812 Hz
time axis: 0.064 .. 1.920 s in steps of 0.064 s
 time(s)  brightness@1000Hz  brightness@3000Hz
  0.064               0.2               0.0
  0.640               0.2               0.0
  1.024               0.2               0.1
  1.216               0.2               0.2
  1.792               0.2               0.2
```

(Brightness is in SciPy's own scale; compare ratios only.) The 3000 Hz line begins mid-way: 0.0 before 1 s, 0.1 in the window straddling the switch-on at 1.024 s, 0.2 afterwards. That half-bright column is a window that contains half silence and half tone.

#### Side by side

|  | **Case A:** two steady tones (this unit's file) | **Case B:** tone starts at 1 s | **Case C:** text drawn in the spectrogram (public CTFs) | **Non-example:** message in sample low bits |
| --- | --- | --- | --- | --- |
| What you see | 2 horizontal lines at 1000 and 3000 Hz | One full-length line, one starting at 1 s | A readable shape across frequency and time | No distinct lines [Inference] |
| Carrier | Chosen frequencies | Chosen frequencies and times | Frequencies and times arranged as a picture | Bit 0 of each sample (it02's bit plane) |
| Right lens | Spectrogram | Spectrogram | Spectrogram, plus window and range changes | Bit-plane extraction |
| Why | Energy is concentrated at those pitches | Same | The creator computed the samples to draw it | Flipping bit 0 changes each sample by at most 1 level out of 65536: tiny energy spread across all frequencies, not at chosen pitches [Inference, not measured] |

**Real, retired challenges for Case C** (I did not download the audio files; these points come from the public write-ups):

- DEADFACE CTF 2021, "VOicE" (Steganography). The write-up opens the WAV in Sonic Visualiser, adds a spectrogram for all channels, zooms in, and reads the flag off the picture. [ctftime](https://ctftime.org/writeup/31025)
- GCTF 2023, "Frequency". Listening gave only an odd "alien" sound and the waveform gave nothing useful; the spectrogram view showed the hidden text. [gitbook](https://encient.gitbook.io/ctf-writeups-and-notes/ctf-writeup/gctf-2023/frequency)
- BackdoorCTF 2023, "Sonic Hide and Seek" (the failed-path lesson). The spectrogram revealed only the first part of the flag, a striped pattern pointed to SSTV for the second part, and the author needed a different tool, DeepSound, for the third. One probe did not finish the job, so the spectrogram is one step in a sweep, not the whole sweep. [ctftime](https://ctftime.org/writeup/38368)

> [!question] Discrimination  
> A WAV sounds like harsh static. Its header reports 44100 Hz. In a spectrogram with the axis set to its default top, you see nothing. Name one *reason-backed* change to make before concluding there is nothing there.

> [!check]- Answer & Why  
> Raise the axis top to $sr/2 = 22050$ Hz and vary the window size. A tone-based payload can sit anywhere up to the ceiling, and a viewer's default range or window may hide it. The ceiling comes from the header (Step 2 of the sweep), and the window sizes follow from the misconception above: the picture is computed, so the settings are yours.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In your own words: why can a 44.1 kHz WAV not hold 30 kHz content, and where would a 30 kHz tone appear if someone wrote it directly into the samples?

> [!check]- Answer & Why  
> The ceiling is $sr/2 = 22050$ Hz, because you need at least 2 samples per wiggle to tell a wiggle's rate. A 30 kHz tone folds to $|30000 - 44100| = 14100$ Hz, confirmed in the observed run. The file stores only samples, so the 30 kHz identity is not recoverable.

> [!question] Discrimination  
> A header's bytes at offset 24 are `22 56 00 00`. Which of a 9 kHz, 12 kHz, and 15 kHz tone can this file hold as itself, and what happens to the others?

> [!check]- Answer & Why  
> Little-endian `0x00005622` = 22050 Hz, so the ceiling is 11025 Hz. 9 kHz fits. 12 kHz folds to $|12000 - 22050| = 10050$ Hz and 15 kHz folds to $|15000 - 22050| = 7050$ Hz (derived by the rule, not run). The trap is forgetting that bytes are read right-to-left for the number: `22 56` is `0x5622`, not `0x2256`.

> [!question] Novel transfer  
> Two tones at 2000 Hz and 2030 Hz, $sr = 16000$. You choose $N$ from 128, 512, 2048, or 8192. Which let you see two separate lines, and what do you lose with the largest?

> [!check]- Answer & Why  
> Bin widths are $16000/N$: 125, 31.25, 7.8, and 1.95 Hz. From the observed table, a 7.8 Hz bin separated tones 20 Hz apart while a 31 Hz bin did not. So 2048 and 8192 separate 30 Hz spacing; 512 is borderline at best (derived from that table, not run). With $N = 8192$ each column covers $8192/16000 = 0.512$ s, which smears quick on/off events in time. That is the cost of fine frequency resolution.

> [!question] Spiral link: bit planes (ch00.it02)  
> An audio file's 16-bit samples hide a message in their lowest bit, as with the bit planes you produced in it02 (`(x >> k) & 1` with $k=0$). Would a spectrogram show it? What lens would you use instead, and what packing question from it02 still applies?

> [!check]- Answer & Why  
> Probably not [Inference]. Changing bit 0 shifts each sample by at most 1 level out of 65536, so any energy is tiny and spread out, not concentrated at chosen frequencies. Use the time-domain lens: take `x & 1` per sample, then pack the bits into bytes. The it02 question of MSB-first versus LSB-first packing still decides whether the bytes come out readable. The carrier determines the lens, and that is the decision this unit contributes to the sweep.

---

### Retention Anchors

**Primitives**

- Sine wave: smooth wiggle; frequency in Hz = wiggles per second. A signal is a sum of sines; an FFT reports how much of each.
- Sample rate $sr$ sits in the header (offset 24, little-endian); ceiling = $sr/2$.
- Spectrogram: columns of FFTs of short windows; x = time, y = frequency, brightness = energy.
- Bin width = $sr/N$; window duration = $N/sr$.

**Causal edges**

- Need ≥ 2 samples per wiggle → ceiling $sr/2$ → anything higher folds to $|f - sr\cdot\mathrm{round}(f/sr)|$ (30 kHz at 44.1 kHz → 14.1 kHz).
- The spectrogram is computed from the samples with your settings → changing $N$ changes the picture, never the file.
- Larger $N$ → finer frequency resolution, coarser time resolution.
- The carrier decides the lens: chosen tones and shapes → spectrogram; low bits → bit planes.

**Refuted misconceptions**

- "A spectrogram is an image stored in the file." Killed by `identical pixels: False` with an unchanged WAV hash.
- "A higher sampling rate means louder or clearer audio." It raises the ceiling and the sample count; loudness is in the sample values.

**Stop and re-triage if:** your predicted line positions are off by more than 2× from the confirmed ones. Recheck axis units first.

## Hypothesis Ledger and Timebox Discipline

## Hypothesis Ledger and Timebox Discipline

### Advance Organizer

**Goal.** Before any tool touches a media file, write a row that says what you think is hidden, why you think so, which output would confirm it, and which would refute it. Then fix a time limit and run exactly one probe.

**Prerequisite refresher (ch00.it01).** The Evidence-Safe Forensic Lab keeps the original file read-only and records its sha256 before and after, so any probe can be rerun and the evidence is provably unchanged.

**When it applies.** Every time you hold an unknown image, audio file, or document. It is a habit rather than a tool.

**Four terms to pre-train:**

- **Hypothesis ledger:** a table with one row per guess about where a payload (the hidden data) lives.
- **Falsifier:** a concrete output that would prove the row wrong. "Nothing found" does not count, because it is not a specific output.
- **Timebox:** a time limit you write before running the step. Novice default is 5 minutes per row.
- **Payload plausibility check:** a small test on extracted bytes. Do they start with a known magic signature, are most of them printable text, or do they look like a flag?

> [!question] Entry Prediction  
> Random bytes contain every value 0–255 equally often. Count "printable" as ASCII 32–126 plus tab, line feed, and carriage return. What fraction of random bytes is printable? A teammate extracts bytes from an image and reports "45% printable, so there's text in there." Do you agree?

> [!check]- Answer & Why  
> Printable values number 95 + 3 = 98 out of 256, so $98/256 \approx 0.383$. I measured 0.383 on a 100,000-byte `os.urandom` sample. At 45%, the teammate's bytes are only slightly above what random noise gives, so they are not evidence of text. The fix is not a better feeling about 45%. It is a threshold written before the run, e.g. "confirmed at 0.90 or above, refuted below 0.60." Output means something only when compared with an expectation you set in advance.

### Conceptual Why

A tool prints bytes for whatever parse you give it. A **parse** is a choice of where to start reading and how to group bits. A wrong parse still prints something, and some of it may look like letters by chance. So "the tool printed something" carries no information until you compare it with a prediction you made first.

The ledger forces that prediction. Each row names its confirming artifact and its refuting artifact before you run anything. A step with no stated reason is rejected.

```mermaid
flowchart TD
    A["Write the row: claim, reason, confirm artifact, falsify artifact, timebox"] --> B["Run exactly one probe"]
    B --> C{"Compare output to the thresholds written in A"}
    C -->|"meets confirm"| D["CONFIRMED: record the artifact"]
    C -->|"meets falsify"| E["FALSIFIED: record the artifact"]
    C -->|"between the two"| F["UNRESOLVED: write a sharper row"]
    D --> G["Next row"]
    E --> G
    F --> G
    G --> H{"Two rows in a row without a falsifier, or timebox spent?"}
    H -->|"yes"| I["STOP and re-triage"]
    H -->|"no"| A
```

**Stop and re-triage if** two consecutive ledger rows have no falsifier, or a row's timebox runs out. Re-triage means closing the ledger, rereading the file's basics, and writing new rows. It does not mean running more tools.

**Setup timebox for a novice:** 20 minutes to build the template once. The ledger is a plain table:

| # | Claim | Reason | Confirm if | Falsify if | Box |
| --- | --- | --- | --- | --- | --- |

Two more columns, *Observed* and *Verdict*, get filled after the run.

### Worked Example: Securinets Prequals CTF 2019, "EZ"

**Artifact.** The challenge is retired and publicly archived. It is a Misc/steganography challenge worth 331 points, and its public writeup by m3ssap0 on CTFtime gives the flag format as the SHA-1 hash of a word that was removed from a hidden text. [ctftime](https://ctftime.org/writeup/14078)

**Lab record.** I ran this on Ubuntu 24.04.5 LTS with Python 3.12.3, Pillow 13.0.0, `file` 5.45, and `xxd` 2023-10-25. I did **not** have your pinned Debian/Kali image, so the output is [Unverified] on that image. The logic is pure Python, but pin and record the Pillow version there.

```bash
curl -sSL -o pic.png "https://github.com/m3ssap0/CTF-Writeups/raw/master/Securinets%20Prequals%20CTF%202019/EZ/pic.png"
chmod 444 pic.png && sha256sum pic.png | tee before.sha
file pic.png
xxd pic.png | head -1
```

Observed (curl reported HTTP 200, 1,128,599 bytes):

```
7a39f1ec382d33ea92d8ef5561f7a136a344e802062c5a7b0737a683be6baf71  pic.png
pic.png: PNG image data, 1920 x 1080, 8-bit/color RGB, non-interlaced
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
```

**The ledger, written before any probe ran.** The baseline of 0.383 comes from the entry prediction. The confirm threshold is 0.90 and the falsify threshold is below 0.60. Anything in between is "unresolved".

| # | Claim | Reason (stated first) | Confirm if | Falsify if | Box |
| --- | --- | --- | --- | --- | --- |
| H1 | It is a real 1920×1080 RGB image | Images are pixel grids; need the grid size before any pixel work | Magic bytes `89 50 4E 47` | Any other signature | 2 min |
| H2 | Red channel's lowest bit alone carries text | One channel is the smallest thing to try | printable ≥ 0.90 over first 200 bytes | printable < 0.60 | 5 min |
| H3 | Lowest bit of R,G,B (interleaved per pixel) carries text, packed **LSB-first** | Changing bit 0 moves a value by at most 1 of 255 ($\approx 0.4\%$), so it is invisible; packing order is unknown | printable ≥ 0.90 | printable < 0.60 | 5 min |
| H4 | Same bits, packed **MSB-first** | Companion row to H3, since the two differ only in packing | printable ≥ 0.90 | printable < 0.60 | 5 min |

**The probe.** This is Python to audit, not to write. `k` is the bit number counted from the least significant bit, so `k=0` is the lowest bit. The `>> k` and `& 1` are the shift-and-mask from earlier units.

```python
# probe.py  PATH  CHANNELS  K  ORDER      e.g.  python3 probe.py pic.png RGB 0 msb
import sys, re, warnings
warnings.filterwarnings("ignore")          # Pillow 13 warns that getdata() is deprecated
from PIL import Image

path, chans, k, order = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
idx = ["RGB".index(c) for c in chans]      # which channels, in which order, per pixel
img = Image.open(path).convert("RGB")
bits = []
for px in list(img.getdata())[:20000]:     # row-major: left->right, top->bottom
    for i in idx:
        bits.append((px[i] >> k) & 1)      # shift right by k, mask with 1: bit k of this byte

data = bytearray()
for j in range(0, len(bits) - 7, 8):
    group = bits[j:j+8] if order == "msb" else bits[j:j+8][::-1]
    v = 0
    for b in group: v = (v << 1) | b
    data.append(v)

head = bytes(data[:200])
printable = sum(1 for c in head if 32 <= c < 127 or c in (9, 10, 13)) / len(head)
magics = {b"\x89PNG": "png", b"PK\x03\x04": "zip", b"\x1f\x8b": "gzip", b"%PDF": "pdf", b"RIFF": "wav/riff"}
magic = next((n for m, n in magics.items() if head.startswith(m)), "none")
flag = bool(re.search(rb"[A-Za-z0-9_]{2,}\{[^}]{3,}\}", bytes(data[:2000])))
print(f"{chans} k={k} {order}: printable={printable:.3f} magic={magic} flag_shape={flag} first8={head[:8]!r}")
```

The three checks at the end are the plausibility check: magic bytes, printable ratio, flag shape. Each probe ran in about 0.3–0.4 seconds, so the timebox covers your thinking and writing, not the computer.

```bash
python3 probe.py pic.png R   0 msb    # H2
python3 probe.py pic.png RGB 0 lsb    # H3
python3 probe.py pic.png RGB 0 msb    # H4
sha256sum -c before.sha
```

Observed:

```
R k=0 msb: printable=0.475 magic=none flag_shape=False first8=b'\x0cTO!\x166Bc'
RGB k=0 lsb: printable=0.315 magic=none flag_shape=False first8=b'\xb4\xb4\xca*\x82J*\xb4'
RGB k=0 msb: printable=1.000 magic=none flag_shape=False first8=b'--START-'
pic.png: OK
```

| # | What the output says | Verdict |
| --- | --- | --- |
| H1 | PNG signature and `file` line match | **Confirmed** |
| H2 | 0.475 is below the 0.60 falsify line. Bytes 0 and 5 are control characters (`\x0c`, `\x16`) | **Falsified** |
| H3 | 0.315 is below 0.60, and the bytes look like noise | **Falsified** |
| H4 | 1.000 over 200 bytes, and the first bytes spell `--START-` | **Confirmed** |

**The wrong hypothesis and what kills it.** H2 is the failed path. The probe printed `T`, `O`, and `!`, and 0.475 is above the 0.383 random baseline, which is exactly the "something is there" feeling. It is killed by the threshold written beforehand, plus two control bytes in the first eight. This corrects the misconception that any tool output is evidence.

**Finishing.** The full payload runs from `--START--` to `--END--`, 1,559 bytes in my extraction. That needs about 4,158 pixels, roughly the top 2.2 rows of the image (arithmetic from the bit count). The writeup says a word in the extracted text was deleted, and that the missing word is "memorandum-book", whose SHA-1 hash forms the flag. I computed `sha1("memorandum-book")` and got `b47f0d2a8866a75696f94a515d0cdf54c7ea3174`, which matches the hash the writeup publishes. I did not independently check the source passage or the CTF's acceptance of the flag. [ctftime](https://ctftime.org/writeup/14078)

**Numbering caution [Unverified].** The writeup used the third-party tool SHIT with "bit 7". My plane is `k=0`, the lowest bit. I could not retrieve that tool's source to check whether it numbers from the other end, so do not assume the two numbers agree. [ctftime](https://ctftime.org/writeup/14078)

### Faded Example

Rows H5 and H6 were also run on the same file. Fill in the missing cells before opening the answer.

| # | Claim | Reason | Confirm if | Falsify if | Box |
| --- | --- | --- | --- | --- | --- |
| H5 | Bit `k=1` of R,G,B interleaved, MSB-first, carries text | the next-lowest bit is almost as invisible | ? | ? | 5 min |

Observed: `RGB k=1 msb: printable=0.100 ... first8=b'\xed\xfe\xff\xff\xff\xff\xff\xfe'`

Write the two thresholds and the verdict. One observation in the output says something different from "random noise". What is it?

> [!question] Faded step  
> Fill in *Confirm if*, *Falsify if*, and the verdict for H5. Then say what 0.100 tells you that 0.383 would not.

> [!check]- Answer & Why  
> Reuse the same thresholds as H2–H4: confirm at 0.90 or above, falsify below 0.60. The result of 0.100 is **falsified**. The ledger rule is that thresholds come from the prediction, not from the result you hope for. Note that 0.100 is well below the random baseline of 0.383, and the bytes are mostly `0xff` and `0xfe`. That means the bits are far from random: neighbouring pixels agree, as in a smooth image. It is not text, but it is a real observation about the image. The falsifier killed the row without hiding that.

### Boundary Conditions & Failure Modes

- **A row with no falsifier.** "Something is hidden. Confirm if a tool finds something." Nothing can refute it, so it can never be closed. Two of these in a row means stop and re-triage.
- **The threshold set after seeing the output.** If you pick 0.45 after seeing 0.475, the ledger records your guess, not a test.
- **The unresolved band.** A score between your two lines is neither a win nor a loss. Write a sharper row (a different channel or packing) rather than rounding up.
- **Wrong test for the payload type.** Printable ratio suits text. A compressed or encrypted payload is not printable, so its confirming artifact must be a magic signature instead. Note that here `flag_shape=False` and `magic=none` on a confirmed payload, so one passing check plus reading the bytes is enough.
- **Compute is not the bottleneck.** If you are fast at running probes, the discipline is in the writing, not the typing.

### Exit Check (Unassisted Problem & Transfer)

**A. Unassisted.** A teammate's ledger says:

| # | Claim | Confirm if | Falsify if |
| --- | --- | --- | --- |
| 1 | The file has hidden data | a tool reports something | (blank) |
| 2 | It is in the colours | extracted bytes look interesting | (blank) |

What do you do? Rewrite row 2 so it can be falsified, using the thresholds from this unit.

> [!question] Unassisted problem  
> Decide what to do, then rewrite row 2 with a confirm artifact, a falsify artifact, and a timebox.

> [!check]- Answer & Why  
> Two consecutive rows lack a falsifier, so stop and re-triage before running anything. A rewrite: "Claim: bit `k=0` of R,G,B interleaved, MSB-first, carries text. Confirm if printable ≥ 0.90 over the first 200 bytes. Falsify if printable < 0.60. Box: 5 min." The rewrite works because both outcomes are numbers fixed before the run, and the claim names the exact parse (channels, bit, packing, order).

**B. Transfer (design only, no output claimed).** You receive a 44.1 kHz WAV with no other information. Write the pre-run columns of one ledger row for "text is drawn in the spectrogram."

> [!question] Novel case  
> Fill in claim, reason, confirm artifact, falsify artifact, and timebox for that row.

> [!check]- Answer & Why  
> Reason: a spectrogram shows frequency against time with brightness as energy, so drawn text would appear as bright shapes. At 44,100 samples per second the highest representable frequency is half the rate, 22,050 Hz, so the shapes must sit below that ceiling. Confirm if letter-like bright shapes are readable in the 0–22,050 Hz band. Falsify if energy is spread uniformly across time and frequency with no coherent shapes. Box: 5 min. The row carries the same structure as the image case: a named claim, a reason from established concepts, and two artifacts fixed before running.

### Retention Anchors

**Decision triggers**

- About to run a tool? Write the row first.
- Output in the unresolved band? Write a sharper row, not a rounder number.
- Two rows without a falsifier, or a timebox spent? Stop and re-triage.

**Invariants**

- Every row has a claim, a reason, a confirm artifact, a falsify artifact, and a timebox, all written before the run.
- Thresholds come from a baseline (here 0.383 for random bytes), never from the result.
- Evidence stays read-only, and the sha256 is rechecked afterward.

**Error traps**

- "The tool printed letters, so we have text." Compare it against the threshold.
- "More tools is more thorough." Eight rows with no falsifiers teach you less than three with them.
- Treating one failed parse as proof the payload is absent. H2 and H3 failed and H4 succeeded on the same bit plane.

**Next unit (ch01.it01):** once you have many valid rows, which one should you run first?

## Chapter 0 Synthesis: Pretraining: Lab, Bits, Headers, Entropy, Frequency, Ledger

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    LAB["01 Lab: hash original sha256 → pin image digest → pin pkg versions → WHY line"]
    BITS["02 Bits: bit k = (x>>k)&1; LSB weight 1, MSB weight 128; bit planes"]
    HDR["03 Headers: signatures, offsets, endianness, length excludes header/CRC"]
    ENT["04 Entropy: 256-bin histogram → H = -Σ p log2 p → threshold on ≥4 KiB"]
    FREQ["05 Frequency: sine = wiggle; FFT bins; sr in header @24 LE; ceiling sr/2; spectrogram"]
    LEDGER["06 Ledger: claim + reason + confirm + falsify + timebox, written BEFORE run"]

    LAB -->|"evidence :ro, hash rechecked"| BITS
    BITS -->|"byte order & packing bugs must be tested"| HDR
    HDR -->|"where do data bytes begin?"| ENT
    HDR -->|"where does the sample stream start?"| FREQ
    BITS -->|"LSB carrier → bit planes"| ENT
    BITS -->|"low bits hidden in samples"| FREQ
    ENT -->|"high H ≠ encrypted (only not-compressible)"| LEDGER
    FREQ -->|"carrier decides lens: tones→spectrogram, low bits→planes"| LEDGER
    LAB -->|"thresholds from baseline, not result"| LEDGER
    LEDGER -->|"row run → artifact → sharpen or falsify → next row"| LAB
```

**Reading the map:** the lab (01) is the spine — nothing else happens without a hash-first, `:ro` frame. Bits (02) and headers (03) are the two "where is the data" tools: 02 gives you the arithmetic to pull a bit out of a byte; 03 tells you which bytes are data. Entropy (04) and frequency (05) are the two "what does it look like" instruments — one statistical, one spectral. The ledger (06) is the control loop that makes all five falsifiable.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Shared failure mode |
| --- | --- | --- | --- |
| **Bit plane (02)** vs **Spectrogram (05)** | Carrier is pixel/sample low bits; you can name `(x>>k)&1`. | Carrier is tones/shapes in audible band; sr and bin width matter. | Neither *proves* a payload exists just because you can extract a pattern. |
| **Entropy (04)** vs **Compression check** | You need "structured vs flat" on a slice ≥4 KiB. | You need to *name* the codec (magic bytes, header fields). | High H can't distinguish compressed from encrypted; small samples sag. |
| **Header offset (03)** vs **Bit plane offset (02)** | You're locating *fields* (length, sr, data start) with explicit `>`/`<`. | You're locating *bits within a byte* with shifts/masks. | Counting from the wrong origin (left vs right; header-inclusive length). |
| **`sha256` match (01)** vs **Correct analysis (06)** | You're proving the evidence is unchanged. | You're proving the claim is *supported* by a confirm artifact. | Treating integrity hash as proof of correctness. |
| **WAV length field (03)** vs **WAV byte rate (03)** | You need chunk size (excludes header, pad if odd). | You need a sanity check (byte rate = sr × block align). | Reading numbers as printed instead of little-endian. |
| **Threshold from baseline (06)** vs **Threshold from result (anti-pattern)** | You fixed the threshold *before* running (e.g., 0.383 for random). | You are rationalizing after seeing output. | Rounding an unresolved number to feel decisive. |
| **One failed parse (06)** vs **Payload absent (06)** | You have one falsifier that fired. | You have *multiple* rows, at least one confirm artifact. | Concluding absence from a single negative. |

### Interleaved Practice Set

> [!question] **Q1 — Cross-unit: entropy + header + lab.**  
> You receive `sample.bin`. `sha256` matches the case note. First 8 bytes are `89 50 4E 47 0D 0A 1A 0A` (PNG signature). You compute byte entropy over the whole file and get 7.94. A partner says: "7.94 is high, so the file is encrypted — we need to find the key." Using only Chapter 0 tools, what is wrong with that claim, and what is the correct next row in your ledger?
>
> [!check]- Answer & Why  
> Two errors. (1) **Entropy cannot separate compressed from encrypted** (Unit 04 boundary condition). 7.94 is consistent with a PNG that is anywhere from ~7.3 to ~8 — the whole-file number is meaningless because entropy belongs to *the slice measured*. (2) The claim "we need the key" is a conclusion with no falsifier. Correct next row: **claim** "the PNG's IDAT-compressed data region is flat (H ≥ 7.9 on ≥4 KiB)"; **reason** "Unit 04: compressed payload looks random-like"; **confirm** "extract IDAT bytes via chunk walker (Unit 03, big-endian length excludes header/CRC) and recompute H on that slice"; **falsify** "IDAT H ≤ 7.5 → not compressed-like, re-triage"; **timebox** 5 min. Also recheck `sha256` after (Unit 01 invariant).

> [!question] **Q2 — Cross-unit: bits + header + frequency.**  
> A WAV parses cleanly. `sr` at offset 24 (little-endian) reads 44100. You suspect a tone at 30 kHz carrying data. Where do you look first, and what do you *predict* before running anything? Then, separately, you suspect LSB steganography in the sample values. Which lens do you switch to, and why?
>
> [!check]- Answer & Why  
> Write the prediction *before* the run (Unit 03 + 06). **Prediction:** 30 kHz exceeds the ceiling sr/2 = 22.05 kHz, so it will alias to |30000 − 44100·round(30000/44100)| = |30000 − 44100| = **14,100 Hz**. If you see a confirmed line at ~14.1 kHz, that is the aliased 30 kHz tone (Unit 05 causal edge). **Row:** claim "a tone near 30 kHz is present, aliased to ~14.1 kHz"; confirm "spectrogram peak at ~14.1 kHz with bin width sr/N"; falsify "peak ≤ 2× away or absent → re-triage axis units". For LSB suspicion, **switch lens to bit planes (Unit 02)** — the carrier decides the lens: chosen tones → spectrogram; low bits → bit planes. Compute `(x>>0)&1` over the sample stream, pack bits both orders, compare against a known answer before trusting (Unit 02 invariant).

> [!question] **Q3 — Cross-unit: entropy + ledger + timebox.**  
> Row H2 (LSB plane, MSB-first packing) failed; row H3 (LSB plane, LSB-first packing) failed; row H4 (bit 1 plane, LSB-first) produced bytes with entropy 0.383 — matching your pre-run baseline for random bytes. Your timebox on H4 is 5 minutes and you are at minute 4. What do you do?
>
> [!check]- Answer & Why  
> **Do not** conclude "payload absent" from H2/H3 (Unit 06 error trap: one failed parse ≠ proof of absence — H4 succeeded on the same file). **Do not** round 0.383 toward "probably text". The correct move: since H4 produced output whose entropy *matches the pre-run baseline* (0.383 for random bytes, Unit 06 invariant: thresholds from baseline, never from result), write the **next sharper row** — not a rounder number: claim "bit-1 plane carries a byte stream with H ≈ 0.383"; reason "matches pre-run random baseline"; confirm "dump first 64 bytes as hex + check for known signature"; falsify "H differs by >0.1 from 0.383 on a fresh slice → re-triage". Recheck `sha256` (Unit 01). Two rows without falsifiers, or a spent timebox → **stop and re-triage** (Unit 06 decision trigger).

> [!question] **Q4 — Cross-unit: header + bits + lab.**  
> You are about to run a chunk walker on a PNG. Before the run, you must (a) state the WHY line, (b) write the field-layout prediction, and (c) name one arithmetic sanity check. Give all three, and name the endianness you will use.
>
> [!check]- Answer & Why  
> (a) **WHY:** "Locate the IDAT region so I can measure entropy on the compressed slice rather than the whole file (Unit 04)." (b) **Field layout from format:** 8-byte signature, then repeating [4-byte length (data only, excludes length/type/CRC)][4-byte type][length bytes data][4-byte CRC]. (c) **Sanity check:** walk to `IEND` and confirm the final offset equals file size; or re-derive first-chunk length from the on-screen bytes. **Endianness: big-endian (`>`)** — Unit 03 invariant. Write this *before* running (Unit 03 error trap: running the walker before writing the prediction removes your only feedback signal). Evidence `:ro`, hash rechecked after (Unit 01). If predicted offset is wrong once → recheck byte order; wrong twice → stop and re-triage.

### Novel Transfer Challenge

> [!question] **Novel scenario — unseen format, all six units.**  
> A colleague hands you `mystery.dat` and a case note claiming "audio file with a hidden image in the spectrogram." You have: the file, a `sha256`, and nothing else. You are on a 30-minute clock. Design your *entire* first-pass plan as a ledger — at least three rows — naming for each row the claim, the confirm artifact, the falsify artifact, the timebox, and which Unit's primitive or invariant it rests on. You must also state one thing you will **refuse** to conclude, and why.
>
> [!check]- Answer & Why  
> **Row 0 (pre-run, Unit 01):** Hash the original on the host; mount `:ro`; record image digest + package versions. *Confirm:* pre/post sha256 identical. *Falsify:* hash mismatch → stop, do not analyze. *Timebox:* 5 min. Invariant: evidence and output in separate folders.
>
> **Row 1 (Unit 03):** Claim "signature identifies the container and its endianness." *Confirm:* first 8–12 bytes match a known magic (e.g., `52 49 46 46 ... 57 41 56 45` → WAV, little-endian; `89 50 4E 47` → PNG, big-endian). *Falsify:* no known magic → re-triage as "unknown container", do not guess endianness. *Timebox:* 5 min. Invariant: read integers with explicit `>` or `<`; sanity-check with arithmetic from the header's own fields (e.g., byte rate = sr × block align).
>
> **Row 2 (Unit 04):** Claim "the whole-file entropy is uninformative; a ≥4 KiB slice is flat (H ≥ 7.9) or structured (≤ 6)." *Confirm:* 256-bin histogram on a named slice (e.g., data chunk), H computed with p_v = c_v/n. *Falsify:* H in the 6–7.9 no-call band → do not call compressed/encrypted; write a sharper slice. *Timebox:* 5 min. Boundary: high H ≠ encrypted.
>
> **Row 3 (Unit 05):** Claim "the header's sr (at offset 24 for WAV, LE) sets ceiling sr/2; a hidden image would appear as a structured pattern of tones, not a file-stored image." *Confirm:* spectrogram peak/line positions within 2× of prediction; `identical pixels: False` when you regenerate the spectrogram (proves the picture is computed, not stored). *Falsify:* predicted line positions off by >2× → recheck axis units first, stop and re-triage. *Timebox:* 10 min. Refuted misconception: a spectrogram is not an image stored in the file.
>
> **Refuse to conclude:** that the file is "encrypted" from high entropy alone (Unit 04 boundary), and that the payload is "absent" from one failed parse (Unit 06 error trap — H2/H3 failed, H4 succeeded on the same plane). Also refuse to treat a matching sha256 as proof the analysis is right (Unit 01 error trap). After each run: recheck sha256; if two rows lack falsifiers or a timebox is spent → stop and re-triage.


# The Fixed Sweep: Ordering by Information Gain per Second

## Why Roulette Fails: Cost/Yield Ordering

## Why Roulette Fails: Cost/Yield Ordering

### Advance Organizer

**Where this fits.** Chapter 0 gave you three habits: hash the evidence before and after, keep a command-and-output transcript, and keep a hypothesis ledger with a timebox. Chapter 1 builds the *fixed sweep*, a set order of first-pass probes you run on any media file. This unit answers one question: in what order, and why?

**The problem it solves.** Faced with an unknown image, a novice runs whatever tool they have heard of. That is *roulette*: spin, hope, repeat. This unit replaces it with a rule you can check in a transcript.

**Refresher (ch00.it06).** A ledger row is a claim plus the artifact that would support it and the artifact that would falsify it. The timebox is the budget, and the stop-and-re-triage trigger is the line that says "stop and re-plan".

**Timebox for a novice: 25 minutes.** **Stop and re-triage if:** any probe in your ordering has no written reason, or one probe's projected cost is larger than the time you have left.

**The artifact.** picoCTF 2019, *Glory of the Garden* (Forensics, 50 points), attachment `garden.jpg`. The contest is retired and the file is publicly archived. I used two public copies, listed below.

| Copy | Public source | Commit |
| --- | --- | --- |
| A | `s4lm0n-m4k1/picoCTF2019_writeup`, `Forensics/Glory of the Garden/garden.jpg` | `f4456cee…` |
| B | `jon-brandy/CTF-WRITE-UP`, `Asset/Glory of the Garden/garden.jpg` | `a47012fb…` |

**The eight probes, in plain words.** A *probe* is one command that asks the file one question. *Wall-clock cost* is the seconds between pressing Enter and getting your prompt back.

| Probe | What it does |
| --- | --- |
| `sha256sum` | Computes the file's fingerprint (identity). |
| `file` | Reads the file's signature bytes and names the real format. |
| `wc -c` | Counts the bytes (size). |
| `strings` | Prints every stretch of readable text found anywhere in the bytes. |
| `xxd -l 64` | Shows the first 64 bytes as a hexdump. |
| entropy script | Computes bits per byte for the whole file. |
| LSB script | Reads bit 0 of each decoded pixel value, packs the bits MSB-first into bytes, and reports the printable ratio. |
| `steghide` + wordlist | `steghide` extracts data hidden in JPEG, BMP, WAV or AU files behind a passphrase. A *wordlist attack* tries one candidate passphrase after another from a list. |

> [!question] Entry Prediction  
> You hold a 2.3 MB image and a 25-minute box. Without looking at any numbers, which of the eight probes would you run first, which would you run last, and what is your one-line reason for the last one?
>
> > [!check]- Answer & Why  
> > A good prediction puts the identity, format and size probes plus `strings` first, and the `steghide` wordlist last. The reason for last is that it is the slowest and has no evidence pointing at it yet. If you picked the "most powerful" tool first, hold that thought: the next sections measure what it costs.

### Intuition to Formalism (Concreteness Fading)

**Concrete: two operators, one file.** Both operators get `garden.jpg` (copy A, 2,295,192 bytes). Operator R opens with the tool that sounds strongest. Operator S runs cheap probes first. I measured each probe once, so the times below are real. The roulette ordering is a re-arrangement of those measurements, which is valid because the probes only read the file.

| Operator R (roulette) | Seconds | Operator S (sweep) | Seconds |
| --- | --- | --- | --- |
| `steghide` over 1,000 words | 88.26 | `sha256sum` | 0.005 |
| LSB script | 0.326 | `file` | 0.004 |
| entropy script | 0.092 | `wc -c` | 0.004 |
| `strings` (flag-shaped line) | 0.037 | `strings` (flag-shaped line) | 0.037 |
| **Total** | **88.7** | **Total** | **0.050** |

S reaches the same line about 1,800 times sooner. Both orders run `strings`, so the order alone made the difference.

**Representational: the cost/yield table.** "Can rule out" is what a result lets you cross off your ledger. Costs are copy A, one run each.

| Probe | Cost (s) | Can rule in or out | Yield on `garden.jpg` |
| --- | --- | --- | --- |
| `sha256sum` | 0.005 | "this is the copy I was handed" | pinned `f562d5fb…eb1f` |
| `file` | 0.004 | the real format, which gates every format-specific tool | JPEG, 2999×2249 |
| `wc -c` | 0.004 | the size, and so the cost of every scan | 2,295,192 bytes |
| `strings` | 0.037 | "readable payload is in the file" | **flag-shaped line** |
| `xxd -l 64` | 0.005 | header detail beyond `file` | repeats `file` |
| entropy script | 0.092 | "looks compressed or random" | 7.9686, uninformative |
| LSB script | 0.326 | "readable bits in the pixel LSBs" | printable ratio 0.38 |
| `steghide` wordlist | 88.26 per 1,000 words | "payload under a listed passphrase" | no hit |

**Abstract: the invariant.**

$$
\text{gain per second} = \frac{\text{ledger rows the result can close}}{\text{seconds of wall-clock cost}}
$$

Sort probes by this ratio, highest first. A *stated reason* must cite a cost fact from the table or an artifact already in your transcript. A tool run with no such reason is the **roulette signature**.

```mermaid
flowchart TD
    A["Pick next probe from the cost/yield table"] --> B{"Can I write a reason that cites a cost fact or an artifact already in the transcript?"}
    B -- "no" --> S["STOP and re-triage: roulette signature"]
    B -- "yes" --> C["Write the reason in the ledger BEFORE running"]
    C --> D["Run probe, paste command and output"]
    D --> E{"Payload plausibility check passes, or 25 min spent?"}
    E -- "no" --> A
    E -- "yes" --> F["Re-hash evidence and stop"]
```

### Worked Example: the sweep on `garden.jpg`, with decisions

**Setup.** All tools are free, with no licensed software or hardware. Observed in an **Ubuntu 24.04.5 LTS container**, which is Debian-family. That is not the pinned Debian/Kali image your course uses. Package names are identical there, but your versions may differ, so trust your own transcript.

Packages used:

- `file 1:5.45-3build1`
- `binutils 2.42-4ubuntu2.10` (for `strings`)
- `xxd 2:9.1.0016-1ubuntu7.20`
- `coreutils 9.4-3ubuntu6.3` (for `sha256sum` and `wc`)
- `bc 1.07.1-3ubuntu4`
- `steghide 0.5.1-15`
- `python3 3.12.3` with `python3-pil 10.2.0-1ubuntu1.5` and `python3-numpy 1:1.26.4+ds-6ubuntu1`
- `wamerican 2020.12.07-2` (104,334 words)

```bash
git clone --depth 1 https://github.com/s4lm0n-m4k1/picoCTF2019_writeup.git
mkdir evidence
cp "picoCTF2019_writeup/Forensics/Glory of the Garden/garden.jpg" evidence/garden_a.jpg
cd evidence

# timing helper: runs a command, prints its wall-clock seconds, shows the first lines of output
t() { local s=$(date +%s.%N); "$@" > /tmp/out.txt 2>&1; local e=$(date +%s.%N); printf '%-28s %.3f s\n' "$*" "$(echo "$e - $s" | bc)"; head -c 300 /tmp/out.txt | head -4; }

t sha256sum garden_a.jpg
t file garden_a.jpg
t wc -c garden_a.jpg
t strings garden_a.jpg ; wc -l < /tmp/out.txt ; tail -n 1 /tmp/out.txt
sha256sum garden_a.jpg
```

Observed (trimmed):

```text
sha256sum garden_a.jpg       0.005 s
f562d5fb39e62ffc7fc574ea3832b906cb85ddbdb9c3ff2e6c1fc5c73d39eb1f  garden_a.jpg
file garden_a.jpg            0.004 s
garden_a.jpg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 2999x2249, components 3
wc -c garden_a.jpg           0.004 s
2295192 garden_a.jpg
strings garden_a.jpg         0.037 s
28584
Here is a flag "picoCTF{more_than_m33ts_the_3y3b7FBD20b}"
f562d5fb39e62ffc7fc574ea3832b906cb85ddbdb9c3ff2e6c1fc5c73d39eb1f  garden_a.jpg
```

**The decision table.** Each reason was written *before* the command ran.

| Step | Reason (cites cost or artifact) | Alternative rejected, and why |
| --- | --- | --- |
| 1 `sha256sum` | Costs 0.005 s. Evidence rule: pin identity before touching anything. | Starting with `file`: same cost, but then nothing records which copy I held. |
| 2 `file` | Costs 0.004 s and gates every format-specific tool. The name `.jpg` is only a claim. | Trusting the name: if `file` had said otherwise, the format-specific tools were wasted. |
| 3 `wc -c` | Costs 0.004 s and sets the cost of every scanning probe. | `ls -l`: same answer, no advantage. |
| 4 `strings` | Costs 0.037 s and covers every byte. It can close the ledger row "payload is readable text". | `steghide`: no artifact points at a passphrase, and it costs 88.26 s per 1,000 words. Entropy and LSB: cheaper, but neither can point at a message. |

**Plausibility check on the result.**

- The line is printable.
- It has the contest's flag shape `picoCTF{…}`.
- It sits in a file whose hash did not change.

That is enough to stop. Probes 5 to 8 in the table were run only to measure their cost. A real sweep ends after step 4.

**Why `strings` found it, and where the line sits inside the file, is the next unit's job.** Here you only need the effect: the line was readable text, and `strings` costs 0.037 s.

### Faded Example: the same sweep on copy B

Copy B comes from a second public repository, `jon-brandy/CTF-WRITE-UP` at commit `a47012fb…`. I ran the same four probes. It has the same size, 2,295,192 bytes, and `file` gave the same description.

> [!question] Faded step 1  
> Copy A and copy B are the same size and have the same `file` output. Which probe tells you whether they are the same bytes, and what do you write in the ledger before running it?
>
> > [!check]- Answer & Why  
> > `sha256sum`, at about 0.006 s. Matching size and format cannot show identical content. Observed: B is `27dbaa7c73c9bacbe55cfdcd1ad207027acbd5d0a94f5ff55bdd9575fed5fa1f`, which differs from A's `f562d5fb…eb1f`. Record which copy you hold, because the next result differs between them.

> [!question] Faded step 2  
> Predict the last line of `strings garden_b.jpg`. What should be the same as copy A, and what should differ?
>
> > [!check]- Answer & Why  
> > The sentence frame and the `picoCTF{` shape are the same. The suffix differs because the bytes differ. Observed (0.025 s): `Here is a flag "picoCTF{more_than_m33ts_the_3y3eBdBd2cc}"`. Public write-ups quote other suffixes too, which suggests per-instance flags [Inference]. This is why the hash comes first.

> [!question] Faded step 3  
> Write the reason for running `xxd -l 64` after `strings` rather than before it.
>
> > [!check]- Answer & Why  
> > After `file` has named the format, `xxd -l 64` mostly repeats it (the first bytes `ff d8 ff` are the JPEG signature from CTF 01). Its yield is low, so it drops below `strings`. It would move up only if `file` gave a surprising answer. Cost alone does not set the order. Cost per useful result does.

### First-Principles Mechanism & Misconceptions

**Why cheap-and-broad wins.** Costs here span a factor of over 20,000: 0.004 s for `file` against 88.26 s for 1,000 `steghide` guesses. Broad probes can each close several ledger rows. A narrow probe can close its row only if its precondition holds. For `steghide` that means a JPEG, BMP, WAV or AU file protected by a passphrase on your list. Nothing in the transcript said so. `file` is the cheap probe that tells you whether `steghide` can even open the file.

**Boundary conditions.** The order is not "cheapest first, always".

- A cheap probe with nothing new to say, like `xxd` after `file`, drops down.
- A costly probe moves up only when an artifact in your transcript triggers it.
- Size changes cost. `strings` took 0.037 s on 2.3 MB, about 0.016 s per MB. On a 4 GB file that would be roughly a minute, assuming it scales linearly [Inference].

**Misconception 1: "Run the most powerful tool first."**

- *Predict:* `steghide` with a wordlist is the strongest, so it should find the most.
- *Refute:* I ran it on copy A for 1,000 words. It took **88.26 s** and ended with `steghide: could not extract any data with that passphrase!`. An empty passphrase failed the same way. Meanwhile `strings` showed the flag in **0.037 s**. Power is not yield per second.
- *Repair:* Before any tool, ask "what artifact says this tool applies?" A `file` call that took 0.004 s also tells you whether `steghide` has a way in at all. A wrong format means every guess is spent on a lock with no door.

**Misconception 2: "Order doesn't matter if every tool is eventually run."**

- *Predict:* The total is the same, so any order is fine.
- *Refute:* Running all eight is not possible in your box. At the measured 11.3 passphrases per second, the full 104,334-word list needs about 9,200 s, which is about 153 minutes [Inference, extrapolated from 1,000 words]. Your 25-minute box fits about 17,000 attempts, roughly 16% of the list.
- *Repair:* Order decides what finishes inside the box. Cheap probes first means you always finish them.

### Contrasting Cases

|  | Case 1: sweep on copy A | Case 2: sweep on copy B | Non-example: roulette on copy A |
| --- | --- | --- | --- |
| First probe | `sha256sum` | `sha256sum` | `steghide` wordlist |
| Reason written first? | Yes (identity) | Yes (identity) | No |
| Time to flag-shaped line | 0.050 s | 0.040 s | 88.7 s |
| What it showed | one copy pinned | a different copy, a different flag suffix | no hit, plus the roulette signature |

What matters is that the first two cases differ in the *data* (different hashes, different suffixes) but share the *procedure*. The non-example shares neither: it has no stated reason, and the procedure it follows is whatever tool came to mind.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the ordering criterion in one sentence. Then say what a stated reason must cite.
>
> > [!check]- Answer & Why  
> > Order probes by ledger rows closed per second of wall-clock cost. A reason must cite a cost fact from the table or an artifact already in the transcript. Without that rule, "I felt like trying it" counts as a reason and the roulette signature goes unnoticed.

> [!question] Discrimination  
> Three lines appear in a teammate's transcript (commands only, no outputs):  
> (a) `sha256sum sample.bin # pin the copy before anything else`  
> (b) `for w in $(cat words.txt); do steghide extract -sf sample.bin -p "$w"; done`  
> (c) `file sample.bin # gates every format-specific tool`  
> Which line carries the roulette signature, and what do you do?
>
> > [!check]- Answer & Why  
> > Line (b). Nothing before it cites an artifact pointing at a passphrase, and the loop's cost is not in the table. Stop and re-triage. Ask for the reason, and go back to the cheap probes until an artifact supports (b). Lines (a) and (c) each carry a stated reason.

> [!question] Novel transfer (thought experiment, no real file)  
> `wc -c` reports a 4,000 MB file. Using 0.016 s per MB for `strings`, estimate its cost. Does `strings` still come before the `steghide` wordlist?
>
> > [!check]- Answer & Why  
> > About $4000 \times 0.016 \approx 64$ s, or roughly a minute [Inference, assumes linear scaling]. That is far inside the 25-minute box, and a broad probe like `strings` still closes more rows per second than a narrow wordlist run. The ordering holds, but size now matters for any cost estimate, which is why `wc -c` runs before the scans.

> [!question] Spiral link (ch00.it06)  
> Write the ledger row for the `steghide` probe on `garden.jpg`: claim, what would support it, and what the timebox says about running it.
>
> > [!check]- Answer & Why  
> > Claim: "the payload is a steghide embed under a passphrase from the wordlist." Support: `steghide` writes an extracted file. Timebox: 1,500 s allows about 17,000 attempts, 16% of the list, so the stop-and-re-triage trigger fires well before the list ends. The only artifact that could falsify the narrow claim "the passphrase is in this list" is finishing the list, which is outside the box.

### Retention Anchors

- **Primitives:** gain per second = ledger rows closed ÷ wall-clock seconds. Cost/yield table = measured cost beside what each probe can rule out. Roulette signature = a tool run with no stated reason.
- **Causal edges:** cheap, broad probes close many rows for little time. They come first, and they also tell you whether a narrow probe applies at all. Narrow probes run only once an artifact triggers them. Size sets scan cost. The hash comes first because it names the copy you hold.
- **Refuted misconceptions:** "most powerful first" (88.26 s and no hit, against 0.037 s and the flag). "Order doesn't matter" (the full list needs about 153 minutes against a 25-minute box).
- **Next:** ch01.it02 opens the Tier 0 probes: identity, metadata and strings.

## Tier 0: Identity, Metadata, and Strings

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

## Tier 1: Structure and Size Consistency

## Tier 1: Structure and Size Consistency

### Advance Organizer

**Where you are.** This is Chapter 1, Unit 9 of the Fixed Sweep. Tier 0 (identity, metadata, strings) told you what the file *claims* to be. Tier 1 asks whether the file's bytes *agree with its own claims*.

**Refreshers (one line each):**

- *ch00.it03:* a header is fixed-offset fields. You read a number at a known byte position, in the stated endianness.
- *ch00.it04:* Shannon entropy in bits per byte measures how evenly bytes are spread. You judge it against a baseline, not in isolation.
- *ch01.it02:* Tier 0 is `file`, `exiftool`, and `strings` with a minimum length. It is cheap and it reads only what the file volunteers.

**Problem this unit solves.** Many formats record their own length in the header. A reader trusts that number and stops. Bytes after it are never read, never rendered, and never complained about. Tier 1 finds those bytes in a couple of minutes, without guessing at tools.

**Three new terms (all defined here):**

| Term | Meaning |
| --- | --- |
| **Declared length** | The size the header says the file *should* be. |
| **Parsed region vs unparsed remainder** | Bytes `[0, declared end)` are what a reader consumes. Everything from the declared end to the actual end of the file is the remainder. |
| **Entropy-by-offset map** | The file is cut into equal blocks and each block gets its own entropy number, listed by offset. This shows *where* the file stops looking like itself. |

**Why Tier 1 runs second (information gain per second).**

| Probe | Reason to run it | Novice time* | What it can tell you |
| --- | --- | --- | --- |
| Declared vs actual size (`wc -c` + two header fields) | Format identity (Tier 0) says the format declares its length | ~2 min | Exact remainder size and start offset, or a clean zero |
| Open it in a parser | Confirms the file is well-formed | ~1 min | "Valid", and **nothing** about what follows the declared end |
| Entropy map | Gives a second, independent opinion on *where* and *what kind* | ~3 min | Foreign regions, coarsely; ambiguous alone |
| An extractor or stego tool chosen without a hypothesis | None stated | 5+ min per tool | Roulette. Rejected |

*Novice time estimates are my own planning figures, not measurements. [Inference]

> [!warning] Specimen provenance (read this before trusting any number)  
> My build environment had no network access, so I could not download an archived challenge file and still show you honest output. Instead, the specimens are **constructed by scripts printed below**. Every byte is reproducible and every output shown was **observed from a real run** in an Ubuntu 24.04.5 sandbox (`xxd 2:9.1.0016-1ubuntu7.20`, `python3-minimal 3.12.3-0ubuntu2.1`, `coreutils 9.4-3ubuntu6.3`). I did **not** run the Docker steps. This is a deviation from "retired public challenge only", and it exists because inventing output would be worse. Replay the same procedure on a retired, publicly archived challenge file once you have the recipe.

**Your reproducible lab** (base image `debian:bookworm-slim`; I have not verified package versions on Bookworm, so *you* record them):

```bash
# Host: build the three specimens + the entropy tool (scripts are printed further down)
mkdir -p evidence && python3 make_specimens.py && python3 make_bmp.py

# Pin the base image by digest and keep it in your transcript
docker pull debian:bookworm-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:bookworm-slim

# Evidence is mounted READ-ONLY; the tool script too
docker run --rm -it \
  -v "$PWD/evidence:/work/evidence:ro" \
  -v "$PWD/entmap.py:/work/entmap.py:ro" \
  -w /work debian:bookworm-slim bash

# Inside the container
apt-get update && apt-get install -y --no-install-recommends xxd python3 file binutils
dpkg-query -W xxd python3-minimal file binutils      # paste this line into your transcript
sha256sum evidence/* > /tmp/before.txt
```

Expected SHA-256 of the specimens as I generated them (if yours differ, a different zlib version may have changed the compressed bytes in specimen A; sizes and conclusions should still hold [Inference]):

```
4e8388422e86c7ee18baff5bb9ab82962da73a22c5fbaed0deb67de4706a80c6  specimen_a.wav
ff3eb3a29018a95b6190e7abeff151cdd40e6f9ceedd5ec2ae9db425f03b21f0  specimen_b.wav
d046172290cb81920c33a8f9d8a09e7d3f1dcdd5898d4aeccc0a78f0bb6125fc  specimen_c.bmp
```

---

> [!question] Entry Prediction  
> `specimen_a.wav` is **5,580 bytes**. `file` says it is a valid 16-bit mono 8000 Hz WAV. Suppose its header says "the audio data is 4,000 bytes long" and the audio starts at byte 44.
>
> **Predict:** (1) How many bytes in the file does the header *not* account for, and where do they start? (2) Would a program that reads WAV files complain about them? Commit to an answer before reading on.

> [!check]- Answer & Why  
> (1) The audio ends at $44 + 4000 = 4044$. The file runs to byte 5,580, so **1,536 bytes** start at offset 4044 that no header field accounts for. (2) No. A reader takes 4,000 bytes starting at byte 44 and stops there. Nothing in its job requires looking at what follows. "Opens fine" therefore says nothing about whether bytes follow the declared end.

### Concrete-to-Abstract Model

**Concrete: the actual run.** *Reason for each command is stated first, because no tool runs without one.*

*Reason:* Evidence integrity first. If you can't prove the file didn't change, none of your findings are citable.

```bash
cd /work && sha256sum evidence/* > /tmp/before.txt   # (done in setup)
```

*Reason:* The actual size is the one number the file cannot lie about, because the filesystem reports it.

```console
$ wc -c < evidence/specimen_a.wav
5580
```

*Reason:* Tier 0's `file` identified a WAV. WAV is a format whose header stores two lengths, so read both and see if they agree.

```console
$ xxd -l 48 evidence/specimen_a.wav
00000000: 5249 4646 c40f 0000 5741 5645 666d 7420  RIFF....WAVEfmt 
00000010: 1000 0000 0100 0100 401f 0000 803e 0000  ........@....>..
00000020: 0200 1000 6461 7461 a00f 0000 0000 e00f  ....data........
```

Reading it, field by field (multi-byte integers here are **little-endian**, so the byte order is reversed):

| Offset | Bytes | Meaning | Value |
| --- | --- | --- | --- |
| 4–7 | `c4 0f 00 00` → `0x00000fc4` | "RIFF size": file length minus the first 8 bytes | 4036, so declared end $= 4036 + 8 = 4044$ |
| 36–39 | `64 61 74 61` | ASCII `data`: the marker that the audio region follows | confirms the layout |
| 40–43 | `a0 0f 00 00` → `0x00000fa0` | audio length in bytes | 4000, so declared end $= 44 + 4000 = 4044$ |

The `+ 8` appears because the size field counts everything *after* the 4-byte `RIFF` tag and after the 4-byte size field itself.

> [!note] Why check offset 36 first  
> Offset 40 holds the audio length **only** when the header is the plain 44-byte form. If extra header records exist, everything shifts. Always read the `data` tag at 36 before trusting offset 40. This is the "decision, not just action" rule applied to a single step.

Two independent fields agree on 4044, which gives high confidence. A script confirms the arithmetic:

```console
$ python3 - <<'EOF'
import struct
d = open("evidence/specimen_a.wav","rb").read()
riff_size, = struct.unpack_from("<I", d, 4)
data_len,  = struct.unpack_from("<I", d, 40)
print("tag@36        =", d[36:40])
print("riff_size@4   =", riff_size, " -> declared end =", riff_size+8)
print("data_len@40   =", data_len, " -> declared end =", 44+data_len)
print("actual size   =", len(d))
print("unparsed tail =", len(d)-(riff_size+8))
EOF
tag@36        = b'data'
riff_size@4   = 4036  -> declared end = 4044
data_len@40   = 4000  -> declared end = 4044
actual size   = 5580
unparsed tail = 1536
```

(`<I` means "one unsigned 4-byte integer, little-endian". It's the same fixed-offset field read from ch00.it03.)

**Representational: where every byte sits.**

```text
offset:   0          44                       4044                      5580
|-- header --|------ audio ------------|----- ??? (1536 B) -----|
                       ^ parsed region ends here  ^ unparsed remainder
                         (a reader stops at this line)
```

```mermaid
flowchart LR
  A["Header<br/>offsets 0-43<br/>declares the end"] --> B["Parsed region<br/>offsets 44-4043<br/>audio samples"]
  B --> C{{"Declared end = 4044<br/>riff_size@4 + 8<br/>= 44 + data_len@40"}}
  C --> D["Unparsed remainder<br/>offsets 4044-5579<br/>1,536 bytes"]
  R["Player or parser"] -. "reads up to here and stops" .-> C
```

**Abstract: the invariant.** For any format that declares its own length:

$$
\text{remainder} = \text{actual size} - \text{declared end}
$$

- $\text{remainder} = 0$: the file is consistent with its own claim.
- $\text{remainder} > 0$: there are bytes the format does not account for. This is a **fact**, not yet a finding.
- $\text{remainder} < 0$: the file is shorter than it claims (truncated, or a placeholder length). This is also an anomaly.

An anomaly earns a hypothesis, never a conclusion. Every anomaly gets **two benign explanations** next to it, and you only drop them when an artifact kills them.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: finish specimen A

**Step 1: kill the wrong hypothesis with evidence.** The wrong hypothesis is *"it opens fine, so there is nothing appended."* *Reason:* test it with a real parser, so the failure of the hypothesis is observed, not argued.

```console
$ python3 -c "
import wave; w=wave.open('evidence/specimen_a.wav'); print('opened OK: frames=',w.getnframes(),'rate=',w.getframerate(),'sampwidth=',w.getsampwidth())"
opened OK: frames= 2000 rate= 8000 sampwidth= 2
```

The parser reports 2,000 frames (2,000 × 2 bytes = 4,000 bytes of audio) and raises no complaint, while the file holds 1,536 extra bytes. This is the Python standard-library reader, standing in for a player. Any reader that trusts the header behaves the same way. [Inference]

**Step 2: ask Tier 0's tools again, to see what they miss.** *Reason:* confirm the remainder isn't already visible to a cheap probe, so you don't need an expensive one.

```console
$ strings -n 8 evidence/specimen_a.wav | wc -l
2
$ strings -n 8 evidence/specimen_a.wav
WAVEfmt 
r"I84;K7
```

Only the header text and one stray noise string appear. No readable words come out of the remainder, which is a hint about its *kind* (compressed or non-text), though not proof.

**Step 3: the entropy map.** *Reason:* the size fields give an exact **offset**, but not whether the remainder looks like audio. A map gives a second, independent view of *where* the file stops looking like itself.

The script is short enough to audit. You are reading it, not writing it:

```python
import sys, math
from collections import Counter
path, block = sys.argv[1], int(sys.argv[2])
data = open(path, "rb").read()
def H(b):                      # Shannon entropy, bits per byte
    n = len(b)
    return -sum(c/n*math.log2(c/n) for c in Counter(b).values())
for off in range(0, len(data), block):
    chunk = data[off:off+block]
    h = H(chunk)
    print(f"{off:6d}  n={len(chunk):3d}  H={h:4.2f}  " + "#"*round(h*4))
```

Line by line:

- `Counter(b)` counts how often each byte value appears in the block.
- `c/n` is the observed share of that value.
- The expression sums $-p\log_2 p$ over those shares, i.e. $H = -\sum_i p_i \log_2 p_i$.
- The loop cuts the file into `block`-byte pieces and prints one line per piece.
- The `#` bar is only a visual aid.

```console
$ python3 entmap.py evidence/specimen_a.wav 512
     0  n=512  H=6.82  ###########################
   512  n=512  H=6.76  ###########################
  1024  n=512  H=6.77  ###########################
  1536  n=512  H=6.77  ###########################
  2048  n=512  H=6.77  ###########################
  2560  n=512  H=6.78  ###########################
  3072  n=512  H=6.74  ###########################
  3584  n=512  H=6.94  ############################
  4096  n=512  H=7.60  ##############################
  4608  n=512  H=7.60  ##############################
  5120  n=460  H=7.59  ##############################
```

**Reading it: baseline vs observed, with a stated threshold.**

- The file's own clean region (offsets 0 to 3,583) sits at about **6.77** bits/byte. That is the **baseline**. It is whatever the file's own clean region reads, not a universal number.
- **Threshold (my starting heuristic, not a law [Inference]):** flag any block that differs from the file's own baseline by more than **0.3 bits/byte**, in either direction.
- Blocks from offset 4096 read about 7.60 and are flagged.
- Block 3584 reads 6.94. It holds 460 audio bytes and only 52 remainder bytes, so it straddles the boundary and shows a mixture. The map is **coarse** (512-byte resolution). The size fields are the precise instrument for locating the edge; the map confirms the region differs.

**What kind of region is it?** Compare against what random bytes score. A calibration run over 200 seeded random blocks per size (`random.Random(7)`) gave:

| Block size | Mean entropy of random bytes |
| --- | --- |
| 256 | 7.18 |
| 512 | 7.59 |
| 1024 | 7.81 |

Small blocks can never reach 8.0, so always compare against the baseline for your block size. The remainder's ≈7.60 matches the 512-byte random baseline of 7.59, which is how compressed or encrypted data behaves. [Inference: this suggests compressed or encrypted content but cannot distinguish them.]

**Step 4: peek at the remainder's first bytes.** *Reason:* a plausibility check costs seconds and uses only magic bytes from CTF01. You are not extracting anything yet.

```console
$ xxd -s 4032 -l 32 evidence/specimen_a.wav
00000fc0: edd6 b4d1 f5d1 a8d7 1fe2 20f0 1f8b 0800  .......... .....
00000fd0: 0000 0000 0203 5558 7d76 e337 08bc 8a8f  ......UX}v.7....
```

Offset 4044 is `0xfcc`, the 7th byte pair on the first line: `1f 8b 08`. That is the **gzip magic** from CTF01. The remainder begins with a recognisable compressed-container signature.

**Step 5: integrity, then the ledger.**

```console
$ sha256sum -c /tmp/before.txt
evidence/specimen_a.wav: OK
evidence/specimen_b.wav: OK
evidence/specimen_c.bmp: OK
```

| Claim | Supporting artifact | Falsifying artifact (what would kill it) |
| --- | --- | --- |
| H1: 1,536 bytes at offset 4044 are unaccounted for by the header | `wc -c`=5580; both length fields give 4044 | Any header field pointing at a later end, e.g. a longer declared length |
| H2: the remainder is compressed data, not audio | entropy ≈ random baseline; starts `1f 8b 08` | Remainder decodes as plausible 16-bit audio samples (a low, tone-like entropy) |
| Benign A: the tool that wrote the file appended trailing metadata or padding | none yet | Remainder is large, non-zero, and compressed (padding is usually short, often zeros) |
| Benign B: a longer older file was overwritten in place and left stale bytes | none yet | Remainder does not look like leftover audio from the same recording |

**Verdict for Tier 1:** "Unaccounted-for bytes exist; they start at 4044, are 1,536 long, and begin with a gzip signature." It does **not** yet say "hidden payload". Tier 1 produces an offset and a hypothesis. Getting the bytes out is a later step.

> [!note] Decision card: why this technique, these inputs  
> **Trigger artifact:** Tier 0 identified a format that stores its own length (here WAV; BMP works the same way).  
> **Rejected alternatives:** (a) "open it in a player" because it cannot see past the declared end; (b) "`strings` over the whole file" because compressed bytes yield no words; (c) "run a stego extractor now" because no hypothesis names what it would extract.  
> **Why this wins:** it compares two numbers the file already contains, costs about two minutes, and either returns an exact offset or a clean zero.

**Timebox (novice, 15 min):** hash + size + fields 4 min · parser check 1 min · entropy map 4 min · ledger 3 min · buffer 3 min.

> **Stop and re-triage if:** the parsed region ends *exactly* at the file size **and** the entropy map is flat for the format. Log "Tier 1: consistent" and move on. Do not keep staring at a clean map.

---

#### Faded practice: specimen B

Same procedure, one step handed to you. Facts I observed:

```console
specimen_b.wav: actual=5644 declared_end(riff@4+8)=5644 declared_end(44+data@40)=5644 tail=0
B opened OK: frames= 2800
```

```console
$ python3 entmap.py evidence/specimen_b.wav 512
     0  n=512  H=6.81  ###########################
   512  n=512  H=6.76  ###########################
  1024  n=512  H=6.77  ###########################
  1536  n=512  H=6.77  ###########################
  2048  n=512  H=7.29  #############################
  2560  n=512  H=7.30  #############################
  3072  n=512  H=7.35  #############################
  3584  n=512  H=6.89  ############################
  4096  n=512  H=6.75  ###########################
  4608  n=512  H=6.77  ###########################
  5120  n=512  H=6.77  ###########################
  5632  n= 12  H=3.42  ##############
```

> [!question] Faded step  
> A teammate says: "There's a high-entropy burst in the middle, so a payload is embedded at offsets 2048 to 3583."  
> (1) What does the size check say? (2) Does the threshold flag the burst? (3) Name **two** benign explanations. (4) What would you write for specimen B's Tier 1 verdict, and why is the last block's 3.42 not an anomaly?

> [!check]- Answer & Why  
> (1) `tail=0`: declared end equals actual size, so there are **no bytes beyond what the header accounts for**. (2) Yes: 7.3 against a 6.77 baseline is a difference of about 0.55, which exceeds the 0.3 threshold, so the burst is flagged. It is a real anomaly that still needs an explanation. (3) Benign explanations: **a noise burst in the recording** (static, a breath, a mic bump); and **a section of audio that is simply noisier** than the surrounding tone, which raises byte variety without hiding anything. (4) Verdict: "No data beyond the declared end; one in-format entropy anomaly at 2048–3583 logged with two benign explanations; this tier cannot say more." The 3.42 is a 12-byte block. Too few bytes to carry a meaningful entropy estimate, so ignore it. Also note the burst's 7.3 sits *below* the random baseline (7.59), so it looks like noisy samples, not compressed or encrypted bytes. The generator put 800 random samples in the middle. A spike *inside* the parsed region is something to explain, not a payload by default. The next probe belongs to audio-specific analysis (a later tier), not more staring at this map.

---

#### Misconception repair

| Wrong hypothesis | Evidence that kills it | Why it's wrong |
| --- | --- | --- |
| **"A file that opens in a viewer has nothing appended."** | Specimen A: parser opens it with `frames=2000`, no error; file is 5,580 bytes vs declared end 4,044 (1,536 extra) | Readers stop at the declared length. They never need to look beyond it, so "opens fine" tests only the parsed region. |
| **"An entropy spike is a payload."** | Specimen B: a spike at 7.3 with `tail=0`. The burst is just noisy audio | High entropy means "different from its surroundings", not "hidden". Also, formats that compress their content (a PNG's pixel data is deflate-compressed, from CTF01) are high-entropy by design, so the baseline there is already high and the size check carries most of the weight. |
| *(the converse, for completeness)* **"No spike means no payload."** | Specimen C (below): the appended text scores only 4.4, nowhere near 7 | A payload can be *lower* entropy than its surroundings. Only the size check caught it. |

---

### Exit Check (Production & Transfer)

New artifact: `specimen_c.bmp`, a 16×16, 24-bit bitmap. A BMP stores its total file size as a 4-byte little-endian integer at **offset 2** and where pixel data starts at **offset 10** (BMP file-header layout; established format fact). Observed:

```console
$ wc -c < evidence/specimen_c.bmp
1078
$ xxd -l 16 evidence/specimen_c.bmp
00000000: 424d 3603 0000 0000 0000 3600 0000 2800  BM6.......6...(.
$ python3 entmap.py evidence/specimen_c.bmp 128
     0  n=128  H=2.92  ############
   128  n=128  H=3.11  ############
   256  n=128  H=3.02  ############
   384  n=128  H=2.80  ###########
   512  n=128  H=3.10  ############
   640  n=128  H=3.05  ############
   768  n=128  H=4.61  ##################
   896  n=128  H=4.41  ##################
  1024  n= 54  H=4.05  ################
```

> [!question] Exit Check  
> (1) Decode the size field at offset 2 and state the remainder size and start offset. (2) Would a rule of "flag anything above 7.0 bits/byte" have found it? Why or why not? (3) Using the threshold from this unit, is block 768 flagged, and why is it a mixed block? (4) Name two benign explanations for the remainder. (5) Which Tier 0 probe reads this remainder directly, when it could not in specimen A, and why the difference?

> [!check]- Answer & Why  
> (1) Bytes `36 03 00 00` at offsets 2–5 read little-endian as `0x00000336` = **822**. Actual size is 1,078, so the remainder is $1078 - 822 = 256$ bytes starting at offset **822**. (2) **No.** The remainder scores about 4.4 and nothing in the file exceeds 5, so a high-entropy rule never fires. The size check found it. This is why a spike rule is a poor *only* probe. (3) The pixel baseline is about 3.0 and block 768 reads 4.61, a difference of about 1.6, far above 0.3, so it is flagged. It spans offsets 768–895, which holds 54 pixel bytes (768–821) and 74 remainder bytes (822–895), so it is a mix of both. The size field gives the exact edge, the map only coarse support. (4) Benign explanations: a **tool appended a trailing comment or metadata block** after writing the image; **stale bytes** from a longer earlier file that was overwritten in place. Neither is excluded by this tier. (5) `strings`. The remainder is plain ASCII words (I observed it begin `amber94 olive88 red59 cyan83 red20 green`), so a minimum-length string scan reads it directly. In specimen A the remainder was compressed, so no words surfaced. Note also that `file` printed `cbSize 822` for this BMP, which is the *declared* number. Tier 1's contribution is comparing it with the *actual* size from `wc -c`.

**Generators (so you can rebuild every byte):**

```python
# make_specimens.py : python3 make_specimens.py  (run in a directory containing evidence/)
import wave, math, random, gzip, struct
RATE = 8000
def tone(n, f=440, amp=12000):
    return [int(amp*math.sin(2*math.pi*f*i/RATE)) for i in range(n)]
def write_wav(path, samples):
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(RATE)
        w.writeframes(b"".join(struct.pack("<h", s) for s in samples))
write_wav("evidence/specimen_a.wav", tone(2000))
rng = random.Random(1234)
words = ["alpha","bravo","charlie","delta","echo","foxtrot","golf","hotel","india","juliet","kilo","lima"]
text = " ".join(rng.choice(words)+str(rng.randrange(1000)) for _ in range(500)).encode()
with open("evidence/specimen_a.wav", "ab") as f:
    f.write(gzip.compress(text, mtime=0))
rng = random.Random(99)
noise = [rng.randrange(-12000, 12000) for _ in range(800)]
write_wav("evidence/specimen_b.wav", tone(1000) + noise + tone(1000))
```

```python
# make_bmp.py
import struct, random
W = H = 16
pix = bytearray()
for y in range(H):
    for x in range(W):
        pix += bytes([x*16, y*16, 128])
size = 54 + len(pix)
hdr = b"BM" + struct.pack("<IHHI", size, 0, 0, 54)
dib = struct.pack("<IiiHHIIiiII", 40, W, H, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
rng = random.Random(5)
words = ["red","green","blue","cyan","amber","olive","plum","teal"]
tail = " ".join(rng.choice(words)+str(rng.randrange(100)) for _ in range(40)).encode()[:256]
open("evidence/specimen_c.bmp","wb").write(hdr+dib+bytes(pix)+tail)
```

### Retention Anchors

**Core primitives**

- **Declared end** = value of a length field (plus the bytes it excludes, e.g. `+8` for the RIFF size) or a header offset plus a data length.
- **Remainder** = actual size − declared end. Zero is consistent; non-zero is an anomaly that needs a hypothesis.
- **Entropy map** = per-block entropy listed by offset. Judge each block against the file's *own* baseline and the random baseline for that block size (7.18 / 7.59 / 7.81 at 256 / 512 / 1024).

**Causal edges**

- Readers stop at the declared length, so a successful open tells you nothing about the remainder.
- Size fields locate the edge exactly; the entropy map confirms it coarsely and describes the *kind* of data (text ≈ 4.4, noisy samples ≈ 7.3, compressed ≈ 7.6 in these specimens).
- The check is cheap and decisive, so it runs before any tool that needs a hypothesis to aim at.

**Boundary conditions**

- Check the `data` tag at offset 36 before trusting offset 40. Extra header records shift fixed offsets.
- Streaming or placeholder lengths (such as zero or all-ones) make the declared length untrustworthy; a remainder or a negative remainder may then be benign. [Inference: this is a documented pattern for streamed WAV output; verify per sample]
- Formats whose pixel or sample data is already compressed are high-entropy by design, so the map carries little weight there. Their end tests are covered in later units.
- A payload can score *lower* than its surroundings (specimen C), so a clean map never overrides a non-zero remainder.
- Tier 1 proves "unaccounted-for", never "hidden". Keep both benign explanations in the ledger until an artifact kills them.

**Spiral links.** ch00.it03 (the header fields you read at 4, 36, 40, and 2) and ch00.it04 (the baseline-versus-observed comparison behind the 0.3-bit threshold).

**Next:** ch01.it04, reading what a clean Tier 1 result does and doesn't license, and choosing the next step from it.

## Reading Null Results and Choosing the Next Branch

## Reading Null Results and Choosing the Next Branch

### Advance Organizer

**Where this fits.** Chapter 1 builds a fixed sweep: a short, ordered list of probes that you run on any media file. A *probe* is one cheap check that looks at one property of the bytes. Tier 0 asks "what is this file claiming to be?" (`file`, magic bytes, extension, metadata, `strings`). Tier 1 asks "do its own numbers add up?" (declared vs actual size, parsed region vs remainder, entropy by offset).

**The problem this unit solves.** Sometimes both tiers come back clean. Beginners then do one of two bad things: they declare "nothing here" and quit, or they panic and start running every tool they have heard of. Both are the roulette pattern from ch01.it01: a tool run with no stated reason.

**Three ideas, in order:**

1. A null result is bounded by the probes you actually ran.
2. A branch table maps each probe result to a next step, so habit does not choose for you.
3. A coverage ledger lists what you have and have not looked at, and a re-triage trigger fires when the ledger is dishonest.

**Timebox: 15 minutes** for a novice, including typing the commands. **Stop and re-triage if** your coverage ledger has no uncovered carriers listed. A ledger with nothing uncovered was not filled in honestly (see Section 4).

> [!warning] Artifact provenance (read this once)  
> This unit uses **author-built control samples**, not a retired CTF file. A lesson about null results needs *ground truth*: a file where I know a payload exists, so the miss can be proven. I cannot verify any retired challenge's answer key from here, and I will not invent one.  
> Every number below was produced by running the shown commands in the authoring sandbox (**Ubuntu 24.04.5**, `file` 5.45, GNU `strings` from binutils 2.42, `xxd` 2023-10-25, Python 3.12.3, numpy 2.5.4). That is *not* your pinned Debian/Kali image. Install the same tools there with `apt-get install file binutils xxd python3 python3-numpy`, and **record your own versions**. `exiftool` (Debian/Kali package `libimage-exiftool-perl`) was **not installed** in the sandbox, so its output is not shown.  
> **To practice on a real artifact:** pick a retired challenge that has a public writeup, run this unit's ledger *before* reading the writeup, then use the writeup as your falsifying artifact.

> [!question] Entry Prediction  
> `sample.bmp` is a 256×256 colour image. It passes Tier 0 (type, header, strings) and Tier 1 (sizes add up, entropy unremarkable) with nothing flagged. **Does it contain a hidden payload? Commit to yes, no, or "can't tell", and write one sentence of reasoning.**

> [!check]- Answer & Why  
> **Yes.** I built it with a message hidden in it. "Can't tell *from what you've run so far*" is also a defensible answer, and it is the more careful one. "No" is the trap. A clean Tier 0 and Tier 1 only shows that nothing those probes can see is wrong. The payload lives somewhere neither tier looks, and the rest of this unit shows exactly where.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a smoke alarm in one room

A smoke alarm in the hallway stays silent. That tells you there is no smoke *at the hallway alarm*. It says nothing about the garage, which has no alarm. A silent alarm is a **null result**. A null result is only as wide as the sensors you installed.

Now the real transcript. I state the **reason before each tool**, then the alternatives I rejected. This is the rule that kills roulette.

**Setup (read-only evidence, hash first):**

```bash
# env: Ubuntu 24.04.5 sandbox | sha256sum from coreutils | observed output below
sha256sum sample.bmp
# 7998aca03dd8b020c83dbdcf52812de8bd18239fc3d64b2419bd7ba4d579925c  sample.bmp
```

You re-run this at the end. If the hash changed, you altered the evidence.

**Probe 1: `file`**

- **Reason:** identity decides which later probes make sense, and it costs about one second. This is the highest information gain per second in the sweep.
- **Rejected:** trusting the extension, because an extension is just a name someone chose.

```bash
# env: Ubuntu 24.04.5 | file 5.45
file sample.bmp
# sample.bmp: PC bitmap, Windows 3.x format, 256 x 256 x 24, image size 196608, resolution 2835 x 2835 px/m, cbSize 196662, bits offset 54
cp sample.bmp holiday.jpg && file holiday.jpg
# holiday.jpg: PC bitmap, Windows 3.x format, 256 x 256 x 24, image size 196608, resolution 2835 x 2835 px/m, cbSize 196662, bits offset 54
```

`file` reads magic bytes, not the name, so the `.jpg` copy is still identified as a bitmap. For this sample the extension matches the type, so there is no mismatch.

**Probe 2: `xxd -l 64` (look at the header yourself)**

- **Reason:** `file` summarizes. I want the raw header fields to check by hand, since the Tier 1 arithmetic needs them.

```bash
# env: Ubuntu 24.04.5 | xxd 2023-10-25
xxd -l 64 sample.bmp
# 00000000: 424d 3600 0300 0000 0000 3600 0000 2800  BM6.......6...(.
# 00000010: 0000 0001 0000 0001 0000 0100 1800 0000  ................
# 00000020: 0000 0000 0300 130b 0000 130b 0000 0000  ................
# 00000030: 0000 0000 0000 0000 fe00 02fe 0002 fa04  ................
```

Reading it with fixed offsets and little-endian integers:

- `424d` is "BM", the bitmap signature.
- Offset 2: `36 00 03 00` is $0\text{x}00030036 = 196662$, the **declared file size**.
- Offsets 6–9 are `00 00 00 00`, reserved bytes, all zero.
- Offset 10: `36 00 00 00` is 54, where **pixel data starts**. The two headers occupy $14 + 40 = 54$ bytes, so there is no gap between them and the pixels.

---

### Representational: what each probe can and cannot see

Probe 3 is `strings`, and probe 4 is the Tier 1 script. Run them, then read the table that follows.

- **Reason (strings):** hidden text sometimes sits as plain characters, and one run answers it in seconds.
- **Rejected:** a metadata-only pass. For this format, Tier 0 should also cover readable text anywhere in the file.

```bash
# env: Ubuntu 24.04.5 | GNU strings (binutils 2.42)
strings -n 8 sample.bmp | wc -l        # 298
strings -n 20 sample.bmp | wc -l       # 113
strings -n 8 -e l sample.bmp | wc -l   # 0   (-e l = UTF-16LE, little-endian)
strings -n 8 sample.bmp | head -3
# Qg~Nb}Rg
# 4V~-\}9Z
# 9c}5]}5`
```

**Plausibility check:** do these look like words, or like a flag shape? `Qg~Nb}Rg` is not text. Raw pixel bytes are random-looking, and *some* byte runs will fall in the printable range by chance. A nonzero count is not a finding.

```bash
# env: Ubuntu 24.04.5 | Python 3.12.3, standard library only
# tier1.py sha256: c535c5467d8d26629e341048958d9f2feb28c83e19568aa60b4ec0ef7940b772
python3 tier1.py sample.bmp
# magic b'BM' | declared 196662 | actual 196662 | expected_from_dims 196662 | remainder 0
# pixel-region entropy: 7.9695 bits/byte
# 16KiB blocks: 7.506 7.540 7.535 7.534 7.353 7.355 7.353 7.351 7.536 7.539 7.536 7.469
```

(`tier1.py` is audit-level: read what each line does; you don't need to write it. Source at the end of this section.) The entropy it prints is Shannon entropy, $H = -\sum_i p_i \log_2 p_i$ in bits per byte, where $p_i$ is how often byte value $i$ occurs.

**The ledger of what each probe could see:**

| Probe | Property it measures | What a clean result excludes | What it cannot see |
| --- | --- | --- | --- |
| `file` + extension | magic bytes vs name | a disguised file type | anything inside the pixel values |
| `xxd` header | reserved/gap bytes | text in unused header fields | pixel contents |
| `strings` (3 encodings) | runs of printable characters | plain-text payloads | text split across bits |
| Size arithmetic | declared vs expected vs actual | bytes appended or missing | changes *inside* the declared region |
| Entropy | byte-value spread | large foreign blocks | a few hundred nudged values |

The last row explains the miss. 338 of 196,608 pixel bytes differ from the unmodified cover, about 0.17%. Each differs by exactly 1 in its lowest bit. Whole-region entropy moved from 7.9692 to 7.9695, a change of 0.0003 bits/byte, far below any threshold you could defend.

> [!note]- tier1.py (exact source, for audit-reading)
```python
# tier1.py - Tier 1 structure/size consistency for a 24-bit BMP (read-only on the file)
import sys, struct, math, collections
def H(buf):                                   # Shannon entropy, bits per byte
    c = collections.Counter(buf); n = len(buf)
    return -sum(v / n * math.log2(v / n) for v in c.values())
b = open(sys.argv[1], "rb").read()
declared, = struct.unpack_from("<I", b, 2)    # declared total size (offset 2, little-endian)
off,      = struct.unpack_from("<I", b, 10)   # where pixel data starts
w, h      = struct.unpack_from("<ii", b, 18)
bpp,      = struct.unpack_from("<H", b, 28)
expected  = off + ((w * bpp + 31) // 32 * 4) * abs(h)   # rows padded to 4 bytes
print("magic", b[:2], "| declared", declared, "| actual", len(b),
      "| expected_from_dims", expected, "| remainder", len(b) - expected)
px = b[off:expected]                          # parsed pixel region only
print("pixel-region entropy: %.4f bits/byte" % H(px))
print("16KiB blocks:", " ".join("%.3f" % H(px[i:i+16384]) for i in range(0, len(px), 16384)))
```

#### Abstract: the invariant

> **Null-result rule.** Let $P$ be the set of probes you ran. "No probe in $P$ fired" supports exactly one claim: *no carrier that $P$ can observe, at or above $P$'s sensitivity floor, is in use.* It never supports "nothing is hidden."

Two bounds follow. The set bound: carriers no probe in $P$ looks at are untouched. The sensitivity bound: a probe looking at the right place can still miss an effect smaller than it can resolve.

---

### First-Principles Mechanism & Misconceptions

#### The coverage ledger and the branch table

The **coverage ledger** is a table with one row per place bytes could hide (a *carrier*). Each row records the probe that looked there and a status. Here is `sample.bmp`'s ledger:

| Carrier | Probe | Observed | Status |
| --- | --- | --- | --- |
| Disguised type | `file`, `xxd` | BMP, name agrees | covered, clean |
| Reserved header bytes | `xxd` offsets 6–9 | `00 00 00 00` | covered, clean |
| Gap before pixel data | offset field = 54 = 14 + 40 | no gap | covered, clean |
| Bytes after pixel data | size arithmetic | remainder 0 | covered, clean |
| Readable text | `strings` ×3 encodings | junk only | covered for plain text |
| Metadata fields | `exiftool` | **not run here** | **uncovered until you run it** |
| Low bits of pixel values | none | none | **UNCOVERED** |
| What the picture shows | none (open it) | none | **UNCOVERED** |
| Pixel-value distribution | none (histogram) | none | **UNCOVERED** |

```bash
# env: Debian/Kali, package libimage-exiftool-perl | NOT RUN in the authoring sandbox
# [Unverified here] Paste your own output into the ledger row.
exiftool sample.bmp
```

The **branch table** maps what a probe returned to what you do next, so the result picks the step instead of habit:

| Probe result | Meaning | Next step |
| --- | --- | --- |
| `file` type ≠ extension | identity was misdescribed | rerun the sweep against the *real* type |
| `remainder > 0` | bytes past the declared end | view them: `xxd -s <expected> file` |
| declared > actual | file is short | record it, compare declared size to `expected_from_dims`, re-triage |
| `strings` hits, plausible | readable text | run the plausibility check (magic bytes, printable ratio, flag shape) |
| `strings` hits, junk | chance runs | no evidence; move on without chasing it |
| Entropy differs across offsets | possible foreign region | `xxd` at that offset range |
| **All clean** | **bounded null** | **fill the ledger; rank uncovered rows by information gain per second** |

```mermaid
flowchart TD
  A["Tier 0 and Tier 1 finished"] --> B{"Any probe fired?"}
  B -- "yes" --> C["Follow that row of the branch table"]
  B -- "no" --> D["Fill coverage ledger: covered vs uncovered"]
  D --> E{"Uncovered list empty?"}
  E -- "yes" --> F["Stop: ledger not honest. Re-triage"]
  E -- "no" --> G["Rank uncovered rows by info gain per second"]
  G --> H["State the reason, then run the top probe"]
  H --> I["Update ledger and hypothesis ledger"]
  C --> I
```

**Choosing among the uncovered rows.** Cost/yield, as in ch01.it01. [Inference: these cost ranks are my estimates for a novice, not measurements.]

1. **Open the picture** (about 10 seconds). It is the cheapest probe left and catches anything visible.
2. **Run `exiftool`** (seconds, if installed). Metadata carriers are cheap to read.
3. **Pixel low bits.** This is the high-capacity carrier, but it needs technique taught in a later chapter. Write it in the ledger as "next, pending technique," not as "excluded."

Do not try to extract `sample.bmp`'s payload yet. The exercise is the ledger, not the extraction.

#### Hypothesis ledger and re-triage

| Claim | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| H1: nothing is hidden | Tier 0 and Tier 1 clean | none obtainable in a real challenge | **Not excluded**, not supported |
| H2: payload in pixel low bits | high capacity; every other carrier covered or cheap | a later extraction attempt that yields nothing plausible | **Open** |

**Re-triage triggers.** Stop and rethink if (a) the ledger shows zero uncovered rows, (b) 15 minutes pass with no row moving from uncovered to covered, or (c) you are about to run a tool and cannot say which ledger row it covers.

#### Misconception refutation: Predict → Refute → Repair

**Misconception 1: a clean first pass means no steganography.**

> [!question] Predict  
> If I compare `sample.bmp` against its unmodified cover, how many bytes differ, and where?

> [!check]- Answer & Why  
> Observed: **338 differing bytes**, the first at offset 56 and the last at offset 658. The XOR value is always 1, and **zero** differences fall in the 54-byte header. So a real payload exists, confined to the first ~600 bytes of pixel data, and neither tier saw it. Both probes had a sensitivity floor above this effect size.

**Repair:** replace "clean means empty" with "clean means *these* carriers are excluded, *those* are open." In a real challenge you have no cover to compare against, so H1 stays "not excluded." Only a carrier-specific probe moves it.

**Misconception 2: the most unusual-looking result must be on the flag path.**

> [!question] Predict  
> `strings -n 8` printed 298 lines on `sample.bmp`. Is that suspicious? What does the unmodified `cover.bmp` give?

> [!check]- Answer & Why  
> `cover.bmp`, which has no payload, also gives **298** lines (and **113** at `-n 20`), identical to `sample.bmp`. The count is the same with and without the payload, so it carries no information about it. The odd-looking output was noise from random-ish pixel bytes. The *true* carrier produced no unusual output at all. Unusualness is not evidence; plausibility and reproducibility against a baseline are.

---

### Contrasting Cases

Three files, same probes. A fourth row is the anti-pattern.

|  | `sample.bmp` | `cover.bmp` | `appended.bmp` | Roulette (non-example) |
| --- | --- | --- | --- | --- |
| sha256 (first 12) | `7998aca03dd8` | `0c5f5b06c538` | `7581ec05543d` | n/a |
| `file` | BMP, 196662 | BMP, 196662 | BMP, cbSize 196662 | n/a |
| declared / actual | 196662 / 196662 | 196662 / 196662 | 196662 / **196734** | n/a |
| remainder | 0 | 0 | **72** | n/a |
| entropy | 7.9695 | 7.9692 | 7.9692 | n/a |
| Payload present? | **yes** | no | **yes** (appended text) | n/a |
| Tier 0/1 verdict | clean | clean | **fires** | n/a |

**Read across:** `sample.bmp` and `cover.bmp` are indistinguishable at this tier, yet one has a payload. `appended.bmp` is caught by the *same* size check. The check didn't change; the carrier did. Note that `file` reported nothing about the extra bytes, so only the Tier 1 arithmetic found them.

```bash
# env: Ubuntu 24.04.5 | xxd 2023-10-25  (branch: remainder > 0 -> view the tail)
xxd -s 196662 appended.bmp
# 00030036: 434f 4e54 524f 4c20 4150 5045 4e44 4544  CONTROL APPENDED
# 00030046: 2054 4558 5420 6275 696c 7420 6279 2074   TEXT built by t
# 00030056: 6865 2075 6e69 7420 6175 7468 6f72 2c20  he unit author, 
# 00030066: 6e6f 7420 6120 636f 6d70 6574 6974 696f  not a competitio
# 00030076: 6e20 666c 6167 2e0a                      n flag..
```

**Non-example (roulette).** "It's an image, so I'll run every stego tool I know." No tool has a stated reason or a ledger row, and none can say what its null result excludes. A tool's silence then means nothing. It also costs minutes and teaches nothing.

> [!question] Faded step: your turn  
> Using only the `appended.bmp` numbers above, write its ledger row for "Bytes after pixel data" (probe, observed, status) and name the branch-table row you follow.

> [!check]- Answer & Why  
> Probe: size arithmetic (`tier1.py`). Observed: declared 196662, actual 196734, remainder 72. Status: **fired, not clean**. Branch: "`remainder > 0` → view the bytes with `xxd -s 196662`." The tail then shows readable text, and the plausibility check passes, since it is printable and word-shaped. The 72-byte remainder equals the 72-character appended line plus its newline, which confirms the arithmetic.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In two sentences, state what a clean Tier 0 + Tier 1 on `sample.bmp` excludes and does *not* exclude. Use at least two numbers from the transcript.

> [!check]- Answer & Why  
> It excludes a disguised type, reserved-byte or gap text, appended bytes (remainder 0), and plain-text runs. It does not exclude changes inside the declared pixel region: 338 of 196,608 bytes, about 0.17%, moved entropy only 7.9692 → 7.9695. The null is bounded by the probes run, and none of them looks at pixel low bits.

> [!question] 2. Discrimination  
> For each, pick the branch-table row: (a) `file` says BMP but the name is `holiday.jpg`; (b) `strings -n 8` gives 298 lines of `Qg~Nb}Rg`-style output; (c) `remainder 72`.

> [!check]- Answer & Why  
> (a) Mismatch row only if the *name* disagrees with the *type*: here `holiday.jpg` is a renamed copy, so rerun the sweep against the real type (BMP) and treat the name as untrusted. (b) "`strings` hits, junk": no evidence; `cover.bmp` gives the same count. (c) "`remainder > 0`": view the tail with `xxd -s`. Each answer is chosen by the artifact, not by habit.

> [!question] 3. Novel transfer  
> You receive a WAV file recorded at 44,100 Hz. Tier 0 and Tier 1 are clean. List two uncovered carriers (use only concepts from earlier units) and rank which probe you run first, with a reason.

> [!check]- Answer & Why  
> Uncovered carriers: (1) content you can only see in a **spectrogram** (energy over time and frequency), and (2) sample low bits (a later chapter). Run the spectrogram first: it is cheap and fast, and it shows time/frequency structure the earlier probes cannot. The Nyquist ceiling is $44100/2 = 22050$ Hz, so anything drawn must fit below that. Low-bit work is costlier and needs technique you don't have yet, so it goes in the ledger as "pending."

> [!question] 4. Spiral link (ch01.it01, ch01.it03)  
> Which earlier idea decides the order of your uncovered rows, and which earlier check fired on `appended.bmp` but not `sample.bmp`?

> [!check]- Answer & Why  
> Information gain per second (cost/yield ordering, ch01.it01) ranks the uncovered rows. The declared-vs-actual / parsed-vs-remainder check (ch01.it03, Tier 1) fired on `appended.bmp` only. Same check, different input, different result. That is the point of reading nulls by what was actually measured.

---

### Retention Anchors

**Primitives**

- **Null result:** "no probe fired." Its claim is bounded by *which probes ran* and *their sensitivity floors*.
- **Branch table:** result → next step. It replaces habit.
- **Coverage ledger:** carrier | probe | observed | status. At least one row must be uncovered; if none are, re-triage.

**Causal edges**

- Payload hidden in a place no probe reads, or below a probe's resolution → clean tiers → no flag, yet the payload exists.
- A real probe, run honestly, still measures only one property of the bytes.
- Reason stated before the tool → a ledger row that tool can fill → no roulette.

**Refuted misconceptions**

- *Clean first pass = no steganography:* killed by `sample.bmp` vs `cover.bmp` (338 differing bytes, all in pixel data, XOR 1).
- *The weirdest output is the lead:* killed by 298 junk `strings` lines in the file with **and** without a payload.

**Next:** ch02 opens container anatomy, starting with PNG. There, the ledger rows for "structure" get far more specific.

## Chapter 1 Synthesis: The Fixed Sweep: Ordering by Information Gain per Second

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Time is limited: one box, many probes"] --> B["Gain per second = ledger rows closed / wall-clock seconds"]
    B --> C["Cost/yield table: measured cost beside what each probe can rule out"]
    C --> D["Order: cheap, broad probes first"]
    C -. "violated" .-> R["Roulette: a tool run with no stated reason"]
    D --> H["Hash the evidence first: it names the copy you hold"]
    H --> T0["Tier 0: file, exiftool, strings"]
    T0 -->|"zip / tar / gzip verdict"| U["Unwrap, then restart Tier 0 on the inner file"]
    U --> T0
    T0 -->|"flag-shaped hit"| P["Plausibility check, then log the supporting artifact"]
    T0 -->|"10 min spent, or all empty or consistent"| T1["Tier 1: declared end vs actual size, entropy map"]
    T1 -->|"remainder is not zero"| HYP["Anomaly: needs a hypothesis"]
    T1 -->|"remainder is zero"| N["Consistent, but not proof of clean"]
    HYP --> L["Coverage ledger: carrier | probe | observed | status"]
    N --> L
    P --> L
    L -->|"every row covered"| RT["Re-triage"]
    L -->|"at least one row uncovered"| BR["Branch table: result decides next step"]
    BR --> NP["Narrow probe runs only when an artifact triggers it"]
    BR --> CH2["Ch02: container anatomy, starting with PNG"]
    R -. "fixed by a stated reason before each tool" .-> L
```

### Side-by-Side Discrimination Table

| Contrast | Use A when... | Use B when... | Failure mode if confused |
| --- | --- | --- | --- |
| **Cheap, broad probe** vs **narrow probe** | A: you have just received a file. A closes many rows quickly and shows whether a narrow probe applies at all. | B: an artifact has triggered it. | Running B first costs time on a probe that may not apply (88.26 s and no hit, against 0.037 s and the flag). |
| **Cost/yield ordering** vs **roulette** | A: you wrote the reason, the cost, and the ledger row the tool can fill *before* running it. | B is the pattern to avoid: a tool runs with no stated reason. | Running tools by habit or "power" gives no gain per second, and the full list needs about 153 minutes against a 25-minute box. |
| **Tier 0** (identity, metadata, strings) vs **Tier 1** (structure and size) | A: always first. It is cheap and names the file's type, fields, and text. | B: after 10 minutes, or when `file`, `exiftool`, and `strings` are all empty or consistent. | Lingering in Tier 0 wastes the box. Skipping to Tier 1 on a mislabelled file means you measure the wrong format. |
| **Declared end** vs **remainder** | A: the value a length field says, plus the bytes it excludes (such as `+8` for the RIFF size). | B: actual size − declared end. Zero is consistent, and non-zero needs a hypothesis. | Reading the declared end alone tells you nothing. A reader stops at the declared length, so a successful open says nothing about the remainder. |
| **Size fields** vs **entropy map** | A: locates the edge exactly. | B: confirms it coarsely and describes the *kind* of data (text ≈ 4.4, noisy samples ≈ 7.3, compressed ≈ 7.6). | Judging blocks against a generic number instead of the file's own baseline and the random baseline (7.18 / 7.59 / 7.81 at 256 / 512 / 1024). A payload can even score *lower* than its surroundings. |
| **Missing field** vs **missing payload** | A: `exiftool` shows nothing useful. | B: no probe has read the place where the payload sits. | Concluding "clean" because metadata was boring (`garden.jpg`). |
| **Null result** vs **"clean"** | A: "no probe fired", bounded by which probes ran and their sensitivity floors. | B is a claim that needs evidence beyond a null. | `sample.bmp` vs `cover.bmp` differ in 338 bytes, all in pixel data (XOR 1), though the first pass looked clean. |
| **Weirdest output** vs **actual lead** | A: a hit that survives the plausibility check and has a supporting artifact. | B: a noisy output, such as 298 junk `strings` lines that appear with and without a payload. | Chasing noise, such as the punctuation-soup UTF-16 hit in `garden.jpg`. |

### Interleaved Practice Set

> [!question] Problem 1: Ordering under a budget  
> You have a 25-minute box and four candidate probes. Each closes some ledger rows:
>
| Probe | Cost | Rows closed |
| --- | --- | --- |
| `file` | 0.02 s | 3 |
| `exiftool` | 0.1 s | 4 |
| `strings` | 0.5 s | 5 |
| brute-force cracker | 88.26 s | 1 |
>
> (a) Compute gain per second for each and rank them. (b) Where does hashing the file go, and why? (c) A teammate says "run the cracker first, it's the most powerful." What is wrong with that?
>
> > [!check]- Answer & Why  
> > (a) Gain per second is rows closed ÷ seconds: `file` = 3 ÷ 0.02 = **150/s**, `exiftool` = 4 ÷ 0.1 = **40/s**, `strings` = 5 ÷ 0.5 = **10/s**, cracker = 1 ÷ 88.26 ≈ **0.011/s**. The ranking is `file`, `exiftool`, `strings`, cracker.  
> > (b) Hash first. It is not about rows closed: the hash names the copy you hold, so every later observation refers to a known file.  
> > (c) This is the "most powerful first" misconception. The cracker is a narrow probe, and it runs only once an artifact triggers it. Here it costs 88.26 s for one row, and it has no stated reason, which is the roulette signature. Cheap, broad probes also tell you whether a narrow one applies at all.

> [!question] Problem 2: Mislabelled and wrapped  
> A file called `photo.jpg` arrives. `file` reports "gzip compressed data." You unwrap it and get `inner.bin`, and `file` on that says "RIFF (little-endian) data, WAVE audio." (a) What does the type-versus-extension mismatch tell you to do? (b) What do you do with the gzip verdict? (c) What do you do with the inner file before probing it?
>
> > [!check]- Answer & Why  
> > (a) If the type does not match the extension, follow the type. Treat it as gzip, not as a JPEG.  
> > (b) A zip/tar/gzip verdict means unwrap first, then **restart Tier 0** on the inner file. The outer metadata describes the wrapper, not the content.  
> > (c) Hash it before probing it ("hash the evidence before probing it"), and write a reason for each tool before it runs. After that, run `file`, `exiftool`, and `strings` (with `-e l` too, so UTF-16 text is not missed) on `inner.bin`.

> [!question] Problem 3: The "clean" verdict  
> On a different file, `exiftool` is boring and `strings` prints 298 lines of junk. Your teammate says, "Nothing weird, it's clean, and that junk looks suspicious anyway, let's dig into it." Respond to both claims, then say what you would add to the ledger.
>
> > [!check]- Answer & Why  
> > *"It's clean"* is wrong. A null result only means no probe that ran fired, and each probe has a sensitivity floor. A missing field is not a missing payload (`garden.jpg`), and `sample.bmp` vs `cover.bmp` hid a payload in 338 pixel-data bytes after a clean first pass.  
> > *"The junk is the lead"* is wrong too. The same 298 junk lines appear in the file with **and** without a payload, so they do not discriminate. The weirdest output is not automatically the lead.  
> > In the coverage ledger, write rows like `carrier | probe | observed | status`: Tier 0 rows marked covered, and at least one row marked **uncovered**. If none are uncovered, re-triage. Next, do the cheap Tier 1 declared-end check, which needs no hypothesis.

> [!question] Problem 4: Measuring the edge  
> A WAV file is 1,000,408 bytes long. Its RIFF size field says 1,000,000. Before you trust a data-length read at offset 40, what do you check at offset 36? Then compute the declared end and the remainder, and say what to do next.
>
> > [!check]- Answer & Why  
> > First check that the `data` tag really sits at offset 36, because extra header records shift fixed offsets. Only then trust offset 40.  
> > The RIFF size excludes the first 8 bytes, so declared end = 1,000,000 + 8 = **1,000,008**. Remainder = 1,000,408 − 1,000,008 = **400 bytes**, which is non-zero, so it is an anomaly that needs a hypothesis (for example, appended data after the declared end).  
> > Next, confirm with the entropy map, judged against the file's own baseline and the 512-block random baseline of 7.59. If a tail block looks like text (≈ 4.4), you have a hypothesis to test and a ledger row to fill. Remember the boundary condition: a streamed or placeholder length field (zero or all-ones) makes the declared length untrustworthy, so a remainder there may be benign.

### Novel Transfer Challenge

> [!question] The 25-minute mystery  
> You receive `memo.dat` with a 25-minute box. `file` says gzip. After unwrapping, the inner file is a WAV. All of Tier 0 (`file`, `exiftool`, `strings`, including `-e l`) is empty or consistent, and 10 minutes are spent. At Tier 1, the RIFF size + 8 equals the actual file size exactly, so the remainder is 0. Per-block entropy (512-byte blocks) sits around 7.3 almost everywhere, but one run of blocks in the middle of the data chunk reads around 4.4.
>
> Walk through your next steps in order. Say what the remainder of 0 does and does not tell you, how you read the 4.4 blocks, what goes in the ledger, and why you do not just start brute-forcing.
>
> > [!check]- Answer & Why
> >
> > 1. **Order so far was correct.** You hashed the evidence, unwrapped, and restarted Tier 0 on the inner WAV. Ten minutes with everything empty or consistent is the trigger to move on to Tier 1, not to linger.
> > 2. **Remainder 0** means the declared end matches the actual size, so there is no trailing data to find. Readers stop at the declared length, but here there is nothing after it. It does **not** mean the file is clean. It only rules out one place the payload could hide, and that row can be marked covered.
> > 3. **The 4.4 blocks.** Judge against the file's own baseline (about 7.3 for noisy samples) and the 512-block random baseline (7.59). A run near 4.4 is far below both, and in these specimens ≈ 4.4 is what text looks like. Payloads can score lower than their surroundings, so a low run is a real anomaly, not a sign of nothing. This is a hypothesis ("text-like data inside the data chunk"), and it is coarse: the entropy map describes the kind of data and locates the edge only approximately.
> > 4. **Ledger.** Add rows in the form `carrier | probe | observed | status`: size consistency → covered, remainder 0; entropy map → anomaly at the low-entropy run; and a row for the next probe aimed at that region, marked **uncovered**. At least one row must stay uncovered, otherwise you re-triage.
> > 5. **Next probe and reason.** Write the reason first ("inspect the region the entropy map flagged"), and pick a cheap, targeted look at those bytes, for example raising `strings`' `-n` rather than reading everything, and also trying UTF-16 with `-e l`. If a flag-shaped hit appears, run the plausibility check and then log the supporting artifact.
> > 6. **Why not brute-force.** A narrow, expensive probe runs only once an artifact triggers it, and here you have only a coarse entropy anomaly, not a trigger for it. Running it now has no stated reason, so it would be roulette, and it would burn the box on a probe that may not apply.
> >
> > The point of the whole chapter: order probes by cost and yield, write the reason before each run, treat each null as bounded by what ran, and let the results choose the next branch.


# Container Anatomy: Data Hidden in File Structure

## PNG Chunks and the IEND Boundary

## PNG Chunks and the IEND Boundary

### Advance Organizer

**Where you are:** Chapter 2 (Container Anatomy), unit 11 of 36. Chapter 1 taught you to check that a file's *declared* size matches its *actual* size. Chapter 0 taught you to read fixed-offset fields from a header, with endianness. This unit applies both to PNG.

**The problem:** A PNG can open as a normal image and still carry data in two places a viewer never shows: text stored inside the file, and extra bytes after the image's logical end. You will learn to account for every byte of the file, so you never have to guess.

**Three terms, defined now:**

- **Chunk:** a self-describing block inside a PNG. It holds a length, a 4-letter type, the data, and a 4-byte checksum (CRC32).
- **Ancillary chunk:** an optional chunk. Viewers can skip it and still draw the image. The type's first letter is lowercase. (This is bit 5 of that byte, which you can isolate with the mask `0x20`.)
- **Trailing bytes:** anything in the file after the last chunk.

> [!note] Provenance and environment (read before trusting any output below)
>
> - **Provenance:** My sandbox had no network access, so I could not fetch and hash a retired, publicly archived challenge PNG. I will not cite a challenge I could not verify. Every output below comes from a small **lab sample built by a script printed in this unit**. It contains no real flag. Its hashes are given so you can confirm you rebuilt the same bytes. The "Field Run" step sends you to a retired archived PNG of your choice.
> - **Environment actually used:** Ubuntu 24.04.5 · Python 3.12.3 · `binutils` 2.42-4ubuntu2.10 (`strings`) · `file` 1:5.45-3build1 · `xxd` 2:9.1.0016-1ubuntu7.20.
> - **Your pinned Debian/Kali image:** The walker uses only the Python standard library, so its output depends only on the file's bytes. [Inference] A Debian 12 run should print identical walker output. `file` and `strings` wording may differ slightly between versions.
> - **Licensing:** Every tool here is free. Nothing needs hardware or a paid licence.

> [!question] Entry Prediction  
> A 429-byte file is described by `file` as a valid 8×8 PNG. A tool says the image data "ends" at byte 283. You have not looked inside yet. (1) Are the remaining 146 bytes more likely ignored garbage or deliberately placed data? (2) What is the *cheapest* observation that separates the two?
>
> Commit to an answer before reading on.

> [!check]- Answer & Why  
> Neither "likely" is justified yet. **Ignored by the viewer** does not mean **meaningless**. A decoder stops reading at the end of the image, and that says nothing about what the bytes are. The cheapest separating observation is the first 4 to 16 bytes of the leftover region read as hex. This reuses your CTF01 magic-byte skill: if they match a known file signature, the bytes are structured and deliberate. This unit tests exactly that.

### Concrete-to-Abstract Model

**Concrete case (observed).** Here is the tail of the lab file, as a hexdump from offset 276:

```
# Env: Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
$ xxd -s 276 -l 32 lab_trailer.png
00000114: 454e 44ae 4260 8250 4b03 0414 0000 0000  END.B`.PK.......
00000124: 0000 0021 5068 ec7c 3920 0000 0020 0000  ...!Ph.|9 ... ..
```

Read it left to right:

- `45 4e 44` is the last three letters of the chunk type `IEND`. The `I` sits at offset 275, just before this window.
- `ae 42 60 82` (offsets 279 to 282) is the 4-byte checksum.
- `50 4b 03 04` starts at offset **283**. That is the ZIP local-file-header signature from CTF01. It sits *after* the image's logical end.

**Representational view.** The file is a sequence of boxes. Each chunk has the same four-part anatomy.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 250" role="img" aria-label="(svg_diagram) PNG chunk anatomy and file layout with offsets" font-family="monospace" font-size="12">  
<title>(svg_diagram) PNG chunk anatomy and file layout, lab_trailer.png (not to scale)</title>  
<text x="10" y="18" fill="currentColor" font-weight="bold">One chunk = 12 bytes of overhead + L bytes of data</text>  
<rect x="10" y="28" width="120" height="44" fill="none" stroke="currentColor" />  
<text x="70" y="48" fill="currentColor" text-anchor="middle">length</text>  
<text x="70" y="64" fill="currentColor" text-anchor="middle">4 B, big-endian = L</text>  
<rect x="130" y="28" width="120" height="44" fill="none" stroke="currentColor" />  
<text x="190" y="48" fill="currentColor" text-anchor="middle">type</text>  
<text x="190" y="64" fill="currentColor" text-anchor="middle">4 ASCII letters</text>  
<rect x="250" y="28" width="260" height="44" fill="none" stroke="currentColor" />  
<text x="380" y="48" fill="currentColor" text-anchor="middle">data</text>  
<text x="380" y="64" fill="currentColor" text-anchor="middle">exactly L bytes</text>  
<rect x="510" y="28" width="120" height="44" fill="none" stroke="currentColor" />  
<text x="570" y="48" fill="currentColor" text-anchor="middle">CRC32</text>  
<text x="570" y="64" fill="currentColor" text-anchor="middle">4 B checksum</text>  
<text x="10" y="110" fill="currentColor" font-weight="bold">Whole file (offsets observed; boxes not to scale)</text>  
<rect x="10" y="120" width="60" height="50" fill="none" stroke="currentColor" />  
<text x="40" y="150" fill="currentColor" text-anchor="middle">sig</text>  
<rect x="70" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="105" y="150" fill="currentColor" text-anchor="middle">IHDR</text>  
<rect x="140" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="175" y="150" fill="currentColor" text-anchor="middle">tEXt</text>  
<rect x="210" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="245" y="150" fill="currentColor" text-anchor="middle">zTXt</text>  
<rect x="280" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="315" y="150" fill="currentColor" text-anchor="middle">IDAT</text>  
<rect x="350" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="385" y="150" fill="currentColor" text-anchor="middle">IEND</text>  
<rect x="420" y="120" width="260" height="50" fill="none" stroke="currentColor" stroke-dasharray="6 4" />  
<text x="550" y="150" fill="currentColor" text-anchor="middle">trailing bytes (146 B)</text>  
<text x="10" y="190" fill="currentColor">0</text>  
<text x="62" y="190" fill="currentColor">8</text>  
<text x="124" y="190" fill="currentColor">33</text>  
<text x="194" y="190" fill="currentColor">84</text>  
<text x="258" y="190" fill="currentColor">176</text>  
<text x="332" y="190" fill="currentColor">271</text>  
<text x="404" y="190" fill="currentColor">283</text>  
<text x="640" y="190" fill="currentColor">429</text>  
<text x="10" y="225" fill="currentColor">Walker end offset = 283 (IEND logical end). Dashed region = parsed by nobody.</text>  
</svg>

**Abstract invariant.** Every byte of a well-formed PNG belongs to exactly one place: the 8-byte signature, or one chunk. If a chunk starts at offset $p$ and its length field says $L$, the next chunk starts at:

$$
\text{next} = p + 4 + 4 + L + 4 = p + 12 + L
$$

**IEND** is the chunk that marks the logical end of the image. Its $L$ is 0, so it is exactly 12 bytes. The leftover count is:

$$
\text{trailing} = \text{file size} - (\text{end of IEND})
$$

A trailing count above 0 means "something lives outside the format's accounting."

### Where text hides inside chunks

Ancillary text chunks come in three types. You will need all three:

| Chunk | Layout of its data | Does `strings` see the text? |
| --- | --- | --- |
| `tEXt` | keyword, one `00` byte, then plain text | Yes, it is stored readable |
| `zTXt` | keyword, `00`, one method byte, then **deflate-compressed** text | **No**, the bytes are compressed |
| `iTXt` | keyword plus flags and language fields, then text that may be compressed | Only if it is uncompressed |

Deflate is the same compression idea as your CTF01 gzip layer. Compressed bytes look like noise to `strings`. Here is the real `zTXt` data from the lab file:

```
# Env: Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
$ xxd -s 83 -l 32 lab_trailer.png
00000053: 7500 0000 507a 5458 7444 6573 6372 6970  u...PzTXtDescrip
00000063: 7469 6f6e 0000 78da 0dca c10d 8030 0c03  tion..x......0..
```

After `Description`, the two `00` bytes are the keyword terminator and the method byte. Then comes `78 da`, a typical zlib header, followed by compressed bytes that no text tool can read.

### Worked → Faded Practice + Misconception Repair

#### Step 0: build the lab files and fix their identity

You need the evidence discipline from earlier chapters: a hash before, a hash after, and files opened read-only.

```python
# build_lab.py   (Python 3.12.3, standard library only)
import struct, zlib, zipfile, io
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
sig = b"\x89PNG\r\n\x1a\n"
ihdr = struct.pack(">IIBBBBB", 8, 8, 8, 0, 0, 0, 0)
raw = b"".join(b"\x00" + bytes((x * 32 + y) % 256 for x in range(8)) for y in range(8))
idat = zlib.compress(raw, 9)
text = b"Comment\x00lab sample, nothing hidden here"
ztxt = b"Description\x00\x00" + zlib.compress(b"lab sample: this sentence is only visible after inflating the chunk", 9)
zbuf = io.BytesIO()
with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_STORED) as z:
    zi = zipfile.ZipInfo("note.txt", date_time=(2020, 1, 1, 0, 0, 0))
    z.writestr(zi, b"lab trailer payload, not a flag\n")
png = sig + chunk(b"IHDR", ihdr) + chunk(b"tEXt", text) + chunk(b"zTXt", ztxt) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
open("lab_clean.png", "wb").write(png)
open("lab_trailer.png", "wb").write(png + zbuf.getvalue())
```

```
$ python3 build_lab.py && sha256sum lab_*.png
f86972be2730c5cfce9e199ff5caf0775dc387ea7f0934b1a9568fae14d0a64b  lab_clean.png
44c745b2aee5cc38525763be323d55e38c8c91b1d26840afafad42fffedd66b0  lab_trailer.png
```

If your hashes differ, stop and fix the build before continuing. Every later number depends on identical bytes.

#### Steps 1 to 3: a reason before every tool

The first rule of this unit is that no tool runs without a stated reason. Here is the order, with the alternatives rejected:

| # | Probe | Triggering artifact | Reason (why now) | Rejected alternative |
| --- | --- | --- | --- | --- |
| 1 | `file` | Unknown file | About 1 s, confirms the type from magic bytes | Opening in a viewer: tells you the picture, not the structure |
| 2 | `strings -n 8` | Type confirmed as PNG | About 1 s, a cheap check for plain-text chunks and readable trailers | Trusting it as complete: it is blind to compressed text |
| 3 | Chunk walker | Any PNG | Accounts for every byte, with offsets, lengths and CRC status | Running more steganography tools: no stated reason, which is the roulette signature |

```
# Env: Ubuntu 24.04.5 · file 1:5.45-3build1 · binutils 2.42-4ubuntu2.10
$ file lab_trailer.png
lab_trailer.png: PNG image data, 8 x 8, 8-bit grayscale, non-interlaced
$ strings -n 8 lab_trailer.png
'tEXtComment
lab sample, nothing hidden here
PzTXtDescription
note.txtlab trailer payload, not a flag
note.txtPK
```

Two observations from `strings`:

- `file` reports a normal PNG and says nothing about the 146 extra bytes.
- `strings` printed the `tEXt` sentence but **not** the `zTXt` sentence.

The trailer text appears only because I built the ZIP with `ZIP_STORED` (no compression). A deflated member would hide it the same way `zTXt` does.

#### The walker (provided code; you can read it, not yet write it)

```python
# pngwalk.py   (Python 3.12.3, standard library only)
import struct, sys, zlib
data = open(sys.argv[1], "rb").read()
size = len(data)
assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG signature"
pos, n = 8, 0
print(f"file size = {size}")
while pos + 12 <= size:
    length, ctype = struct.unpack(">I4s", data[pos:pos+8])
    body = data[pos+8:pos+8+length]
    stored = struct.unpack(">I", data[pos+8+length:pos+12+length])[0]
    ok = (zlib.crc32(ctype + body) & 0xffffffff) == stored
    note = ""
    if ctype == b"tEXt":
        k, _, v = body.partition(b"\x00"); note = f"{k.decode()}={v.decode('latin-1')!r}"
    elif ctype == b"zTXt":
        k, _, rest = body.partition(b"\x00")
        note = f"{k.decode()}={zlib.decompress(rest[1:]).decode('latin-1')!r}"
    print(f"#{n} off={pos:<5} len={length:<4} type={ctype.decode():<4} crc={'OK' if ok else 'BAD'} {note}")
    pos += 12 + length; n += 1
    if ctype == b"IEND": break
print(f"walker end offset = {pos}")
print(f"trailing bytes    = {size - pos}")
if size > pos:
    t = data[pos:pos+16]
    print("trailing head hex =", t.hex(" "))
    print("trailing head asc =", "".join(chr(b) if 32 <= b < 127 else "." for b in t))
```

How it works: `">I4s"` reads a big-endian 4-byte length plus a 4-letter type. The CRC line recomputes the checksum and compares it with the stored one. Treat that line as provided: in this unit `OK`/`BAD` is only recorded, and what a `BAD` means is a later unit's work. The walker decodes only `tEXt` and `zTXt`. If you meet an `iTXt` chunk it is listed but **not** decoded, so log it as *unread* in your coverage ledger.

```
$ python3 pngwalk.py lab_trailer.png
file size = 429
#0 off=8     len=13   type=IHDR crc=OK 
#1 off=33    len=39   type=tEXt crc=OK Comment='lab sample, nothing hidden here'
#2 off=84    len=80   type=zTXt crc=OK Description='lab sample: this sentence is only visible after inflating the chunk'
#3 off=176   len=83   type=IDAT crc=OK 
#4 off=271   len=0    type=IEND crc=OK 
walker end offset = 283
trailing bytes    = 146
trailing head hex = 50 4b 03 04 14 00 00 00 00 00 00 00 21 50 68 ec
trailing head asc = PK..........!Ph.
```

Check the arithmetic by hand: the signature is 8 bytes, and the five chunks add $5 \times 12 = 60$ bytes of overhead plus $13+39+80+83+0 = 215$ bytes of data. That gives $8 + 60 + 215 = 283$. The file is 429, so $429 - 283 = 146$ trailing bytes.

#### The failed path: two wrong hypotheses, killed by artifacts

| Wrong hypothesis (claim) | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| **H1:** "Bytes after IEND are ignored, therefore garbage." | `file` says it is a valid PNG and does not mention the extra bytes. | `trailing head hex = 50 4b 03 04`, a ZIP signature. Garbage does not start with a valid archive header. |
| **H2:** "`strings` finds all text chunks." | `strings` printed the `tEXt` sentence. | The walker shows a `zTXt` sentence that `strings` never printed. The data is deflate-compressed. |

The correction in plain words: "ignored by the decoder" describes what the *image decoder* does. It says nothing about whether the bytes carry data.

> [!warning] Timebox and stop rule (novice: 30 min total)  
> About 5 min for steps 1 and 2, about 15 min typing in and running the walker, and about 10 min filling in the ledger.
>
> **Stop and re-triage if:** the walker's end offset equals the file size **and** no ancillary chunk contains non-trivial text. That result is a **bounded null**. It means "no PNG-structure hiding found by these probes," not "nothing is hidden."

#### Faded practice

> [!question] Faded step 1: complete the walker  
> In the listing, the line `pos += 12 + length; n += 1` advances to the next chunk. Suppose someone wrote `pos += length` instead. For `lab_trailer.png`, what would `pos` equal after chunk #0 (IHDR at offset 8, `len=13`), and what would the next line read?

> [!check]- Answer & Why  
> `pos` would become $8 + 13 = 21$, not 33. The next read would start in the middle of IHDR's data and read garbage as a length and type. The missing term is the **12 bytes of overhead**: 4 length + 4 type + 4 CRC. Walking by length alone forgets that each chunk wraps its data.

> [!question] Faded step 2: offset arithmetic  
> A different PNG begins its chunk list as `IHDR off=8 len=13` and then `tEXt off=33 len=200`. At what offset does the next chunk start?

> [!check]- Answer & Why  
> $33 + 12 + 200 = 245$. Same invariant: $\text{next} = p + 12 + L$.

> [!question] Faded step 3: apply the stop rule to a real run  
> Here is the real walker output for the *clean* lab file:
>
> 
>
```
file size = 283
#0 off=8     len=13   type=IHDR crc=OK
#1 off=33    len=39   type=tEXt crc=OK Comment='lab sample, nothing hidden here'
#2 off=84    len=80   type=zTXt crc=OK Description='lab sample: this sentence is only visible after inflating the chunk'
#3 off=176   len=83   type=IDAT crc=OK
#4 off=271   len=0    type=IEND crc=OK
walker end offset = 283
trailing bytes    = 0
```
>
> Does the stop rule fire? What is the next move?

> [!check]- Answer & Why  
> It does **not** fire. The offsets match (283 = 283), but the rule needs *both* conditions, and here an ancillary chunk contains readable text. Apply the payload plausibility check from earlier: the `tEXt` string is plain, and the inflated `zTXt` string is ordinary text with no magic bytes and no flag shape. In this lab file that is the end of the trail. On a real challenge file you would log the text, check it for flag shape, and decide whether it is bait or a carrier.

#### Field Run on a retired archived PNG (you do this one)

1. **Choose a file.** Pick a PNG from a **retired**, publicly archived CTF with a published writeup. Do not use anything from a live competition. [Unverified] I cannot vouch for any specific archive's current availability, so check that the writeup is public first.
2. **Fix its identity.** Run `sha256sum` and record it. Mount or copy the file read-only (`chmod 444`), and re-run `sha256sum` at the end to confirm nothing changed. No output is claimed here because it is your file.
3. **Run the sweep in order.** Do `file`, then `strings -n 8`, then the walker, writing one reason per tool *before* you run it.
4. **Predict first.** Before the walker's last two lines print, add the chunk sizes by hand and write down where you expect trailing bytes to start.
5. **Follow the branch table below** and log each probe in a coverage ledger.

```mermaid
flowchart TD
  A["Walker output: offsets, lengths, CRC, trailing count, text"] --> B{"trailing bytes > 0?"}
  B -- yes --> C["Read first 16 bytes as hex: known magic?"]
  C -- "magic hit" --> D["Log in ledger: carving is the next unit"]
  C -- "no magic" --> E["Entropy-by-offset on the trailing region"]
  B -- no --> F{"Any text chunk with non-trivial text?"}
  F -- yes --> G["Decode it, then run the payload plausibility check"]
  F -- no --> H["STOP: log bounded null result, re-triage"]
```

The branch table's cases:

- A `crc=BAD` on any chunk: log the chunk number and continue. Interpreting it is a later unit.
- An `iTXt` chunk: log it as *unread* in the coverage ledger, because this walker does not decode it.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two or three sentences, explain (a) why the chunk walker can find trailing bytes that `file` never mentions, and (b) why `strings` alone cannot rule out hidden text in a PNG.

> [!check]- Answer & Why  
> (a) `file` identifies the type from the header and reports image properties. It does not check that the file ends where the format says it should. The walker adds up $p + 12 + L$ chunk by chunk and compares the end of IEND to the real file size, so the leftover count is explicit. (b) `strings` only prints runs of printable characters, so deflate-compressed text in `zTXt` (or compressed `iTXt`) looks like noise and is skipped. A clean `strings` result bounds only the *uncompressed* text; it does not prove absence.

> [!question] Novel application: transfer to another container  
> A WAV audio file is also a sequence of chunks. Each one has a 4-letter ID, then a 4-byte **little-endian** size, then data, and no checksum. Chunk data is padded with one extra byte when its size is odd. Describe what you would change in the walker's `struct` format string and in its advance step to walk a WAV's chunks.

> [!check]- Answer & Why  
> The format string becomes `"<4sI"` (ID first, then a little-endian integer), instead of `">I4s"`. The header is 8 bytes, not 12, and there is no CRC to compare. The advance step becomes $\text{next} = p + 8 + L + (L \bmod 2)$, where the last term is the pad byte for odd sizes. The *invariant* is unchanged: every byte belongs to a chunk, so walking to the end and comparing against file size exposes leftover bytes. Only the field order, byte order, and overhead change.

### Retention Anchors

**Core primitives**

- **Chunk** = 4-byte length ($L$, big-endian) + 4-letter type + $L$ data bytes + 4-byte CRC32.
- **IEND** = the logical end of the image; a zero-length chunk of 12 bytes.
- **Ancillary text chunks** (`tEXt`, `zTXt`, `iTXt`) are optional carriers. `zTXt` is compressed, and `iTXt` may be.

**Causal edges**

- Each chunk costs $12 + L$ bytes, so adding them up predicts the logical end exactly.
- The logical end versus the actual file size gives the trailing count, which turns "something feels off" into a number.
- Deflate compression makes `zTXt` text look like noise, so `strings` misses it and the walker's decoder finds it.
- A decoder ignoring bytes after IEND does not make them garbage. A magic-byte hit shows structure.

**Boundary conditions**

- **Timebox:** 30 min for a novice. **Stop and re-triage** if the walker's total equals the file size and no ancillary chunk has non-trivial text.
- A null result is bounded by the probes run: it says nothing about pixel contents or the walker's blind spots (such as an unread `iTXt`).
- This unit only *locates* trailing bytes and identifies their magic. Extracting them is the next unit's work.
- A `crc=BAD` is a ledger note here, not a conclusion.

**Next:** ch02.it02 applies the same accounting idea to JPEG's marker-based layout.

## JPEG Marker Segments and the EOI Trap

## JPEG Marker Segments and the EOI Trap

### Advance Organizer

**Where you are.** Chapter 2 is about data hidden in file *structure*, not in pixels or samples. In the last unit you walked a PNG chunk by chunk to its IEND chunk. This unit does the same job for JPEG, which has one extra trap.

**Prerequisites, one sentence each.**

- *Reading a binary header by offset (ch00.it03):* fields sit at fixed offsets, and a multi-byte number depends on byte order. `00 17` is 23 only if you read it big-endian (most significant byte first).
- *PNG chunks and the IEND boundary (ch02.it01):* a PNG is a list of length-type-data-CRC32 records, and the image logically ends at IEND, not at whatever bytes follow.

**Problem solved.** You get a JPEG and have 25 minutes. Where does the image *really* end, and which byte ranges before that end are not pixels? Those two answers tell you whether bytes exist after the image and which carriers to read.

**Why this probe now.** The earlier sweep steps were identity probes: type, magic bytes, metadata, strings. This is the first probe that answers a *structure* question, and one run of a short script answers it. Without it, every later "found something" claim has no boundary to stand on.

**Timebox: 25 minutes for a novice.** Stop and re-triage if the structure-derived end equals the file size and no APPn or COM segment holds readable data. Both terms are defined below.

> [!question] Entry Prediction  
> `Canon_40D.jpg` is a public sample (7,958 bytes). A flat byte search for `FF D9`, the two bytes the format reserves for "end of image", finds hits at offsets **2496** and **7956**. Commit to answers before reading on:
>
> 1. Which hit is the end of the image?
> 2. If you pick the first, how many bytes would you then call "appended data"?
> 3. What single observation would settle it?

> [!check]- Answer & Why  
> **The second hit is the end.** The first hit at 2496 ends at offset 2498, so picking it makes 7958 − 2498 = **5,460 bytes** of "appended data". Most of those bytes are real image data and decoder settings.  
> A flat search treats the file as an undifferentiated stream, so it can only list candidates. Only the file's own structure says which candidate is the end. The settling observation is a *walk*: start at the beginning and hop from record to record using each record's length field. If a hit lies inside a hop, it is data, not structure.

### Concrete-to-Abstract Model

#### Concrete: the bytes

Here are 16 bytes from `Canon_40D.jpg`, starting at offset `0x9b8`:

```text
000009b8: fd68 abe5 7dc9 e63f ffd9 ffe2 0c58 4943  .h..}..?.....XIC
```

`ff d9` sits at `0x9c0`, but the very next bytes are `ff e2 0c58`, which is another record, with length `0x0c58` = 3160 and `IC…` (the start of the text `ICC_PROFILE`). An image that has ended does not continue with a valid record, so this `ff d9` ended something smaller than the image.

#### Representational: the same file, to scale

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 260" role="img" font-family="sans-serif" font-size="11" fill="currentColor" stroke="none" style="max-width:100%;height:auto">  
<title>Byte map of Canon_40D.jpg drawn to scale, showing the thumbnail's EOI inside APP1 (svg_diagram)</title>  
<rect x="30" y="90" width="640" height="44" fill="none" stroke="currentColor" />  
<rect x="31.6" y="90" width="199.3" height="44" fill="`#4a90d9`" fill-opacity="0.30" stroke="currentColor" />  
<text x="131" y="116" text-anchor="middle">APP1 Exif 0x14–0x9c2</text>  
<line x1="120.1" y1="134" x2="120.1" y2="140" stroke="currentColor" />  
<line x1="230.9" y1="134" x2="230.9" y2="140" stroke="currentColor" />  
<rect x="120.1" y="140" width="110.8" height="34" fill="`#e8a33d`" fill-opacity="0.40" stroke="currentColor" />  
<text x="175.5" y="155" text-anchor="middle" font-size="10">thumbnail JPEG</text>  
<text x="175.5" y="168" text-anchor="middle" font-size="10">SOI 0x460 … EOI 0x9c0</text>  
<rect x="230.9" y="90" width="254.3" height="44" fill="`#7a7a7a`" fill-opacity="0.25" stroke="currentColor" />  
<text x="358" y="116" text-anchor="middle">APP2 ICC_PROFILE 0x9c2–0x161c</text>  
<rect x="485.2" y="90" width="25.4" height="44" fill="`#9b6bd1`" fill-opacity="0.35" stroke="currentColor" />  
<rect x="510.6" y="90" width="159.2" height="44" fill="`#3aa876`" fill-opacity="0.30" stroke="currentColor" />  
<text x="590" y="108" text-anchor="middle">entropy-coded scan</text>  
<text x="590" y="123" text-anchor="middle" font-size="10">0x1758–0x1f14 (pixels)</text>  
<line x1="31" y1="88" x2="31" y2="54" stroke="currentColor" />  
<text x="30" y="48">SOI + APP0 JFIF (20 bytes)</text>  
<line x1="498" y1="88" x2="498" y2="54" stroke="currentColor" />  
<text x="498" y="48" text-anchor="middle">decoder setup: DQT, SOF0, DHT, SOS header</text>  
<line x1="669.8" y1="88" x2="669.8" y2="72" stroke="`#2a9d4b`" stroke-width="2" />  
<text x="670" y="68" text-anchor="end" fill="`#2a9d4b`">real EOI 0x1f14</text>  
<line x1="230.7" y1="84" x2="230.7" y2="200" stroke="`#d0342c`" stroke-width="2" stroke-dasharray="4 3" />  
<text x="236" y="196" fill="`#d0342c`">first FF D9 at 0x9c0 = the thumbnail's EOI, inside APP1 (the trap)</text>  
<text x="30" y="232" font-size="10">Bar drawn to scale: 640 px = 7,958 bytes (1 px ≈ 12.4 bytes). Offsets in hex.</text>  
</svg>

#### Abstract: vocabulary and the invariant

A **marker** is the byte `FF` followed by a code byte that is not `00`. A **segment** is a marker, then a 2-byte big-endian length `L`, then data. `L` counts its own 2 bytes plus the data, but not the marker. So:

$$
\text{next marker offset} = \text{marker offset} + 2 + L
$$

Check it on the file above. APP1 starts at `0x14` with $L = 2476$, so $20 + 2 + 2476 = 2498 = \text{0x9c2}$, exactly where APP2 begins.

| Bytes | Name | Has length? | What it holds |
| --- | --- | --- | --- |
| `FF D8` | SOI (start of image) | no | begins the file |
| `FF E0`–`FF EF` | APP0–APP15 | yes | application blocks (JFIF, EXIF, XMP, ICC profile) that a decoder skips |
| `FF FE` | COM | yes | free-text comment |
| `FF DB`, `FF C0`, `FF C4` | DQT, SOF0, DHT | yes | decoder setup: how to rebuild pixels, plus the image dimensions |
| `FF DA` | SOS (start of scan) | header only | the **entropy-coded scan** (the compressed pixel data) follows |
| `FF D9` | EOI (end of image) | no | the logical end |

Inside the scan, a real `FF` data byte is always written `FF 00`, so a marker cannot appear there by accident. Restart markers `FF D0`–`FF D7` can appear in the scan and are skipped.

**Invariant (the Walk Rule).** The image ends at the `FF D9` reached by walking SOI → segments (each skipped by its own length) → SOS → scan. An `FF D9` inside a segment's length-delimited span is data, not structure.

**Contrast with the PNG you already know.**

|  | PNG chunk | JPEG segment |
| --- | --- | --- |
| Record | length, type, data, CRC32 | marker, length, data (no checksum) |
| Next record at | offset + 12 + length | marker offset + 2 + $L$ |
| Logical end | IEND | EOI (`FF D9`) |
| Text/metadata carriers | tEXt, zTXt, iTXt | COM and APPn |

### Worked → Faded Practice + Misconception Repair

#### The decision before the action

**Trigger.** `file` says JPEG, and the question is "what exists besides pixels, and is anything after the image?"

**Candidate probes, ordered by information gain per second:**

| Probe | Cost | What it can tell you | Verdict |
| --- | --- | --- | --- |
| Flat `FF D9` search | seconds | how many candidate ends exist | list candidates only, never decide |
| **Marker walk** | one run, a few minutes to read | the real end, every carrier, every byte range that is not pixels | **run now** |
| `strings -n 8` | seconds | readable text in carriers | after the walk, so you know which range explains each hit |
| Entropy-by-offset map | seconds | foreign regions in low-entropy data | defer. [Inference] Scan data and a compressed payload are both high-entropy, so level alone cannot tell them apart. |

**Timebox [Estimate, novice]:** setup and type check 3 min, flat search 2, run and read the walk 8, confirm the thumbnail boundary 5, decide and record 5, buffer 2 = 25 min.

**Stop and re-triage if** the structure-derived end equals the file size and no APPn or COM segment holds readable data.

**Provenance.** The evidence is public sample files from `github.com/ianare/exif-samples` (`jpg/Canon_40D.jpg`, `jpg/Nikon_D70.jpg`, `jpg/Pentax_K10D.jpg`). Pin them by sha256, not by branch URL. I walked 13 files from that archive. Every one ended exactly at its file size, so none contains bytes after the image. This unit therefore teaches the walk and the stop rule on clean files, and I did not invent a payload. Appended-data cases need a retired challenge file. Add one with a verified sha256 before you claim an extraction.

#### Worked example: Canon_40D.jpg

**Step 0 — Fixture.** Reason: pin the evidence, so every offset below is reproducible.

```text
# Course image: your pinned Debian/Kali Dockerfile. Evidence mounted read-only.
# Captured here on Ubuntu 24.04.5 (Debian family), not Kali. Same package names; run
#   `exiftool -ver` and record your own version, but the offsets do not depend on the distro.
# Packages: libimage-exiftool-perl 12.76+dfsg-1 (exiftool 12.76), xxd 2:9.1.0016-1ubuntu7.20,
#   Python 3.12.3 (stdlib only). Licensed tools needed: none. All three are free.
$ sha256sum Canon_40D.jpg        # run again after the sweep and compare
6bfdabd4fc33d112283c147acccc574e770bbe6fbdbc3d4da968ba7b606ecc2f  Canon_40D.jpg
```

**Step 1 — Type check.** Reason: one second, and it confirms the container and gives dimensions to cross-check later.

```text
$ file Canon_40D.jpg
Canon_40D.jpg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, Exif Standard: [TIFF image data, little-endian, direntries=11, manufacturer=Canon, model=Canon EOS 40D, orientation=upper-left, xresolution=166, yresolution=174, resolutionunit=2, software=GIMP 2.4.5, datetime=2008:07:31 10:38:11, GPS-Data], baseline, precision 8, 100x68, components 3
```

**Step 2 — Flat search, to list candidates.** Reason: this is the shortcut a roulette player takes. Run it deliberately so the failure is on the record.

```text
$ python3 - <<'EOF'
import re
d=open('Canon_40D.jpg','rb').read()
print('size',len(d))
print('FFD8 at',[m.start() for m in re.finditer(b'\xff\xd8',d)])
print('FFD9 at',[m.start() for m in re.finditer(b'\xff\xd9',d)])
EOF
size 7958
FFD8 at [0, 1120]
FFD9 at [2496, 7956]
```

Two starts and two ends is the signature of a second, nested image. Write the hypothesis ledger now:

| ID | Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- |
| H1 | The first `FF D9` (2496) is the end, so 5,460 bytes are appended | a hit exists at 2496 | any proof that 2496 lies inside a segment's span |
| H2 | 1120 to 2498 is a complete embedded JPEG, and the real end is 7956 | a walk that shows a segment spanning 1120 to 2498 | a walk with no segment spanning that range |

**Step 3 — Walk the markers.** Reason: it is the only probe that can falsify H1, because it asks "inside a segment?" instead of "is the byte there?". This is provided code, so audit-level reading is enough.

```python
# jpegwalk.py — Python 3.12.3, stdlib only
import struct, sys
d = open(sys.argv[1], 'rb').read()
i = 0
print(f"file size = {len(d)}")
assert d[0:2] == b'\xff\xd8'
print(f"{i:#08x}  FFD8  SOI")
i = 2
while i < len(d):
    assert d[i] == 0xFF, f"expected FF at {i:#x}"
    m = d[i+1]
    if m == 0xD9:
        print(f"{i:#08x}  FFD9  EOI   <- structural end; bytes after = {len(d)-(i+2)}")
        break
    (L,) = struct.unpack(">H", d[i+2:i+4])
    tag = f"FF{m:02X}"
    print(f"{i:#08x}  {tag}  len={L:<5} next={i+2+L:#08x}  head={d[i+4:i+4+12]!r}")
    if m == 0xDA:  # SOS: entropy-coded scan follows
        j = i + 2 + L
        while True:
            j = d.index(b'\xff', j)
            nxt = d[j+1]
            if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                j += 2; continue
            break
        print(f"          scan data {i+2+L:#08x}..{j:#08x} ({j-(i+2+L)} bytes)")
        i = j
        continue
    i += 2 + L
```

Observed output:

```text
$ python3 jpegwalk.py Canon_40D.jpg
file size = 7958
0x000000  FFD8  SOI
0x000002  FFE0  len=16    next=0x000014  head=b'JFIF\x00\x01\x01\x01\x00H\x00H'
0x000014  FFE1  len=2476  next=0x0009c2  head=b'Exif\x00\x00II*\x00\x08\x00'
0x0009c2  FFE2  len=3160  next=0x00161c  head=b'ICC_PROFILE\x00'
0x00161c  FFDB  len=67    next=0x001661  head=b'\x00\x0b\x08\x08\n\x08\x07\x0b\n\t\n\r'
0x001661  FFDB  len=67    next=0x0016a6  head=b'\x01\x0c\r\r\x11\x0f\x11!\x12\x12!E'
0x0016a6  FFC0  len=17    next=0x0016b9  head=b'\x08\x00D\x00d\x03\x01\x11\x00\x02\x11\x01'
0x0016b9  FFC4  len=26    next=0x0016d5  head=b'\x00\x00\x03\x01\x01\x01\x01\x00\x00\x00\x00\x00'
0x0016d5  FFC4  len=54    next=0x00170d  head=b'\x10\x00\x02\x01\x03\x02\x04\x04\x04\x04\x04\x07'
0x00170d  FFC4  len=24    next=0x001727  head=b'\x01\x00\x03\x01\x01\x00\x00\x00\x00\x00\x00\x00'
0x001727  FFC4  len=33    next=0x00174a  head=b'\x11\x00\x02\x02\x02\x02\x03\x01\x01\x01\x00\x00'
0x00174a  FFDA  len=12    next=0x001758  head=b'\x03\x01\x00\x02\x11\x03\x11\x00?\x00\xe38'
          scan data 0x001758..0x001f14 (1980 bytes)
0x001f14  FFD9  EOI   <- structural end; bytes after = 0
```

**How to read it.**

- The APP1 hop runs from `0x14` to `0x9c2`. Both 1120 (`0x460`) and 2496 (`0x9c0`) fall inside it, which falsifies H1 and fits H2.
- The SOF0 head `08 | 00 44 | 00 64` is 8-bit precision, height 68, width 100, matching `file`'s `100x68`. Your walker is reading the structure correctly.
- The walk never needed to look at offset 1120 or 2496. It hopped over them by length.

**Step 4 — Confirm with two independent artifacts.** Reason: one probe can mislead you, but two separate probes agreeing is strong evidence.

```text
$ xxd -s 0x45c -l 32 Canon_40D.jpg
0000045c: 0100 0000 ffd8 ffe0 0010 4a46 4946 0001  ..........JFIF..
0000046c: 0100 0001 0001 0000 ffdb 0043 000b 0808  ...........C....
$ exiftool -ThumbnailOffset -ThumbnailLength -Comment Canon_40D.jpg
Thumbnail Offset                : 1120
Thumbnail Length                : 1378
$ exiftool -b -ThumbnailImage Canon_40D.jpg | exiftool -ImageSize -FileType -
Image Size                      : 68x46
File Type                       : JPEG
$ exiftool -ImageSize -FileType Canon_40D.jpg
Image Size                      : 100x68
File Type                       : JPEG
```

At `0x460` there is a second SOI followed by its own `ffe0 0010 JFIF`, so the thumbnail is a whole small JPEG. EXIF stores it that way. $1120 + 1378 = 2498 = \text{0x9c2}$, the end of APP1. The thumbnail is 68×46 and the main image is 100×68. No `Comment` line printed, so this file has no COM segment.

**Step 5 — Decide and record.** H1 is falsified by the APP1 span and by `ffd9` being followed by a valid APP2 marker (`0c58` = 3160, matching the walker's APP2 length). H2 is supported. The structure-derived end is $\text{0x1f14} + 2 = \text{0x1f16} = 7958$, equal to the file size, so no bytes follow the image.

The stop condition's second half asks whether any APPn or COM holds readable data. The APP1 does, so a quick `strings` reads it:

```text
$ strings -n 8 Canon_40D.jpg | head -8
Canon EOS 40D
GIMP 2.4.5
2008:07:31 10:38:11
2008:05:30 15:56:01
2008:05:30 15:56:01
)$+*($''-2@7-0=0''8L9=CEHIH+6OUNFT@GHE
!E.'.EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
%&'()*456789:CDEFGHIJSTUVWXYZcdefghijstuvwxyz
```

The first five lines are ordinary camera and editing metadata, with no flag-shaped text. [Inference] The last three lines are bytes from the decoder-setup tables (quantization and Huffman) that happen to be printable. **Record the result as a null, bounded by the probes you ran:** type check, flat search, marker walk, and thumbnail check. Not yet run: entropy-by-offset and anything later in the sweep.

#### Faded step: finish the walk yourself

Evidence is `Nikon_D70.jpg` (14,034 bytes = `0x36d2`, sha256 `8e2a627b96ca71c20129161f46bda3d338407da99bd11b1055adb27af27d7ef5`). The same flat search, printing hex offsets, gave SOI hits at `0x0` and `0x254` and EOI hits at `0x8f6` and `0x36d0`. Your walk so far: APP0 at `0x2`, then APP1 (Exif) at `0x14` with $L = 2274$.

```text
$ xxd -s 0x8f8 -l 32 Nikon_D70.jpg
000008f8: fffe 0017 636f 6d6d 656e 7420 696e 2047  ....comment in G
00000908: 494d 5020 322e 342e 35ff e114 7768 7474  IMP 2.4.5...whtt
```

> [!question] Your turn
>
> 1. Where does the APP1 end, and which EOI hit lies inside it?
> 2. What marker is at `0x8f8`? How many data bytes does it carry, where is the next marker, and what is the data?
> 3. Which EOI hit is the image's end? Name evidence beyond "it is the last one".

> [!check]- Answer & Why
>
> 1. $0x14 + 2 + 2274 = 2296 = \text{0x8f8}$. The hit at `0x8f6` is the final two bytes of this APP1, so it is the thumbnail's EOI. `exiftool` agrees: `Thumbnail Offset: 596` (= `0x254`) plus `Thumbnail Length: 1700` equals 2296.
> 2. `ff fe` is COM. $L$ = `0x0017` = 23, so there are 23 − 2 = **21 data bytes**: the ASCII text `comment in GIMP 2.4.5`. The next marker is at $\text{0x8f8} + 2 + 23 = \text{0x911}$, which is `ff e1 14 77`, an APP1 with $L = 5239$. Its data starts `http://ns.adobe.com/xap/1.0/`, the label for an XMP packet (XML metadata). If you run `strings`, you will see `whttp://…`. That `w` is `0x77`, the low byte of the length `0x1477`, which happens to be printable.
> 3. `0x36d0`. The walk reaches the SOS header at `0x2b27`, then scan data from `0x2b35` to `0x36d0`, then `FF D9`. Because $\text{0x36d0} + 2 = \text{0x36d2} = 14{,}034$, the structural end equals the file size. "It is the last hit" only nominates a candidate. The walk is what proves it.  
>    **Why it matters:** the first EOI hit sits two bytes *before* a valid COM, so a reader that stops there never sees the COM, the XMP, or the ICC profile.

#### Misconception repair

**Wrong hypothesis (H1): the first `FF D9` is the end.** It is killed by one artifact: the embedded thumbnail has its own SOI and EOI inside APP1, so the first EOI belongs to the thumbnail. Two independent checks confirm it. The walk shows `ffd9` followed by a valid `ffe2` record, and `exiftool` shows 1120 + 1378 = 2498. Cutting at the first hit gives you the thumbnail's EOI and mislabels 5,460 bytes of real image as "appended".

**Wrong hypothesis (H3): only the COM segment can hold comments or hidden data.** The evidence is in the walk above. `Canon_40D.jpg` has **no COM**, yet its APP0, APP1 and APP2 segments occupy 18 + 2,478 + 3,162 = 5,658 of 7,958 bytes (71%). Every APPn segment is skipped by a decoder, so each one is a carrier. Capacity is not content, though. A big APP segment is a reason to read it, not proof of a payload. In `Nikon_D70.jpg` the COM is real and benign (21 bytes of text), and the bulk sits in APP1 and APP2.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> `Pentax_K10D.jpg` is 12,077 bytes (`0x2f2d`, sha256 `146601c9d406410abdaa832508ee4ccddbc7ad54530e81d57962c1b7728e2e6d`). Observed with the scripts above: SOI hits at `0x0` and `0x322`, EOI hits at `0x865` and `0x2f2b`. From the walk, lines trimmed to those you need: APP1 Exif at `0x14` with $L = 2129$; APP1 XMP (`http://ns.ad…`) at `0x867` with $L = 4884$; APP2 ICC_PROFILE at `0x1b7d` with $L = 3160$; SOF0 at `0x2861`.
>
> 1. Using only these numbers, prove `0x865` is not the image end.
> 2. A teammate's script cuts at the first `FF D9` and reports "image ends at 2,151 bytes; 9,926 bytes appended". Explain the error causally and say what the 9,926 bytes actually contain.
> 3. Compute the structural end and compare it to the file size. Then decide: do you stop, or run another probe? Give the stated reason before any tool runs.

> [!check]- Answer & Why
>
> 1. $\text{0x14} + 2 + 2129 = 20 + 2131 = 2151 = \text{0x867}$, which is where the second APP1 begins. So `0x865` is the last two bytes of the first APP1. It lies inside a segment's length span, and a valid marker (`ff e1`, the XMP packet) follows immediately. It is the thumbnail's EOI: the thumbnail runs from `0x322` (802) for 1,349 bytes, to 2,151.
> 2. The script treated "an `FF D9` byte pair exists" as "the image ends here". 2,151 is $\text{0x865} + 2$. The 9,926 bytes ($12{,}077 - 2{,}151$) are the XMP segment (4,886 bytes with marker), the ICC profile (3,162), the decoder setup, the **entire scan**, and the real EOI. That is the image, not appended data.
> 3. $\text{0x2f2b} + 2 = \text{0x2f2d} = 12{,}077$, so the structural end equals the file size and no bytes follow the image. **Do not stop yet.** The stop condition needs *no readable data* in any APPn or COM, and XMP is XML text, which is readable. Stated reason for the next probe: "the only readable-text carrier I haven't read is the XMP APP1 at `0x867`–`0x1b7d`, so I read that range." Cost is seconds, and the result decides whether the null is bounded or a lead appears. The ICC profile is a binary colour table. Read it only if the XMP and metadata checks leave an unexplained anomaly.

### Retention Anchors

- **Core primitives.** The marker is `FF` plus a non-zero code. The segment is marker + 2-byte big-endian $L$ + data, with $L$ counting itself. The scan follows SOS and has no length. EOI (`FF D9`) is the logical end. APP0–APP15 and COM are carriers a decoder skips.
- **Causal edges.** Length fields let you hop without inspecting data, so a hit *inside* a hop is data. EXIF stores its thumbnail as a complete JPEG, so the SOI and EOI inside APP1 are a second image's boundaries. A flat search ignores hops, so it nominates candidates and cannot decide.
- **Boundary conditions.** Structural end equal to file size means nothing follows the image, but readable APP/COM data still needs a read before you stop. The walker's `assert` firing means a byte where a marker should be isn't `FF`. Record the offset, because it marks damaged or non-JPEG structure. Capacity is not content. A null result covers only the probes you ran.
- **Spiral link.** PNG found its end with IEND by walking chunk lengths, and JPEG finds it with EOI by walking segment lengths. The next unit (ch02.it03) reads a different container from its *end* instead, so keep "which end does the reader trust?" in mind.

## Polyglots: ZIP Read From the End

## Polyglots: ZIP Read From the End

### Advance Organizer

**Where this fits.** In ch02.it01 and ch02.it02 you learned that PNG and JPEG each have a *logical end* (the `IEND` chunk, the `FFD9` marker). Everything after that end is a **remainder**, meaning bytes the image parser never reads. Your sweep already measures that remainder: file size minus the end of the parsed region.

**The problem this unit solves.** Once the remainder is non-empty, you need a fast, reasoned way to ask "is there an archive in there?" You also need to understand why the answer is often *yes, and standard tools already read it*, even though the file is "an image".

**What you will be able to do:**

- Predict what `unzip -l` does on an image-plus-ZIP file.
- Find the ZIP's **End-of-Central-Directory (EOCD)** record by hand.
- Explain why prepending bytes does not break the archive.

**Refresher (one line each).**

- *CTF01 archives:* a ZIP stores each file with its own header, plus an index at the end (we meet it properly below).
- *ch02.it01:* PNG's logical end is the end of the `IEND` chunk.
- *ch02.it02:* JPEG's logical end is `FFD9` (EOI).

**Timebox: 20 minutes for a novice.** **Stop and re-triage if** no `PK\x05\x06` signature appears in the last 64 KiB of the file. Why 64 KiB: the EOCD is 22 bytes plus an optional comment, and the comment's length is a 2-byte field, so the signature can sit at most 65,557 bytes from the end.

---

> [!question] Entry Prediction  
> `combined.png` is a valid 8×8 PNG (77 bytes) with a ZIP archive (198 bytes) glued directly after it. `file combined.png` says "PNG image data". You run `unzip -l combined.png`. Which happens, and why?  
> (a) Error: "not a zipfile", because the file starts with PNG bytes.  
> (b) It lists the archive's contents, perhaps with a warning.  
> (c) It lists nothing until you remove the first 77 bytes.
>
> Write down your choice and one sentence of reasoning, then open the answer.

> [!check]- Answer & Why  
> **(b).** `unzip` does not start at byte 0 looking for a ZIP signature. It starts at the *end* of the file, finds the EOCD record, and follows offsets from there. The PNG bytes in front are never consulted. The tool does notice that the offsets don't line up with the file start and prints a warning. Exit code is 1 (a warning, not a failure). You will see the real output below.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: the evidence, with a stated reason for every command

**Evidence provenance.** I could not download a retired challenge file in this environment (no network from the shell). So the worked example uses a **constructed reference sample**. Retired real-world instances of the same pattern are pointed to in *Contrasting Cases*. Repeat the steps below on those files once you have them.

**Environment actually observed:** Ubuntu 24.04 container. Tools: `UnZip 6.00 of 20 April 2009, by Debian`, `Zip 3.0`, `file-5.45`, `xxd 2023-10-25`, `Python 3.12.3`. The task asks for a Debian/Kali base. I did **not** run on Debian/Kali, though these are the same Info-ZIP 6.0 lineage [Unverified that output is byte-identical there]. In your pinned image, record `dpkg -s unzip | grep Version` as the first line of your transcript.

**Build the sample (audit-level code; you can follow it, you don't need to write it yet).**

```python
import zlib, struct
def chunk(t, d):
    c = struct.pack(">I", len(d)) + t + d              # length, type, data
    return c + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)  # + CRC32
w = h = 8
raw = b"".join(b"\x00" + bytes([(x*32) % 256 for x in range(w)]) for y in range(h))
png = (b"\x89PNG\r\n\x1a\n"
       + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(raw))
       + chunk(b"IEND", b""))
open("cover.png", "wb").write(png)
```

```bash
printf 'training payload: polyglot demo\n' > note.txt
zip -q payload.zip note.txt
cat cover.png payload.zip > combined.png      # prefix + archive, nothing stripped
sha256sum cover.png payload.zip combined.png
```

Observed:

```
f6e6895ab7704b022226075ed82b2dc3a441cdce7e62c4974809fba122f53f09  cover.png
d139d9036bc3dddb951a9322d855e35217d0591c38c657a1f93f991e4eb7cc07  payload.zip
87955c7fb09021606095d126c41179303f37187cb2ce656b6d78705f298b9d31  combined.png
```

(Your `payload.zip` hash will differ because ZIP stores a timestamp. `cover.png` should match.) Sizes: 77 + 198 = 275 bytes.

#### Worked Example: the sweep slice, one reason per step

| # | Command | **Stated reason (before running)** | Observed |
| --- | --- | --- | --- |
| 1 | `file combined.png` | Type vs extension: does the header match the name? | `PNG image data, 8 x 8, 8-bit grayscale, non-interlaced` |
| 2 | `grep -obUaP 'IEND' combined.png` | Where does the parsed region end? (spiral: ch02.it01) | `69:IEND` |
| 3 | arithmetic | `IEND` type at 69, +4 type bytes, +4 CRC bytes = **77**. File is 275, so the remainder is 275 − 77 = **198** bytes. | Remainder is non-empty → trigger |
| 4 | `grep -obUaP 'PK\x05\x06' combined.png` | The remainder is large enough to hold an archive. ZIP readers anchor on the EOCD signature, so find that. | `253:PK` (two unprintable bytes follow) |
| 5 | `xxd -s 253 -l 22 -g1 combined.png` | Read the 22-byte EOCD itself. | see below |
| 6 | `unzip -l combined.png` | Predict first, then confirm that a standard tool agrees. | see below |

Step 3 also gave a free cross-check: 198 equals the size of `payload.zip`. The remainder is *exactly* the archive.

Step 5 (observed):

```
000000fd: 50 4b 05 06 00 00 00 00 01 00 01 00 4e 00 00 00  PK..........N...
0000010d: 62 00 00 00 00 00                                b.....
```

Step 6 (observed; stdout and stderr shown separately, as the shell delivered them):

```
# stdout
Archive:  combined.png
  Length      Date    Time    Name
---------  ---------- -----   ----
       32  2026-12-04 11:36   note.txt
---------                     -------
       32                     1 file
# stderr
warning [combined.png]:  77 extra bytes at beginning or within zipfile
  (attempting to process anyway)
# exit code: 1
```

Extraction without stripping anything also worked: `unzip -p combined.png note.txt` printed `training payload: polyglot demo` (exit code 1 again).

**Alternatives rejected, and why.**

- *`binwalk -e`:* free and legitimate, but not installed in my environment, and it answers a broader question than the one we have. We have a specific trigger (a remainder), so we run the specific, one-command probe.
- *`strings combined.png`:* cheap, but it only hints (it showed `note.txt` in the middle of otherwise opaque bytes). It cannot tell you that the structure is a readable archive.
- *Cut the first 77 bytes off, then `unzip`:* needs an offset you don't have yet, and the experiment shows it is unnecessary.

#### Faded Example 1 (you complete the decode)

> [!question] Decode the EOCD  
> Using `50 4b 05 06 | 00 00 | 00 00 | 01 00 | 01 00 | 4e 00 00 00 | 62 00 00 00 | 00 00`:  
> (i) What is the central directory's **size** in bytes? (ii) Its **offset field**? (iii) How long is the archive comment?  
> Hint: ZIP integers are little-endian.

> [!check]- Answer & Why  
> (i) `4e 00 00 00` reads little-endian as 0x0000004e = **78**. (ii) `62 00 00 00` is 0x00000062 = **98**. (iii) `00 00` = **0**, so the EOCD is exactly 22 bytes. Check: 253 + 22 = 275 = end of file. The EOCD is a fixed-offset record, so the struct format `<4sHHHHIIH` (4+2+2+2+2+4+4+2 = 22 bytes) reads it in one call.

#### Representational: where the offsets point

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 230" role="img" aria-labelledby="t1">  
<title id="t1">(svg_diagram) Byte layout of combined.png: PNG prefix, ZIP local entry, central directory, EOCD, with offset arrows (not to scale)</title>  
<rect x="10" y="60" width="130" height="50" fill="`#dbe7f5`" stroke="#333" />  
<text x="75" y="82" text-anchor="middle" font-size="13" fill="#111">PNG (ends at IEND)</text>  
<text x="75" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 0–76</text>  
<rect x="140" y="60" width="190" height="50" fill="`#e6f2dc`" stroke="#333" />  
<text x="235" y="82" text-anchor="middle" font-size="13" fill="#111">ZIP local entry</text>  
<text x="235" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 77–174</text>  
<rect x="330" y="60" width="210" height="50" fill="`#fdf0d0`" stroke="#333" />  
<text x="435" y="82" text-anchor="middle" font-size="13" fill="#111">Central directory</text>  
<text x="435" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 175–252</text>  
<rect x="540" y="60" width="170" height="50" fill="`#f6d9d9`" stroke="#333" />  
<text x="625" y="82" text-anchor="middle" font-size="13" fill="#111">EOCD (22 B)</text>  
<text x="625" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 253–274</text>  
<path d="M625,58 C625,20 440,20 440,56" fill="none" stroke="#333" marker-end="url(#ar)" />  
<text x="530" y="16" text-anchor="middle" font-size="11" fill="currentColor">① size = 78, offset field = 98</text>  
<path d="M400,112 C400,150 240,150 240,114" fill="none" stroke="#333" marker-end="url(#ar)" />  
<text x="320" y="168" text-anchor="middle" font-size="11" fill="currentColor">② local-header offset field = 0</text>  
<text x="10" y="205" font-size="12" fill="currentColor">Reader computes prefix = 253 − 78 − 98 = 77; every stored offset is shifted by 77 (②: 0 + 77 = 77).</text>  
</svg>

#### Abstract: the invariant

> **ZIP offsets are measured from the start of the archive, not the start of the file. A reader finds the archive's end (the EOCD), works backward by `cd_size` to find the central directory, compares that with the stored `cd_offset`, and the difference is the prefix to add to every offset.**

Concretely: $\text{prefix} = \text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset} = 253 - 78 - 98 = 77$. Observed: the same 77 that `unzip` reported, and the same 77 where `PK\x03\x04` (the first local header) sits.

---

### First-Principles Mechanism & Misconceptions

#### Why reading from the end makes prefixes harmless

Think of a ZIP as a book with the **index at the back**. To use it, you open the *last* page, find the index, and the index says "chapter 1 is 98 pages before this point". If someone glues an unrelated pamphlet on the front, the index still works if you count from the index's own position instead of from the cover. That is what the prefix calculation does.

**Boundary conditions:**

- **Order matters for what other tools say.** `file` reads the *start*, so it reports PNG. A PNG viewer also needs its signature at byte 0, so the ZIP must come *after* the image if the file is to stay a viewable image. That is why polyglots are usually "image first, archive after".
- **EOCD must be near the end.** Because the comment can be up to 65,535 bytes, the search window is bounded. That bound is your stop condition.
- **Exit code 1 is a warning, not "failed".** Reading the warning text, not just `$?`, is the information-bearing step.

**Polyglot** = one file that is valid in two formats at once. Here the two parsers anchor at opposite ends (PNG at the start, ZIP at the end), so neither needs the other's bytes.

#### Hypothesis ledger (this unit's entry)

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| "`combined.png` is also a ZIP archive." | EOCD signature at offset 253; `unzip -l` lists `note.txt` | `unzip -l` reports "End-of-central-directory signature not found" (observed on plain `cover.png`: exit code 9, and `grep` for `PK\x05\x06` returns nothing, exit 1) |

#### Misconception refutations (Predict → Refute → Repair)

**Misconception 1 — "An image cannot also be an archive."**

- *Predict:* the file starts with PNG magic, so `unzip` should reject it.
- *Refute:* `unzip -l combined.png` listed `note.txt`; `file` said only "PNG".
- *Repair:* a file's type is what each *parser* can walk. `file` shows one view, from the front. Other parsers have other anchors.

**Misconception 2 — "The image prefix must be stripped before the archive can be read."**

- *Predict:* offsets inside the ZIP would be wrong, so extraction would fail.
- *Refute:* `unzip -p combined.png note.txt` extracted the content with the prefix intact. The tool computed the 77-byte shift itself.
- *Repair:* ZIP offsets are archive-relative and recoverable from the EOCD position. Stripping is never a prerequisite for reading.

> [!question] Predict, then check  
> After step 6 you see `77 extra bytes at beginning or within zipfile`. Which two numbers from the EOCD, plus one position, let you reproduce "77" by hand?

> [!check]- Answer & Why  
> `cd_size` (78), `cd_offset` (98), and the EOCD position (253): $253 - 78 - 98 = 77$. The tool's number is not magic; it is the gap between where the central directory *is* (175) and where the archive *claims* it is (98).

---

### Contrasting Cases

All "observed" rows are from the reference sample above.

| Case | `file` says | `unzip -l` | Why |
| --- | --- | --- | --- |
| **A. PNG + ZIP** (`combined.png`) | PNG image data | Lists `note.txt`; warning "77 extra bytes"; exit 1 | EOCD at end; prefix = 77 |
| **B. ZIP + PNG** (`zipfirst.bin` = `payload.zip` + `cover.png`) | Zip archive data | Lists `note.txt`; **no warning**; exit 0 | ZIP bytes start at 0, so computed prefix is 0. The trailing PNG is just bytes after the EOCD. |
| **C. Plain PNG** (`cover.png`) | PNG | `End-of-central-directory signature not found`; exit 9 | No EOCD anywhere → **re-triage trigger** |
| **D. Non-example: PNG + gzip** (`cat cover.png p.gz`) | PNG image data | n/a: `gzip -t` says `not in gzip format`, exit 1 | gzip reads from the **front** and demands its magic at byte 0; there is no end-anchored index to rescue it |

Case B is a wrinkle worth noticing: a ZIP before an image still opens in `unzip` but is no longer a *viewable* PNG, because the PNG signature is no longer at byte 0 [Inference: I did not open B in an image viewer; this follows from the PNG signature rule].

**Real retired instances of the pattern** (writeups only; I did not retrieve the challenge files, so I do not quote any tool output from them):

- **TJCTF 2026, "check-the-fine-print" (Forensics).** A public writeup describes a PNG with a ZIP archive appended after the IEND chunk, containing 248 tiny PNG images; it notes binwalk spots the archive immediately. [github](https://yuri08-qa210.github.io/tjctf-2026/forensics/3-write-up/)
- **CDDC 2019 Qualifiers, "UnZip" (Forensics).** The writeup describes a password-protected ZIP that also contains a PNG header when viewed in a hex dump, extracted either by splitting on the PNG header in Python or with foremost. That is case B's shape (ZIP first). [github](https://www.github.com/zst-ctf/cddc_qualifiers-2019-writeups/blob/master/Solved/UnZip)

**Practice instruction:** on either file, run steps 1–6 in order and write the reason before each command. If step 4 finds nothing in the last 64 KiB, stop and re-triage.

#### Branch table: probe result → next step

| Result | Meaning | Next step |
| --- | --- | --- |
| EOCD found, `unzip -l` lists files (warning or not) | Archive readable in place | `unzip` the members you need; run the plausibility check on what comes out |
| EOCD found, `unzip -l` asks for a password | Archive exists, members encrypted | Record the finding; look for a key elsewhere in the file (metadata, strings); don't guess blindly |
| No EOCD in the last 64 KiB | Hypothesis falsified within this bound | Re-triage: go back to the coverage ledger and pick the next unexplained anomaly |

A null here only means "no ZIP *anchored by an EOCD in the last 64 KiB*". It says nothing about other containers.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: in what order does a ZIP reader use the **EOCD**, the **central directory**, and the **local headers**, and which one does it find first? Then state, in one sentence, why a prepended image doesn't break this.

> [!check]- Answer & Why  
> EOCD first (found by scanning back from the end of the file), then the central directory (located using the EOCD's size and offset), then the local headers (located using each central-directory entry's offset). Offsets are relative to the archive start, and the reader can recover the shift as $\text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset}$, so a prefix only changes that one subtraction.

> [!question] 2. Discrimination  
> You have a file whose `file` output says "Zip archive data" and whose extension is `.jpg`. Which of cases A–D in the table is it most like, and does `unzip -l` need a stripped copy?

> [!check]- Answer & Why  
> Case B (ZIP first): `file` reads the front, which is ZIP bytes. No stripping is needed. `unzip -l` works directly. The `.jpg` extension is just a type-vs-extension mismatch (a sweep step 1 finding), and it does not change how `unzip` anchors on the EOCD.

> [!question] 3. Novel transfer (computation, not a tool run)  
> Suppose a different cover image is **1,077 bytes** long (1,000 bytes larger than ours) and the same 198-byte `payload.zip` is appended. Assume the archive's internals are unchanged (central directory still 78 bytes, `cd_offset` field still 98). (a) Where does the EOCD start? (b) What prefix would a reader compute? (c) Would your 64 KiB search window still catch it?

> [!check]- Answer & Why  
> (a) Total length = 1,077 + 198 = 1,275; the EOCD is the last 22 bytes, so it starts at 1,275 − 22 = **1,253** (the original 253 + 1,000). (b) $1253 - 78 - 98 = \mathbf{1077}$, the new cover's length. (c) Yes: the EOCD is 22 bytes from the end, far inside 65,557. The `cd_offset` field is unchanged because it is archive-relative. Only the *position* of the EOCD changes, which is the whole point.

> [!question] 4. Spiral link (ch02.it01 / ch02.it02)  
> A JPEG has `FFD9` ending at byte offset 12,000 (so the parsed region is 12,001 bytes: offsets 0–12,000) and the file is 12,480 bytes. Name the first measurement, the number it gives, and which byte pattern you would look for next and *why that pattern*.

> [!check]- Answer & Why  
> Remainder = 12,480 − 12,001 = **479 bytes**. Next you look for `PK\x05\x06` (the EOCD), not just `PK\x03\x04`, because the EOCD is what ZIP readers actually anchor on. Its presence in the tail is what makes `unzip -l` work even if the archive does not begin exactly at 12,001. Same logic as `IEND` for PNG, with `FFD9` as the JPEG boundary.

---

### Retention Anchors

**Primitives**

- **EOCD:** 22-byte record, signature `PK\x05\x06`, near the end; fields little-endian (`<4sHHHHIIH`).
- **Polyglot:** one file valid in two formats because the parsers anchor at opposite ends.
- **Prefix formula:** $\text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset}$ (observed: 253 − 78 − 98 = 77).

**Causal edges**

- Remainder after `IEND`/`FFD9` > 0 → test for `PK\x05\x06` in the last 64 KiB → if found, `unzip -l` in place.
- ZIP offsets are archive-relative → a prepended prefix changes only the one subtraction → no stripping required.
- `file` reads from the front → it reports one format even when a second is present.

**Refuted misconceptions**

- ❌ "An image cannot also be an archive" → killed by `unzip -l` listing `note.txt` from a `.png`.
- ❌ "The prefix must be stripped first" → killed by `unzip -p` extracting from the unmodified file.
- ❌ "gzip would behave the same" → killed by `not in gzip format` (front-anchored).

**Stop and re-triage if** no EOCD in the last 64 KiB, or you are past 20 minutes. Log the result in the coverage ledger as "ZIP/EOCD: absent within 64 KiB", not "no hidden data".

**Next:** ch02.it04, *Carving by Offset and Validating by Re-parse*.

## Carving by Offset and Validating by Re-parse

## Carving by Offset and Validating by Re-parse

### Advance Organizer

**Goal.** Cut a hidden region out of a file using byte numbers you worked out from the file's structure, then prove the cut is right by letting a real parser read it. A scanner hit alone proves nothing.

**New terms, defined once:**

- **Carve:** copy bytes `[offset, offset+length)` from a file into a new file. `dd` is the tool.
- **Re-parse:** open the carved file with the real parser for its format (`unzip`, a PNG reader) and read the verdict. A clean parse is evidence. A signature match is not.
- **Deflate stream:** the compressed byte stream used inside PNG pixel data, ZIP members, gzip and PDF streams. Inside it, byte patterns are just data and can look like anything.

**Prerequisites, one line each:**

- *ZIP read from the end (ch02.it03):* the End-of-Central-Directory record (EOCD) sits at the end of a ZIP and holds offsets, which stay usable when a prefix such as a PNG is prepended.
- *Structure and size consistency (ch01.it03):* compare what a format says it contains with the file's actual size. The parsed region ends where the format ends, and the unparsed remainder is where foreign data hides.

**When to use this:** the type, structure or entropy sweep says foreign bytes exist at a known place, or a signature scanner reports a hit and you must decide whether it is real.

**Timebox: 20 min for a novice.** Stop and re-triage if two carve attempts both fail to parse. Recheck the offset derivation, not the tool.

**Environment (observed, not assumed):**

- Authoring sandbox: Ubuntu 24.04.5. Packages: `coreutils 9.4-3ubuntu6.3` (`dd`), `unzip 6.0-28ubuntu4.1` (`UnZip 6.00`), `python3 3.12.3`, `xxd 2:9.1.0016-1ubuntu7.20`, `file 1:5.45-3build1`.
- Your pinned Debian/Kali image should run the same commands. Warning wording may differ slightly there. [Unverified: not run on Debian.]
- `binwalk` is the usual scanner. It could not be installed in the authoring sandbox (`apt` had no candidate), so it was not run. The free equivalent used below is `grep -obUaP`, labelled as such.
- Evidence rule from the lab: mount read-only and record sha256 before and after.

**About the artifact.** Every output below is real, captured from the script below. It is a generated sample, not a retired public challenge, because no archived challenge file could be fetched here. For practice on a real one, the retired picoCTF forensics challenge "Matryoshka doll" is commonly described as an image with a ZIP appended. [Unverified: recalled, not fetched or re-run.]

```bash
# base: Ubuntu 24.04.5 · python3 3.12.3 · writes evidence.bin (PNG + appended ZIP)
mkdir -p /tmp/lab && cd /tmp/lab && cat > build.py <<'EOF'
import struct, zlib, zipfile, io
def chunk(t, d):                      # chunk = length, type, data, CRC32 trailer
    c = struct.pack(">I", len(d)) + t + d
    return c + struct.pack(">I", zlib.crc32(t + d))
W = H = 16
rows = []
for y in range(H):
    row = bytearray()
    for x in range(W):
        row += bytes([(x*16) & 255, (y*16) & 255, 128])
    rows.append(row)
rows[6][9:13] = b"PK\x03\x04"                          # plant 4 bytes inside pixel data
raw = b"".join(b"\x00" + bytes(r) for r in rows)
idat = zlib.compress(raw, 0)                           # level 0 = "stored" deflate blocks
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)) \
      + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
bio = io.BytesIO()
with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
    zi = zipfile.ZipInfo("payload.txt", date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(zi, "ch02.it04 demo payload: carved by offset, validated by re-parse\n" * 3)
open("evidence.bin", "wb").write(png + bio.getvalue())
print(len(png), len(bio.getvalue()), len(png + bio.getvalue()))
EOF
python3 build.py; sha256sum evidence.bin; file evidence.bin
```

Observed:

```
852 185 1037
fe66514174d3f2ecebf8a8f6a243ddb0b4c57ddea9803f88d8769bedacdbaf1d  evidence.bin
evidence.bin: PNG image data, 16 x 16, 8-bit/color RGB, non-interlaced
```

If your sha256 or sizes differ, your zlib build differs. Re-derive every offset below from your own walk. That re-derivation is the skill.

> [!question] Entry Prediction  
> A scanner reports `PK\x03\x04` (the ZIP local-header signature) at two offsets in `evidence.bin`. You carve each one from its offset to end-of-file and open both with Python's `zipfile`. Predict: how many open without error, and can that result tell you which hit is real?
>
> > [!check]- Answer & Why  
> > Both open, and `testzip()` returns `None` for both, so the result cannot separate them. `zipfile` finds the EOCD at the end of the file and treats everything before the real ZIP as ignorable junk. The wrong-boundary carve therefore "works". Only `unzip`'s exit code and warning line, plus offset arithmetic from the structure, expose it. Both are shown below. The naive plan "carve it and see if it opens" fails here.

### Conceptual Why + Worked Example

**Why carving by offset works.** A file is a numbered row of bytes. If a structure walk tells you where a region starts and how long it is, `dd` can copy exactly those bytes. No signature is needed for the cut. The signature is only a cross-check.

**Why re-parse is the validator.** A 4-byte signature occurs at any given offset of random-looking data with probability $2^{-32}$. A deflate stream is nearly random-looking, so a long stream can contain it by chance. Shorter signatures collide far more often. [Inference] A real parser checks many fields at once (lengths, directory, record walk), so a coincidence can't fake all of them.

```mermaid
flowchart TD
  A["Scanner hit at offset X"] --> B{"X inside a parsed region?<br/>from structure walk"}
  B -- yes --> R["Reject candidate:<br/>bytes belong to the carrier"]
  B -- no --> C["Derive offset and length<br/>from structure, not from the tool"]
  C --> D["dd carve"]
  D --> E{"Real parser:<br/>exit 0 and zero warnings?"}
  E -- yes --> OK["Accept. Hash the carve, record in ledger"]
  E -- no --> F{"Second failure?"}
  F -- no --> C
  F -- yes --> G["Re-triage: recheck offset derivation, not the tool"]
```

#### Worked example: `evidence.bin`, step by step

**Step 1: `file`.**

- *Trigger:* any unknown file starts with type identification. It costs about one second and rules out whole classes of work.
- *Observed:* PNG only (output above).
- *Decision:* `file` reports the first format it recognises. It says nothing about the remainder, so one tool is not enough.
- *Rejected:* `binwalk -e` or `unzip evidence.bin` straight away. They produce output without stating where the boundaries are, which is what you need to justify a carve.

**Step 2: walk the PNG chunks.**

- *Reason:* learn where the PNG ends (the parsed region) and compare with the file size (ch01.it03).

```python
# walk.py — audit-level: reads chunks, prints where each lives
import struct, sys
d = open(sys.argv[1], "rb").read()
pos = 8
while pos < len(d):
    n, t = struct.unpack(">I4s", d[pos:pos+8])
    print(f"chunk {t.decode():4s} header@{pos:4d} data@{pos+8:4d}..{pos+8+n:4d} end@{pos+12+n:4d}")
    pos += 12 + n
    if t == b"IEND":
        break
print("png_end", pos, "file_size", len(d), "remainder", len(d) - pos)
```

```
$ python3 walk.py evidence.bin
chunk IHDR header@   8 data@  16..  29 end@  33
chunk IDAT header@  33 data@  41.. 836 end@ 840
chunk IEND header@ 840 data@ 848.. 848 end@ 852
png_end 852 file_size 1037 remainder 185
```

IEND ends at byte 852, and 185 bytes follow. That is the unparsed remainder.

**Step 3: cross-derive the start from the other end.**

- *Reason:* two independent derivations of the same number are stronger than one.
- Reading the EOCD at 1015 gave `entries 1`, `cd_size 57`, `cd_offset_in_zip 106`, `comment_len 0`, `eocd_end 1037`.
- The central directory starts at $1015 - 57 = 958$. Its offset inside the ZIP is 106, so the ZIP starts at $958 - 106 = 852$. It matches the PNG walk.
- The length is $106 + 57 + 22 = 185$, and $852 + 185 = 1037$ is exactly end-of-file.

**Step 4: run the scanner, now that you know what to expect.**

- *Reason:* the scanner is a cross-check on the structure walk. It is no longer the source of truth.

```
$ grep -obUaP 'PK\x03\x04' evidence.bin | cut -d: -f1     # free equivalent of a scanner
352
852
$ grep -obUaP 'PK\x05\x06' evidence.bin | cut -d: -f1
1015
```

852 agrees with the walk. 352 is unexplained. It lies in $[41, 836)$, the IDAT data range from Step 2.

**Step 5: look at what sits at 41 and at 352.**

```
$ xxd -s 41 -l 8 evidence.bin
00000029: 7801 0110 03ef fc00                      x.......
$ xxd -s 344 -l 24 evidence.bin
00000158: 6080 1060 8020 6080 504b 0304 6080 5060  `..`. `.PK..`.P`
00000168: 8060 6080 7060 8080                      .``.p`..
```

- At 41, `78 01` is a zlib header, so IDAT is a deflate stream. The next byte `01` marks a "stored" block. This sample uses level 0 so the collision is deterministic. In the wild the collision is by chance.
- At 352, `PK\x03\x04` is surrounded by pixel bytes (`60 80 ...`). It is data inside the stream.

**Step 6: parse the record at each hit.** If a hit is a ZIP local-file header, its fixed-offset fields (little-endian) must make sense.

```python
# lfh.py — <I sig, H ver, H flags, H method, H time, H date, I crc32, I csize, I usize, H nlen, H elen
import struct, sys
d = open(sys.argv[1], "rb").read(); off = int(sys.argv[2])
f = struct.unpack("<IHHHHHIIIHH", d[off:off+30])
names = "sig ver flags method time date crc32 csize usize nlen elen".split()
for n, v in zip(names, f):
    print(f"{n:7s} {v:#x}" if n in ("sig","crc32") else f"{n:7s} {v}")
print("name bytes:", d[off+30:off+30+min(f[9],24)])
print("claimed record length:", 30 + f[9] + f[10] + f[7], "bytes ; bytes left in file after hit:", len(d) - off)
```

| Field | Hit @852 | Hit @352 |
| --- | --- | --- |
| method | 8 (deflate) | 24704 |
| nlen | 11 | 49280 |
| name bytes | `b'payload.txt'` | `b'\xd0`\x80\xe0`\x80...'` |
| claimed record length | 106 | 2692850062 |
| bytes left in file | 185 | 685 |

The 852 header describes a real 106-byte record. The 352 "header" claims a record of about 2.7 GB in a 1037-byte file, and its "filename" is binary garbage.

**Step 7: carve and re-parse four candidates.** `bs=4096 iflag=skip_bytes,count_bytes` makes `skip` and `count` mean bytes. Without those flags `skip` counts blocks. `bs=1` would also work but is slow on large files.

```
$ dd if=evidence.bin of=out/A.zip bs=4096 iflag=skip_bytes,count_bytes skip=852 count=185
$ unzip -t out/A.zip
    testing: payload.txt              OK
No errors detected in compressed data of out/A.zip.
exit=0
```

**A:** clean, exit 0, no warning. Extracting prints `ch02.it04 demo payload: carved by offset, validated by re-parse`.

```
$ dd ... skip=352 count=500        # false hit, carved up to the next hit (852)
$ unzip -t out/B2.zip
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive. ...
exit=9
zipfile: BadZipFile File is not a zip file
```

**B2:** this kills the hypothesis "the hit at 352 is a second ZIP hidden in the picture". The carve fails with exit 9, and Python's `zipfile` fails too.

```
$ dd ... skip=352 count=685        # false hit carved to end-of-file
warning [out/B.zip]:  500 extra bytes at beginning or within zipfile
    testing: payload.txt              OK
exit=1          # zipfile.ZipFile opens it silently; testzip() = None
$ dd ... skip=848 count=189        # over-long carve: starts 4 bytes early
warning [out/C.zip]:  4 extra bytes at beginning or within zipfile
    testing: payload.txt              OK
exit=1          # first bytes: ae42 6082 504b 0304
$ dd ... skip=852 count=184        # truncated carve: one byte short
  End-of-central-directory signature not found. ...
exit=9
```

**B and C** open, extract the same payload, and still have wrong boundaries. The warning text counts the extra bytes (500 and 4). This kills the second misconception, "if it opens, the boundaries are right". **D** fails because the cut removed the last byte of the EOCD.

**Acceptance rule used here:** exit 0, zero warnings, and the first four carved bytes are the signature. It is stronger than "it opens", and stronger than Python's `zipfile` alone. Hash the carve and enter it in the ledger.

> [!question] Faded Example  
> You have the same file and want to re-derive the carve without the PNG walk. Fill the blanks.
>
> - EOCD at 1015, `cd_size` 57, `cd_offset_in_zip` 106, `comment_len` 0.
> - Absolute start of the central directory = 1015 − ___ = ___.
> - ZIP start = ___ − ___ = ___.
> - `dd ... skip=___ count=___` where count = (EOCD offset + 22 + comment_len) − start.
>
> > [!check]- Answer & Why  
> > Central directory start = 1015 − 57 = 958. ZIP start = 958 − 106 = 852. Count = (1015 + 22 + 0) − 852 = 185, so `skip=852 count=185`. Both numbers match the PNG walk, so two independent routes agree. The offsets inside a ZIP are relative to the ZIP's own start, which is why the prepended PNG shifts nothing if you subtract correctly. If the two routes disagreed, you would recheck the arithmetic before touching `dd` again.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Response |
| --- | --- | --- |
| Extra data after the EOCD, or a ZIP comment | "to end-of-file" over-carves | End at EOCD offset + 22 + `comment_len`, not at EOF |
| Hit lies inside a parsed region (like 352 in IDAT) | Carving from it gives garbage that may still "open" | Check hit offsets against the structure walk first |
| Signature stripped or altered | Scanner finds nothing | A null result is bounded by the probes actually run. Fall back to structure and entropy-by-offset |
| Carve opens with a warning, exit 1 | Boundary is off by a few bytes | Read the warning count, then recheck start and count |
| Two carves both fail to parse | Tool is rarely the problem | Stop and re-triage. Recheck the offset derivation |
| ZIP64, encrypted or multi-part archives | The 22-byte EOCD arithmetic changes | [Inference] Different fields apply. Read the format spec before trusting the arithmetic |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> The numbers below are a drill, not captured output. A file is 5,000 bytes. A PNG walk ends at 3,200. A scanner reports `PK\x03\x04` at 1,100 and 3,200 and `PK\x05\x06` at 4,978. The EOCD reads `cd_size` 300, `cd_offset_in_zip` 1,478, `comment_len` 0.
>
> 1. Give `skip` and `count` for the carve.
> 2. Say what you do with the hit at 1,100, and what a clean accept looks like.
>
> > [!check]- Answer & Why
> >
> > 1. EOCD ends at $4978 + 22 = 5000$, which equals the file size. Central directory starts at $4978 - 300 = 4678$. ZIP start = $4678 - 1478 = 3200$, which matches the PNG walk. Count = $5000 - 3200 = 1800$, so `skip=3200 count=1800`.
> > 2. 1,100 is inside the parsed PNG region (before 3,200). Reject it as a candidate. If you want proof, carve it up to the next hit (1,100 for 2,100 bytes) and expect a non-zero `unzip` exit. A clean accept is exit 0, zero warnings, and the first four carved bytes `50 4b 03 04`.

> [!question] Transfer  
> A JPEG shows a `PK\x03\x04` hit at an offset your marker walk places between the SOS marker and EOI (`FFD9`), i.e. inside the entropy-coded scan. A second hit sits after `FFD9`. Which do you carve first, and what do you expect from each carve?
>
> > [!check]- Answer & Why  
> > Carve the one after `FFD9` first, since it is outside the image's logical end and is the foreign-region candidate. Expect exit 0 with no warnings if the boundaries are right. The hit inside the scan is the same situation as offset 352 above: it lies in compressed data, so reject it by the structure walk. A carve from it would fail or open with an extra-bytes warning. The same logic applies to PDF `FlateDecode` streams, where compressed data can also contain signature bytes. [Inference]

### Retention Anchors

**Decision triggers**

- Scanner hit: first ask "is this offset inside a parsed region?" and only then carve.
- Before each tool: state the reason in one line (information gain per second). A tool with no stated reason is roulette.
- Carved file: run the real parser and read the exit code and warnings, not just "did it open".

**Invariants**

- Offset and length come from the structure walk. Cross-derive them from a second route when one exists (EOCD arithmetic).
- Accept = exit 0 + zero warnings + signature at byte 0 + hash recorded.
- Evidence stays read-only. Hash before and after.

**Error traps**

- Hit = embedded file. Killed by the 352 carve (exit 9).
- Opens = boundaries correct. Killed by carves B and C (exit 1, extra bytes) and by `zipfile` accepting both silently.
- Retrying the same offset with a different tool after two failures. Recheck the derivation instead.

**Next:** ch02.it05, Tampered Headers: IHDR Dimensions and CRC Repair.

## Tampered Headers: IHDR Dimensions and CRC Repair

## Tampered Headers: IHDR Dimensions and CRC Repair

### Advance Organizer

**Goal.** Given a PNG that will not open, or opens cropped or skewed, find which IHDR field was changed and prove it with two independent checks. Then repair a copy and confirm the repair, all inside a stated timebox.

**Prerequisites (one-line refreshers).**

- *ch00.it03:* a binary header is a set of fixed-offset fields, so you read each field by its byte position and size, in the right byte order.
- *ch02.it01:* a PNG is a signature followed by chunks, each laid out as length, type, data, CRC32. `IEND` marks the logical end of the image.

**When this applies.** Use it when `file` says `PNG image data`, so the signature is intact, but a viewer fails, shows a cropped image, or shows a skewed one. It also applies when your chunk walk reports a bad CRC on `IHDR`.

**Where it sits in the sweep.** This is a branch off the container-anatomy step. The reason to run it is concrete: your chunk walk showed an `IHDR` CRC mismatch, or a decoder complained about dimensions. If neither is true, don't run it.

**New ideas in this unit (three):**

1. **IHDR dimensions vs decompressed IDAT bytes.** The header makes a promise about how many bytes the image data should contain. You can check it.
2. **CRC32 as tamper evidence.** The CRC detects a change but does not say what changed. Because you can recompute it, you can also use it to test guesses.
3. **Repair-then-verify loop with a stopping rule.** Change one thing on a copy, re-audit, and stop on a defined condition.

**Timebox (novice): 25 minutes.** **Stop and re-triage if** no dimension combination matches the decompressed size (see Boundary Conditions).

---

> [!question] Entry Prediction  
> A PNG's `IHDR` says `width=500, height=400`. Its stored CRC does not match the header. A teammate says "the CRC is wrong, so the file is corrupt. Drop it." Before reading on, predict two things:
>
> 1. If you only fix the CRC to match the header as written, what will the image look like?
> 2. What single number from the file would tell you the header lies, without trusting the CRC at all?
>
> > [!check]- Answer & Why
> >
> > 1. **It will open but still be wrong.** Recomputing the CRC over the lying header makes the checksum agree with the lie. A CRC only says "these bytes match this checksum." It never says "these bytes are the original ones." You get a clean-looking PNG that is cropped to 400 rows, and the missing rows are still sitting in the file.
> > 2. **The decompressed byte count of the image data (IDAT).** Width, height, bit depth and colour type together determine exactly how many bytes the image data must contain. If the real count disagrees, the header is wrong, and the arithmetic tells you by how much.
> >
> > Why this matters: the teammate is wrong in two ways. A CRC error is damage to one small field, not to the whole file. And "make the CRC pass" is not the same as "repair the file." The loop in this unit separates those two jobs.

---

### Conceptual Why + Worked Example

#### Concrete: what the header promises

A PNG stores pixels as **scanlines**, one per row. Before compression, each row is one **filter byte** followed by the row's pixel bytes. The filter byte records a prediction trick that helps compression, and you only need it as "one extra byte per row." All rows are concatenated and compressed into a single zlib stream, which is the concatenation of every `IDAT` chunk's data.

So the uncompressed size is fixed by the header:

$$
D_{\text{expected}} = H \times \Big(1 + \Big\lceil \tfrac{W \times S \times B}{8} \Big\rceil\Big)
$$

where $W$ is width, $H$ is height, $B$ is bit depth, and $S$ is the number of values stored per pixel for the colour type. This holds for interlace method 0, the last `IHDR` byte.

| IHDR colour type | Meaning | $S$ (values per pixel) |
| --- | --- | --- |
| 0 | greyscale | 1 |
| 2 | RGB (red, green, blue) | 3 |
| 3 | one lookup number per pixel (palette details come later) | 1 |
| 4 | greyscale + transparency | 2 |
| 6 | RGB + transparency | 4 |

For 8-bit RGB the row is $1 + 3W$ bytes. For $W=500$ that is $1501$ bytes per row.

#### Representational: the two witnesses

You now have two independent pieces of evidence about the true dimensions.

```mermaid
flowchart TD
    A["Chunk walk: IHDR CRC BAD"] --> B["Read W, H, depth, colour type, interlace from IHDR"]
    B --> C["Inflate all IDAT data, bounded, to get D (real bytes)"]
    C --> D{"D equals H x row_bytes?"}
    D -- "yes" --> E["Dimensions agree with data. Suspect another IHDR field or the stored CRC only"]
    D -- "no" --> F["Witness 1: size says the dimensions are wrong. List (w,h) pairs where h x row_bytes = D"]
    F --> G["Witness 2: for each pair, recompute CRC32 of IHDR and compare with the STORED CRC"]
    G --> H{"Exactly one pair matches both?"}
    H -- "yes" --> I["Patch a COPY, recompute CRC, re-audit"]
    H -- "no pair" --> J["STOP and re-triage"]
    H -- "several pairs" --> K["Keep all as hypotheses, render each, ledger it"]
```

The logic behind the diagram is this:

- **Witness 1 (size)** is about the *pixel data*. It does not care what the header says.
- **Witness 2 (CRC)** is about the *header's history*. If the tamperer changed fields but left the stored CRC alone, that CRC still describes the original header.

When the two agree on one pair, you have strong evidence. Two unrelated facts picked the same answer.

#### Worked example, Part A: the archived artifacts

These are retired competition challenges with public writeups. Every number below was reported in those writeups or is arithmetic on them. I did not have the original challenge files in my environment, so I cannot quote an audit run on them.

| Artifact | What the writeup reports | What this unit takes from it |
| --- | --- | --- |
| **BroncoCTF "Magic Ways"** (writeup: dev.to/exploitnotes/broncoctf-magic-ways-writeup-4ck6) | Width `0x1F4` (500), height zeroed, bit depth 8, colour type 2. The author patched height to 500 and the IHDR CRC to `44b448dd`. | $D_{\text{expected}} = 500 \times 1501 = 750{,}500$. The writeup guessed "square"; the size and CRC checks would have confirmed it. |
| **RACTF 2020 "Dimensionless Loading"** (CTFtime writeup 21232) | Width and height both zero, original CRC intact. | The intact CRC is the witness that recovers both numbers. |
| **TCP1P CTF 2023 "brokenimg"** (CTFtime writeup 37997) | `pngcheck` showed `500 x 502`, `CRC error in chunk IHDR (computed 097ce9d6, expected 8fe89b78)`. A brute-forcer found `500 x 501` matches the stored CRC, but the result still rendered corrupted. The author then reached a 497-wide layout by hand. | Our **failed path** is below. |

Note: the writeup for Magic Ways does not say what CRC was originally stored in the file, so I make no claim about it.

#### Worked example, Part B: a full run you can reproduce

Part A has no observed output from me, so Part B uses a **training sample built by script**. It is not a challenge file. It copies the *shape* of the cases above: a 500-wide, 8-bit RGB image whose height field was shrunk with the original CRC left stale. Every byte is reproducible.

**Environment.** I ran this on Ubuntu 24.04.5, Python 3.12.3, standard library only, plus Pillow 13.0.0 for the decode check. Your course image is the pinned Debian 12 base, where `python3` is Python 3.11 [Unverified: I did not run on Debian 12 itself]. The scripts below use only `struct` and `zlib`, so their output should not depend on that difference. Record `python3 --version` and `dpkg -s python3-pil | grep Version` in your transcript. `sha256sum` of generated PNGs can vary if your zlib build compresses differently.

**Step 0. Make the sample** (`make_crop_demo.py`, shown in full in the transcript source; it writes `orig.png` and `crop_demo.png`).

```bash
# base image: debian:12 ; package: python3 (stdlib only) ; run in /work (writable), never in /evidence
python3 make_crop_demo.py
```

```text
wrote orig.png and crop_demo.png; raw scanline bytes = 750500
```

*Rationale:* the generator tells us the true uncompressed size ($750{,}500$), so we have ground truth to check the method against. In a real challenge you will not have this, and that is exactly what the audit has to reconstruct.

**Step 1. Reason, then look at the bytes.**  
*Reason to run:* a viewer fails and we need the header fields at known offsets, per ch00.it03.

```bash
xxd -g1 -l 48 crop_demo.png
```

```text
00000000: 89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52  .PNG........IHDR
00000010: 00 00 01 f4 00 00 01 90 08 02 00 00 00 44 b4 48  .............D.H
00000020: dd 00 00 08 2e 49 44 41 54 78 da ed da c1 0d 83  .....IDATx......
```

Reading it by offset, all multi-byte numbers big-endian:

- Width at `0x10`: `00 00 01 f4` = 500.
- Height at `0x14`: `00 00 01 90` = 400.
- `08` is bit depth 8. `02` is colour type 2 (RGB). The last three zeros include interlace 0.
- The stored CRC at `0x1d` is `44 b4 48 dd`.

*Alternative rejected:* running `binwalk` or `strings` here. The signature is intact and the problem is a header field, so those would add no information about the question.

**Step 2. Run the audit** (`png_audit.py`, read-only).  
*Reason to run:* it computes both witnesses at once, which is the highest information gain per second at this point.

```bash
python3 png_audit.py crop_demo.png
```

```text
signature: OK
  @0x0008 IHDR len=13     crc BAD stored=44b448dd computed=d7d10591
  @0x0021 IDAT len=2094   crc ok  stored=eadb1dd0 computed=eadb1dd0
  @0x085b IEND len=0      crc ok  stored=ae426082 computed=ae426082
IHDR: width=500 height=400 depth=8 colour_type=2 interlace=0
IDAT decompressed bytes D = 750500  (stream ended cleanly: True)
expected from IHDR = 400 * 1501 = 600400   difference D - expected = 150100
D / row_bytes = 500 rows  (IHDR says 400)
size-consistent (w,h) pairs with w<=4096: 18
  ...
  500 x 500   CRC matches stored IHDR CRC: True
  ...
```

(I trimmed 17 non-matching rows; the full run printed 18 pairs, all but one `False`.)

Reading the result:

1. **Only `IHDR` has a bad CRC.** `IDAT` and `IEND` are fine, so the image data was not touched. The damage is local to one small field.
2. **$D = 750{,}500$ but the header predicts $600{,}400$.** The difference, $150{,}100$, is exactly $100 \times 1501$, which is 100 missing rows. With width and depth trusted, only height can explain it.
3. **There are 18 size-consistent pairs, and only $500 \times 500$ matches the stored CRC.** Size alone is ambiguous. CRC alone would need a search. Together they give one answer.

**Step 3. Repair a copy** (`png_repair.py`).  
*Reason:* the audit named one field and one value, so we change exactly that and nothing else.

```bash
python3 png_repair.py crop_demo.png fixed.png 500 500
```

```text
patched 500x500; new IHDR CRC = 44b448dd
```

The recomputed CRC is `44b448dd`, the same value that was stored all along. That is the CRC's "tamper evidence" at work. It was recording the original header the whole time.

**Step 4. Verify with an independent decoder, not just with our own script.**

```bash
python3 try_open.py crop_demo.png ; python3 try_open.py fixed.png
cmp orig.png fixed.png && echo identical
```

```text
crop_demo.png -> FAILED: UnidentifiedImageError cannot identify image file 'crop_demo.png'
fixed.png -> opened, size (500, 500) pixel(0,450) = (0, 0, 0)
```

The tampered file is rejected, and the repaired copy opens at full size. Row 450 is black, and that row lies in the part the tampered header would have hidden. I also ran `cmp` and the repaired file was byte-identical to `orig.png`. You cannot do that comparison on a real challenge, but you can run the audit again and see the difference line read $0$.

---

### Failed Path: two wrong hypotheses, and what kills them

**Wrong hypothesis 1: "A CRC error means the file is corrupt beyond use."**  
*Killed by:* the Step 3 and Step 4 results above. One `IHDR` field was wrong, the rest of the file was intact, and a recomputed CRC plus a restored height produced a file that decodes.

**Wrong hypothesis 2: "The blank white strip at the bottom of the render means there is no more data."**  
I tested this directly. With the stale CRC replaced so a decoder will accept the 400-row header, Pillow rendered `(500, 400)` and the last row (399) was `(255, 255, 255)`, white. The picture ended in a clean blank margin. But the audit says $150{,}100$ more bytes exist. A viewer draws only as many rows as the header says and silently ignores the rest. The picture cannot tell you how much data is left. The byte count can.

**A real-world failed path: matching the CRC is not the same as matching the pixels.**  
In the TCP1P writeup, brute-forcing against the stored CRC produced `500 x 501`, and the author reports the output was still corrupted. The sizes involved are:

| Candidate | $H \times (1+3W)$ |
| --- | --- |
| Tampered header, 500 × 502 | 753,502 |
| CRC-matching, 500 × 501 | 752,001 |
| Writeup's final layout, 497 × 501 | 747,492 |

[Inference] A CRC-consistent header can still disagree with how the pixel rows were actually laid out, and comparing each candidate's expected size with $D$ would have shown that. I could not fetch the original file, so I have not verified this against $D$. The lesson holds either way: **the CRC tells you what the header once said, and the decompressed size tells you what the pixel data needs.** Use both.

---

### Faded Example

Same procedure, new numbers. Fill in the blanks, then open the answer.

An 8-bit RGB PNG (colour type 2, interlace 0) has this audit output:

```text
IHDR: width=320 height=0 depth=8 colour_type=2 interlace=0
  IHDR crc BAD
IDAT decompressed bytes D = 153920
```

> [!question] Faded Step 1 of 3: which field is tampered, and how do you know?  
> Compute `row_bytes` and the implied number of rows. Then say what the header's height of $0$ predicts for $D_{\text{expected}}$.
>
> > [!check]- Answer & Why  
> > $\text{row\_bytes} = 1 + 3 \times 320 = 961$. Implied rows $= 153920 / 961 = 160$ exactly, since $961 \times 160 = 153{,}760$ … check again: $961 \times 160 = 153{,}760$, which is **not** $153{,}920$, so 160 is wrong.
> >
> > Redo it properly. $153920 / 961 \approx 160.17$, which is not an integer. So **no integer height fits width 320**, and that tells you something useful: width 320 is not consistent with $D$.
> >
> > This is the point of the exercise. The header's height of $0$ predicts $D_{\text{expected}} = 0$, which disagrees with $153{,}920$, so the header is wrong. But the width cannot be trusted either, because the division is not clean. When the implied row count is not an integer, **suspect width too**, and search over width as the audit script does.

> [!question] Faded Step 2 of 3: search for the true dimensions  
> Using $D = 153920$, find a width $w$ with $(1 + 3w) \mid 153920$ and a plausible aspect ratio. Hint: factor $153920 = 2^6 \times 5 \times 13 \times 37$.
>
> > [!check]- Answer & Why  
> > We need $1 + 3w$ to be a divisor of $153{,}920$ with $1+3w \equiv 1 \pmod 3$. Try divisors near a plausible width: $1 + 3 \times 160 = 481 = 13 \times 37$, which divides $153{,}920$ ($153920 / 481 = 320$). So $w = 160$, $h = 320$ is size-consistent.
> >
> > Other divisors also work, for example $1+3\times 64 = 193$ does not divide it, but $1 + 3 \times 37 = 112$ does ($153920/112 = 1374.28$, no). The point is that there can be several candidates, which is why the stored CRC is the tiebreaker. In the unit's own run, 18 size-consistent pairs collapsed to 1 under the CRC test.
> >
> > **Process lesson:** you factor $D$, list candidates, and then let the CRC pick one. You do not guess from a "nice-looking" ratio.

> [!question] Faded Step 3 of 3: what do you do next, and what is your stopping rule?  
> Name the repair action, the verification, and one condition that would make you stop and re-triage.
>
> > [!check]- Answer & Why  
> > **Repair:** patch width and height on a *copy* with `png_repair.py`, recomputing the IHDR CRC.  
> > **Verify:** re-run the audit and require every chunk CRC `ok`, the `difference` line to read $0$, and an independent decoder to open the file.  
> > **Stop and re-triage if:** no size-consistent pair also matches the stored CRC, or you have used the 25-minute timebox. Either means another IHDR field (bit depth, colour type, interlace) or the data stream is the problem, not the dimensions.
> >
> > Why a stopping rule: without one, "try a few more sizes" turns into the roulette this course is built to prevent.

---

### Boundary Conditions & Failure Modes

| Situation | What you will see | What it means | What to do |
| --- | --- | --- | --- |
| **Tamperer also recomputed the CRC** | `IHDR` CRC is `ok` but $D \ne H \times \text{row\_bytes}$ | CRC passes for the lie, so witness 2 is gone | Size is your only witness. List the pairs, render each, and record each in the hypothesis ledger |
| **Bit depth, colour type, or interlace tampered** | No pair matches $D$ with the stated $S$ and $B$ | The row-size formula inputs are wrong | **Stop and re-triage.** Repeat the search over $(B, S)$ combinations, within the timebox |
| **Interlace byte is 1** | The simple formula does not apply | Rows are stored in 7 passes | Do not use the one-line formula. Flag it and use a decoder that reports pass sizes |
| **IDAT stream truncated or damaged** | `stream ended cleanly: False` | $D$ is not the full image size | Fix or recover the stream first; dimension arithmetic is meaningless until then |
| **Several IDAT chunks** | Per-chunk sizes look odd | The zlib stream spans all of them | Concatenate all IDAT data before inflating, as the script does |
| **Prefix prepended or signature damaged** | Offsets 16, 20, 29 land on the wrong bytes | The fixed offsets assume a clean start | Find `IHDR` first and use offsets relative to it |

**A shell pitfall I hit while writing this unit.** The Magic Ways writeup patches bytes with `printf '\x00\x00\x01\xf4' | dd of=... seek=20 conv=notrunc`. In my sandbox the default shell was `dash`, and `dd` reported `16 bytes copied`, not 4. That is the literal text `\x00\x00\x01\xf4`, which corrupted the file, and the decoder failed. Under `bash -c "printf '\x00\x00\x01\xf4' | dd ..."` it copied 4 bytes and the result was byte-identical to the original. Prefer the Python repair script, or check the byte count `dd` reports every time.

**Timebox and stop rule for the whole procedure (25 minutes):**

- Minutes 0–5: chunk walk and audit.
- Minutes 5–15: candidate list, CRC filter, one repair on a copy.
- Minutes 15–25: verify, ledger, and decide.
- **Re-triage immediately if:** no pair matches $D$; the audit does not improve after 3 repairs; or the 25 minutes run out.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You receive `chall.png` on a read-only evidence mount. The audit prints:
>
> 
>
```text
signature: OK
  IHDR crc BAD stored=0d b3 f6 c0
IHDR: width=0 height=0 depth=8 colour_type=6 interlace=0
IDAT decompressed bytes D = 1536000
```
>
> (a) Compute `row_bytes` for width $w$ in terms of $w$. (b) State what you would run next and the reason for it. (c) Name the check that tells you the repair worked, and the condition that makes you stop.
>
> > [!check]- Answer & Why  
> > (a) Colour type 6 has $S = 4$ and depth 8, so $\text{row\_bytes} = 1 + 4w$, and $h = D / (1 + 4w)$ must be an integer.
> >
> > (b) Width and height are both zero, so size gives a list of candidates but not the answer. **Next, search over $w$ for size-consistent pairs and test each against the stored CRC `0db3f6c0`**, because the stored CRC is intact evidence of the original header. The reason is that the CRC is the only witness that separates the candidates. Work on a copy in `/work`, and record the sha256 of the evidence before and after.
> >
> > (c) The repair worked if every chunk CRC is `ok`, the `difference` line is $0$, and an independent decoder opens the file. **Stop and re-triage** if no pair matches both $D$ and the stored CRC, or at 25 minutes.
> >
> > Why: the failure mode to avoid is trying random sizes in a viewer. Each tool run needs a stated reason, and here the reason is "the CRC is the one witness that is still intact."

> [!question] Transfer problem  
> A different file has a **valid** `IHDR` CRC and `IHDR` reads `500 x 500`, 8-bit RGB. But the audit shows $D = 746{,}000$ and an independent decoder renders a skewed image. A teammate says "the CRC is fine, so the header is right." What is your hypothesis and your next step?
>
> > [!check]- Answer & Why  
> > $500 \times 1501 = 750{,}500 \ne 746{,}000$, so the header disagrees with the pixel data even though the CRC passes. Note that $746{,}000 = 500 \times 1492 = 500 \times (1 + 3 \times 497)$, which fits a 497-wide, 500-row layout.
> >
> > **Hypothesis:** the pixel rows were written with a different width than the header says, or the tamperer recomputed the CRC over a changed header. **Next step:** run the candidate search with $D$, then render the 497-wide candidate and compare it with the 500-wide render, logging both in the hypothesis ledger.
> >
> > Why the CRC does not settle this: it proves the header is internally consistent and unmodified since the CRC was written, not that the header matches the pixels. This is the same trap as the TCP1P writeup, where a CRC-matching size still rendered wrong [Inference, see the Failed Path section].

---

### Retention Anchors

**Decision triggers**

- `IHDR` CRC mismatch, or a viewer rejecting a PNG whose signature is fine → run the audit before anything else.
- Image looks cropped, or ends in a blank strip → compare $D$ with $H \times \text{row\_bytes}$. Do not trust the picture.
- Implied row count is not an integer → suspect width as well as height.

**Invariants**

- CRC32 covers **type + data**, never the 4-byte length.
- $D_{\text{expected}} = H \times (1 + \lceil W S B / 8 \rceil)$ for interlace 0.
- Always inflate the **concatenation of all IDAT data**, with an output cap.
- Repair a **copy**. Hash the evidence before and after.

**Common error traps**

- "Fix the CRC to match whatever the header says." That hides the tamper instead of undoing it.
- "No visible content below, so no data below." The byte count disagrees with the picture.
- "The CRC passes, so the header is right." It only proves the header matches its own checksum.
- Patching bytes with `printf '\x..'` under `dash`. Check the byte count `dd` reports.

**Stop and re-triage if:** no size-consistent dimension pair matches $D$, the audit does not improve after 3 repairs, or 25 minutes have passed.

**Spiral link forward.** Next unit, ch03.it01, moves from container fields to pixel values. The audit habit stays the same: state the reason, run the probe, record the output.

## Chapter 2 Synthesis: Container Anatomy: Data Hidden in File Structure

This chapter has one habit: **find where the format says the file ends, count the bytes, then check that the count balances.** PNG, JPEG, and ZIP differ in which end they trust and which length fields they use. Every probe still has to give a reason, a number, and a recorded result.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  F["Unknown image file"] --> W["Structure walk: hop by length fields"]
  W --> PNG["PNG: 12 + L bytes per chunk, stop at IEND"]
  W --> JPG["JPEG: marker + 2-byte L per segment, stop at EOI"]
  PNG --> LE["Logical end of the image"]
  JPG --> LE
  LE --> TC["Trailing count = file size - logical end"]

  W --> CAR["Carriers: tEXt, zTXt, iTXt, APP, COM. Decode them, do not just grep"]
  W --> HDR["Header claims vs ledger: IHDR dimensions vs inflated size D. CRC covers type + data"]
  HDR --> REP["Repair a COPY, hash evidence before and after"]

  SCAN["Flat scanner hit: magic bytes at some offset"] --> GATE{"Is the offset inside a parsed region?"}
  GATE -->|"yes"| DAT["Data inside a hop, not a boundary"]
  GATE -->|"no"| MAG

  TC -->|"trailing bytes present"| MAG["Magic probe at the logical end"]
  TC -->|"zero trailing and no text chunk"| STOP["Stop and re-triage"]
  MAG --> ZIP["ZIP is read from the END: find EOCD in last 64 KiB"]
  ZIP --> PRE["Prefix = eocd_pos - cd_size - cd_offset"]
  PRE -->|"must equal the logical end"| CARVE["Carve by offset and length"]
  CARVE --> VAL["Validate by re-parse: exit 0, zero warnings, signature at byte 0, hash"]
  VAL --> LED["Coverage ledger entry, bounded by the probes run"]
  CAR --> LED
  REP --> LED
  LED --> NEXT["Next chapter: pixel values, same audit habit"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Reach for **A** when | Reach for **B** when | Failure mode if you swap them |
| --- | --- | --- | --- |
| **PNG chunk walk** vs **JPEG segment walk** | A: the file starts `89 50 4E 47`. Each chunk costs $12 + L$ bytes and the walk ends at the 12-byte IEND. | B: the file starts `FF D8`. The marker is `FF` plus a code, $L$ counts itself, the scan after SOS has no length, and EOI is `FF D9`. | Using $12+L$ on JPEG, or hunting for `FF D9` inside the scan, gives a wrong logical end and a wrong trailing count. |
| **`strings`** vs **walker's decoder** | A: a quick look at `tEXt` and COM data, which are stored as plain text. | B: `zTXt`, and `iTXt` when compressed. Deflate makes the text look like noise. | `strings` reports nothing and you log a false null for a carrier that holds data. |
| **Flat magic-byte search** vs **structure walk** | A: to nominate candidate offsets. | B: to decide whether a candidate is a boundary or data. | A hit inside a length hop (such as the EXIF thumbnail's SOI/EOI in APP1) gets treated as a second file. |
| **Front-anchored parsers** (PNG, JPEG, gzip) vs **end-anchored** (ZIP via EOCD) | A: the parser reads from byte 0, so only the first format is visible. | B: look in the last 64 KiB for `PK\x05\x06` when bytes remain after IEND or EOI. | `file` and viewers report one format, and you conclude "just an image". |
| **Locate** vs **carve** | A: find the offset, the length, and the magic. | B: cut the bytes out with the offset and length and re-parse them. | Carving from a guessed offset, or skipping the locate step, gives a derivation you cannot defend. |
| **"It opens"** vs **"it validates"** | A: a quick sanity check only. | B: acceptance means exit 0, zero warnings, signature at byte 0, and a recorded hash. | `zipfile` silently accepts a carve with stray leading bytes, and you ship wrong boundaries. |
| **`crc=BAD` on a chunk** vs **`crc=BAD` on IHDR** | A: a ledger note when you are only accounting for bytes. | B: an audit trigger. Compare inflated size $D$ with $H \times \text{row\_bytes}$. | Recomputing the CRC to match whatever the header says hides the tamper instead of undoing it. |
| **Null result** vs **"no hidden data"** | A: "ZIP/EOCD: absent within 64 KiB." | B: never claimed. A null covers only the probes you ran. | Closing a case on pixel contents or an unread `iTXt` you never examined. |

### Interleaved Practice Set

> [!question] Problem 1: Ledger, magic, and a second route to the same number  
> `evidence.png` is 1,420 bytes. Its chunk walk gives IHDR (L = 13), tEXt (L = 20), IDAT (L = 1,000), and IEND (L = 0). The bytes at the logical end begin `50 4B 03 04`. The last 22 bytes parse as an EOCD at offset 1,398 with `cd_size = 78` and `cd_offset = 231`.  
> (a) Compute the logical end and the trailing count.  
> (b) Cross-derive the same boundary from the ZIP side.  
> (c) What do you do next, and what do you *not* need to do first?

> [!check]- Answer & Why  
> **(a)** The signature is 8 bytes. The chunks cost 25 + 32 + 1,012 + 12 = 1,081 bytes. The logical end is 8 + 1,081 = **1,089**. Trailing = 1,420 − 1,089 = **331 bytes**.
>
> **(b)** Prefix = eocd_pos − cd_size − cd_offset = 1,398 − 78 − 231 = **1,089**. The two routes agree. As a size check, 231 + 78 + 22 = 331, so the ZIP accounts for every trailing byte.
>
> **(c)** Run `unzip -l` on the unmodified file and list the contents. ZIP offsets are archive-relative, so the prepended PNG shifts only the one subtraction, and you don't strip anything first. Carving (offset 1,089, length 331) is the validation step, and it comes after the listing.
>
> The point is that offsets come from the structure walk and are cross-checked by a second route. When two independent derivations match, you can trust the number.

> [!question] Problem 2: Two clean-looking files, two different traps  
> **(a)** `photo.jpg` is 48,000 bytes. A flat scan reports `FF D9` at offset 2,310. The walker shows SOI at 0, APP1 at offset 20 with L = 9,000, and EOI as the last two bytes of the file. Should you carve at 2,310?  
> **(b)** `logo.png`'s walker total equals its file size, and `strings` finds nothing. The chunk list includes a `zTXt` with L = 140. Do you stop and re-triage?

> [!check]- Answer & Why  
> **(a)** No. APP1 spans from 22 (just after the marker) to 20 + 2 + 9,000 = 9,022, so offset 2,310 is inside that hop. EXIF stores its thumbnail as a complete JPEG, so that `FF D9` is the thumbnail's EOI, not a boundary. The structural end is byte 48,000, equal to the file size, so nothing follows the image. You still read the readable APP/COM data before you stop, because carriers inside the structure can hold content even when nothing trails.
>
> **(b)** No. The stop rule needs *both* conditions: the total equals the file size *and* no ancillary chunk has non-trivial text. A 140-byte `zTXt` is non-trivial. Deflate makes it look like noise, which is why `strings` found nothing, so decode it with the walker's decoder. Log what you decoded, and keep the result bounded by the probes you ran.

> [!question] Problem 3: The picture looks cropped  
> A PNG's signature is fine, but the viewer rejects it and the walker shows `crc=BAD` on IHDR. The header says W = 640, H = 480, 8-bit RGB, interlace 0. You inflate the concatenation of all IDAT data with an output cap and get $D$ = 1,152,600 bytes. The picture, where it does render, ends in a blank strip.  
> (a) What value does the header imply for $D$, and what height does $D$ imply?  
> (b) How do you repair it, and what is the tempting wrong fix?  
> (c) Does the repair change the chunk ledger from Unit 1?

> [!check]- Answer & Why  
> **(a)** Row bytes = 1 + ⌈640 × 3 × 8 / 8⌉ = 1 + 1,920 = 1,921. The header implies 480 × 1,921 = **922,080**, but the actual $D$ is 1,152,600. 1,152,600 / 1,921 = **600**, an integer, so H = 600 is the candidate. The extra 120 rows (230,520 bytes) exist in the data but the header hides them. The blank strip does not mean there is nothing below, because the byte count disagrees with the picture.
>
> **(b)** Work on a **copy**, with hashes of the evidence before and after. Set H to 600 (`00 00 02 58`), then recompute CRC32 over **type + data** (`IHDR` plus the 13 data bytes), not over the length field. If you patch with `printf '\x..'` under `dash`, check the byte count that `dd` reports. The tempting wrong fix is to recompute the CRC so it matches H = 480. That makes the checksum pass and leaves the tamper in place. A passing CRC only proves the header matches its own checksum.
>
> **(c)** No. IHDR is still 13 data bytes, so it still costs 12 + 13 = 25 bytes. The chunk sum, logical end, and trailing count stay the same.

> [!question] Problem 4: A carve that opens but isn't right  
> Back on `evidence.png` from Problem 1, a teammate carved from **offset 1,083, length 337**. `unzip -t` exits 1 with a warning about extra bytes at the beginning, but Python's `zipfile` opens the file with no complaint. The first bytes of the carve are `4E 44 AE 42 60 82 50 4B`.  
> (a) Does the carve meet the acceptance rule?  
> (b) What went wrong, and what should the teammate do next?

> [!check]- Answer & Why  
> **(a)** No. It fails three of the four criteria: exit is 1 (not 0), there is a warning, and byte 0 is not `PK`. Only the hash can be recorded, and a hash of the wrong bytes is worthless. `zipfile` accepting it proves nothing, because it reads from the end and tolerates a prefix.
>
> **(b)** The start is 6 bytes early. The leading `4E 44 AE 42 60 82` is the last 6 bytes of IEND (the "ND" of the type, plus its CRC `AE 42 60 82`). The correct start is 1,089, which is where the ledger and the EOCD arithmetic both point. The length should be 331, and 1,089 + 331 = 1,420, the end of the file. The teammate should not retry the same offset with a different tool. After a failure, recheck the derivation (the ledger sum and the prefix formula), cut the corrected bytes, and re-parse until the criteria pass.

### Novel Transfer Challenge

> [!question] A container you haven't studied: WAV  
> You get `ambient.wav`, 88,264 bytes. `file` says "RIFF (little-endian) data, WAVE audio". Facts for this format:
>
> - The 12-byte header is `RIFF` + a 4-byte **little-endian size** (counting the bytes *after* those first 8) + `WAVE`.
> - Each chunk is a 4-letter id + a 4-byte little-endian length $L$ + $L$ data bytes, plus a pad byte if $L$ is odd.
>
> Your walker finds `fmt`  (L = 16), `LIST` (L = 30), and `data` (L = 87,962). The header's size field reads 88,036. The last 22 bytes are an EOCD at offset 88,242 with `cd_size = 60` and `cd_offset = 138`.
>
> Write your plan in order: what you compute, what each result means, and what you validate. State what you would log if the EOCD were absent.

> [!check]- Answer & Why  
> **1. Walk the ledger.** The 12-byte header + `fmt`  (8 + 16 = 24) + `LIST` (8 + 30 = 38) + `data` (8 + 87,962 = 87,970) = **88,044**, so the logical end is 88,044. The header's size field gives 88,036 + 8 = 88,044 too. Both routes agree, so the header is not lying about the structure (the same "header claim vs ledger" audit as the IHDR case). No pad bytes are needed because every $L$ is even.
>
> **2. Trailing count.** 88,264 − 88,044 = **220 bytes**. That is the "something feels off" turned into a number.
>
> **3. Probe the end.** `file` reads from the front and reports only WAVE, so it can't rule out a second format. Check the last 64 KiB for `PK\x05\x06`. It is there at 88,242. Cross-derive the boundary: 88,242 − 60 − 138 = **88,044**, which matches the logical end. The size check also works: 138 + 60 + 22 = 220.
>
> **4. Read the carrier.** The `LIST` chunk (30 bytes) is a likely metadata carrier. Read it before you stop, the same way you read APP/COM and the text chunks.
>
> **5. Validate.** Run `unzip -l` on the unmodified file. For a carve, use offset 88,044 and length 220, and accept it only on exit 0, zero warnings, `PK` at byte 0, and a recorded hash. Hash the evidence before and after, and treat it as read-only.
>
> **If the EOCD were absent:** log "ZIP/EOCD: absent within 64 KiB", not "no hidden data". That null covers only the probes you ran. It says nothing about the `LIST` contents, the audio samples, or other formats. Re-triage, and stop once you pass your timebox, which is about 20 to 30 minutes at the novice level.
>
> The transfer is that a new format changes the length fields but not the accounting. You find the end the format claims, check it against the file size, and read the trailing bytes from the end if that's where the reader trusts.


# Image Pixel Domain: LSB in Lossless Carriers

## LSB Embedding Mechanics and a Self-Written Extractor

## LSB Embedding Mechanics and a Self-Written Extractor

### Advance Organizer

**Goal:** write an extractor that reads the lowest bit of one or more colour channels in a fixed pixel order and rebuilds bytes. You pass a known-answer test on your own image, then point the extractor at an archived challenge image.

**Prerequisites, one line each:**

- *ch00.it02:* `(v >> k) & 1` isolates bit *k* of a byte, so bit 0 is `v & 1`. `v & 0xFE` clears bit 0 (`0xFE` = `11111110`).
- *ch02.it01:* a PNG is chunks ending at IEND, and its pixels are stored losslessly. Pixel-domain hiding adds no bytes after IEND, so a trailing-data check comes back empty. That null result only covers the probes you ran.

**Three new ideas:**

- **LSB plane:** the stream of bit-0 values of one channel (R, G, B, or A), one bit per pixel.
- **Scan order and channel order:** the order you visit pixels and the order you read channels within a pixel. Both are extractor *parameters*.
- **Payload framing:** how the extractor knows where the message stops. The options are a length header, a terminator, or a fixed size.

**When this applies:** the file is a truecolour PNG (mode RGB or RGBA), nothing trails IEND, and the metadata is clean or hints at LSB.

**Timebox for a novice: 40 min.**

| Phase | Time |
| --- | --- |
| Write embedder and extractor | 15 |
| Known-answer test | 5 |
| Diff check | 5 |
| Archived image | 15 |

**Stop and re-triage if** the known-answer test fails 3 times. Then debug on a 2×2 image (shown below).

**Environment:** run the commands below in your course's pinned Debian/Kali image. I did **not** run them there. Observed outputs come from Ubuntu 24.04.5 LTS, Python 3.12.3, Pillow 13.0.0 (pip), numpy 2.5.4 (pip). The operations are pure integer arithmetic, so your output should match [Inference]. Record your own versions with `apt-cache policy python3-pil` and `python3 -c "import PIL; print(PIL.__version__)"`. PNG file bytes and sha256 can differ across zlib and Pillow versions, so compare *extracted output*, not image hashes.

> [!question] Entry Prediction  
> You hide a 23-byte message in the **red** channel's LSBs of a 64×64 RGB image, row by row, behind a 4-byte length header. Predict three things:
>
> 1. The largest change to any channel value between original and stego image.
> 2. Roughly how many pixels change.
> 3. What happens if you read the **green** LSBs instead.
>
> > [!check]- Answer & Why
> >
> > 1. **At most 1.** Writing a bit replaces bit 0, which has weight $2^0 = 1$. A value either stays put or moves ±1.
> > 2. **About half the carrying pixels.** (4+23) bytes = 216 bits. A payload bit equals the pixel's existing LSB about half the time, so about 108 pixels change. Observed below: **103**.
> > 3. **Noise.** Green was never written, so its LSBs are just the carrier's own low bits. Observed below: `printable_ratio=0.35`.
> >
> > The wrong hypothesis this unit kills: *"if I can't see it, the image is clean, and a failed extraction means nothing is there."* A ±1 change is invisible, and a failed extraction usually means a wrong parameter.

### Conceptual Why + Worked Example

**Why it works.** A channel value like 200 is `11001000`. Flipping bit 0 gives 201, a shift of 1 out of 255. Eyes cannot see that. A 64×64 image has 4,096 pixels, so one channel offers 4,096 hidden bits (512 bytes).

**Why the extractor needs parameters.** The file does not record how the author ordered things. Each choice below must be matched or you get noise:

| Parameter | Choices seen in this unit | Wrong choice looks like |
| --- | --- | --- |
| Channel(s) | R, G, B, or several interleaved | noise |
| Scan order | row-major (left→right, top→bottom) or column-major | noise |
| Bit packing | MSB-first or LSB-first | noise, sometimes with a *plausible-looking* length |
| Framing | length header, terminator, fixed size | text, then garbage |

> **Misconception refuted:** there is no canonical extraction order. Channel order, scan order and bit order are all choices the embedder made.

**Decision before running anything (triage).**

| Candidate action | Cost | Verdict | Reason |
| --- | --- | --- | --- |
| Look at the image | 5 s | Rejected | The change is ≤ ±1, so nothing visible. |
| Check bytes after IEND | 5 s | Run first, cheap | Costs seconds. An empty result only rules out *appended* data. |
| Write/run the extractor | minutes | Run | Only this tests pixel-domain hiding. |

**Step 1: the carrier and embedder.** Base image: your pinned Debian/Kali. Packages: `python3-pil` (observed: Pillow 13.0.0 via pip). I generated a deterministic synthetic carrier, so no stolen photo is involved. Pillow 13.0.0 printed a `getdata` DeprecationWarning on stderr, which is harmless.

```python
# make_carrier.py
import random
from PIL import Image
random.seed(1337)
W,H=64,64
img=Image.new("RGB",(W,H))
img.putdata([((x*4+random.randint(0,3))%256,(y*4+random.randint(0,3))%256,((x+y)*2+random.randint(0,3))%256) for y in range(H) for x in range(W)])
img.save("carrier.png")
```

```python
# embed.py -- ONE channel, row-major, MSB-first bits, 4-byte big-endian length header
import sys, struct
from PIL import Image

def bits_msb_first(data):
    for byte in data:
        for k in range(7, -1, -1):
            yield (byte >> k) & 1

def embed(src, dst, payload, channel=0):
    img = Image.open(src).convert("RGB")
    px = list(img.getdata())                       # row-major
    framed = struct.pack(">I", len(payload)) + payload
    need = len(framed) * 8
    assert need <= len(px), f"capacity {len(px)} bits < need {need}"
    bits = bits_msb_first(framed)
    out = []
    for i, p in enumerate(px):
        p = list(p)
        if i < need:
            p[channel] = (p[channel] & 0xFE) | next(bits)
        out.append(tuple(p))
    img2 = Image.new("RGB", img.size); img2.putdata(out); img2.save(dst, "PNG")

if __name__ == "__main__":
    embed(sys.argv[1], sys.argv[2], sys.argv[3].encode(), int(sys.argv[4]))
```

`(p & 0xFE) | bit` clears bit 0, then sets it to the payload bit. `">I"` means big-endian unsigned 32-bit, the same struct format string you read in earlier chapters.

**Step 2: the extractor (what you write unaided next time).** Every parameter is a command-line argument and nothing is assumed.

```python
# extract.py
import sys, struct
from PIL import Image

def lsb_bits(img, channel, scan="row"):
    w, h = img.size
    px = img.load()
    coords = ((x, y) for y in range(h) for x in range(w)) if scan == "row" \
        else ((x, y) for x in range(w) for y in range(h))
    for x, y in coords:
        yield px[x, y][channel] & 1

def pack(bits, order="msb"):
    out, acc, n = bytearray(), 0, 0
    for b in bits:
        if order == "msb":
            acc = (acc << 1) | b
        else:
            acc |= b << n
        n += 1
        if n == 8:
            out.append(acc); acc = 0; n = 0
    return bytes(out)

def extract(path, channel=0, scan="row", order="msb"):
    img = Image.open(path).convert("RGB")
    raw = pack(lsb_bits(img, channel, scan), order)
    (length,) = struct.unpack(">I", raw[:4])
    return length, raw[4:4+length]

if __name__ == "__main__":
    path, ch, scan, order = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    n, data = extract(path, ch, scan, order)
    print(f"declared_length={n} available={len(data)} printable_ratio="
          f"{sum(32<=c<127 for c in data)/max(1,len(data)):.2f}")
    print(data[:60])
```

**Step 3: run it, then run it wrong on purpose.** Observed output:

```
$ python3 embed.py carrier.png stego.png "known-answer: hello LSB" 0
$ ls -l carrier.png stego.png        # 4905 and 4904 bytes
$ python3 extract.py stego.png 0 row msb      # correct
declared_length=23 available=23 printable_ratio=1.00
b'known-answer: hello LSB'
$ python3 extract.py stego.png 1 row msb      # wrong channel (G)
declared_length=2971342521 available=508 printable_ratio=0.35
$ python3 extract.py stego.png 0 row lsb      # wrong bit order
declared_length=232 available=232 printable_ratio=0.44
$ python3 extract.py stego.png 0 col msb      # wrong scan order
declared_length=168982487 available=508 printable_ratio=0.35
```

**Read the decision out of the numbers:**

- **Wrong channel and wrong scan** both declare a length vastly larger than the 508 bytes available. That is an instant reject, which is the declared-vs-actual check.
- **Wrong bit order** declares 232, which fits inside the file, so a length check alone would *accept* it. Only the printable ratio (0.44) exposes it. I use **≥ 0.90** for text payloads. That is my working threshold, not a standard.

**Step 4: the diff.** This is the evidence that kills "I'd see it." Observed output of a numpy diff between `carrier.png` and `stego.png`:

```
R {-1: 57, 0: 3993, 1: 46}
G {0: 4096}
B {0: 4096}
max |diff| any channel: 1
changed R pixels: 103   first index 1   last index 215   bits written: 216
```

Only R changed, only by ±1, and only in the first 216 pixels (3 rows of 64 plus 24), exactly the pixels that carried bits.

```mermaid
flowchart TD
  A["Run extractor with chosen channel, scan order, bit order"] --> B{"Declared length fits inside the file?"}
  B -- no --> R["Reject: change ONE parameter and write why"]
  B -- yes --> C{"Printable ratio at least 0.90, or magic bytes match?"}
  C -- no --> R
  C -- yes --> OK["Accept: record parameters and sha256 of output"]
  R --> D{"3 failed attempts on the known-answer test?"}
  D -- yes --> S["Stop. Re-triage: debug on a 2x2 image"]
  D -- no --> A
```

**The 2×2 debug image (your stop-condition step).** If the known-answer test fails three times, shrink the problem until you can check it by hand. Observed:

```
R values: [10, 11, 12, 13]
LSB stream row-major: [0, 1, 0, 1]
LSB stream col-major: [0, 0, 1, 1]
```

Row-major visits pixels (0,0), (1,0), (0,1), (1,1), giving 10, 11, 12, 13. Column-major visits 10, 12, 11, 13. If your own stream differs from your hand calculation, the bug is in `lsb_bits`, not in your parameters.

### Faded Example

Real images are often RGBA. The fourth channel, **A** (alpha), stores transparency. A multi-channel extractor reads every chosen channel at each pixel before moving to the next pixel. Below is `extract_n.py` with the nesting left for you.

```python
def lsb_bits(img, channels, scan="row"):
    w, h = img.size
    px = img.load()
    coords = [(x, y) for y in range(h) for x in range(w)] if scan == "row" \
        else [(x, y) for x in range(w) for y in range(h)]
    # YOUR STEP: fill in the loops so that, at each pixel, ALL channels in
    # `channels` are read in the order given, then we move to the next pixel.
    ...
```

Test image `rgba_test.png`: 8×8, RGBA, `b"ABC"` written with channels 0,1,2,3 interleaved, row-major, MSB-first, no header.

> [!question]
>
> 1. Write the two nested loops.
> 2. The first line of `extract` was `Image.open(path).convert("RGB")`. Why does that break this test?
> 3. You run it with channels `0,1,2` (alpha skipped). Observed result: `b'A\x14e'`. The first byte is correct. Why is that *not* reassuring?
>
> > [!check]- Answer & Why
> >
> > 1. 
> >
> >    ```python
> >    for x, y in coords:
> >        for c in channels:
> >            yield px[x, y][c] & 1
> >    ```
> >
> >    Pixel loop outside, channel loop inside. The embedder wrote R, G, B, A of pixel 0, then pixel 1. Swapping the nesting reads the stream in a different order from how it was written.
> > 2. `convert("RGB")` keeps only bands `('R','G','B')`, so the alpha LSBs are discarded before your code runs. Observed: `RGBA -> RGB`. Check `img.mode` first and keep the original mode.
> > 3. With alpha skipped, the stream positions drift by one bit per pixel. The first byte survives only because the specific bits of `A` and `B` happen to line up. Everything after it is wrong. Never accept a payload on one correct byte. Run the plausibility check on the *whole* output.
> >
> > Observed outputs for this test: channels `0,1,2,3` → `b'ABC'`; channels `0,1,2` → `b'A\x14e'`; channels `3,2,1,0` → `b'($,'`.

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Next move (one change, with a reason) |
| --- | --- | --- |
| Garbage, length huge | wrong channel list or wrong scan | change one; the 2×2 check confirms your scan |
| Plausible length, garbage body | wrong bit packing | flip `msb`/`lsb` |
| Text, then garbage | payload ended; no terminator used | cap output at the first non-printable run |
| Short text followed by *repeated* text | no length prefix stopped the reader [Inference] | take the first copy |
| `mode` is neither RGB nor RGBA | different carrier class | stop; out of scope for this unit |
| All parameters tried, nothing | embedder used another scheme, or nothing is there | record the null result as *bounded by the probes run* |

**Time rule:** if 20 minutes pass on the archived image with no output passing the plausibility check, stop. Re-read the metadata hint, re-confirm `mode`, then decide whether to continue.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (about 10 min).** From a blank file, write an extractor that takes `path channel scan order` and prints `declared_length`, `available` and `printable_ratio`. Embed a payload of your own choosing into the **blue** channel (index 2) with the embedder above. Then:
>
> 1. Recover it with the correct parameters.
> 2. Show one wrong-parameter run with its numbers.
> 3. Run the diff check.
>
> > [!check]- Answer & Why  
> > **Pass criteria:**
> >
> > - Correct run: `declared_length == available`, `printable_ratio=1.00`, text matches.
> > - Wrong-parameter run shows either an oversized declared length or a low printable ratio.
> > - Diff shows only channel B changed, with max |diff| = 1.
> >
> > *Why:* you tested the extractor against ground truth *you* created. If it fails 3 times, use the 2×2 debug.

> [!question]  
> **Paper transfer.** A 3×1 RGB image has pixels P1=(200, 55, 118), P2=(88, 255, 10), P3=(32, 160, 99). The embedder wrote one byte using channels R,G,B interleaved, row-major, no header.
>
> 1. What byte do you get under MSB-first packing?
> 2. Under LSB-first packing?
> 3. Which one passes the plausibility check?
>
> > [!check]- Answer & Why  
> > LSB stream in order: P1 → 0,1,0; P2 → 0,1,0; P3 → 0,0,1. First 8 bits: `0,1,0,0,1,0,0,0`; the ninth bit is unused.
> >
> > 1. MSB-first: `01001000` = `0x48` = `'H'`.
> > 2. LSB-first: bit *i* has weight $2^i$, so $2^1 + 2^4 = 18$ = `0x12`.
> > 3. `'H'` is printable and `0x12` is a control character, so MSB-first passes.
> >
> > *Why:* the same stream gives two different bytes depending on packing, so bit order is a genuine parameter.

### Applying it to a retired challenge: picoCTF "RED"

**The artifact.** `red.png` from picoCTF's "RED", with the write-up by rudy_candy on dev.to ([source](https://dev.to/rudycandy/red-picoctf-writeup-2f27)). **I did not download this file or run anything on it.** The facts below are *the write-up's reported values*, so record your own `sha256sum` and observed outputs. I also did not verify which picoCTF event it belongs to, so confirm it is in the practice archive before you start. I am deliberately not printing the flag.

**Reported by the write-up:**

- `file` says 128×128, 8-bit/color RGBA, non-interlaced.
- ExifTool 13.25 shows a non-standard `Poem` metadata field.
- The first letters of the poem's lines spell **CHECKLSB**.
- The hidden text was recovered from the LSBs of **all four channels (R,G,B,A) interleaved, row-major**. It appeared as Base64 text, repeated twice.

Four channels at 128×128 give $128 \times 128 \times 4 = 65{,}536$ bits, or 8,192 bytes of capacity.

**Plan with a stated reason before each tool:**

| Step | Tool | Reason (written *before* running) | If result is… |
| --- | --- | --- | --- |
| 0 | `sha256sum` on a read-only copy | evidence integrity, 1 s | record it |
| 1 | `file` | type-vs-extension check; also gives mode and size, so capacity | RGBA → plan 4 channels |
| 2 | `exiftool` | metadata is cheap and can hold hints | hint found → extractor |
| 3 | your `extract_n.py`, channels `0,1,2,3`, row, msb | the hint names LSB and the mode has 4 channels | check printable ratio |

Because there is no length header evident [Inference], skip the length parse and cap output at about 100 bytes, then look for where it stops being printable. The text is Base64-shaped, so the plausibility check is "printable and Base64 alphabet." Decode it with `base64.b64decode` and check the decoded flag shape.

If channels `0,1,2,3` fail, change **one** thing at a time (bit order first, then channel order) and write the reason for each.

### Retention Anchors

**Decision triggers**

- Truecolour PNG + clean metadata or an LSB hint → write the extractor before reaching for anything else.
- Declared length bigger than the file → wrong parameter. Declared length plausible but printable ratio low → bit packing.
- Known-answer test fails 3 times → 2×2 image.

**Invariants**

- LSB embedding changes each value by at most 1.
- Embedder and extractor must agree on channel, scan, bit order and framing.
- Pixel outer loop, channel inner loop.

**Error traps**

- `convert("RGB")` silently drops alpha.
- One correct byte is not a pass; check the whole output.
- "I can't see it" is not evidence of absence, and a failed extraction is not proof of nothing hidden.
- Don't compare PNG hashes across machines; compare extracted bytes.

## Bit-Plane Inspection

## Bit-Plane Inspection

### Advance Organizer

**Goal.** Given a lossless image (PNG, BMP), decide *which channel, which bit plane, and which part of the scan* to extract from. You decide before you extract anything.

**Prerequisite refresher.** In ch03.it01 you wrote an extractor that reads the least significant bit (LSB) of each channel value and packs the bits into bytes. That extractor needs parameters: channel, bit, scan order, and bit packing. This unit finds those parameters by looking.

**New terms, defined once.**

- **Bit plane.** Take one channel (say R) and one bit position $k$. Keep only bit $k$ of every pixel: `(value >> k) & 1`. You get a picture made only of 0s and 1s. Plane 0 is the LSB, plane 7 the most significant bit (MSB).
- **Structured plane.** It has a pattern: flat areas, edges that follow the picture, or repeated rows.
- **Noise-like plane.** Neighbouring pixels look unrelated, like coin flips.
- **Flip rate.** The fraction of neighbouring pixels (in scan order) whose bit differs. A flat plane has a flip rate near 0. A coin-flip plane has a flip rate near 0.5.

**Where this sits in the sweep.** Run it after the cheap probes: type vs extension, metadata, `strings`, declared vs actual size, and the bytes after `IEND`. It runs before any extraction. Reason: it costs seconds and tells you where to point the extractor. Without it you are in roulette, trying extractor settings until something prints.

**Tools.** Everything below uses a Pillow script. Stegsolve (a free Java GUI) offers the same plane browsing, but it needs a desktop, so I did not run it here. [Inference] Its plane views should match the script's.

**Timebox: 15 minutes.** The script takes seconds. The rest is reading it and confirming with one extraction. **Stop and re-triage if** no plane in any channel shows a structured or region-limited anomaly. Go back to the coverage ledger and the branch table.

---

### Entry Prediction

> [!question] Predict before you read on  
> You have two PNGs.
>
> 1. A 128×128 photograph that nobody has embedded anything in. You render plane 0 of the red channel and it looks like TV static.
> 2. A flag image of 14,173 × 10,630 pixels. The file is only 1.79 MB. The payload is 30 bytes written sequentially from the first pixel.
>
> (a) Is the static in image 1 evidence of a payload? (b) In image 2, where in the scan would the noise sit, and what would plane 0 look like everywhere else?
>
> > [!check]- Answer & Why  
> > **(a) No.** A photo's low bits record sensor noise and rounding, so plane 0 is static everywhere. Static alone cannot separate "payload" from "photo." You need *where* the noise is, not whether it exists. The worked example below measures this on a real photo.
> >
> > **(b)** A sequential embedder starts at pixel 0 and stops when the payload ends. A 30-byte payload touches a few dozen pixels at the start of row 0. Everywhere else, plane 0 is untouched: flat if the carrier is flat. So expect noise in a short leading stretch and near-zero flips after it. The 1.79 MB size for 150 million pixels is the first hint that the carrier is mostly flat, which is why a leading anomaly stands out.

---

### Conceptual Why + Worked Example

#### Why planes work

Each pixel value is a sum of bit weights: bit $k$ is worth $2^k$. Plane 7 (weight 128) carries the picture's shape. Plane 0 (weight 1) carries almost nothing visible. An embedder that overwrites bit 0 changes a value by at most 1. Your eye cannot see that in the picture, but plane 0 shows the change directly. An LSB payload leaves its mark in one place only: plane 0. Isolating each plane per channel makes it visible.

Two shapes of anomaly matter:

| Plane 0 shape | Reading |
| --- | --- |
| Noise-like in a leading stretch of the scan, flat after | Sequential embedding of a short payload |
| Noise-like along a row, but every row is identical | A tiled message, which is structure and not sensor noise |
| Noise-like everywhere, with no row-to-row relation | Ordinary photo low bits. No anomaly |

#### Worked example 1: the failed path (a photo)

**Evidence.** `hopper.png` is a public test photograph in Pillow's own test suite, 128×128 RGB. I embedded nothing in it.

**Environment where I observed this.** Ubuntu 24.04 container, Python 3.12.3, Pillow 13.0.0, NumPy 2.5.4. For the pinned Debian/Kali course image, build a venv and pin the same versions (`python3 -m venv v && v/bin/pip install pillow==13.0.0 numpy==2.5.4`). [Inference] The numbers should match, since the operations are integer-only, but I did not run it on Debian.

**Evidence handling.** Hash first, and mount read-only when you use the container.

```bash
# read-only evidence mount (docker run -v "$PWD/ev:/evidence:ro" ...)
sha256sum hopper.png
```

```text
dbdcb9a9f8ec2c54ff99e99636059bbd57194ed84e2cca5e53853aef293faf42  hopper.png
```

The probe script is `planes2.py`:

```python
import sys, warnings; warnings.simplefilter("ignore")
import numpy as np
from PIL import Image
Image.MAX_IMAGE_PIXELS = None   # lifts Pillow's decompression-bomb guard: we looked at the file first

def load(path, rows=None):
    im = Image.open(path).convert("RGBA")
    if rows: im = im.crop((0, 0, im.width, rows))
    return np.array(im)

def report(a, head=256, chans="RGB", planes=range(8)):
    H, W, _ = a.shape
    print(f"{'ch':>2} {'pl':>2} {'ones':>5} {'head':>5} {'tail':>5} {'vert':>5}")
    for c, n in enumerate("RGBA"):
        if n not in chans: continue
        for k in planes:
            p = (a[:, :, c] >> k) & 1          # AND mask + right shift
            s = p.reshape(-1)                  # scan order: x fastest, then y
            f = (s[1:] != s[:-1])              # flip between neighbours
            vert = (p[1:] != p[:-1]).mean() if H > 1 else float('nan')
            print(f"{n:>2} {k:>2} {p.mean():5.3f} {f[:head].mean():5.2f} {f[head:].mean():5.3f} {vert:5.3f}")

if __name__ == "__main__":
    path, rows = sys.argv[1], (int(sys.argv[2]) if len(sys.argv) > 2 else None)
    a = load(path, rows); print(path, a.shape); report(a)
```

Columns:

- `ones` is the fraction of 1-bits in the plane.
- `head` is the flip rate over the first 256 pixels of the scan.
- `tail` is the flip rate over the rest.
- `vert` is the flip rate between each pixel and the one below it.

The command is `python3 planes2.py hopper.png`. Observed for the red channel, planes 0, 1 and 7:

```text
ch pl  ones head  tail  vert
 R  0 0.505  0.50 0.487 0.491
 R  1 0.511  0.47 0.442 0.467
 R  7 0.268  0.09 0.06  0.055
```

(I kept the `head` and `tail` values from the run's first and rest-of-scan segments. Per-segment flip rates for plane 0 stayed in 0.46 to 0.51 across all eight scan segments. This is the same observation.)

**Decision.**

- Plane 0 is noise-like (flip about 0.5) in the head and in the tail, and also vertically (0.49).
- There is no contrast between head and tail.
- The picture's own structure is visible only in plane 7, where flips drop to about 0.06.

**Verdict.** This falsifies the hypothesis *"a noisy plane 0 means a payload."* An untouched photo has the same noise.

**Alternative rejected.** "Run an extractor on it anyway." That is roulette. An extractor will always emit bytes, and bytes from noise are noise.

#### Worked example 2: a leading-region payload (retired challenge)

**Artifact.** picoCTF 2025, "flags are stepic" (retired). The image is archived in a public write-up repository as `aw.png`, with a stated SHA-256 below. I took it from the public GitHub archive `GuyOnWifi/PicoCTF-2025`.

```bash
sha256sum aw.png
file aw.png
```

```text
ccfbfd62ff8dbbada5514c222a52fea707e8cdbf6de2af2eae84f9389dafa16e  aw.png
aw.png: PNG image data, 14173 x 10630, 8-bit/color RGBA, non-interlaced
```

**Step 1: read the size before rendering.** 14,173 × 10,630 is 150,658,990 pixels. The file is 1,788,400 bytes. That is far less than one byte per 80 pixels. Cause and consequence: a photo or noise would not compress this far, so the picture is mostly flat. In a flat plane, a payload shows as an island.

**Step 2: crop, do not load everything.** Pillow warns at about 89 million pixels (its decompression-bomb guard). I lifted it knowingly and cropped to the top 64 rows. Loading and cropping took about 2.0 seconds and fit in the container's 4 GB.

**Step 3: run the report.** The command is `python3 planes2.py aw.png 64`. Observed, red channel (green and blue behave the same):

```text
ch pl  ones head  tail  vert
 R  0 1.000 0.20 0.000 0.000
 R  1 1.000 0.00 0.000 0.000
 R  2 1.000 0.00 0.000 0.000
 ...(planes 3-6 identical)
 R  7 1.000 0.00 0.000 0.000
```

Planes 1 to 7 are constant. Plane 0 has a head flip rate of 0.20 and a tail of 0.000. The anomaly is confined to the start of the scan.

**Step 4: measure the region's edge.** For each of R, G, B in plane 0, I took the last pixel index in the scan that differs from the flat baseline (every plane-0 bit outside the head is 1). Observed: R 89, G 86, B 86. No other plane deviates anywhere. So the anomaly is about 90 pixels at the start of row 0 and sits only in plane 0 of all three colour channels.

**Step 5: falsify by plausibility.** If this were a payload, a decode of that region should yield plausible bytes. I used `stepic` 0.5.0 (a free tool, `pip install stepic==0.5.0`) on a 2-row crop. Observed: 30 bytes whose first 12 characters read `picoCTF{fl4g`. That is the flag shape. Arithmetic check: 90 pixels × 3 channels = 270 bit values. The tool's design stores one byte per 9 values, so 270 / 9 = 30 bytes. The region length and the decoded length agree.

**What would have falsified it.** If the 30 decoded bytes had no magic bytes, a low printable ratio, and no flag shape, the leading-region reading would be dead. The region's noise could then be the carrier's own detail.

**Alternatives rejected.**

- Rendering the whole image as a downscaled picture. At 150 MP, a 90-pixel island vanishes.
- Trying every extractor. The plane report already gave channel (R, G, B), plane (0), and region (start of scan).

#### Reading the three files side by side

| File | Plane 0 head / tail / vert | Reading |
| --- | --- | --- |
| `hopper.png` (photo) | 0.50 / 0.49 / 0.49 | Noise everywhere. No anomaly |
| `aw.png` (stepic carrier) | 0.20 / 0.000 / 0.000 | Region-limited. Sequential payload |
| `red.png` (below) | 0.44 / 0.44 / 0.000 | Noise-like along x, identical rows. Tiled message |

> [!note] The third row  
> `red.png` is picoCTF 2025 "RED" (retired), 796 bytes, SHA-256 `5dc6a8eb…b951`, 128×128 RGBA. Plane 0 of the red channel flips at 0.44 along a row, which looks like noise. But `vert` is 0.000: every one of the 128 rows is identical. A camera never produces that. Planes 1 to 7 are constant. Packed MSB-first, all 65,536 plane-0 bits (the four channels read pixel by pixel) have a printable ratio of 1.000 and read as a base64 string, repeated once per row. Packed LSB-first, the printable ratio is 0.594. So here the payload fills the whole plane instead of a leading region. Your signature there is row repetition. That is a real case where the model "noise confined to a leading region" does not apply, and `vert` is the probe that catches it.

#### Sweep order, with reasons

```mermaid
flowchart TD
  A[Lossless image: PNG or BMP] --> B[file + magic bytes: real type?]
  B --> C[exiftool and strings: metadata and text chunks]
  C --> D[IEND and size check: bytes after the logical end?]
  D --> E[Plane report: 8 planes x R,G,B,A, head / tail / vert]
  E -->|head high, tail flat| F[Sequential payload at start: extract from that channel and plane]
  E -->|rows identical, noisy along x| G[Tiled payload: read one row]
  E -->|noise everywhere, no row relation| H[No anomaly: record, re-triage]
  E -->|plane 1 or 2 also changes| I[Multiple low bits in use: widen the extraction]
  F --> J[Plausibility check: magic bytes, printable ratio, flag shape]
  G --> J
  I --> J
  J -->|fails| H
```

Each step runs before the next because it is cheaper per bit of information gained. The plane report sits after the metadata and trailing-byte checks because those can finish the job in seconds. It sits before any extractor because it tells you which one to run.

---

### Faded Example

Here is a **derived demonstration**, not a retired challenge. I took a flat, untouched region of `aw.png` (rows 0 to 3, pixels 2000 to 4047, RGB). I wrote a public-domain line (`Call me Ishmael. Some years ago`, 31 bytes) into the two lowest bits of each channel value, sequentially from the first pixel. I chose the payload myself and it is not a flag. The code is below.

```python
c = a[:4, 2000:4048, :3].copy()          # flat carrier region
bits = np.unpackbits(np.frombuffer(msg, dtype=np.uint8))   # MSB-first
pairs = bits.reshape(-1, 2)              # 2 payload bits per channel value
flat = c.reshape(-1)                     # scan: pixel by pixel, R,G,B
flat[:len(pairs)] = (flat[:len(pairs)] & 0b11111100) | (pairs[:,0] << 1) | pairs[:,1]
```

Observed report for the red channel (head window 128 px):

```text
ch pl  ones head  tail  vert
 R  0 0.997 0.12 0.000 0.004
 R  1 0.997 0.16 0.000 0.004
 R  2 1.000 0.00 0.000 0.000
 R  3 1.000 0.00 0.000 0.000
```

Last pixel index differing from the flat baseline, plane 0: R 39, G 40, B 37. Plane 1: R 40, G 39, B 38.

Fill in the blanks:

1. Which plane or planes carry data? Step 1 is given: plane 2 and higher are flat, so they are out.
2. Step 2 is given: the anomaly is confined to the first ~42 pixels of the scan, so the extractor reads only that region.
3. (Yours) How many bits does that region hold if every channel value contributes the same number of bits?
4. (Yours) Which misconception does this example correct?
5. (Yours) Name the artifact that would falsify the payload reading.

> [!question] Your turn  
> Answer 1, 3, 4 and 5 before opening the key.
>
> > [!check]- Answer & Why  
> > **1.** Planes 0 **and** 1. Both show a head anomaly with a flat tail. That means two low bits per channel value are in use. Reading only plane 0 would recover half of every value's bits.
> >
> > **3.** The last deviating pixel is index 40 (so 41 pixels, or about 42 counting the stretch). 42 pixels × 3 channels × 2 bits = **252 bits**, about 31 bytes. That matches the 31-byte payload I wrote. [Inference] On a real file, round up and let the plausibility check confirm the length.
> >
> > **4.** The misconception that **only plane 0 can hold data.** A payload in two LSBs appears in planes 0 and 1. If you looked only at plane 0 you would have found something real but incomplete.
> >
> > **5.** The extracted bytes failing the plausibility check: no magic bytes, a low printable ratio, no flag shape. Also, a known-clean carrier from the same source showing the same head noise would kill it.

---

### Boundary Conditions & Failure Modes

**Where the procedure breaks.**

- **Lossy or recompressed carriers.** JPEG does not keep pixel LSBs. A plane 0 from a decoded JPEG shows compression noise, not your embedding. The sweep belongs to lossless files.
- **The payload does not start at pixel 0.** Some embedders skip a header or start in the middle. The `head` window then looks clean. This is why `tail` and a coarse per-region scan matter, not only `head`.
- **Random-position embedding.** If bits are scattered, plane 0 is noise-like everywhere, exactly like a photo. This probe cannot see it. A null result means *no region-limited anomaly in the probes run.* It does not mean "no payload."
- **Noisy carriers hide short payloads.** In a photo, 30 bytes of low-bit changes vanish into 0.5-flip static. In a flat carrier like `aw.png` they stand out.
- **Alpha is its own plane set.** `aw.png` has alpha values 0 and 255, so alpha plane 0 varies with the picture's transparency. That variation is picture content. Check alpha against its own baseline.

**Thresholds I used.** Head flip at or above 0.10 with a tail at or below 0.02 means region-limited. Identical rows (`vert` at or below 0.02) with x-flip at or above 0.35 means tiled. These are my working values, calibrated against only three files. [Inference] Treat them as starting values and not standards.

**Stop and re-triage if:**

- 15 minutes pass and no plane shows a head/tail contrast or row repetition, or
- the plausibility check fails after you extracted from the flagged region.

Then log the result in the coverage ledger and take the next branch.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You run the plane report on an unknown 800×600 PNG. Red channel, observed:
>
> 
>
```text
ch pl  ones head  tail  vert
 R  0 0.500 0.50 0.50  0.50
 R  1 0.500 0.50 0.50  0.50
 R  2 0.490 0.45 0.44  0.43
 R  7 0.510 0.08 0.07  0.06
```
>
> (a) Is there a payload? (b) What are you entitled to write in the coverage ledger? (c) Name the next step.
>
> > [!check]- Answer & Why  
> > **(a)** You cannot say. Plane 0 and plane 1 are noise-like everywhere with no head/tail contrast and no row relation, exactly like the untouched photo. That is consistent with ordinary photo noise and also with scattered embedding.
> >
> > **(b)** "Bit-plane sweep, R only, planes 0, 1, 2, 7: no region-limited or tiled anomaly. Other channels not yet run." A null result is bounded by the probes run, and you only ran R.
> >
> > **(c)** Run G, B and alpha. If still no anomaly, stop (timebox) and re-triage: go back to the metadata, trailing-byte and chunk probes you have not yet exhausted. Do not start trying extractor settings, because that is roulette.

> [!question] Transfer  
> A 640×480 BMP has plane 0 flat in all channels except the first 3 rows, which are noise-like. Planes 1 to 7 are flat everywhere. Where do you point the extractor, and what would falsify it?
>
> > [!check]- Answer & Why  
> > Point it at **plane 0 only**, over the **first 3 rows** (scan order x then y), reading the channels you saw flagged. Nothing else carries a signal.
> >
> > The falsifier is the plausibility check on what comes out: no magic bytes, a low printable ratio, no flag shape. Also compute the region length first. If 3 rows is far more than a plausible payload needs, check where the noise really ends before you read the whole stretch.

---

### Retention Anchors

**Decision triggers.**

- Lossless image and cheap probes are done: render planes 0 to 7 for R, G, B and A, and compare **head vs tail vs vertical** before any extractor.
- Plane 0 is noise-like only in a leading stretch: sequential payload. Extract from that stretch, in that channel.
- Plane 0 is noise-like along a row but rows repeat: tiled payload. Read one row.
- A second plane shows the same head pattern: the payload uses two low bits. Widen the extraction.

**Invariants.**

- A plane's *position* of noise carries the evidence. The *existence* of noise does not.
- A plane is a one-bit picture per channel: `(value >> k) & 1`. Each channel and each plane is its own probe.
- Every extraction ends in a plausibility check: magic bytes, printable ratio, flag shape.

**Common error traps.**

- **"Noisy LSB plane means payload."** Killed by `hopper.png`: head 0.50, tail 0.49 with nothing embedded.
- **"Only plane 0 holds data."** Killed by the two-bit demo: planes 0 and 1 both show the leading region. (That demo is derived, not a retired challenge.)
- **"No anomaly means no payload."** It means none *in the probes run*.
- **Tool roulette.** If you cannot state what artifact justifies the next tool, do not run it.

**Sources.** `red.png` and `aw.png` are retired picoCTF 2025 challenge files, taken from the public archive repository `GuyOnWifi/PicoCTF-2025` (I checked the 796-byte size against the original published size). `hopper.png` is from Pillow's public test suite. All numbers above are from my own runs on these files.

## Statistical Detection of LSB Replacement

## Statistical Detection of LSB Replacement

### Advance Organizer

**Where you are.** Chapter 3 covers images stored losslessly (PNG, BMP), where every pixel value survives exactly as written. In `ch03.it01` you built an LSB (least-significant-bit) extractor. It reads the lowest bit of each colour value, packs the bits into bytes, and checks whether anything sensible comes out. That extractor answers "what is hidden?", but only after you already suspect something is hidden.

**The problem this unit solves.** The sweep has a gap between "the file parses cleanly" and "run the extractor". You need a cheap, reasoned probe that says whether the LSB plane has been overwritten with random-looking bits. It also has to say which part of the image was overwritten, so you don't burn your timebox on extraction attempts against a clean file.

**Refresher (one line each).**

- `ch00.it04`: you compare observed counts to expected counts and judge the gap against a stated threshold.
- `ch03.it01`: LSB replacement overwrites bit 0 of each colour value in scan order, so a value `2k` can become `2k+1` and the reverse.

**Three new ideas (budget: 3 of 4).**

1. Pairs-of-values equalisation.
2. A chi-square score built from expected-vs-observed counts. The code is provided and you only interpret it.
3. False positives from noisy, compressed, or dithered sources.

**Environment, stated honestly.** I ran every command below on **Ubuntu 24.04.5** with Python 3.12.3, numpy 2.5.4, Pillow 13.0.0 and scikit-image 0.26.0 (the shell here has no Kali image). On Debian or Kali the equivalent packages are `python3-numpy` and `python3-pil`. scikit-image is used only as a source of public carrier images, so install it with `pip` inside your container, version-pinned as you did in CTF00. [Unverified] I did not run this on a Kali image, so confirm versions in yours.

**Artifact policy for this unit.** I could not re-run a retired challenge file here, so no challenge output is quoted. The carriers are public sample images that ship with scikit-image:

- the NASA astronaut photo (public domain, from the NASA Great Images database)
- Chelsea the cat (CC0)
- a CC0 gravel texture

The three variants (clean, embedded, noisy) are produced by the scripts below, and every number is real output. For transfer practice, apply the same sweep to any retired CTF PNG you have archived.

---

> [!question] Entry Prediction  
> Take an untouched photo and overwrite the lowest bit of its first 10% of pixel values with random bits. Look only at the counts of "how many values equal 100" and "how many equal 101".  
> **Predict:** before embedding, would those two counts usually be close or far apart? After embedding, would they be closer or farther apart? Commit to an answer and a one-sentence reason.
>
> > [!check]- Answer & Why  
> > Before embedding they are usually far apart, because the pixel values of a natural photo are not smooth at single-value resolution. After embedding they are close, because the new LSBs are random. Each pixel whose value was 100 or 101 now has a 50/50 chance of landing on either one, so the two counts are pulled toward their shared average. That pull toward equality is the signal this unit measures.

---

### Concrete-to-Abstract Model

**Concrete case.** Say your image has 4,000 pixels with red value 100 and 3,000 with red value 101. That is 7,000 pixels in the pair (100, 101). LSB replacement rewrites the last bit of every pixel it touches. A touched pixel in that pair becomes 100 or 101 with equal probability, whatever it was before. If every pixel were touched, the counts would drift to about 3,500 and 3,500. Untouched images have no such pull, so 4,000 vs 3,000 can persist.

The same holds for every pair `(0,1), (2,3), (4,5) … (254,255)`. Values differing only in the lowest bit are the same *pair of values*, and replacement can only move a pixel within its own pair.

**Structural picture.**

```mermaid
flowchart LR
  A["Pixel value v in pair (2k, 2k+1)"] --> B{"LSB replaced<br/>with a random bit?"}
  B -- "no, untouched" --> C["Counts of 2k and 2k+1<br/>keep their natural gap"]
  B -- "yes" --> D["Each pixel lands on 2k or 2k+1<br/>with probability 1/2"]
  D --> E["Counts of 2k and 2k+1<br/>pulled toward the pair average"]
  C --> F["Score ratio is large<br/>(pairs unequal)"]
  E --> G["Score ratio is near 1<br/>(pairs equal)"]
```

**From picture to number.** For each pair, the *expected* count under "fully randomised" is the pair's average, `(a + b) / 2`, where `a` is the count of `2k` and `b` is the count of `2k+1`. The **chi-square** (written χ², pronounced "kai-square") contribution of one pair is

$$
\frac{(a-e)^2}{e} + \frac{(b-e)^2}{e} \;=\; \frac{(a-b)^2}{a+b}, \qquad e=\frac{a+b}{2}.
$$

Read that formula in words: the gap between the two counts, squared, divided by their sum. If the two counts differ only by random 50/50 splitting, this term averages about 1. We divide the total by the number of pairs to get the **ratio**:

$$
\text{ratio} = \frac{\chi^2}{\text{number of pairs scored}}.
$$

**The invariant.**

- Pairs equalised by random LSBs give a ratio near **1**.
- Naturally unequal pairs give a ratio **much greater than 1**.

You don't need hypothesis-test machinery. You need a baseline, an observed value, and a stated threshold.

**Thresholds for this unit** (my working rule from the runs below, not a standard): ratio ≤ 1.5 means *equalised, flag it*. Ratio ≥ 5 means *unequal, no evidence of randomised LSBs here*. In between means *inconclusive*.

---

### Worked → Faded Practice + Misconception Repair

#### Step 0: where this probe sits and why it runs now

Your sweep order from CTF00 and CTF01 comes first: file type and magic bytes, `exiftool` and `strings`, declared length vs actual size, and an entropy-by-offset map. Run this probe *after* those, and only on a lossless carrier.

**Stated reason before running (Roulette check).** Visually inspecting the LSB bit-plane is ambiguous on a noisy photo, because the plane looks like static whether or not anything was embedded. A pair-equalisation score gives a number you can compare against a baseline, and it takes seconds. **Alternatives rejected:** blindly running an extractor (needs unknown settings and gives no signal on failure), and staring at a Stegsolve plane (cheap but not quantitative).

**Timebox:** 15 minutes for a novice. **Stop and re-triage if:** the score is inconclusive on the first 10% of pixels *and* on the full image. Then go back to your hypothesis ledger rather than loop here.

#### Step 1: the provided detector

Save as `chi_lsb.py`. You read it; you don't write it. It splits each colour channel into value pairs, scores them, and prints a ratio for three regions: the first 10% of pixels (sequential embedding starts at pixel 0), the last 10% (a within-image baseline), and the full image.

```python
#!/usr/bin/env python3
import sys
import numpy as np
from PIL import Image

def pair_score(values):
    counts = np.bincount(values, minlength=256).astype(np.float64)
    even, odd = counts[0::2], counts[1::2]          # pair k = (2k, 2k+1)
    total = even + odd
    keep = total >= 10                              # skip pairs with too few pixels
    e, o, t = even[keep], odd[keep], total[keep]
    chi2 = float(((e - o) ** 2 / t).sum())          # (a-b)^2 / (a+b), summed over pairs
    pairs = int(keep.sum())
    return chi2, pairs, (chi2 / pairs if pairs else float("nan"))

def regions(n):
    return (("first 10%", slice(0, n // 10)),
            ("last 10%", slice(n - n // 10, n)),
            ("full", slice(0, n)))

def sweep(path):
    img = np.array(Image.open(path).convert("RGB"))
    h, w, _ = img.shape
    flat = [img[:, :, c].reshape(-1) for c in range(3)]   # row-major scan order
    print(f"{path}: {w}x{h} RGB")
    print(f"{'region':<11}{'ratio R':>9}{'ratio G':>9}{'ratio B':>9}{'pairs R':>9}")
    for label, sl in regions(w * h):
        rs = [pair_score(p[sl]) for p in flat]
        print(f"{label:<11}{rs[0][2]:>9.2f}{rs[1][2]:>9.2f}{rs[2][2]:>9.2f}{rs[0][1]:>9d}")

if __name__ == "__main__":
    sweep(sys.argv[1])
```

#### Step 2: build your own embedded image (the "known-guilty" control)

You need an image where you know the answer. This script writes a clean carrier, then three embedded copies. Payload bits are written MSB-first into the LSBs in row-major, R,G,B order, exactly the convention you extracted with in `ch03.it01`. The payloads are random bytes from a seeded generator, standing in for an encrypted payload; plain ASCII text has less random LSBs and would be a weaker test.

```python
# make_variants.py
import numpy as np, random
from PIL import Image
from skimage import data

def save(a, name): Image.fromarray(a.astype(np.uint8), "RGB").save(name)

def embed(img, payload):
    flat = img.reshape(-1).copy()
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))   # MSB-first
    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    return flat.reshape(img.shape)

base = data.astronaut()                       # 512x512x3, NASA photo
save(base, "A_clean.png")
cap = base.size // 8                          # 98304 bytes of capacity
rng = random.Random(1234)
save(embed(base, rng.randbytes(cap)),      "B_full.png")    # all LSBs replaced
save(embed(base, rng.randbytes(cap // 10)), "B_tenth.png")  # first 10% of pixels
save(embed(base, rng.randbytes(256)),      "B_short.png")   # 256 bytes only
```

I checked the embedder by reading the first 2,048 LSBs back out of `B_short.png`, packing them MSB-first, and comparing with the payload. Result: `roundtrip match: True 256`. SHA-256 prefixes of the files I generated, so you can confirm your build matches:

| file | sha256 (first 16 hex) |
| --- | --- |
| `A_clean.png` | `2418889d0d83962d` |
| `B_full.png` | `218c944b7c97538e` |
| `B_tenth.png` | `5d2dbbcec26b73aa` |
| `B_short.png` | `3c042499fec48aa9` |

If your hashes differ, a library version differs. Use the pinned versions above.

#### Step 3: run the sweep, read the table

Observed output on `A_clean.png`:

```
A_clean.png: 512x512 RGB
region       ratio R  ratio G  ratio B  pairs R
first 10%       2.32     3.40     4.87      118
last 10%       58.80    49.52    49.50      128
full          184.07   149.91   119.15      128
```

Observed output on `B_full.png` (every LSB replaced):

```
region       ratio R  ratio G  ratio B  pairs R
first 10%       0.93     1.10     0.96      118
last 10%        1.12     1.17     0.89      128
full            1.08     1.12     0.94      128
```

**Reading the decision.** The clean photo scores 119 to 184 on the full image, far above the threshold of 5, so the pairs are unequal. The fully embedded copy scores about 1 in every region, so the pairs are equalised. The same photo, with only its LSBs overwritten, moved from over 100 to about 1. That large gap is the detector's whole power.

Now the partial embed, `B_tenth.png`, where only the first 10% of pixels was overwritten:

```
region       ratio R  ratio G  ratio B  pairs R
first 10%       0.93     1.11     1.01      118
last 10%       58.80    49.52    49.50      128
full          184.31   151.88   121.47      128
```

**The full-image row looks clean (184, 152, 121).** Only the first-10% row gives it away (about 1). If you ran only the full-image probe, you would miss a payload that fills the first tenth of the image. This is why the sweep reports the prefix region separately and keeps a "last 10%" baseline. A noisy prefix beside a structured tail is the signature of sequential embedding you saw in bit-plane images.

#### Step 4: hypothesis ledger entry

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| LSBs in the first 10% of pixels were overwritten with random-looking bits | prefix ratio ≈ 1.0 on all channels while tail ratio ≈ 50 | a prefix ratio ≥ 5, or a clean-control image with a prefix ratio ≈ 1 |

The ledger entry already hints at the trap, since the falsifier names a clean control. That leads to the failed path.

#### The failed path: the strongest-looking score can be wrong

Wrong hypothesis: **"A ratio near 1 proves a payload."**

Run the same sweep on `D_chelsea.png` (Chelsea the cat, a CC0 photo that was never embedded):

```python
# make_d.py
from PIL import Image
import numpy as np
from skimage import data
Image.fromarray(data.chelsea(), "RGB").save("D_chelsea.png")
g = data.gravel()
Image.fromarray(np.stack([g]*3, -1), "RGB").save("D_gravel.png")
```

Observed:

```
D_chelsea.png: 451x300 RGB
region       ratio R  ratio G  ratio B  pairs R
first 10%       1.48     1.26     1.58       75
last 10%        1.95     2.08     1.56       61
full            1.83     3.07     2.61      105

D_gravel.png: 512x512 RGB
region       ratio R  ratio G  ratio B  pairs R
first 10%       0.88     0.88     0.88      102
last 10%        1.09     1.09     1.09      107
full            1.46     1.46     1.46      114
```

(The gravel texture is grayscale, so I replicated it into R, G and B. That is why its three columns match.)

Both images are untouched. Yet `D_gravel` scores **0.88 in its first 10%**, which sits inside the "equalised" band, and its full-image 1.46 also falls under the 1.5 flag line. A "flag" here would be a false alarm. SHA-256 prefixes: `D_chelsea.png` `9540e8d656047041`, `D_gravel.png` `86707575b7515ff7`.

**Why it happens.** Fine grain, smoothing from resizing or compression, and added noise make the histogram smooth at single-value resolution. The gravel source was rescaled before saving, which smooths its histogram. Smooth histograms look like randomised pairs. A "dithered" image (noise deliberately added before rounding to hide banding) behaves the same way. The detector only measures the shape of the histogram. It never tests whether anyone embedded anything.

> [!question] Faded Step  
> `A_clean.png` scores 2.32, 3.40 and 4.87 on its first 10%, which are all under 5 and partly under 1.5, yet that image is untouched. Meanwhile `B_full.png` scores 0.93 to 1.10 on the same region. Using only the numbers above, state (a) why the clean prefix is low-ish, and (b) the one extra comparison that tells the two apart.
>
> > [!check]- Answer & Why  
> > (a) The first 10% of the astronaut image is mostly dark space, so it contains only 26,214 pixels per channel concentrated in a few dark values, and the pair gaps there are small relative to counting noise. Small samples hide natural unevenness. (b) Compare the prefix with the same image's last 10% and with the full image. The clean image climbs from ~2–5 in the prefix to ~50 in the tail and 119–184 overall. `B_full` stays at about 1 in every region. A prefix that is low *and* a tail that is high suggests sequential embedding, but it can also be a dark, smooth prefix as here. Only the control and the later steps (extractor, plausibility check) settle it.

#### The second misconception: low score means clean

Wrong hypothesis: **"If the detector says ratio ≫ 1, the image is clean."**

Run the sweep on `B_short.png`, where only 256 bytes (2,048 bits, about 683 pixels per channel) were embedded:

```
region       ratio R  ratio G  ratio B  pairs R
first 10%       2.28     3.40     4.80      118
last 10%       58.80    49.52    49.50      128
full          184.07   149.98   119.16      128
```

Those numbers are almost identical to the clean image (2.32, 3.40, 4.87 on the prefix). A 256-byte payload leaves no visible trace at this granularity. Even a prefix sized to match, the first 683 pixels, only gives noisy numbers:

| prefix length | `A_clean` ratio R,G,B | `B_short` ratio R,G,B | pairs scored (R) |
| --- | --- | --- | --- |
| 683 px | 1.36, 0.84, 0.82 | 0.85, 1.11, 0.89 | 24 |
| 2,000 px | 1.10, 1.65, 1.34 | 1.09, 1.13, 0.98 | 41 |

With only 24 to 41 pairs of data, clean and embedded land in the same range and neither is conclusive. This follows from what a null result is: **a null result is bounded by the probes you actually ran.** It means "no evidence at these regions with this probe", never "clean".

#### Decision table for this probe (branch table)

| Observation | Next step |
| --- | --- |
| Prefix ratio ≤ 1.5, tail ratio ≥ 5, a control image scores differently | Treat "LSB replacement in the prefix" as live. Record it in the ledger and move on to extraction (next unit). |
| Full-image ratio ≤ 1.5 | Run a texture/dither check first. Is the image visibly grainy, resized or smoothed? If yes, do not flag; if no, treat as live. |
| Both prefix and full ratio ≥ 5 | No evidence for LSB replacement here. Record the bounded null; go to the next probe (chunk walk, trailing data) rather than concluding "clean". |
| Prefix and full both between 1.5 and 5 | Inconclusive. **Stop and re-triage.** Do not run the same probe again. |

---

### Exit Check (Production & Transfer)

> [!question] Explain  
> In your own words, explain why a score near 1 appears when LSBs are replaced with random bits, and why the same score can also appear on an untouched photo. Name the single quantity the detector actually measures.
>
> > [!check]- Answer & Why  
> > Random LSBs split every pixel in a value pair 50/50, so the two counts in each pair move toward their average and each pair contributes about 1 to the score. An untouched photo can have the same near-equal counts if noise, resizing or dithering smooths its histogram, so the pairs are equal for natural reasons. The detector measures only how equal the counts in each value pair are. It cannot tell *why* they are equal.

> [!question] Transfer  
> You receive an unknown RGB PNG. The sweep gives: first 10% ratios 1.0, 1.1, 0.9; last 10% ratios 1.2, 1.3, 1.1; full ratios 1.1, 1.2, 1.0. The image visibly looks like a grainy photo, and `exiftool` shows it was exported from an editor. (a) Do you flag a payload? (b) Which probe or comparison do you run next, and what is the stated reason? (c) After that, the timebox hits 15 minutes with no extractable payload. What do you write in the coverage ledger?
>
> > [!check]- Answer & Why  
> > (a) Not yet. The ratio is about 1 everywhere, including the tail, which is where a sequential embed would be absent. Uniform equalisation across the whole image matches either full-capacity embedding or a grainy, smoothed or dithered source, and the grain plus editor export favours the false-positive reading. It is exactly the `D_gravel` pattern. (b) Compare against a control: take a similar untouched image, or run a quick LSB bit-plane view, and also run your `ch03.it01` extractor on the default R,G,B order and check the plausibility of what comes out (magic bytes, printable ratio, flag shape). The reason is that the detector has hit its limit (it measures equality, not intent), so only an extraction result can raise or lower confidence. (c) Write something like: "pair-equalisation ratio ≈ 1 on all regions; image is grainy; default-order extraction not plausible; payload not found, not excluded; coverage = LSB, 1 bit, R,G,B, row-major only." Then re-triage to other carriers (trailing data, chunk walk, metadata), because the null is bounded by the probes run.

---

### Retention Anchors

**Core primitives**

- Value pair `(2k, 2k+1)`: LSB replacement can only move a pixel within its pair.
- Expected count under full replacement is `(a+b)/2`. The per-pair contribution is `(a−b)²/(a+b)`.
- Ratio = χ² ÷ number of pairs scored, with a baseline of about 1 for random LSBs. Working thresholds: ≤ 1.5 flag, ≥ 5 unequal, between = inconclusive.
- Regions to report: first 10% (sequential starts here), last 10% (baseline), full.

**Causal edges**

- Random LSBs → counts in each pair pulled to equality → ratio near 1.
- Natural photo → unequal pairs → ratio ≫ 1 (clean astronaut: 119 to 184 full image).
- Smoothing, resizing, grain or dither → smooth histogram → ratio near 1 without any payload (gravel prefix 0.88, full 1.46).
- Prefix-only embed → full-image score still large (184 / 152 / 121) → prefix region must be scored separately.

**Boundary conditions**

- A high-looking score never proves a payload. Always compare with a control or baseline.
- A low-looking score never proves a clean file. Short payloads (here 256 bytes) are indistinguishable from the clean image, and a short prefix leaves too few pairs to decide.
- Applies to lossless carriers only. Do not run it on JPEG; that is a later chapter.
- Sample size matters: with 24 to 41 pairs the score is noise.

**Time rule.** Timebox 15 minutes. Stop and re-triage if both the first-10% region and the full image come back inconclusive. Update the hypothesis ledger and coverage ledger instead of re-running.

**Next unit (`ch03.it04`).** When this probe says "live", you still have to choose extraction settings, so the next unit is a bounded search over them, judged by whether the output looks like a real payload.

## Bounded Parameter Search with a Plausibility Oracle

## Bounded Parameter Search with a Plausibility Oracle

### Advance Organizer

**Goal.** When a lossless image (PNG or BMP) might hide a payload in its least-significant bits, you will list every extractor setting that could plausibly apply, count them before running anything, and judge every output with a fixed pass/fail check. This replaces trying tools until one prints text.

**Refreshers.**

- ch03.it01: an LSB extractor reads the lowest bit of each carrier byte and packs eight of them into one output byte.
- ch03.it02: a bit-plane image shows whether a plane is structured (probably untouched) or noise-like (possibly carrying data).
- ch00.it06: a hypothesis ledger records the claim, the artifact that supports it, and the artifact that would falsify it, under a timebox.

**New terms.**

- **Parameter**: any choice your extractor must make that the embedder also made (which channels, how many bits, in what order).
- **Grid**: the list of all parameter combinations. Each combination is a *cell*.
- **Oracle**: a short function that looks at an output and answers "plausible payload, yes or no" using the same thresholds every time.

**Applies when:** the file is a lossless pixel carrier, earlier triage found no metadata or trailing-data payload, and a bit-plane view looked structured or suspicious.

**Timebox (novice): 20 minutes.** **Stop and re-triage if:** every cell in the grid has run and none passes the oracle. Do not widen the grid at random; go back to the coverage ledger.

> [!note] Reproducibility status  
> **[Confirmed]** Every output below was observed in a container running Ubuntu 24.04.5 (python3 3.12.3, numpy 2.5.4, coreutils 9.4-3ubuntu6.3, file 1:5.45-3build1, xxd 2:9.1.0016-1ubuntu7.20). **[Unverified]** I did not re-run them in a Kali image. The scripts use only Python and numpy, so identical output is expected. Check the sha256 below before comparing anything.

---

> [!question] Entry Prediction  
> A 1200×630 24-bit BMP is suspected of hiding text in its LSBs. You run **one** extractor with **one** setting. It prints nothing readable. Before reading on, estimate how many distinct settings an embedder could plausibly have used, and what that single run tells you about the file.

> [!check]- Answer & Why  
> By the end of this unit the count will be 160 cells (80 at each of two candidate start offsets). One run covers 1/160 of them, under 1%. It tells you only that *that cell* is not the payload. "Nothing readable" bounds the search by the probes actually run. It does not show the file is clean. The rest of the unit makes you count the cells first, so you know what a null result covers.

---

### Conceptual Why + Worked Example

**Why a grid works.** Embedding is a deterministic recipe: pick carrier bytes in some order, overwrite their low bits, pack the payload bits in some order. Extraction is the same recipe run backwards. Every knob in that recipe is a parameter. A wrong value for any *one* knob scrambles the output into noise. So "no output" means "not this cell". The number of knobs is small, which makes exhaustive search affordable. Trying tools until one prints something has no way to say which cells were never tried.

**The artifact.** picoCTF 2018, *Load Some Bits* (Forensics, 500 points), a retired challenge. File: `pico2018-special-logo.bmp`, archived at `Dvd848/CTFs`, path `2018_picoCTF/images/pico2018-special-logo.bmp`. The public writeup is `2018_picoCTF/LoadSomeBits.md` in the same repo. The writeup's author reports that zsteg and Stegsolve found nothing **[Unverified]**: I did not run either. The sweep below shows how a bounded grid handles that situation.

#### Step 1: Identity and structure (reason: you must know what the file is, and what it claims about itself, before choosing parameters)

```bash
# Base: Ubuntu 24.04.5 container (re-run in your pinned Debian/Kali image)
# Packages: coreutils 9.4 (sha256sum), file 5.45, xxd 9.1.0016
sha256sum pico2018-special-logo.bmp
file pico2018-special-logo.bmp
```

Observed:

```text
833d3183757f7577b8ef625bad801cd98cd94db9b0b71b8a7db492d4476517c0  pico2018-special-logo.bmp
pico2018-special-logo.bmp: PC bitmap, Windows 98/2000 and newer format, 1200 x 630 x 24, cbSize 2268138, bits offset 138
```

The file declares a total size of 2,268,138 bytes and says pixel data starts at byte 138. Rejected alternative: opening it in an image viewer. A viewer would render it and hide the declared-versus-actual comparison this step exists to make.

#### Step 2: Declared length vs actual length (reason: a mismatch means the declared pixel offset cannot be trusted)

```bash
# Base: same container; python3 3.12.3
wc -c pico2018-special-logo.bmp        # actual size
python3 -c "print(54+1200*630*3, 138+1200*630*3)"
```

Observed: `2268054` for the file, and `2268054 2268138` for the two sums. The file is **84 bytes shorter than it claims**. 54 + 1200×630×3 matches the real length exactly. The declared 138 does not. **[Confirmed]** The pixel data really occupies bytes 54 to the end. Pillow 13.0.0 agrees that something is wrong: `Image.open(...).convert("RGB")` raised `OSError: image file is truncated (3516 bytes not processed)`. A library-based extractor would have died here. A hand-rolled one that reads raw bytes does not.

This gives the first grid dimension: **start offset ∈ {54, 138}**, the real one and the declared one.

---

### Worked Example, continued: build the grid and the oracle

#### Step 3: One real byte-to-character conversion (concrete)

Bytes 54–61 of the file are `00 01 01 01 00 00 00 00`, taken from `xxd -s 54 -l 16`. Their low bits are `0 1 1 1 0 0 0 0`.

| Packing order | Reading | Byte | Looks like |
| --- | --- | --- | --- |
| MSB-first | `01110000` | `0x70` | the letter `p` |
| LSB-first | `00001110` | `0x0e` | control character, not text |

The next eight bytes give `0x69` (`i`), then `0x63` (`c`), then `0x6f` (`o`). Same bytes, two packing orders, and only one produces text. That is a parameter.

#### Step 4: List the parameters and count the cells *before* running (representational)

| Parameter | Values | Count | Why it is a real choice |
| --- | --- | --- | --- |
| Channel set | R, G, B, RGB, BGR | 5 | Embedders differ on which channels carry bits and in what order they are read |
| LSBs per byte | 1, 2 | 2 | Ch03.it01 showed 1 and 2 are the common depths |
| Bit packing | MSB-first, LSB-first | 2 | Step 3 |
| Scan order | `xy` (top-down), `yx` (column-first), `xY` (bottom-up, i.e. BMP file order), `bY` (bottom-up, column-first) | 4 | A BMP stores its rows bottom to top |
| Start offset | 54, 138 | 2 | Step 2 |

$$
N = 5 \times 2 \times 2 \times 4 \times 2 = 160
$$

#### Step 5: Define the oracle (stated thresholds, applied identically to every cell)

An output passes if **any** of these holds on its first 32 bytes: printable-byte ratio ≥ 0.90; it starts with a known magic (`\x89PNG`, `PK\x03\x04`, `%PDF`, `\xff\xd8\xff`, `GIF8`, `\x1f\x8b`); or it contains a flag shape (`word{...}`). Alternatives rejected: eyeballing outputs (it does not scale and drifts), and "contains any printable text" (random bytes are about 37% printable, so that test fires constantly).

```
```

```mermaid
flowchart TD
  A["Triage: sha256, file, header vs actual length"] --> B["List parameters and values"]
  B --> C["Count N = product of value counts"]
  C --> D["Run one cell: extract first 64 bytes"]
  D --> E{"Oracle: printable >= 0.90, or magic, or flag shape"}
  E -->|pass| F["Extract in full, validate, log in ledger"]
  E -->|fail| G{"Cells left?"}
  G -->|yes| D
  G -->|no| H["STOP: grid exhausted. Re-triage from the coverage ledger"]
```

#### Step 6: Run it (two passes, cheap first)

**Pass A, 4 cells (start offset × bit order), file `grid.py`.** Reason: this separates the Step 2 question before spending effort on channels and scans.

```bash
# Base: Ubuntu 24.04.5 container; python3 3.12.3; numpy 2.5.4 not needed for this pass
python3 grid.py
```

Observed:

```text
cell                               printable%  magic flag-shape  first 24 bytes
start=54 msb                              100  False       True  b'picoCTF{st0r3d_iN_tH3_l3'
start=54 lsb                               34  False      False  b'\x0e\x96\xc6\xf6\xc2*b\xde\xce.\x0cN\xcc&\xfa\x96r\xfa.\x12\xcc\xfa6\xcc'
start=138 (bfOffBits) msb                  50  False      False  b'\x07#6E\xf6\x94\xe5\xf7D\x835\xf6\xc33CWE\xf73\x16v\xe3\x16c'
start=138 (bfOffBits) lsb                  34  False      False  b'\x e0\xc4l\xa2o)\xa7\xef"\xc1\xaco\xc3\xcc\xc2\xea\xa2\xef\xcchn\xc7h\xc6'
```

The hit is at start offset 54, MSB-first. The declared offset 138 fails. Its 50% printable score is a **near miss**, not a hit, and it falls under the 0.90 threshold. **[Inference]** It is 84 bytes off, and 84 mod 8 = 4, so every output byte straddles two real characters by half a byte.

**Pass B, 80 cells (channels × depth × packing × scan) at start 54, file `pixgrid.py` lines 8–11 define the grid, lines 29–34 the oracle, lines 36–44 the loop.** Reason: Pass A found the start offset but ran only one channel and scan setting. Confirm the hit is not a coincidence and see which neighbours fail.

```bash
# Base: Ubuntu 24.04.5 container; python3 3.12.3, numpy 2.5.4
python3 pixgrid.py
```

Observed:

```text
grid = 5 channel sets x 2 bit-depths x 2 bit orders x 4 scan orders = 80 cells
elapsed = 0.20 s; cells passing oracle (printable>=0.90 or magic or flag-shape) = 1
('BGR', 1, 'msb', 'xY', 1.0, False, True, b'picoCTF{st0r3d_iN_tH3_l345t_s1')
```

**One of 80 cells passes**, in 0.20 seconds. The winning cell is BGR, 1 bit, MSB-first, bottom-up (BMP file order). Neighbours, with the other three parameters fixed at the winner's values:

| Changed parameter | Printable ratio | First bytes |
| --- | --- | --- |
| none (winner) | 1.00 | `picoCTF{st0r3d_i` |
| scan `xy` (top-down) | 0.00 | sixteen `\x00` bytes |
| channels `RGB` | 0.41 | `\xc43N\xd9\x99QP...` |
| packing `lsb` | 0.34 | `\x0e\x96\xc6\xf6...` |
| depth 2 | 0.16 | `\x15\x00\x14A...` |

Each neighbour changes *one* parameter, and each fails. The top-down cell yields all zero bytes, so an extractor that stops at a zero byte prints an **empty string**. That is "no output" from a file that does carry a payload.

#### Step 7: Full extraction and validation (reason: oracle passes the first 32 bytes; the whole payload needs checking)

The writeup's own script (`LoadSomeBits.md`, skip 54, MSB-first, stop at a zero byte) run unmodified on the same file printed `picoCTF{st0r3d_iN_tH3_l345t_s1gn1f1c4nT_b1t5_882756901}`. **[Confirmed]** It ended cleanly at a zero byte, which is the payload's framing (terminator).

#### Coverage ledger

| Cells | Status | Reason |
| --- | --- | --- |
| 80 (start 54) | run, 1 hit | Pass B |
| 2 (start 138, BGR, 1 bit, `xY`, both packings) | run, no hit | Pass A |
| 78 (start 138, remaining combinations) | **not run** | Hit already found at 54; length arithmetic shows data starts at 54 |

Writing the 78 unrun cells down is the habit. If the hit had not come, those 78 are the first place to look.

---

### Own Extractor vs zsteg

|  | Own extractor | zsteg (free Ruby gem, MIT) |
| --- | --- | --- |
| Wins when | Header is inconsistent (this file), framing is custom, you need a parameter the tool lacks | Standard PNG/BMP and a standard recipe; it sweeps many cells in one command |
| Cost | You write about 30 lines | One install and one command |
| Failure signal | You see exactly which cells ran | Silent on cells it never tried |

zsteg's README documents `-a` to try all known methods and `-E "b1,rgb,lsb"` to extract one named cell. **[Confirmed]** from the README. Whether zsteg would find this file's payload I did not test **[Unverified]**. **[Speculation]** An inconsistent header might be what defeats a tool that trusts it. Run zsteg first when the file is standard. Fall back to your own extractor the moment a tool or library rejects the file, or a null result needs a coverage ledger behind it.

---

### Faded Example

Another learner ran **only** the cell `BGR, 1 bit, MSB-first, top-down (xy)` at start 54, with an extractor that stops at the first zero byte. It printed nothing, and they wrote "no payload".

Fill in the blanks.

1. Cells run so far: ____ of 160.
2. The first 16 bytes that cell produced: ____.
3. Why the extractor printed nothing: ____.
4. A statement the evidence **does** support: ____.
5. Next action, with its stated reason: ____.

> [!question]  
> Complete all five blanks, then open the answer.

> [!check]- Answer & Why
>
> 1. **1** of 160.
> 2. Sixteen `\x00` bytes (observed in the neighbour table above).
> 3. The extractor stops at the first zero byte, and the first byte is zero, so it prints an empty string. The input is zero-filled in that scan order, not absent.
> 4. "The cell BGR/1/MSB/xy at start 54 does not yield a plausible payload." Nothing wider follows.
> 5. Run the remaining 79 cells at start 54 (the 0.20 s grid), because the top-down scan merely read from the other end of the file, and a different scan order could be the right one.
>
> The *why*: a null result is bounded by the probes you ran. Your coverage ledger converts "nothing printed" into "1 of 160 tried".

---

### Boundary Conditions & Failure Modes

- **Wrong hypothesis killed:** "Try every tool until one prints text." Killed by the grid size: with 160 cells, a random tool covers a fraction of a percent, and a hit anywhere would look like success without a record of what was skipped.
- **Misconception corrected:** no output does not mean no payload. A wrong packing order, channel order, scan order, or start offset all produce garbage or zeros.
- **Oracle false positives:** short strings can pass a loose printable test. Keep the flag-shape and magic checks, and require length (see Exit Check).
- **Oracle false negatives:** a compressed or encrypted payload is not printable and has no magic you listed. The oracle would miss it. **[Inference]** When every cell fails, widen the oracle (for example, entropy per offset) before widening the grid.
- **Header lies:** declared and actual length disagree (here by 84 bytes). Never let a library's parse be the only thing standing between you and the bytes.
- **Beyond the grid:** payloads that use more than 2 bits per byte, or only part of the image, are outside this grid. Add dimensions only with a stated reason.

**Stop and re-triage if:** every cell has run, none passes the oracle, and the 20-minute timebox is spent. Go back to the earlier sweep (metadata, trailing data, structure) and update the hypothesis ledger.

---

### Exit Check (Unassisted Problem & Transfer)

**Unassisted problem.** A public zsteg run on a retired picoCTF image (`husky.png`, from aldeid's zsteg page) printed these lines:

```text
b1,r,lsb,xy         .. text: "^5>c[rvyzrf@"
b1,rgb,lsb,xy       .. text: "picoCTF{r34d1ng_b37w33n_7h3_by73s}"
b1,abgr,msb,xy      .. file: PGP Secret Sub-key -
b2,g,msb,xy         .. text: "ADTU@PEPA"
```

Apply the oracle from Step 5. Which lines pass, which cell do you extract, and what does the second-from-top result teach about the oracle?

> [!question]  
> Work it out, then open the answer.

> [!check]- Answer & Why  
> Only `b1,rgb,lsb,xy` passes, through its flag shape. Extract it with zsteg's documented form `zsteg -E "b1,rgb,lsb,xy" husky.png`. The other lines are short printable text (`"^5>c[rvyzrf@"`, `"ADTU@PEPA"`) and a "file" label that is a guess at a signature in random bytes. Zsteg itself labels short noise as "text". Without the flag shape and a length requirement, a ≥0.90 printable ratio on a dozen characters would give false hits. The flag text in that output suggests the challenge was picoCTF 2019 *Reading Between the Bits* **[Inference]** from the flag's wording; I did not confirm that.

**Transfer problem.** You have a 24-bit PNG, and a bit-plane view shows noise in the lowest planes of all three channels. You decide to try channel sets (R, G, B, RGB, BGR), depths (1, 2, 3), bit packings (MSB, LSB), scan orders (`xy`, `yx`). (a) How many cells? (b) The first run finishes after 3 cells with no pass: what may you say? (c) All cells finish with no pass: what now?

> [!question]  
> Answer (a), (b) and (c).

> [!check]- Answer & Why  
> (a) $5 \times 3 \times 2 \times 2 = 60$ cells.  
> (b) Only that those 3 cells do not yield a plausible payload; 57 are unrun, so no conclusion about the file.  
> (c) Stop and re-triage, per the stated trigger. Re-read the coverage ledger, check whether the container's declared structure matches the actual file (header offset, length), and widen the oracle before widening the grid.

---

### Retention Anchors

**Decision triggers**

- Before running any extractor, write the parameter list and $N$.
- A tool or library rejects the file, or header and file length disagree: switch to your own byte-level extractor.
- Every cell has run with no pass: re-triage, do not widen the grid at random.

**Invariants**

- Every output is judged by the same oracle with stated thresholds.
- Every null result is reported as "k of N cells tried".
- Verify the evidence hash before comparing outputs.

**Error traps**

- Treating zero-length output as "no payload". A zero byte can be the *first* byte of a zero-filled stream.
- Treating a 50% printable ratio as a hit. Near misses usually mean one parameter is slightly off, here by half a byte.
- Running a tool with no stated reason. That is the roulette signature.

> [!question] Open design questions for the curriculum owner
>
> 1. **Base image.** Command blocks were observed on Ubuntu 24.04.5, not Debian/Kali. *Recommendation:* re-run the two scripts in the pinned Kali image once and replace the observed header lines, since the logic is unchanged.
> 2. **Artifact copy.** The BMP comes from a third-party writeup repo, not from picoCTF's own archive. *Recommendation:* keep the sha256 in the unit and tell learners to stop if their hash differs.

## Palette and Alpha Carriers

## Palette and Alpha Carriers

### Advance Organizer

**Where you are.** Chapter 3 is about hiding data in the pixels of lossless images (formats that keep every pixel value exactly). In `ch03.it01` you wrote an extractor that reads the least significant bit (LSB) of the red, green and blue values of each pixel. That works when each pixel *stores* its three colour numbers. In `ch02.it01` you learned that a PNG is a list of chunks, each with length, type, data and CRC32, ending at IEND.

**The problem this unit solves.** Some PNG and GIF files do not store colour per pixel, and some store a fourth number (alpha) that no screen shows. If you run an RGB-LSB extractor on those files, you get noise or nothing, and you may wrongly decide the file is clean. This unit teaches you to read the file's colour type first, and from it decide which carrier classes exist.

**Four terms, defined now:**

- **Truecolour pixel:** the file stores R, G, B numbers for every pixel. PNG colour type 2.
- **Alpha:** a fourth number per pixel, 0 to 255, for opacity. 0 is fully transparent (invisible on any background), 255 is fully opaque. PNG colour type 6 is RGB plus alpha ("RGBA").
- **Indexed (palette) pixel:** the pixel stores a small *index number*, not a colour. A separate table (the **palette**) maps index → colour. PNG colour type 3, and GIF.
- **Index stream:** the sequence of index numbers, one per pixel, in scan order.

**Timebox: 20 minutes** for a novice. **Stop and re-triage if** alpha is constant *and* the palette has no duplicate-looking entries (details in the procedure below).

> [!question] Entry Prediction  
> A PNG is 100% transparent: every pixel has alpha 0. You open it in an image viewer and see nothing. Does that tell you the file's RGB values are all zero?  
> Commit to yes or no and give one reason before opening the answer.
>
> > [!check]- Answer & Why  
> > **No.** Alpha controls how much of a pixel's colour is *shown*. It does not erase the stored colour numbers. A viewer multiplies the colour by the opacity at display time; at alpha 0 the result is invisible whatever R, G, B hold. The numbers are still sitting in the decompressed data. The "Concrete" section below shows a real challenge that was solved this way.

---

### Concrete-to-Abstract Model

**Concrete case: ångstromCTF 2021, "Fish" (retired).** The challenge text says the fish dinner "has turned transparent." The public writeup (CTFtime writeup 27431) states the image appears completely transparent, that `pngcheck` and `strings` showed nothing useful, and that loading it in StegOnline and switching to the "Full Red" view (the writeup says Green or Blue also work) displayed the flag as readable text. The writeup gives no tool output beyond that, so this unit does not reproduce any.

Read that carefully for the lesson: the writeup shows RGB planes of a transparent image carried visible content. This is the opposite of the belief that transparent pixels carry nothing.

**A second real artifact, for contrast: San Diego CTF 2022, "Free Flag" (retired).** Per CTFtime writeup 34120, the first-row pixels have tiny values (for example `(3, 2, 1, 2)`, each channel 0 to 3), and the solver recovered text by building a lookup table from pixel value to character, not by taking LSBs. This shows the same idea from another side: the carrier is *the pixel value as a whole*, and your extractor parameters (here, "value → character map") come from observing the file, not from a default.

**Representational model: where each carrier lives, by PNG colour type.** Colour type is one byte in the IHDR chunk, at file offset 25 (8-byte signature, then 4 length + 4 type + 4 width + 4 height + 1 bit depth, then colour type).

| Colour type (IHDR byte) | Stored per pixel | Carriers that **exist** | Carriers **excluded** |
| --- | --- | --- | --- |
| 2 (RGB) | R, G, B | RGB LSB planes | alpha plane; palette; index stream |
| 6 (RGBA) | R, G, B, A | RGB LSB planes; **alpha LSB plane**; **RGB bytes under alpha 0** | palette; index stream |
| 3 (indexed) | one index | **index stream**; **palette entry values and order**; palette's per-entry transparency (the `tRNS` chunk) | per-pixel RGB LSB planes; per-pixel alpha plane |

**Invariant.** *The file's colour type decides which carrier classes can exist. Run only the extractors the colour type allows, and run all of them.*

(svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 250" role="img" aria-label="(svg_diagram) Colour type decides which carrier classes exist">  
<title>(svg_diagram) Colour type decides which carrier classes exist</title>  
<rect x="10" y="10" width="190" height="46" fill="none" stroke="currentColor" />  
<text x="105" y="38" text-anchor="middle" font-size="14" fill="currentColor">IHDR byte 25: colour type</text>  
<line x1="105" y1="56" x2="105" y2="80" stroke="currentColor" />  
<line x1="45" y1="80" x2="565" y2="80" stroke="currentColor" />  
<line x1="45" y1="80" x2="45" y2="100" stroke="currentColor" />  
<line x1="305" y1="80" x2="305" y2="100" stroke="currentColor" />  
<line x1="565" y1="80" x2="565" y2="100" stroke="currentColor" />  
<rect x="5" y="100" width="170" height="130" fill="none" stroke="currentColor" />  
<text x="90" y="122" text-anchor="middle" font-size="13" fill="currentColor">2 = RGB</text>  
<text x="90" y="150" text-anchor="middle" font-size="12" fill="currentColor">RGB LSB planes</text>  
<text x="90" y="190" text-anchor="middle" font-size="12" fill="currentColor">no alpha, no index</text>  
<rect x="215" y="100" width="180" height="130" fill="none" stroke="currentColor" />  
<text x="305" y="122" text-anchor="middle" font-size="13" fill="currentColor">6 = RGBA</text>  
<text x="305" y="150" text-anchor="middle" font-size="12" fill="currentColor">RGB LSB + alpha LSB</text>  
<text x="305" y="170" text-anchor="middle" font-size="12" fill="currentColor">+ RGB under alpha 0</text>  
<text x="305" y="205" text-anchor="middle" font-size="12" fill="currentColor">no palette, no index</text>  
<rect x="445" y="100" width="190" height="130" fill="none" stroke="currentColor" />  
<text x="540" y="122" text-anchor="middle" font-size="13" fill="currentColor">3 = indexed</text>  
<text x="540" y="150" text-anchor="middle" font-size="12" fill="currentColor">index stream + palette order</text>  
<text x="540" y="170" text-anchor="middle" font-size="12" fill="currentColor">+ tRNS per-entry alpha</text>  
<text x="540" y="205" text-anchor="middle" font-size="12" fill="currentColor">no per-pixel RGB or alpha</text>  
</svg>

---

### Worked → Faded Practice + Misconception Repair

**Environment (state this in your transcript first).** Base image: a pinned Debian or Kali image, as in earlier units. Packages: `python3` plus Pillow (`python3-pil` from Debian, or `pip install pillow` pinned to the version you record). Evidence mounted read-only, `sha256sum` before and after.

**Honesty note on the outputs below.** I could not download the retired challenge files in this session. The outputs below were *really run* on two small teaching samples I generated with a script (shown in full). They are **not** CTF artifacts and contain plain words, not flags. They ran on Ubuntu 24.04, Python 3.12.3, Pillow 13.0.0, not on a pinned Debian image, so record your own versions and expect the same logic, not necessarily identical warning text. Pillow printed deprecation warnings for `getdata()`; I suppressed them in the extractor.

**Free equivalents (labelled).** StegOnline (free web tool, used in the Fish writeup) and Stegsolve (free Java tool) view planes by eye. A Pillow script does the same reproducibly. All are free; none is licensed.

#### Worked example 1: transparent pixels hide data (RGBA, colour type 6)

**Step 1: read colour type, and why.** It costs one command and rules whole carrier classes in or out. Alternatives rejected: running a LSB extractor first (it ignores colour type and can mislead).

```
$ od -An -tu1 -j24 -N2 rgba_demo.png
    8   6
```

Bit depth 8, colour type 6 → RGBA. Carriers that exist: RGB LSB, alpha LSB, RGB under alpha 0. Palette and index stream are excluded.

**Step 2: look at alpha, and why.** If alpha is constant 255 there is no transparent region to hide data in. If it has 0 values, those pixels are suspect.

```
$ python3 probe_color.py rgba_demo.png
mode: RGBA size: (16, 2)
alpha extrema: (0, 255)
alpha==0 pixels: 16 of 32
distinct RGB among alpha==0: [(0, 0, 0), (45, 45, 45), (65, 65, 65), (69, 69, 69), (72, 72, 72), (76, 76, 76), (79, 79, 79), (80, 80, 80)]
```

**Decision.** An invisible region should be uniform: all `(0,0,0)` or all one colour. Here the alpha-0 pixels have **seven non-black distinct values**. That falsifies "transparent pixels carry nothing," and it is the artifact that triggers extraction.

**Step 3: extract in scan order, and why.** Scan order (row by row, left to right) is an extractor parameter, as you learned in `ch03.it01`. Start with the most common choice.

```
$ python3 extract.py rgba_demo.png
alpha0 red bytes: b'HELLO-ALPHA\x00\x00\x00\x00\x00'
printable prefix: b'HELLO-ALPHA'
```

**Plausibility check.** Printable ratio 100% on the prefix, followed by `\x00` padding that acts as a terminator. That is a pass.

#### Worked example 2: identical-looking palette entries (indexed, colour type 3)

**Step 1: colour type.**

```
$ od -An -tu1 -j24 -N2 pal_demo.png
    8   3
```

Colour type 3. Per-pixel RGB LSB is excluded: the pixel stores an *index*, and the colour comes from the table.

**Step 2: palette and index stream.**

```
$ python3 probe_color.py pal_demo.png
mode: P size: (16, 1)
first 4 palette entries: [(255, 0, 0), (255, 0, 0), (0, 0, 255), (0, 0, 255)]
index stream: [0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1]
RGB-rendered distinct colours: [(255, 0, 0)]
```

**Decision.** Entries 0 and 1 are the same red; 2 and 3 are the same blue. A viewer shows one red region. But the **index stream mixes 0 and 1**, a difference the screen never shows. Duplicate palette entries that are used in a pattern are the trigger.

**Step 3: extract the index stream (not the rendered colour).**

```
$ python3 extract.py pal_demo.png
index&1 bits: 0100100001101001
packed MSB-first: b'Hi'
```

**Why the wrong carrier fails.** Running the old RGB-LSB habit on the *rendered* image:

```
R LSBs: 1111111111111111
```

Every red value is 255, so every LSB is 1. The data is gone from view because rendering collapsed index 0 and index 1 into the same colour.

**Evidence preserved.**

```
e278ab07…e86b  rgba_demo.png   (same before and after)
96476758…b07d  pal_demo.png    (same before and after)
```

#### Faded step (your turn)

> [!question] Faded Step  
> A GIF's palette has these first entries: `0:(10,10,10)`, `1:(10,10,10)`, `2:(200,50,50)`, `3:(200,50,50)`. The index stream uses 0, 1, 2, 3 in an irregular pattern, and the image displays only two colours. Name (a) the carrier class you would extract, (b) one probe you would run first and why, and (c) the stop-and-re-triage condition.
>
> > [!check]- Answer & Why  
> > **(a)** The index stream (and, secondarily, the palette order). Rendered colours collapse to two, but the stream distinguishes four indices; that gap is where data can sit. **(b)** Count how often each index occurs and look at whether the 0/1 and 2/3 choices look patterned rather than structured like image content. This is a cheap, bounded read that decides whether extraction is worth running. **(c)** If every duplicate-looking pair is used in only one of its two indices (so the stream has no choice to encode), or there are no duplicates at all, the palette carries nothing and you move to the next carrier class in the sweep rather than keep trying parameters.

#### Misconception repair

**Wrong hypothesis 1:** "Fully transparent pixels carry no information."  
**Killed by:** dumping the RGB values of alpha-0 pixels (Worked example 1, Step 2) and finding **non-constant** values: seven distinct non-black values in the teaching sample, and, in the retired Fish challenge, a flag visible in the colour planes of an image that looks empty.  
**Why it feels true:** the screen shows nothing, so people equate "not displayed" with "not stored."

**Wrong hypothesis 2:** "Two identical-looking palette colours are the same entry."  
**Killed by:** printing palette entries and the index stream together (Worked example 2, Step 2). Entries 0 and 1 hold the same RGB but are different *indices*; the stream distinguishes them.  
**Why it feels true:** the viewer shows one colour, and people treat the displayed colour as the identity.

**Stop and re-triage if** alpha is constant *and* the palette has no duplicate-looking entries. At that point neither carrier exists in this file, so return to the sweep's earlier branch table (for example, trailing data after IEND, or text chunks) rather than guessing more parameters. A null result here is bounded by the probes you ran: write them in your coverage ledger.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> Explain, in two or three sentences, why an RGB-LSB extractor finds nothing in an indexed PNG even when the file does hide data. Name the numbers that are actually stored.
>
> > [!check]- Answer & Why  
> > In an indexed PNG each pixel stores an *index*, and colours come from a palette lookup. An RGB-LSB extractor on the rendered image reads the palette's colour values, and two different indices with identical colours produce identical LSBs, so the difference is erased (in the sample, every red LSB was 1). The hidden data sits in the index values or palette order, which only the index stream shows.

> [!question] Exit Check 2: Transfer  
> You receive `x.png`. Byte 25 of the file is `6`. `alpha extrema` prints `(255, 255)`. Which carrier classes from this unit are still possible, which are excluded, and what do you do next?
>
> > [!check]- Answer & Why  
> > Colour type 6 excludes palette and index stream. Constant alpha 255 means there are no transparent pixels, so "RGB under alpha 0" has no region to hide in; the alpha LSB plane carries nothing either, because a constant plane has no variation. What remains from this chapter is the RGB LSB planes from `ch03.it01`, so you run that extractor next, with the bounded parameter grid you already know. Record the alpha and palette probes in the coverage ledger as completed nulls.

---

### Retention Anchors

**Core primitives**

- Colour type is IHDR byte 25: `2` RGB, `3` indexed, `6` RGBA.
- Alpha 0 hides the pixel from view but does **not** zero its RGB bytes.
- In indexed files the stored pixel is an index; the palette maps it to a colour.

**Causal edges**

- Colour type → which carrier classes exist → which extractors are worth running.
- Rendering collapses duplicate palette colours → LSBs of rendered colour look identical → the difference lives only in the index stream.
- Non-constant RGB under alpha 0 → a region the viewer never shows but the file stores → extract in scan order and check printable ratio.

**Boundary conditions**

- Constant alpha plus no duplicate-looking palette entries means stop and re-triage (20-minute timebox).
- A null result covers only the probes you ran; log them.
- Retired artifacts cited: ångstromCTF 2021 Fish (CTFtime writeup 27431) and SDCTF 2022 Free Flag (CTFtime writeup 34120). The sample files and outputs above are my own teaching builds, labelled as such.

**Next:** `ch04.it01`, why pixel LSB does not survive JPEG.

## Chapter 3 Synthesis: Image Pixel Domain: LSB in Lossless Carriers

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["IHDR colour type, byte 25"] -->|"2 RGB, 6 RGBA"| B["Channel planes: R, G, B, A"]
  A -->|"3 indexed"| C["Index stream, not rendered colour"]
  A -->|"6 with alpha 0"| D["Hidden RGB under alpha 0"]
  B --> E["Bit planes 0 to 7: head vs tail vs vertical"]
  E --> F["Position of noise gives region and channel"]
  B --> G["Chi-square ratio: first 10%, last 10%, full"]
  G --> H["1.5 or less flag, 5 or more unequal, between inconclusive"]
  F --> I["Hypothesis: channel, scan, bit order, framing"]
  H --> I
  C --> I
  D --> I
  I --> J["Write parameter list and N"]
  J --> K["Own extractor: pixel outer loop, channel inner loop"]
  K --> L["Plausibility oracle: magic bytes, printable ratio, flag shape"]
  L -->|"pass"| M["Check whole output, compare extracted bytes"]
  L -->|"near miss"| N["One parameter slightly off: bit packing, half a byte"]
  N --> J
  L -->|"all N cells fail"| O["Report k of N, update ledgers, re-triage"]
  O --> A
  K -.->|"known-answer test fails 3 times"| P["2x2 image: embedder and extractor must agree"]
  P --> K
  H -.->|"smoothing, resize, grain give ratio near 1 with no payload"| Q["False flag: compare with a control"]
  E -.->|"hopper.png head 0.50, tail 0.49, nothing embedded"| R["Noise existing is not a payload"]
```

### Side-by-Side Discrimination Table

| Contrast | Choose A when | Choose B when | Failure mode to avoid |
| --- | --- | --- | --- |
| **Noise *existence* vs noise *position*** (bit planes) | A: never. Existence alone is not evidence. | B: plane 0 is noise-like only in a leading stretch (sequential), or along a row with rows repeating (tiled). | Reading a noisy plane as a payload. `hopper.png` scored head 0.50, tail 0.49 with nothing embedded. |
| **Bit-plane inspection vs χ² ratio** | Planes: first and cheap. They show *where* and *which channel* (R, G, B, A, planes 0 to 7). | χ²: you need a number per region (first 10%, last 10%, full). | Scoring only the full image. A prefix-only embed still gives large full-image values (184 / 152 / 121). |
| **Low ratio (≤ 1.5) vs high ratio (≥ 5)** | Low: a flag worth extracting from. | High: pairs are unequal, so the region looks natural. | Treating either as proof. Smoothing, resizing, grain or dither give a low ratio with no payload (gravel: 0.88 prefix, 1.46 full). A 256-byte payload is indistinguishable from the clean image. |
| **Declared length too big vs plausible length, low printable ratio** | Too big for the file: a wrong parameter (channel, scan, bit order or framing). | Plausible length but low printable ratio: bit packing. | Widening the grid at random instead of fixing the named parameter. |
| **Colour type 2 / 6 vs 3** (IHDR byte 25) | 2 or 6: carrier is the channel bytes. In 6, alpha 0 hides a pixel but does not zero its RGB. | 3: the stored pixel is an index. Rendering collapses duplicate palette colours, so the difference lives only in the index stream. | Extracting from rendered colours of an indexed file. `convert("RGB")` also silently drops alpha. |
| **Library or tool vs own extractor** | Tool: only when you can state which artifact justifies it. | Own byte-level extractor: the tool rejects the file, or header and file length disagree. | Tool roulette, running a tool with no stated reason. |
| **Zero-length / 50% printable output vs real null** | Real null: every one of the N cells ran and failed the same stated oracle. Report "k of N cells tried". | Not a null: an empty output (a zero byte can start a zero-filled stream) or a 50% printable near miss (often half a byte off). | Declaring "no payload" from one cell. A failed extraction never proves nothing is hidden. |

### Interleaved Practice Set

*Scenario files and numbers below are constructed for practice. They are not retired challenge artifacts.*

> [!question] **Problem 1: The noisy plane**  
> A truecolour PNG with an alpha channel (IHDR byte 25 = `6`) has an obviously noise-like plane 0 in R, G and B across the whole image. The alpha plane is constant. A teammate says: "Noisy LSB plane, so there's a payload. Run `zsteg`." What do you do instead, and in what order?
>
> > [!check]- Answer & Why
> >
> > 1. **Do not run the tool yet.** Noise existing is not the evidence. `hopper.png` had head 0.50 and tail 0.49 with nothing embedded. A tool run you cannot justify with an artifact is roulette.
> > 2. **Compare head vs tail vs vertical** in each of R, G and B plane 0, and check plane 1 too. Position carries the evidence. Uniform noise everywhere supports "natural or grain" more than "payload".
> > 3. **Score χ² on the first 10%, last 10% and full image,** with the last 10% as baseline. If first and full are both inconclusive, stop within the timebox and re-triage.
> > 4. **Alpha is constant**, so the alpha-carrier class is unpromising for now. Log that as a probe run, not as proof of absence.
> >
> > Common wrong answer: "the plane is noisy, so extract from it."

> [!question] **Problem 2: Reading the scores, then the header**  
> On another RGB PNG, χ² ratios are: first 10% = 1.1, last 10% = 6.3, full = 5.6. You extract sequentially from the first 10% region in R and read a 32-bit length header of about 3,000,000 bytes, but the whole file is ~40 KB. (a) What do the scores suggest? (b) What does the header tell you, and what is your next step?
>
> > [!check]- Answer & Why  
> > **(a)** The first 10% is at the flag level (≤ 1.5), the last 10% baseline is unequal (≥ 5), and the full image is dominated by the clean remainder. This pattern fits a prefix-only embed, which is why the prefix must be scored separately. It is still only a flag, not proof, so you need a control or baseline (the last 10% serves).
> >
> > **(b)** A declared length bigger than the file means a **wrong parameter**, not "no payload". Write the parameter list (channel, scan, bit order, framing) and its size N *before* running anything, then run each cell through one oracle with stated thresholds (magic bytes, printable ratio, flag shape). Pixel outer loop, channel inner loop. Report any miss as "k of N cells tried".

> [!question] **Problem 3: A grid with two odd cells**  
> You define a grid of 12 cells: channel {R, G, B} × bit order {MSB-first, LSB-first} × scan {row-major, column-major}. After running them: ten cells fail clearly; one produces a stream that starts with zero bytes, so its declared length is 0; one produces a plausible declared length with a 52% printable ratio. Your teammate says "zero length means the cell found nothing, and 52% is basically a hit, so submit." Respond.
>
> > [!check]- Answer & Why
> >
> > - **Zero length is not "nothing."** A zero byte can be the first byte of a zero-filled stream, so that cell stays unresolved rather than counting as a null.
> > - **52% is a near miss, not a hit.** Plausible length with a low printable ratio is the bit-packing signature, and near misses usually mean one parameter is slightly off (here by half a byte). Adjust the bit-packing or offset of that cell and re-run the oracle.
> > - Do **not** submit. One correct-looking stretch is not a pass: check the whole output against the oracle.
> > - If, after fixing, every cell has run with no pass, re-triage and update the ledgers. Report the result as "k of 12 cells tried", never "no payload".

> [!question] **Problem 4: Your own extractor keeps failing**  
> You wrote both an embedder and an extractor. The known-answer test fails 3 times. A colleague also reports that the re-encoded PNG hash on their machine differs from yours and wants to conclude the extraction is broken. What do you do?
>
> > [!check]- Answer & Why
> >
> > - After 3 failed known-answer tests, **shrink to a 2×2 image** where you can inspect every bit by hand.
> > - Check that embedder and extractor **agree on channel, scan, bit order and framing**, and that both use pixel outer loop, channel inner loop.
> > - Check for the `convert("RGB")` trap: it silently drops alpha, so an embedder that used RGBA and an extractor that converted to RGB disagree.
> > - **Do not compare PNG hashes across machines.** Compare the *extracted bytes*. A different PNG hash does not show a different payload.
> > - "One correct byte" is not a pass. Check the whole output.

### Novel Transfer Challenge

> [!question] **A tail-heavy transparent PNG**  
> You get a PNG (IHDR colour type `6`) of a logo on a transparent background. Rows in the bottom band of the image have alpha 0 but non-constant RGB values. Bit-plane 0 of R, G and B looks smooth in the top part of the image and noise-like only in that bottom band, and the rows in the band do not repeat. χ² ratios are: first 10% = 6.8 (unequal), last 10% = 1.2 (flag level), full = 5.2. Nobody tells you the embedding scheme.
>
> (a) A colleague concludes "the first 10% is unequal and the full image is ≥ 5, so it's clean." What is wrong with that reading? (b) Which of this chapter's assumptions about the baseline fails here? (c) Write your next steps, including what you will and will not claim at the end.
>
> > [!check]- Answer & Why  
> > **(a)** A high-looking score never proves a clean file, and a payload can sit somewhere other than the start. The last 10% is the one at the flag level, and the bit-plane picture independently puts the noise in the bottom band. Position carries the evidence, and here position points to the tail.
> >
> > **(b)** [Inference] The unit treats the last 10% as the *baseline*. That works when the payload is sequential from the start. If the payload sits at the tail, the baseline region is the one that is contaminated, so the usual reading of "last 10% ≈ 1 means clean" is reversed. This tail-payload case is a transfer of the method, not something the unit states directly.
> >
> > **(c)**
> >
> > 1. **Do not call it a payload yet.** Non-constant RGB under alpha 0 is a stored but invisible region, and noise there could also be leftover data from how the logo was made. It could be natural, as with `hopper.png`'s noise with nothing embedded. Compare against a control or a region you have reason to think is clean.
> > 2. **Write the parameter list and N before extracting:** channel {R, G, B} × bit order × scan, plus framing. Also check plane 1 for the same pattern, since a second plane with the same pattern means two low bits are used.
> > 3. **Extract with your own byte-level extractor** over the band in scan order, pixel outer loop, channel inner loop. Verify the extractor on a 2×2 known-answer image first.
> > 4. **Judge every cell with one oracle** (magic bytes, printable ratio, flag shape).
> > 5. **Report honestly.** A pass means the whole output checks out. If all N cells fail, report "k of N cells tried", log the probes you ran in the coverage ledger, and re-triage. Do not write "nothing hidden".


# JPEG and the Lossy Domain

## Why Pixel LSB Does Not Survive JPEG

## Why Pixel LSB Does Not Survive JPEG

**Label: mixed.** I ran every number and output below in this session. Items I could not run are marked [Unverified] or [Inference] at the start of the sentence. The status box in the Advance Organizer lists the gaps.

### Advance Organizer

**Where this fits.** In chapter 3 you wrote an extractor that reads bit 0 of each pixel channel value and packs the bits MSB-first. It works on lossless carriers. Chapter 4 asks what happens when the carrier is a JPEG. This unit gives the first stated reason in the sweep for *not* running a pixel-LSB extractor on a received JPEG.

**Refreshers (one sentence each).**

- *ch00.it05:* a signal is a sum of sine waves, and an FFT reports how much of each is present.
- *ch03.it01:* LSB replacement overwrites bit 0 of channel values, and the extractor reads those bits back in the same scan order and channel order.

**The decision this unit teaches:**

| Item | Content |
| --- | --- |
| Triggering artifact | `file` and the first bytes say JPEG (`ff d8 ff`), and the question is "should I run a pixel-LSB extractor on this?" |
| Alternatives rejected | (1) Decode to pixels and run your extractor. (2) Convert to PNG and run `zsteg`. Both only read the decoder's *output*, which is built from rounded numbers. |
| Why | Rounding happens before the file is stored. Pixel LSBs written before that point are not stored. |
| Timebox (novice) | 25 min. |
| Stop and re-triage if | The round-trip experiment does **not** corrupt the payload. Recheck that the encoder actually recompressed (see Exit Check, Q3). |

> [!warning] Status box: what is and is not verified
>
> - **Observed (ran it):** Ubuntu 24.04.5 sandbox, Python 3.12.3, Pillow 13.0.0, numpy 2.5.4, scipy 1.18.1. Pillow reports its JPEG library as "6.2".
> - **Deviation from "real artifacts only":** I did not find and verify a retired, archived challenge file. The sample is a lab image generated from seed `1234`, so every byte is regenerable. The payload `LAB-PAYLOAD: LSB demo` is my own string, not a flag. If you supply a retired challenge archive, the same sweep applies to it.
> - [Unverified] A Debian or Kali run. I did not run one, and I do not know the package versions you would get. JPEG byte counts and hashes may differ across libjpeg builds.
> - Every tool used is free (Pillow, numpy, scipy). Nothing here needs licensed software.

**Run record (reproducible, read-only mount):**

```bash
# Base image: debian:bookworm-slim, pinned by digest after your first pull
#   docker pull debian:bookworm-slim
#   docker image inspect debian:bookworm-slim --format '{{index .RepoDigests 0}}'
# Packages: python3-pil python3-numpy python3-scipy  -> record YOUR versions:
#   dpkg -l python3-pil python3-numpy python3-scipy
sha256sum lab/*.py                    # before
docker run --rm -v "$PWD/lab:/lab:ro" debian:bookworm-slim bash -c \
 'apt-get update -qq && apt-get install -y -qq python3-pil python3-numpy python3-scipy \
  && python3 /lab/lsb_roundtrip.py && python3 /lab/dct_demo.py'
sha256sum lab/*.py                    # after: must match
```

The scripts write nothing to disk. The first 16 hex characters of my script hashes were `ce78132fbbaac6c2` (`lsb_roundtrip.py`) and `b08aa84c2eeec883` (`dct_demo.py`). These only match if you copy the scripts byte for byte.

---

> [!question] Entry Prediction  
> You embed a short text in the red-channel LSBs of a PNG, and your extractor recovers it. You then save that image as a JPEG at quality 95, decode it back to pixels, and run the *same* extractor.  
> Predict: (a) payload intact, (b) a few bits wrong, or (c) unrecognisable. Roughly what fraction of the payload bits do you expect to be wrong?
>
> > [!check]- Answer & Why  
> > Observed: (c). About 47.7% of the 176 payload bits flipped. That is close to the 50% you would get from a coin flip. The reasons are in the next section. Even a correct (b) guess would have been informative: a *few* flipped bits would have meant a partly working channel, and none was observed.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the rounding analogy.** Suppose you hide a message in the last decimal digit of a column of lengths (12.3 vs 12.4). Someone then saves the sheet after rounding every value to the nearest 0.5. The last digits are gone, and what remains is determined by the rounding, not by your digits. JPEG does something like this, but it rounds a *re-expressed* version of the pixels, not the pixels themselves.

**Three new terms, defined before use:**

1. **8x8 block DCT.** The image is cut into 8×8 tiles of 64 pixels. For each tile, a *discrete cosine transform* (DCT) re-expresses the 64 pixel values as 64 weights. Each weight says how much of one fixed wave pattern the tile contains. This is your ch00 idea (a sum of sine waves) applied across space. The top-left weight is the tile's average brightness (the *DC* value). Weights further right or down measure finer and finer detail.
2. **Quantisation.** Each of the 64 weights $c$ is divided by its own table entry $Q$ and rounded to an integer: $q = \operatorname{round}(c/Q)$. The decoder multiplies back, $\hat c = q \cdot Q$. The rounding error in $\hat c$ is up to $Q/2$ per weight. This is the lossy step.
3. **Quantised coefficient.** The integer $q$. These integers are what the file stores, losslessly packed into the entropy-coded scan after the marker segments you met in CTF01.

```mermaid
flowchart LR
  A["Pixels: 8x8 tile<br/>(your LSB edits live here)"] --> B["DCT: 64 frequency weights c"]
  B --> C["Divide by table Q, round<br/>q = round(c / Q)"]
  C --> D["Entropy-coded scan in the .jpg<br/>(stores the integers q)"]
  D --> E["Decoder: c-hat = q x Q"]
  E --> F["Inverse DCT: pixels again"]
  C -. "information destroyed here" .-> X["rounding error up to Q/2"]
```

**Representational: the real quality-75 table** (as stored by Pillow, observed). Read the numbers, not the diagram:

```
[[ 8  6  5  8 12 20 26 31]
 [ 6  6  7 10 13 29 30 28]
 [ 7  7  8 12 20 29 35 28]
 [ 7  9 11 15 26 44 40 31]
 [ 9 11 19 28 34 55 52 39]
 [12 18 28 32 41 52 57 46]
 [25 32 39 44 52 61 60 51]
 [36 46 48 49 56 50 52 50]]
```

The small steps are top-left (coarse structure, kept finely). The big steps are bottom-right (fine detail, kept coarsely). The smallest half-step in the table is $5/2 = 2.5$.

**Abstract invariant.** After quantisation, a tile is described only by the integers $q$. Decoded pixels are a function of those integers, and any pixel change too small to move a coefficient across a rounding boundary leaves $q$ unchanged. The coefficient $q$ is therefore the stable layer.

### Worked Example (Complete): One Tile, Step by Step

Script `dct_demo.py` builds a 64×64 **grayscale** version of the lab cover. Grayscale isolates quantisation from colour handling. It takes tile (0,0), toggles the LSB of some pixels like an LSB payload would, and compares quantised coefficients. The full scripts are at the end of this section.

**Step 1: perturb.** The script toggles bit 0 on 34 of the 64 pixels. Each changed pixel moves by exactly 1. *Why 34 and not 64:* roughly half the pixels already had the right bit, as in the RGB run, where only 93 of 4,096 pixels changed to carry 176 bits.

**Step 2: transform both versions.** The largest change in any one DCT weight was **2.13**. *Why this is small:* the DCT used is orthonormal, so it conserves total squared change. The pixel change has total squared size 34, spread over 64 weights, so each weight moves about $\sqrt{34/64} \approx 0.73$ on average [Inference: derived from energy conservation; I checked only the maximum, 2.13].

**Step 3: quantise both.** Observed: quantised coefficients that differ between cover tile and perturbed tile: **0 of 64**. Nonzero quantised coefficients in the cover tile: **9 of 64**. The other 55 weights round to 0 whatever you do to them within about ±2.

**Step 4: read the block.** The DC integer is -41 and its step is 8, so $c \approx -328$. For this transform, $c = 8 \times (\text{mean} - 128)$, which puts the tile mean near 87. That agrees with the cover formula $80 + 1.2x + 0.8y$ averaged over the tile (about 87).

**Causal rationale.** A ±1 pixel perturbation is noise spread across all frequencies. Each frequency's share is smaller than the rounding granularity, so it vanishes at the `round()` step.

> [!warning] Boundary condition (do not over-read this)  
> "Smaller than half a step" is a *typical-case* argument, not a guarantee. A weight sitting close to a rounding boundary can flip. I tested one tile here. The whole-image result in the next section is the stronger evidence.

> [!example]- `lsb_roundtrip.py` (61 lines; full script, run once, output below)
>
> 
>
```python
import numpy as np
from PIL import Image
import io, hashlib, PIL
print("Pillow", PIL.__version__, "| numpy", np.__version__)

rng = np.random.default_rng(1234)           # deterministic cover
H, W = 64, 64
yy, xx = np.mgrid[0:H, 0:W]
base = (80 + 1.2*xx + 0.8*yy)[..., None] + np.array([0, 20, 40])
cover = np.clip(base + rng.normal(0, 6, (H, W, 3)), 0, 255).astype(np.uint8)

PAYLOAD = b"LAB-PAYLOAD: LSB demo"            # our own lab string, not a challenge flag

def bits_msb_first(data):
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))   # MSB-first

def embed(img, payload):
    framed = bytes([len(payload)]) + payload                    # 1-byte length header
    bits = bits_msb_first(framed)
    out = img.copy()
    flat = out[:, :, 0].reshape(-1)                             # R channel, row-major
    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits         # replace bit 0
    out[:, :, 0] = flat.reshape(H, W)
    return out

def extract(img):
    flat = img[:, :, 0].reshape(-1)
    lsb = (flat & 1).astype(np.uint8)
    n = int(np.packbits(lsb[:8])[0])                            # length header
    n = min(n, (len(lsb) - 8) // 8)
    return n, np.packbits(lsb[8:8 + 8*n]).tobytes()

def roundtrip_jpeg(img, q):
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="JPEG", quality=q)
    jpg = buf.getvalue()
    return np.array(Image.open(io.BytesIO(jpg)).convert("RGB")), jpg

stego = embed(cover, PAYLOAD)
nbits = 8 * (1 + len(PAYLOAD))

print("payload bytes:", len(PAYLOAD), "| bits embedded:", nbits)
print("pixels changed by embedding:", int((stego != cover).any(axis=2).sum()), "of", H*W)

# 1. PNG round trip (lossless control)
buf = io.BytesIO(); Image.fromarray(stego).save(buf, format="PNG")
png_back = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
print("\n[PNG round trip] identical pixels:", np.array_equal(png_back, stego))
n, got = extract(png_back); print("  header n =", n, "| extracted =", got)

# 2. JPEG round trips
for q in (100, 95, 75):
    back, jpg = roundtrip_jpeg(stego, q)
    n, got = extract(back)
    lsb_orig = (stego[:, :, 0].reshape(-1) & 1)[:nbits]
    lsb_back = (back[:, :, 0].reshape(-1) & 1)[:nbits]
    ber = float((lsb_orig != lsb_back).mean())
    print(f"\n[JPEG q={q}] jpeg bytes: {len(jpg)} | magic: {jpg[:3].hex()} | sha256[:12]: {hashlib.sha256(jpg).hexdigest()[:12]}")
    print(f"  header n = {n} | first 16 extracted bytes = {got[:16]!r}")
    print(f"  fraction of the {nbits} payload bits that flipped: {ber:.3f}")
    print(f"  mean |pixel change| (R channel): {np.abs(back.astype(int)-stego.astype(int))[:,:,0].mean():.2f}")
```

> [!example]- `dct_demo.py` (51 lines; full script)
>
> 
>
```python
import numpy as np, io
from PIL import Image
from scipy.fft import dctn

rng = np.random.default_rng(1234)
H, W = 64, 64
yy, xx = np.mgrid[0:H, 0:W]
gray = np.clip(80 + 1.2*xx + 0.8*yy + rng.normal(0, 6, (H, W)), 0, 255).astype(np.uint8)

def jpeg(arr, q):
    b = io.BytesIO(); Image.fromarray(arr, "L").save(b, format="JPEG", quality=q); return b.getvalue()

im = Image.open(io.BytesIO(jpeg(gray, 75)))
Q = np.array(im.quantization[0]).reshape(8, 8)
print("Quantisation table as stored (quality 75):"); print(Q)

# one block: cover vs LSB-flipped copy (a +-1 pixel change pattern like LSB replacement)
blk = gray[0:8, 0:8].astype(float)
rs = np.random.default_rng(7)
flip = rs.integers(0, 2, (8, 8))                       # which pixels get their LSB toggled
stego_blk = np.where(flip == 1, (gray[0:8, 0:8] ^ 1), gray[0:8, 0:8]).astype(float)

def coeffs(b): return dctn(b - 128, type=2, norm="ortho")   # 2-D DCT-II, JPEG level shift
c_cov, c_ste = coeffs(blk), coeffs(stego_blk)
q_cov, q_ste = np.rint(c_cov / Q).astype(int), np.rint(c_ste / Q).astype(int)

print("\nBlock (0,0): pixels changed by LSB toggling:", int((blk != stego_blk).sum()), "of 64, each by exactly 1")
print("Largest |coefficient change| caused by that toggling:", round(float(np.abs(c_ste - c_cov).max()), 2))
print("Smallest half-step (Q/2) in the table:", Q.min() / 2)
print("\nQuantised coefficients, cover block:"); print(q_cov)
print("Quantised coefficients, LSB-toggled block:"); print(q_ste)
print("Quantised coefficients that differ:", int((q_cov != q_ste).sum()), "of 64")
print("Nonzero quantised coefficients in cover block:", int((q_cov != 0).sum()), "of 64")

# what survives: re-derive quantised coefficients from the DECODED jpeg, then recompress at same quality
def all_q(arr, Q):
    out = []
    for r in range(0, H, 8):
        for c in range(0, W, 8):
            out.append(np.rint(coeffs(arr[r:r+8, c:c+8].astype(float)) / Q).astype(int))
    return np.array(out)

g1 = np.array(Image.open(io.BytesIO(jpeg(gray, 75))))           # generation 1 decoded
g2 = np.array(Image.open(io.BytesIO(jpeg(g1, 75))))             # generation 2 decoded
q_orig = all_q(gray, Q)       # coefficients the encoder would quantise from the original
q_g1, q_g2 = all_q(g1, Q), all_q(g2, Q)
print("\nAll 64 blocks x 64 coefficients = 4096 values")
print("Original-pixels vs decoded gen-1: identical quantised coeffs:", int((q_orig == q_g1).sum()), "of", q_orig.size)
print("Decoded gen-1 vs decoded gen-2 (same quality again): identical:", int((q_g1 == q_g2).sum()), "of", q_g1.size)
print("Distance of gen-1 coefficients from an exact integer multiple of Q (max, in step units):",
      round(float(np.abs(np.vstack([coeffs(g1[r:r+8,c:c+8].astype(float))/Q for r in range(0,H,8) for c in range(0,W,8)]).reshape(-1,8,8) - q_g1).max()), 3))
```

### Observed Output: The Round Trip

Observed output of `lsb_roundtrip.py` (Ubuntu 24.04.5 sandbox):

```
Pillow 13.0.0 | numpy 2.5.4
payload bytes: 21 | bits embedded: 176
pixels changed by embedding: 93 of 4096

[PNG round trip] identical pixels: True
  header n = 21 | extracted = b'LAB-PAYLOAD: LSB demo'

[JPEG q=100] jpeg bytes: 4146 | magic: ffd8ff | sha256[:12]: 68c56179f8d2
  header n = 50 | first 16 extracted bytes = b'g+4\xd4\x15\xc1Ow\xb2\xd9\x99\xc8\x1c\xcb\xef$'
  fraction of the 176 payload bits that flipped: 0.528
  mean |pixel change| (R channel): 4.11

[JPEG q=95] jpeg bytes: 2223 | magic: ffd8ff | sha256[:12]: c084f3a8b3b0
  header n = 195 | first 16 extracted bytes = b'\xe7\x83Hl\x8b\x9c\xbc`\x8b\xb0a8\xfe7s:'
  fraction of the 176 payload bits that flipped: 0.477
  mean |pixel change| (R channel): 4.62

[JPEG q=75] jpeg bytes: 1024 | magic: ffd8ff | sha256[:12]: 872ac13b065f
  header n = 80 | first 16 extracted bytes = b'\x8e\x98L\x1cm0A^\xd1\x06\xeeX\ro\xbfI'
  fraction of the 176 payload bits that flipped: 0.472
  mean |pixel change| (R channel): 4.87
```

The `header n` values (50, 195, 80) are the extractor reading garbage as a length. The PNG control shows the extractor is correct. Only the lossy step changed.

### First-Principles Mechanism & Misconceptions

**Two effects, same conclusion.** Decoded pixels are *not* the pixels you wrote:

1. **The payload's signature is erased.** The ±1 edits are tiny noise spread across all 64 weights, and rounding removes most of it (0 of 64 changed in the tile above).
2. **The pixels are rebuilt from rounded numbers.** The decoder's output differs from the original by about 4–5 grey levels on average (observed 4.11 to 4.87 across q=100 to 75), roughly five times bigger than the ±1 LSB signal. A pixel's bit 0 is therefore effectively unrelated to what you embedded, and about half the bits flip.

> [!question] Misconception 1: Predict → Refute → Repair  
> **Predict:** "Converting PNG → JPEG → PNG preserves an LSB payload, because I'm only changing the file format."  
> What single observation would refute this?
>
> > [!check]- Answer & Why  
> > **Refute:** the extractor returning garbage after the round trip. Observed: 47.2% to 52.8% bits flipped, which is chance level.  
> > **Repair:** "File format" is not the variable. The variable is *whether a rounding step sits between the write and the read*. PNG has none (observed `identical pixels: True`). JPEG does.

> [!question] Misconception 2: Predict → Refute → Repair  
> **Predict:** "JPEG is just PNG with a smaller file." What does the mean pixel change in the output say about that?
>
> > [!check]- Answer & Why  
> > **Refute:** PNG decoded back to identical pixels. JPEG changed R-channel pixels by about 4.1 to 4.9 on average. A format that returns different pixels is not the same data in a smaller box.  
> > **Repair:** PNG stores pixels exactly. JPEG stores quantised block coefficients and rebuilds approximate pixels from them.

**What *does* survive.** Grayscale run, 64 blocks × 64 coefficients = 4,096 values (observed, `dct_demo.py`):

| Comparison | Identical quantised coefficients |
| --- | --- |
| Re-quantised from original pixels vs from decoded generation 1 | 4,089 of 4,096 |
| Decoded generation 1 vs decoded generation 2 (same quality again) | 4,096 of 4,096 |

Coefficients recomputed from decoded pixels landed within 0.16 of an exact integer (in step units). [Inference] The 7 mismatches in the first row likely come from my floating-point DCT differing from libjpeg's integer DCT at rounding ties. I did not verify this.

**Boundary conditions I tested or could not:**

- Higher quality does not rescue the pixel payload. At q=100 with 4:2:0 colour sampling, 52.8% of bits flipped. With `subsampling=0` (4:4:4, no colour downsampling), 38.1% flipped and the extracted bytes were still garbage (`b'=\xb5A\xbbPA\x83\xd1...'`). [Inference] The remaining damage comes from colour conversion and rounding. I did not isolate that. This was a single 176-bit sample.
- [Unverified] Flat or low-detail images. I only tested one noisy-gradient cover.

---

### Contrasting Cases

| Case | What was written, and where | Result (observed unless marked) | Why |
| --- | --- | --- | --- |
| A. PNG control | Payload in pixel LSBs, lossless save | Intact, `identical pixels: True` | No rounding between write and read |
| B. JPEG q=95 or q=75 | Same payload, JPEG round trip | 47.7% / 47.2% of bits flipped | Rounding step plus rebuilt pixels |
| C. JPEG q=100, 4:4:4 | Same payload | 38.1% of bits flipped, garbage | Still not clean; best case tested |
| D. **Non-example:** grayscale gen-1 → gen-2 | No pixel payload at all | 4,096/4,096 coefficients identical | The coefficient layer is stable under repeat compression |
| E. **Non-example** (logical, not run) | [Inference] A JPEG decoded to PNG, *then* LSB-embedded, and no lossy step after | Pixel LSB is legitimate here | The payload was written after the last rounding |

Case E is why the decision is "where was the payload written relative to the lossy step?" and not "is it JPEG?". Case D is why the next unit looks inside the file at the integers, not at the decoded pixels.

### Sweep Position and Cost/Yield

For a file that `file` and magic bytes confirm is JPEG (stated reason before each probe):

| Order | Probe | Reason to run it | Cost |
| --- | --- | --- | --- |
| 1 | `file`, first bytes | Type vs extension: the extension can lie | seconds |
| 2 | `exiftool`, `strings` (incl. UTF-16LE) | Metadata and APPn/COM carriers survive any recompression | seconds |
| 3 | Bytes after `ff d9` (EOI) | Appended data sits outside the scan | seconds |
| 4 | **Pixel-LSB extractor on decoded pixels** | **Only if step 1 shows the real type is lossless (PNG or BMP misnamed) or case E applies** | minutes, low yield on a true JPEG |

A null result from step 4 on a true JPEG only means "not in decoded pixel LSBs," bounded by the probes actually run. It does not mean "nothing hidden."

### Exit Check (Unassisted Production)

> [!question] Q1: Mechanism recall  
> In three sentences, explain why an LSB payload written in pixels does not survive a JPEG round trip. Use the words *block*, *quantisation*, and *coefficient*.
>
> > [!check]- Answer & Why  
> > Pixels are grouped into 8×8 blocks and re-expressed as 64 frequency weights. Each weight is divided by a table entry and rounded (quantisation), so the ±1 LSB edits, which are spread thin across all weights, mostly vanish and the decoder rebuilds pixels about 4–5 levels away from the originals. The stored integers (quantised coefficients) are the layer that persists. This answer needs the *why*: rounding destroys the signal first, then the rebuild buries what is left.

> [!question] Q2: Discrimination  
> Three files arrive: (a) a PNG renamed `photo.jpg`, (b) a true JPEG (`ff d8 ff`), (c) a PNG made by decoding a JPEG and then embedding LSBs. For each, say whether a pixel-LSB extractor is a justified early probe, with one reason.
>
> > [!check]- Answer & Why  
> > (a) Yes. Magic bytes decide, and it is a lossless PNG, so pixel LSB is on the table. (b) No, not as an early probe. Run the cheap container probes first. (c) Yes. The payload was written after the last lossy step, so LSBs are intact. The test is the position of the write relative to the rounding.

> [!question] Q3: Novel transfer  
> You run the round trip on a new image and your extractor returns the payload intact. What do you check before concluding "LSB survives JPEG"? When do you stop?
>
> > [!check]- Answer & Why  
> > Check that recompression really happened: the output starts with `ff d8 ff`, its size differs from the PNG's, and mean pixel change is above zero (we saw about 4–5). Also check for a lossless-mode flag or a copy instead of a re-encode. Stop and re-triage if after these checks the output pixels are identical to the input. That is the timebox's trigger: the encoder did not recompress.

> [!question] Q4: Spiral link (ch00.it05 and ch03.it01)  
> Using the "sum of sine waves" idea, why did random ±1 pixel toggling change all 64 weights a little, not a few weights a lot? And what in your ch03 extractor would you have to change to read the payload back after JPEG? (Hint: the answer is not a parameter.)
>
> > [!check]- Answer & Why  
> > Random pixel noise has no preferred pattern, so it contains every frequency in roughly equal measure. With an orthonormal transform the total squared change is conserved, 34 across the block, which averages about 0.53 per weight. Nothing in the extractor's *parameters* (channel, scan order, bit order) can fix this. The signal is gone, not scrambled. You would need to read the stored coefficient integers instead, which is the next unit's job.

### Retention Anchors

- **Primitives:** 8×8 block → DCT (64 frequency weights) → divide by $Q$ and round → quantised coefficient integers stored in the scan.
- **Causal edges:** rounding erases ±1 pixel edits → decoder rebuilds pixels about 4–5 levels away → extracted bits ≈ coin flip. Repeat compression leaves the integers unchanged (4,096/4,096).
- **Refuted:** "PNG→JPEG→PNG preserves LSB" (killed by garbage output, ≈47% flipped). "JPEG is smaller PNG" (killed by PNG identical vs JPEG about 4.1–4.9 mean change).
- **Decision rule:** ask where the payload was written relative to the last lossy step, then run cheap container probes before any pixel extractor on a true JPEG.
- **Open item:** supply a retired, archived challenge file to replace the lab sample.
- **Next:** ch04.it02 reads the stored coefficients directly, where hiding actually works in the lossy domain.

## Coefficient-Domain Embedding Families and Their Signals

## Coefficient-Domain Embedding Families and Their Signals

### Advance Organizer

**Where you are.** Chapter 4 (JPEG and the Lossy Domain), unit 22 of 36. In the bounded sweep you already have the structure probes behind you: signature and type, metadata, strings, and nothing hiding after the end-of-image marker `FFD9`. This unit adds the first *statistical* probe that works inside a JPEG.

**Two refreshers.**

- ch04.it01: JPEG rounds frequency numbers (quantisation), which erases pixel LSBs, so JPEG-aware tools write into the numbers that survive the rounding.
- ch03.it03: LSB replacement equalises the counts of paired values $(2k, 2k+1)$, and a chi-square statistic scores how equal they are.

**Terms you need, defined once.**

- A JPEG stores each 8×8 pixel block as 64 integers called **coefficients**. Each one says how much of one wave pattern is in the block.
- Slot 0 is the **DC** coefficient (the block's average brightness). The other 63 are **AC** coefficients.
- Most AC coefficients are 0 or ±1.
- A **coefficient histogram** is a count of how many AC slots in the whole image hold each value. We read the bins $-4 \dots +4$.

**Problem solved.** A JPEG arrives with nothing in its structure. You need a one-minute probe that tells you whether to look harder inside the coefficients, and you must know what that probe cannot tell you. Every probe starts with a stated reason: *"Because ⟨artifact⟩, I run ⟨probe⟩, expecting outcome A, B or C."* A probe run without that line is the roulette signature.

> [!question] Entry Prediction  
> A tool overwrites the LSB of AC coefficients with payload bits, skipping the values 0 and 1. It embeds 2,400 bytes. You compare the stego JPEG with its clean twin (the same photo, no payload).  
> (a) Does the ch03.it03 pair test on **decoded pixels** score the two files differently?  
> (b) In the coefficient histogram, which bins trade counts with each other, and does the bin for $+1$ move?
>
> Commit to an answer before opening the check.
>
> > [!check]- Answer & Why  
> > (a) No. Both files score the same, within about 1%. A coefficient edit is spread across all 64 pixels of the block as small fractional shifts, then rounded. It never produces the "pair of pixel values becomes equal" pattern the pixel test looks for.  
> > (b) The pairs $(2k, 2k+1)$ trade counts, such as $(-2,-1)$ and $(2,3)$. The tool skips 0 and 1, so the 0 bin and the $+1$ bin never move. The $-1$ bin does move, because $-1$ is not skipped, so the histogram loses its left-right mirror symmetry around 0. Both are measured below.

---

### Concrete-to-Abstract Model

#### Concrete: what a clean histogram looks like

The cover is a 512×512 public-domain NASA photo saved as JPEG at quality 75, which gives 4,096 blocks and $4096 \times 63 = 258{,}048$ AC slots. Observed counts, all AC-luma:

| bin | −4 | −3 | −2 | −1 | 0 | +1 | +2 | +3 | +4 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cover.jpg | 1084 | 1726 | 3231 | 9994 | 216148 | 9834 | 3267 | 1720 | 1095 |

Three properties of the clean file matter later:

1. The 0 bin dominates (83.8% of slots).
2. Counts fall steadily away from 0.
3. The left and right sides mirror each other: $-1$ is 9994 and $+1$ is 9834.

#### Representational: four rules, four footprints

| Family | Rule (what the tool does) | What it conserves | Footprint in the histogram |
| --- | --- | --- | --- |
| **JSteg** | Overwrites the LSB of every AC coefficient except 0 and 1, in order | The sum of each pair $(2k,2k+1)$ | Pair equalisation; mirror symmetry broken at $\pm1$, $\pm2$ |
| **F5** | Lowers a coefficient's *magnitude* by 1 to flip its parity. A coefficient that reaches 0 ("shrinkage") is skipped and the bit is re-embedded | Nothing | 0 bin grows, $\pm1$ bins shrink |
| **steghide** | Swaps coefficient *values* between positions, chosen by a matching algorithm | Bin counts (a swap only permutes values) | Almost none |
| **OutGuess** | Embeds at key-chosen random positions, then uses the leftover coefficients to repair the histogram | Bin counts, approximately | Almost none |

```mermaid
flowchart TD
  A["AC-luma histogram, bins -4..+4"] --> B{"Mirror-symmetric about 0?<br/>z = (L-R)/sqrt(L+R) for v=1,2"}
  B -- "|z| > 4 at v=1 or v=2" --> C["Pair equalisation or magnitude shrinkage<br/>JSteg-style or F5-style: coefficient-domain payload likely"]
  B -- "|z| <= 4" --> D{"Clean twin available?"}
  D -- "yes: compare bins" --> E["0 bin up and +-1 down: F5-style<br/>Bins identical: steghide/OutGuess-class OR clean"]
  D -- "no" --> F["First-order null. NOT clean.<br/>Log the bounds, fall through to the passphrase-gated probe"]
  E --> F
```

**Invariant.** Every coefficient-domain rule is bookkeeping on histogram bins. The signal sits in whichever bin counts the rule does *not* conserve. A rule that conserves all of them (swap, repair) leaves nothing for a first-order histogram to see.

---

### Worked → Faded Practice + Misconception Repair

#### Provenance and environment (read before trusting any number)

> **Provenance.** I did not fetch a retired CTF challenge for this unit. The artifact is a lab pair built from `skimage.data.astronaut()`, a NASA photo in the public domain, so the ground truth is known. Before this becomes a graded task, swap in a retired challenge JPEG and re-record the transcript `[Unverified: no specific retired JPEG using these tools was located]`.  
> **Environment.** Everything below was observed on Ubuntu 24.04.5 LTS, not on your pinned Debian/Kali image. Package names are the same. Re-run in your pinned image and treat *your* transcript as the unit of record. Your cover hash may differ if your libjpeg build differs.  
> **Free equivalents.** Everything here is free (`steghide`, `outguess`, Python packages). No licensed tool is needed.

**Build the lab** (observed versions: steghide 0.5.1-15, outguess 1:0.4-2, Python 3.12.3, jpeglib 1.0.2, numpy 2.5.4, Pillow 13.0.0.post1, scikit-image 0.26.0, scipy 1.18.1):

```bash
apt-get install -y steghide outguess
pip install --break-system-packages jpeglib scikit-image numpy pillow scipy

python3 - <<'EOF'
from skimage import data; from PIL import Image
Image.fromarray(data.astronaut()).save("cover.jpg", quality=75, subsampling=0)
import random; random.seed(1)
w="the quick brown fox jumps over lazy dog field notes lab payload sample text".split()
open("short.txt","w").write(" ".join(random.choice(w) for _ in range(30))[:200])
open("long.txt","w").write(" ".join(random.choice(w) for _ in range(1500))[:6000])
EOF
head -c 2400 long.txt > mid.txt
sha256sum cover.jpg                  # before: record it
```

```text
5a03c6cfec5ef0e42bb6a734ab6c8015b728ccd412d07ebffbcb0738fe748574  cover.jpg
```

```bash
steghide embed -cf cover.jpg -ef mid.txt -sf st_mid.jpg -p lab -f     # also short.txt -> st_short.jpg, long.txt -> st_long.jpg
outguess -k lab -d mid.txt cover.jpg og_mid.jpg
```

```text
Correctable message size: 19920 bits, 48.38%
Total bits changed: 18524 (change 9487 + bias 9037)
Writing og_mid.jpg....
```

OutGuess refused the 6,000-byte payload. It printed `Extracting usable bits: 41177 bits`, then `steg_embed: message larger than correctable size 48000 > 19920`, exited with code 1, and left a 0-byte file. It reserves about half its capacity to repair the histogram.

JSteg and F5 are not in the Debian/Ubuntu archive, so `sims.py` is my own minimal re-implementation. It is not the original tools: AC-luma only, sequential order, raw (unencrypted) ASCII payload, no matrix encoding for F5. Read it, do not write it:

```python
# sims.py — lab re-implementations (NOT the original tools). AC-luma only, sequential order.
import numpy as np, jpeglib
def bits_of(path):
    b = open(path,'rb').read()
    return [(byte >> (7-i)) & 1 for byte in b for i in range(8)]   # MSB-first
def jsteg(cover, payload, out):
    j = jpeglib.read_dct(cover); c = j.Y.copy()
    flat = c.reshape(-1, 64)                      # one row per block; index 0 = DC
    bits = bits_of(payload); k = 0
    for blk in range(flat.shape[0]):
        for z in range(1, 64):
            v = int(flat[blk, z])
            if v in (0, 1): continue              # JSteg skips 0 and 1
            if k >= len(bits): break
            flat[blk, z] = (v & ~1) | bits[k]; k += 1
        if k >= len(bits): break
    j.Y = flat.reshape(c.shape); j.write_dct(out); return k, len(bits)
def f5ish(cover, payload, out):
    j = jpeglib.read_dct(cover); c = j.Y.copy()
    flat = c.reshape(-1, 64)
    bits = bits_of(payload); k = 0; shrunk = 0
    for blk in range(flat.shape[0]):
        for z in range(1, 64):
            v = int(flat[blk, z])
            if v == 0: continue
            if k >= len(bits): break
            lsb = (v & 1) if v > 0 else 1 - (abs(v) & 1)
            if lsb != bits[k]:
                v = v - 1 if v > 0 else v + 1     # decrement magnitude
                flat[blk, z] = v
                if v == 0: shrunk += 1; continue  # shrinkage: re-embed same bit next
            k += 1
        if k >= len(bits): break
    j.Y = flat.reshape(c.shape); j.write_dct(out); return k, len(bits), shrunk
if __name__ == "__main__":
    print("jsteg short", jsteg("cover.jpg","short.txt","js_short.jpg"))
    print("jsteg mid  ", jsteg("cover.jpg","mid.txt","js_mid.jpg"))
    print("f5ish short", f5ish("cover.jpg","short.txt","f5_short.jpg"))
    print("f5ish mid  ", f5ish("cover.jpg","mid.txt","f5_mid.jpg"))
```

```text
jsteg short (1328, 1328)
jsteg mid   (19200, 19200)
f5ish short (1328, 1328, 466)
f5ish mid   (19200, 19200, 6125)
```

The probe tool, also audit-level. `ac()` flattens the AC slots, `cmd_hist` prints bin counts, `cmd_sym` is the mirror test, `cmd_pixel` is the ch03.it03 test on decoded pixels, and `cmd_pairs` is the pair test restricted to the touched blocks (a lab-only luxury):

```python
# cf.py
import sys, numpy as np, jpeglib
from PIL import Image
from scipy.stats import chi2

def ac(path, nblocks=None):
    """All luma AC coefficients (the 63 non-[0][0] slots of every 8x8 block), as one flat array."""
    y = jpeglib.read_dct(path).Y.astype(np.int64).reshape(-1, 64)   # one row per block; column 0 = DC
    return y[:nblocks, 1:].ravel()

def pairs_stat(ev, od):
    """Sum of (a-b)^2/(a+b) over value pairs (2k,2k+1). Small = equalised, large = natural."""
    a, b = np.asarray(ev, float), np.asarray(od, float)
    k = (a + b) >= 10
    return float((((a - b) ** 2) / (a + b))[k].sum()), int(k.sum())

def cmd_hist(files):
    print("file".ljust(14), *[f"{v:>7}" for v in range(-4, 5)], "  nonzero")
    for f in files:
        c = ac(f)
        print(f.ljust(14), *[f"{int((c == v).sum()):>7}" for v in range(-4, 5)], f"{int((c != 0).sum()):>9}")

def cmd_pixel(files):                      # ch03.it03 test, applied to decoded pixels (R channel)
    for f in files:
        r = np.asarray(Image.open(f).convert("RGB"))[:, :, 0].ravel()
        h = np.bincount(r, minlength=256)
        s, df = pairs_stat(h[0::2], h[1::2])
        print(f.ljust(14), f"pixel-R stat={s:9.1f}  pairs(df)={df}")

def cmd_pairs(cover, files):               # same test on coefficient pairs, only inside the touched prefix
    for f in files:
        a = jpeglib.read_dct(cover).Y.reshape(-1, 64); b = jpeglib.read_dct(f).Y.reshape(-1, 64)
        nb = int(np.where((a != b).any(axis=1))[0].max()) + 1
        out = []
        for p in (cover, f):
            c = ac(p, nb)
            ev = [int((c == 2*k).sum())   for k in range(-4, 4) if k != 0]
            od = [int((c == 2*k+1).sum()) for k in range(-4, 4) if k != 0]
            out.append(pairs_stat(ev, od))
        print(f.ljust(14), f"blocks touched={nb:5d}/4096  cover stat={out[0][0]:8.1f}  this file stat={out[1][0]:8.1f}")

def cmd_sym(files):                        # sign-symmetry check: z_v = (L-R)/sqrt(L+R), L=count(-v), R=count(+v)
    print("file".ljust(14), *[f"z(v={v})".rjust(8) for v in (1, 2, 3, 4)], "  verdict (flag if |z1| or |z2| > 4)")
    for f in files:
        c = ac(f); z = []
        for v in (1, 2, 3, 4):
            L, R = int((c == -v).sum()), int((c == v).sum()); z.append((L - R) / np.sqrt(L + R))
        flag = "FLAG" if max(abs(z[0]), abs(z[1])) > 4 else "no flag"
        print(f.ljust(14), *[f"{x:8.2f}" for x in z], " ", flag)

{"hist": lambda a: cmd_hist(a), "pixel": lambda a: cmd_pixel(a), "pairs": lambda a: cmd_pairs(a[0], a[1:]), "sym": lambda a: cmd_sym(a)}[sys.argv[1]](sys.argv[2:])
```

*Why the flag rule is* $|z| > 4$. For bin counts $L$ and $R$ on the two sides of 0, $z = (L-R)/\sqrt{L+R}$ is how many "noise units" apart they are. The clean cover scores $|z| \le 1.14$. Four is a deliberately wide margin. It was set by reading one clean image, so treat it as a starting threshold, not a law `[Unverified generality]`.

---

#### Worked example: the null result that is not "clean"

**Reason line.** *Because `st_mid.jpg` is a valid JPEG with a clean structure sweep, I run the histogram probe, expecting (A) a mirror-broken histogram, (B) a zero-bin spike, or (C) nothing. Timebox: 20 minutes in total; this probe takes about 1 minute to run and about 4 to read.*

**Step 1: run it.**

```bash
python3 cf.py hist cover.jpg st_mid.jpg og_mid.jpg js_mid.jpg f5_mid.jpg
```

```text
file                -4      -3      -2      -1       0       1       2       3       4   nonzero
cover.jpg         1084    1726    3231    9994  216148    9834    3267    1720    1095     41900
st_mid.jpg        1090    1718    3227   10000  216148    9834    3267    1713    1104     41900
og_mid.jpg        1098    1712    3187   10034  216155    9827    3270    1722    1119     41893
js_mid.jpg        1353    1457    5610    7615  216148    9834    2945    2042    1044     41900
f5_mid.jpg         972    1606    2623    8188  222273    7495    2921    1455    1039     35775
```

**Step 2: read the steghide row.** The 0 bin and the nonzero total are identical to the cover. No bin differs by more than 9 counts. That is outcome C, which is exactly what a rule that swaps values predicts.

**Step 3: run the mirror test.**

```bash
python3 cf.py sym cover.jpg st_mid.jpg og_mid.jpg js_mid.jpg f5_mid.jpg
```

```text
file             z(v=1)   z(v=2)   z(v=3)   z(v=4)   verdict (flag if |z1| or |z2| > 4)
cover.jpg          1.14    -0.45     0.10    -0.24   no flag
st_mid.jpg         1.18    -0.50     0.09    -0.30   no flag
og_mid.jpg         1.47    -1.03    -0.17    -0.45   no flag
js_mid.jpg       -16.80    28.81    -9.89     6.31   FLAG
f5_mid.jpg         5.53    -4.00     2.73    -1.49   FLAG
```

**Step 4: decide, and write the bound.** `st_mid.jpg` gets "no flag". That does **not** mean clean, because steghide's rule conserves exactly what this probe measures. The ledger line reads: *"Coefficient first-order: null. Bounded by: AC-luma only, whole image, bins −4…+4, z-threshold 4. Not run: chroma, second-order statistics, any reference comparison."* Then you fall through to the passphrase-gated probe (ch04.it03). You do not stop at "clean".

**Step 5: ground truth, for the lab only.** Extract with the known lab passphrase and compare hashes:

```bash
steghide extract -sf st_mid.jpg -p lab -xf back_st.txt -f
outguess -k lab -r og_mid.jpg back_og.txt
sha256sum mid.txt back_st.txt back_og.txt | cut -c1-16,65-
```

```text
wrote extracted data to "back_st.txt".
Steg retrieve: seed: 144, len: 2400
d418e3900a0280f9  mid.txt
d418e3900a0280f9  back_st.txt
d418e3900a0280f9  back_og.txt
```

Both payloads are byte-identical to the original. A file with a "no flag" histogram carried 2,400 bytes. That is the falsifying artifact for "no anomaly means no payload".

**Alternatives rejected at Step 4:** concluding "clean" (killed by Step 5); running `steghide extract` with random guesses right now (roulette, since no passphrase plan exists yet; ch04.it03 builds a bounded one).

---

#### Faded practice

> [!question] Faded step A: name the family from counts alone  
> You are handed one unlabeled file with no twin. Its AC-luma counts are: $-2$: 5610, $-1$: 7615, $+1$: 9834, $+2$: 2945.
>
> 1. Compute $z_1 = (L-R)/\sqrt{L+R}$ for $v=1$ and the same for $v=2$.
> 2. Does the flag rule fire?
> 3. Which rule from the family table fits, and which bin pair do you tell the team is the evidence?
>
> > [!check]- Answer & Why
> >
> > 1. $z_1 = (7615-9834)/\sqrt{17449} = -2219/132.1 \approx -16.8$ and $z_2 = (5610-2945)/\sqrt{8555} = 2665/92.5 \approx +28.8$. These match the `js_mid.jpg` row in the transcript.
> > 2. Yes, both are far above 4.
> > 3. JSteg-style pair equalisation. The $(-2,-1)$ pair is traded: $-2$ gained 2,379 and $-1$ lost 2,379. The $+1$ bin is untouched at 9834, so the right side stays put while the left side changes. That one-sided movement is what breaks the mirror. A file with no twin still gives itself away because a clean photo mirrors itself, and the twin is only needed when the signal is subtle.

> [!question] Faded step B: the short payload  
> `js_short.jpg` carries 166 bytes using the same JSteg-style rule. Its $z$ values are $v=1$: $-0.18$, $v=2$: $+2.27$, $v=3$: $-1.04$, $v=4$: $+0.77$.
>
> 1. Does the flag rule fire?
> 2. Cover-versus-stego bin differences are only a few hundred counts. What does the unit's stated threshold force you to write in the ledger?
> 3. What is the next move?
>
> > [!check]- Answer & Why
> >
> > 1. No. Both $|z_1|$ and $|z_2|$ are below 4 (the largest is 2.27 at $v=2$, about two noise units, which is within the range a clean file can produce).
> > 2. "No anomaly at threshold 4" and a bound: the whole-image test has a **detection limit**. 166 bytes is 1,328 bits, about 4.1% of the 32,066 usable slots (all AC values except 0 and $+1$). It touched 291 of 4,096 blocks. Averaging over all 4,096 blocks dilutes a signal that lives in the first 7% of them.
> > 3. Fall through to ch04.it03. In the lab, the pair statistic restricted to the touched blocks drops from 240.5 (cover) to 9.3, a clear signal. In a real challenge you do not know which blocks were touched, so that restricted test cannot be run as written. Sliding a window of blocks across the file to find such a region is an extension I did not run `[Unverified]`.

---

#### Misconception repair

**Wrong hypothesis: "A pixel-domain chi-square test will find coefficient-domain stego."** Kill it with data. Same files, same ch03.it03 test, decoded R channel:

```bash
python3 cf.py pixel cover.jpg st_short.jpg st_mid.jpg js_short.jpg js_mid.jpg f5_mid.jpg
```

```text
cover.jpg      pixel-R stat=  22235.3  pairs(df)=128
st_short.jpg   pixel-R stat=  22236.8  pairs(df)=128
st_mid.jpg     pixel-R stat=  21269.5  pairs(df)=128
js_short.jpg   pixel-R stat=  22198.5  pairs(df)=128
js_mid.jpg     pixel-R stat=  22068.7  pairs(df)=128
f5_mid.jpg     pixel-R stat=  21973.9  pairs(df)=128
```

The clean cover scores 22235.3, and `st_short.jpg` (stego) scores 22236.8. Every file, with or without payload, sits near 22,000 against 128 pairs. No file looks equalised and none stands out. The test has no information about these payloads. `js_mid.jpg`, which has 60% of its usable slots overwritten, scores 22068.7, within 1% of the clean file. This is why the pixel test is the rejected alternative in the sweep.

**Wrong belief: "No histogram anomaly means no payload."** Killed by Step 5 above: the steghide file with a clean-looking histogram returned 2,400 identical bytes. A null result is bounded by the probes you ran, and this probe cannot see swap-based or repair-based rules.

**A side note on OutGuess.** The `og_mid.jpg` bins differ from the cover by up to 44 counts, but OutGuess also re-encodes the JPEG (its output has 4:2:0 chroma subsampling, while the cover is 4:4:4). Some of that difference comes from the re-encode, not the payload. I did not separate the two.

**Honest limits of the simulations.** My payloads are raw ASCII, so bit values are biased (every byte's top bit is 0). Real steghide and OutGuess encrypt, which makes bits uniform. The $\pm1$ asymmetry in `f5_mid.jpg` ($z=5.53$) may be partly that bias `[Inference]`. Real F5 also uses matrix encoding, which changes fewer coefficients per bit, so real F5 footprints should be smaller than my numbers `[Inference]`.

**Timebox table for a novice (20 minutes total).**

| Step | Minutes | Stop and re-triage if |
| --- | --- | --- |
| Install tools or confirm the pinned image works | 5 | Install fails twice: stop, report the error |
| `hist` + `sym`, read both | 5 | Both show "no flag": fall through now, do not stare longer |
| If FLAG: identify the pair or bin that moved | 5 | You cannot name a bin pair: log "anomaly, unattributed" and move on |
| Write the ledger line with its bounds | 3 |  |
| Reserve | 2 | The 20-minute total is reached: fall through to ch04.it03 regardless |

---

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> A teammate says: "I ran the pixel chi-square on this stego JPEG and the score matched a clean photo, so it's clean."  
> (a) In two sentences, explain *causally* why that test is blind here, and why the histogram probe is also blind to a steghide payload.  
> (b) A new JPEG's mirror test gives $z_1 = -0.3$, $z_2 = +0.8$ and an unremarkable 0 bin. Write the ledger entry and the next action.  
> (c) Name one bin signal that would distinguish a JSteg-style file from an F5-style file *if you have a clean twin*.
>
> > [!check]- Answer & Why  
> > (a) A coefficient edit is spread over all 64 pixels of a block as fractional shifts and then rounded, so the pairs-of-pixel-values pattern never forms; the pixel test cannot see it (clean file 22235.3, `js_mid` 22068.7). The histogram probe checks bin counts, and steghide's value swaps conserve those counts by construction (0 bin and nonzero total identical to the cover), so no bin moves enough to flag.  
> > (b) "Coefficient first-order, AC-luma, whole image, $|z|$ threshold 4: no flag. Not run: chroma, second-order, any reference comparison. Payload not excluded." Next action: the passphrase-gated probe, ch04.it03. Do not conclude clean.  
> > (c) With a twin: JSteg-style conserves the 0 bin and the $+1$ bin and moves counts between the two members of a pair, so $\Delta(-2) = -\Delta(-1)$ (here $+2379$ and $-2379$). F5-style grows the 0 bin by the shrinkage count (here $+6125$, matching the 6,125 shrunk coefficients exactly) and lowers the nonzero total by the same amount ($41900 \to 35775$). A conserved pair versus a growing zero bin separates them.

---

### Retention Anchors

**Core primitives**

- AC-luma coefficient histogram over bins $-4 \dots +4$ (0 bin, nonzero total, $\pm1$, $\pm2$).
- Mirror test $z_v = (L-R)/\sqrt{L+R}$, flag rule $|z_1|$ or $|z_2| > 4$.
- Pair statistic $\sum (a-b)^2/(a+b)$ over $(2k,2k+1)$; small means equalised.
- Ledger line with its bounds, and a reason line before every probe.

**Causal edges**

- JSteg-style rule (skips 0 and 1, overwrites LSBs) → pair equalisation → one-sided bin movement → broken mirror.
- F5-style rule (magnitude −1, shrinkage re-embeds) → zero bin gains exactly the shrinkage count → nonzero total falls by the same number.
- steghide's value swaps and OutGuess's repair step → first-order counts conserved → no flag.
- Decoded pixels are rounded blends of 64 coefficients → no pixel-pair pattern → pixel chi-square scores stego like clean.

**Boundary conditions**

- A short payload is diluted across the whole image (166 bytes: $|z| \le 2.27$, no flag). Position matters, and the lab trick of testing only the touched prefix is not available in a real challenge.
- "No flag" bounds the probe, not the file: a steghide payload sat under a clean histogram.
- Results here are AC-luma only, one cover image, one threshold, simulated JSteg and F5, observed on Ubuntu 24.04.5 rather than your pinned Debian/Kali image.
- Stop and re-triage at 20 minutes or at a double "no flag": fall through to the passphrase-gated probe rather than conclude clean.

**Next:** ch04.it03, Passphrase-Gated Extraction Within a Timebox in JPEG and the Lossy Domain.

## Passphrase-Gated Extraction Within a Timebox

## Passphrase-Gated Extraction Within a Timebox

### Advance Organizer

**Goal:** Given any media file that steghide/stegseek can target, run a bounded three-stage passphrase sweep — empty, context-derived, bounded wordlist — in that order, and validate success by the extracted file's header, not by the tool's exit message.

**Prerequisite refreshers (1 sentence each):**

- ch04.it02 — steghide is a coefficient-domain embedder: it writes into the DCT coefficients you mapped last unit, which is exactly why JPEG recompression destroys the payload but a passphrase, not detection, is what gates reading it back.
- ch01.it02 — Tier 0 (`file`, `exiftool`, `strings`) is where your context-derived passphrase candidates come from; you already harvested them before you knew you'd need them.

**When this procedure applies:** the carrier's magic bytes (not its extension) identify it as JPEG, BMP, WAV, or AU — the only containers steghide supports — and either `steghide --info` or `stegseek --seed` confirms embedded data is present and asks for a passphrase. If the file is PNG, GIF, or anything else, this procedure does not apply; route to the LSB-plane or chunk-carrier procedures instead.

> [!question] Entry Prediction  
> You're handed `cute-alien.jpg` from a retired capture-the-flag box. `steghide --info` confirms it holds embedded data and prompts for a passphrase. Two novices try two different first moves:
>
> - Novice A presses Enter (empty passphrase) and gives up when it fails, concluding there's no real payload.
> - Novice B skips straight to `stegseek cute-alien.jpg /usr/share/wordlists/rockyou.txt` — the full 14-million-line list — as their very first command on every JPEG they ever see.
>
> What does each novice get wrong?  
> [!check]- Answer & Why  
> Novice A is wrong because a failed **empty** passphrase says nothing about whether a payload exists — steghide's decode failing on one specific guess only rules out that guess. The next cheapest probe (context-derived passphrases) hasn't been tried yet. Novice B is wrong for a different reason: rockyou.txt-first is **roulette with a bigger list** — it's not wrong because it can't work, it's wrong because it burns 15 minutes of timebox on every file even when the real passphrase was a one-second context guess sitting in the challenge's own title or filename. Information gain per second says: cheapest, highest-probability probes first.

### Conceptual Why + Worked Example

**Why this order.** Passphrase recovery is a cost/yield problem, same as the Tier-0 sweep (ch01.it01): the empty passphrase costs under a second and catches careless challenge authors who disabled encryption or left it blank. Context-derived passphrases — words pulled from the challenge title, `exiftool` output, `strings` hits, or the filename itself — cost seconds each and catch authors who hid the key in plain sight on purpose, which is extremely common in CTF-style stego because the author wants the passphrase *findable*, not brute-forceable. Only after both of those are exhausted does a bounded wordlist attack make sense, because it is the only probe whose cost (minutes) can exceed its yield if run first.

**Branch table for this sweep:**

| Stage | Probe | Cost | Result → next step |
| --- | --- | --- | --- |
| 1 | Empty passphrase | ~1 sec | Extracts clean header → done. Fails → Stage 2. |
| 2 | Context-derived guesses (title, metadata, strings, filename) | seconds each | Extracts clean header → done. All exhausted → Stage 3. |
| 3 | Bounded wordlist (stegseek, 15-min wall clock) | up to 15 min | Hit → validate header. Timeout/exhausted → stop, re-triage carrier class. |

**Worked Example, Part 1 — context passphrase wins (TryHackMe "Agent Sudo," retired).** The box's FTP share contains `cute-alien.jpg` alongside a note hinting the images are "fake" and alien-themed. Running steghide directly against the context, rather than a wordlist, is the move:

```
# Base: Kali Linux rolling, package steghide 0.5.1
$ steghide extract -sf cute-alien.jpg
Enter passphrase: Area51
wrote extracted data to "message.txt".
```

The passphrase "Area51" is not a dictionary hit — it's a context-derived guess pulled straight from the file's own alien theme, exactly the Tier-0 harvesting from ch01.it02 applied one layer deeper. The extraction succeeded in one guess, zero wordlist time spent. Validation is the header, not the message: `file message.txt` reports ASCII text, and only then is the content trusted — the recovered text opens with a greeting to "james" and states his login password, which is unverifiable by exit code alone since steghide's "wrote extracted data" line fires even on garbage output if the compression layer happens to parse. [github](https://github.com/yaguine/agent_sudo)[infosecwriteups](https://infosecwriteups.com/agent-sudo-tryhackme-walkthrough-51f498173149)

**Worked Example, Part 2 — context fails, bounded wordlist wins (TryHackMe "Brooklyn Nine Nine," retired).** Here's the case that kills the misconception directly. First, the empty-passphrase probe:

```
$ steghide extract -sf brooklyn99.jpg
Enter passphrase:
steghide: can not uncompress data. compressed data is corrupted.
```

A novice reads steghide's report that the compressed data is corrupted as proof the file carries no real payload. That hypothesis is wrong, and the falsifying move is the next stage, not a different file. Context guesses (show title, character names, episode references) are tried and exhausted next — none land. So, with both cheaper probes spent, the bounded wordlist runs: [github](https://damo004.github.io/cybersecurity-blog/thm/brooklyn99)

```
# stegseek 0.6, installed via: sudo dpkg --install stegseek_0.6-1.deb
$ stegseek brooklyn99.jpg /usr/share/wordlists/rockyou.txt
StegSeek 0.6 - https://github.com/RickdeJager/StegSeek
[i] Found passphrase: "admin"
[i] Original filename: "note.txt".
[i] Extracting to "brooklyn99.jpg.out".
```

The password that successfully cracked the file was "admin," found after trying roughly twenty thousand candidates, and on this tool version the full list is exhausted in about two seconds in practice — well inside any 15-minute timebox. `file brooklyn99.jpg.out` confirms plain text before the content is read. The corrupted-data message from Stage 1 was never evidence of "no payload" — it was evidence of "wrong passphrase," full stop. That's the hypothesis-ledger entry: **claim** — no payload; **falsifying artifact** — a working context-or-wordlist passphrase on the identical file. [github](https://challoufghassen.github.io/posts/Brooklyn-Nine-Nine)

### Faded Example

Retired challenge: TryHackMe "Lucky Panther." You're handed `luckypanther.jpg`. Fill in the missing stages.

1. Run `steghide --info luckypanther.jpg`. Output: format jpeg, a capacity figure, and a passphrase prompt — data is present, passphrase unknown.
2. **[Your step]** — before touching any wordlist, what do you try, and from where do you source the candidates?
3. All context guesses fail. **[Your step]** — what command do you run next, with which wordlist, and what wall-clock limit do you set before you'd stop regardless of progress?
4. The tool reports a found passphrase and an extraction path. **[Your step]** — how do you confirm the extraction is real before reading or trusting its contents?

> [!check]- Answer & Why  
> **Step 2:** Pull candidates from the same Tier-0 surfaces as Agent Sudo — the room's title and theme ("panther," "lucky"), `exiftool luckypanther.jpg` output, `strings -n 6 luckypanther.jpg`, and the filename itself. Try each by hand with `steghide extract -sf`. This is cheap (seconds) and must be exhausted before any wordlist, same cost/yield logic as the worked example.  
> **Step 3:** `stegseek luckypanther.jpg /usr/share/wordlists/rockyou.txt`, with a 15-minute wall-clock cap set before starting (`timeout 900 stegseek ...` or a watch on the clock). In the public record of this exact challenge, StegSeek did recover a passphrase from the rockyou.txt list — the original write-up redacts the literal string, so treat the specific passphrase as unverifiable here and don't invent it; what's verifiable is the method and that it landed inside the timebox.  
> **Step 4:** Run `file` on the extracted output path stegseek reports, before opening it. steghide/stegseek print a success line (`wrote extracted data` / `Extracting to ...`) even when the underlying bytes are a decode artifact rather than a true match in rare edge cases on corrupted carriers — the file command's magic-byte read is the actual oracle, matching the "payload plausibility check" you already use in Tier 0. [dev](https://dev.to/saramazal/official-write-up-for-the-lucky-panther-ctf-tryhackme-room-lp8)

### Boundary Conditions & Failure Modes

- **Wrong carrier class:** steghide only parses JPEG, BMP, WAV, AU. If `file` reports PNG or GIF, this entire three-stage sweep is the wrong tool — route to LSB-plane extraction instead. Running stegseek against a PNG is a roulette signature: no stated reason, because the tool cannot act on that format at all.
- **Wordlist exhausted, no hit:** this is the re-triage trigger. It does **not** mean no payload — it means these three probes, with this wordlist, found nothing. Next moves: a larger or targeted wordlist (CeWL-generated from the challenge's own text), or reconsider whether the carrier is steghide at all versus raw LSB.
- **Timebox expires before the list finishes:** stop anyway. A partially-run 14-million-line list against a slow host is a sunk cost; log it in the coverage ledger as "rockyou.txt, N% complete, no hit" and move to the next-highest-yield probe rather than letting the clock run unbounded.
- **Audio carriers (WAV/AU):** the same three stages apply unchanged — empty, context, bounded wordlist — since steghide's passphrase gate doesn't care whether the coefficient domain underneath is JPEG DCT or audio sample encoding; the one difference is you don't yet have tools to inspect the audio's internal structure, so validation still rests on the extracted file's header, not on listening to it.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You're given `evidence.jpg` from a retired box. `file evidence.jpg` reports JPEG. `steghide --info evidence.jpg` confirms embedded data and a capacity figure, then prompts for a passphrase. You have the challenge title, a README, and the file itself — no wordlist run yet. List your next three commands in order, state the one-sentence reason for each, and state your timebox before starting stage three.  
> [!check]- Answer & Why
>
> 1. `steghide extract -sf evidence.jpg` with an empty passphrase — near-zero cost, catches an unencrypted or author-disabled-encryption case.
> 2. `exiftool evidence.jpg` and `strings -n 6 evidence.jpg`, then `steghide extract -sf evidence.jpg` by hand with each context candidate (title words, metadata fields, filename fragments) — still seconds per try, and CTF authors routinely hide the key in plain sight rather than relying on brute force.
> 3. `stegseek evidence.jpg /usr/share/wordlists/rockyou.txt`, wall-clock capped at 15 minutes — only now, because this is the one probe whose cost can exceed its yield if run earlier.  
>    Reason for the order throughout: information gain per second, cheapest-and-most-probable first — identical logic to the Tier-0 sweep in ch01.it02 and the roulette-cost argument in ch01.it01, just applied to passphrases instead of whole tools.

> [!question] Transfer (Novel Case)  
> A retired challenge hands you `call.wav`. `file call.wav` reports WAV audio. `steghide --info call.wav` confirms embedded data and a passphrase prompt — same prompt shape as the JPEG cases above. Does your three-stage procedure change for an audio carrier, and if the bounded wordlist stage times out with no hit, what's your very next move?  
> [!check]- Answer & Why  
> The procedure itself does not change: empty, then context-derived, then bounded wordlist with the same 15-minute cap, because steghide's passphrase gate sits in front of the coefficient domain regardless of whether that domain is JPEG DCT or audio samples — the gate logic, and the header-based validation, are carrier-agnostic. If the wordlist times out, re-triage: this result is bounded by the three probes actually run with this wordlist, so the next move is either a targeted/larger wordlist or stepping back to ask whether the hidden content is steghide-gated at all versus a different audio-domain carrier you haven't been taught to inspect yet — not a conclusion that the file is clean.

### Retention Anchors

- **Decision trigger to start this procedure:** magic bytes say JPEG/BMP/WAV/AU **and** `steghide --info` (or `stegseek --seed`) confirms embedded data with a passphrase prompt.
- **Invariant — order never reverses:** empty → context-derived → bounded wordlist. Running the big wordlist first is roulette with a bigger list, not a shortcut.
- **Invariant — validate by header, not by exit message:** a tool's "wrote extracted data" / "Found passphrase" line is not proof; `file` on the output path is.
- **Error trap:** reading a steghide decode failure ("corrupted," "can not uncompress") as proof of no payload. It is proof of a wrong passphrase only — the Brooklyn Nine Nine case is the stored counterexample.
- **Timebox:** 15 minutes of wordlist wall-clock time per file. Expiry or exhaustion is the re-triage trigger, not a reason to keep extending the same list.
- **Next unit (ch04.it04):** Error Level Analysis — a JPEG recompression-artifact detector for *edits*, explicitly not a payload detector, so it will not substitute for anything in this unit's sweep.

## Error Level Analysis: What It Can and Cannot Tell You

## Error Level Analysis: What It Can and Cannot Tell You

> **Provenance label [Unverified]:** Every transcript below was produced in my sandbox (Ubuntu 24.04.5 LTS, Python 3.12.3, Pillow 13.0.0, numpy 2.5.4), not on the pinned Debian/Kali image. Networking was off, so I could not fetch a retired public challenge, and I will not invent one. The lab builds its own deterministic samples instead, so these are real outputs on synthetic files. I have not verified that the same numbers appear on Kali's `python3-pil`, because a different libjpeg build can shift them. Re-run the lab on your pinned image, then repeat the decision steps on a retired challenge image you have checked yourself.

### Advance Organizer

**Refreshers.** *ch04.it01:* a JPEG rounds each 8×8 block's frequency numbers to coarse steps (quantisation), which is why pixel LSB payloads die. *ch01.it02:* Tier 0 (`file`, metadata, `strings`) tells you what a file claims about itself.

**The problem this unit solves.** There are two different questions, and each needs different tools:

| Question | Example artifact | Right probe |
| --- | --- | --- |
| "Is something hidden in this file?" | text after EOI, a COM segment | Tier 0, EOI/trailer check, `strings` |
| "Was this image edited after its last save?" | a pasted region | EXIF-thumbnail comparison, then ELA |

ELA belongs only to the second question. Running it because "it's an image challenge" is the roulette signature.

**Cost/yield for this chapter's first probes** ([Inference]: my novice time estimates, not measured):

| Probe | Time | Yields payload evidence? | Yields edit evidence? |
| --- | --- | --- | --- |
| `file`, metadata, `strings` | ~1 min | yes | weak |
| EOI vs file size | ~1 min | yes | no |
| EXIF thumbnail vs main image | ~2 min | no | yes |
| ELA | ~5–10 min | **no** | yes |

> [!question] Entry Prediction  
> You have two JPEGs. One has a region pasted in from another photo. The other has a secret message appended after its EOI marker. You run ELA on both. Which one lights up, and could the other produce a bright patch anyway?
>
> > [!check]- Answer & Why  
> > Only the spliced one should show an anomaly. ELA measures how pixels change when you recompress them, and appended bytes never touch the pixels. Section 3 shows this with numbers (the payload file's ELA is identical to the clean file's). A bright patch *can* still appear in an unedited image wherever the content is naturally sharp or noisy, which is why every ELA claim needs a baseline.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Photocopy a photo. Photocopy the copy, and the second copy barely differs from the first, because the first pass already did most of the damage. Now tape a never-copied patch onto the copy and photocopy again. The fresh patch changes more than the rest, because it has not been through the same process.

**Representational.** Here are the observed numbers from the lab, defined below.

| File | What it really is | `mean_in` | `mean_out` | ratio |
| --- | --- | --- | --- | --- |
| `orig.jpg` | untouched | 0.35 | 0.92 | 0.38 |
| `splice_hist.jpg` | spliced | 4.15 | 0.95 | **4.36** |
| `splice_quiet.jpg` | spliced | 1.40 | 1.49 | 0.94 |
| `payload.jpg` | untouched pixels + hidden bytes | 0.35 | 0.92 | 0.38 |

**Abstract invariant.** Resave the JPEG once at quality $q$. The per-pixel error is

$$
e(x,y)=\max_{c\in\{R,G,B\}}\bigl|P_c(x,y)-P'_c(x,y)\bigr|
$$

where $P$ is the decoded original and $P'$ is the decoded resave. That error is the **recompression error**, and an ELA image is just $e$ multiplied by 20 so you can see it. ELA therefore shows **where recompression history differs between regions**. It does not show "where the edit is", and it knows nothing about bytes the decoder ignores.

### Worked Example: A Spliced Photo, Step by Step

**Base image:** sandbox Ubuntu 24.04.5, Pillow 13.0.0. For Kali, use `apt-get install -y python3-pil python3-numpy` and record the versions from `apt-cache policy` ([Unverified]: not run here). Pillow is the free equivalent; nothing licensed is needed.

```python
# make_samples.py -- builds 4 teaching JPEGs. Deterministic (fixed seeds).
import io, numpy as np
from PIL import Image, ImageDraw

def scene(seed, n=512):
    r = np.random.default_rng(seed); y, x = np.mgrid[0:n, 0:n]
    base = np.stack([x/n*200+20, y/n*180+30, (x+y)/(2*n)*150+50], -1)
    img = Image.fromarray(np.clip(base + r.normal(0, 6, base.shape), 0, 255).astype('uint8'))
    d = ImageDraw.Draw(img)
    for _ in range(25):
        x0, y0 = r.integers(0, 440, 2); w, h = r.integers(20, 70, 2)
        d.rectangle([x0, y0, x0+w, y0+h], fill=tuple(int(v) for v in r.integers(0, 255, 3)))
    return img

def jpg(img, q):
    b = io.BytesIO(); img.save(b, 'JPEG', quality=q); return b.getvalue()
def dec(b): return Image.open(io.BytesIO(b)).convert('RGB')

hist = jpg(scene(1), 60)                                   # a q60 "camera" history
orig = jpg(dec(hist), 95)                                  # untouched control
a = dec(hist); a.paste(scene(2).crop((48, 48, 168, 168)), (296, 296))
splice_hist = jpg(a, 95)                                   # splice into q60-history image
q85 = jpg(scene(1), 85)
b = dec(q85); b.paste(scene(2).crop((50, 50, 170, 170)), (300, 300))
splice_quiet = jpg(b, 85)                                  # splice, saved at one uniform quality
payload = b"TEACHING-PAYLOAD-NOT-A-REAL-FLAG"
com = b"\xff\xfe" + (len(payload)+2).to_bytes(2, 'big') + payload
i = orig.index(b"\xff\xda")                                # start-of-scan marker
payload_jpg = orig[:i] + com + orig[i:] + b"TRAILING:" + payload   # pixels untouched
for n, v in [("orig", orig), ("splice_hist", splice_hist), ("splice_quiet", splice_quiet), ("payload", payload_jpg)]:
    open(n + ".jpg", "wb").write(v)
```

```python
# ela.py FILE.jpg RESAVE_Q X0 Y0 X1 Y1  -- read-only; prints ELA stats inside/outside a box
import io, sys, numpy as np
from PIL import Image, ImageChops
f, q, x0, y0, x1, y1 = sys.argv[1], *map(int, sys.argv[2:7])
im = Image.open(f).convert('RGB')
b = io.BytesIO(); im.save(b, 'JPEG', quality=q); b.seek(0)          # recompress once at quality q
err = np.asarray(ImageChops.difference(im, Image.open(b).convert('RGB'))).max(axis=2)
m = np.zeros(err.shape, bool); m[y0:y1, x0:x1] = True
print(f"{f:17s} resave q{q}: mean_in={err[m].mean():5.2f} mean_out={err[~m].mean():5.2f} ratio={err[m].mean()/err[~m].mean():4.2f}")
Image.fromarray(np.clip(err*20, 0, 255).astype('uint8')).save(f"ela_{f[:-4]}_q{q}.png")   # x20 for viewing
```

**Step 1: hash the evidence first** (read-only discipline from CTF01). The reason is that ELA must never modify the file, and a later hash check proves it.

```
$ python3 make_samples.py; sha256sum *.jpg | tee before.txt | cut -c1-16,65-
882be8e90535df35  orig.jpg
2bb07f871e7808b5  payload.jpg
8b12035e7bbe5651  splice_hist.jpg
addf260fa6c63f89  splice_quiet.jpg
```

**Step 2: state the reason, then run.** The stated reason is: *"I'm asking whether a region has a different recompression history. I chose resave q90 first because a quality below the file's own save quality can expose a mismatch; I reject q95 as the first try because it equals the final save quality, so almost nothing changes."* (My rejection is checked in Step 3.)

```
$ python3 ela.py splice_hist.jpg 90 296 296 416 416
splice_hist.jpg   resave q90: mean_in= 4.15 mean_out= 0.95 ratio=4.36
$ python3 ela.py orig.jpg 90 296 296 416 416
orig.jpg          resave q90: mean_in= 0.35 mean_out= 0.92 ratio=0.38
```

**Step 3: check the rejected alternative and the next parameter.**

```
$ python3 ela.py splice_hist.jpg 95 296 296 416 416
splice_hist.jpg   resave q95: mean_in= 0.93 mean_out= 0.68 ratio=1.37
$ python3 ela.py splice_hist.jpg 75 296 296 416 416
splice_hist.jpg   resave q75: mean_in= 5.08 mean_out= 1.80 ratio=2.81
```

q95 gave a ratio of 1.37 (weak) and q90 gave 4.36 (strong), so the resave quality is a parameter, not a constant. The bounded grid is therefore **q ∈ {90, 75}**, and you stop there.

**Step 4: the stopping rule I set.** Call a region "anomalous" only if the ratio is ≥ 2.0 *and* the bright area is compact in the PNG. [Inference]: 2.0 is my choice for this lab, not a calibrated standard. The only untouched baseline I measured (`orig.jpg`) gave 0.38.

**Step 5: verify the evidence did not change.**

```
$ sha256sum *.jpg | diff - before.txt && echo "identical (ELA only reads)"
identical (ELA only reads)
```

**Mechanism.** [Inference]: this account fits the numbers but I did not test it separately. The base image went through a coarse q60 rounding, and the final q95 save mostly preserves it. Resaving at q90 then barely moves those settled blocks. The raw donor region never went through q60, so it moves more.

**Ledger entry:** *Claim:* region (296,296)–(416,416) has a different compression history from the rest. *Supporting artifact:* `ela_splice_hist_q90.png`, ratio 4.36. *Falsifying artifact:* an equal-sized box elsewhere in the same image with a similar ratio, or the original file.

**Timebox:** 10 min for a novice. **Stop and re-triage if:** ELA is uniform at q90 and q75. Record "ELA found nothing at q90 and q75" and move on. Do **not** write "unedited".

```mermaid
flowchart TD
  Q{"What question am I asking?"}
  Q -->|"Is something hidden?"| T0["Tier 0 + EOI/trailer + strings"]
  Q -->|"Was it edited?"| TH["EXIF thumbnail vs main image"]
  TH --> E["ELA at q90, then q75 (timebox 10 min)"]
  E -->|"ratio >= 2 and compact"| L1["Ledger: edit evidence; find a falsifier"]
  E -->|"uniform"| L2["Ledger: ELA found nothing; re-triage"]
  T0 -.->|"ELA is not a payload probe"| E
```

### First-Principles Mechanism & Misconceptions

**Why ELA is blind to appended bytes.** ELA decodes the image, resaves it, and subtracts. The decoder stops at EOI (FFD9) and skips COM segments, so neither carrier can influence $e(x,y)$.

**Misconception 1: "A bright ELA region marks hidden data."**

> [!question] Predict  
> `payload.jpg` carries 32 bytes in a COM segment plus a 41-byte trailer after EOI. Predict its ELA numbers compared with `orig.jpg`.
>
> > [!check]- Refute & Repair  
> > **Observed (kills the hypothesis):**
> >
> > 
> >
> > ```
> > $ python3 ela.py payload.jpg 90 296 296 416 416
> > payload.jpg       resave q90: mean_in= 0.35 mean_out= 0.92 ratio=0.38
> > orig vs payload ELA arrays identical: True
> > ```
> >
> > The numbers match `orig.jpg` exactly, and the error arrays are bit-for-bit equal. Tier 0 finds the payload in seconds:
> >
> > 
> >
> > ```
> > payload.jpg: JPEG image data, ... comment: "TEACHING-PAYLOAD-NOT-A-REAL-FLAG", baseline, ...
> > last FFD9 at 34314  file size 34357  bytes after EOI: 41
> > ```
> >
> > **Repair:** ELA answers "did compression history differ?", and the hidden-data question goes to Tier 0 and the EOI check. **Scope limit:** I did not test coefficient-domain embedding (steghide or F5 from earlier units). [Unverified] whether ELA reacts to it, so treat ELA as uninformative for payloads either way.

**Misconception 2: "A uniform ELA result proves the image is unedited."** `splice_quiet.jpg` really is spliced (we built it), yet its ELA is flat:

```
$ python3 ela.py splice_quiet.jpg 90 296 296 416 416
splice_quiet.jpg  resave q90: mean_in= 1.40 mean_out= 1.49 ratio=0.94
$ python3 ela.py splice_quiet.jpg 75 296 296 416 416
splice_quiet.jpg  resave q75: mean_in= 3.13 mean_out= 3.41 ratio=0.92
$ python3 ela.py splice_quiet.jpg 95 296 296 416 416
splice_quiet.jpg  resave q95: mean_in= 0.80 mean_out= 0.99 ratio=0.81
```

A uniform result is bounded by the probes run (q90, q75, q95 here). The one thing it supports is that *ELA found nothing*.

### Third Evidence Source: EXIF Thumbnail vs Main Image

The EXIF thumbnail (an APP1 segment, from Chapter 4's carrier list) is a tiny JPEG stored inside the file. It is a **separate artifact** with its own failure modes. [Unverified]: I believe some editors leave an old thumbnail in place, but I have not confirmed this for any specific program. This lab builds the thumbnail itself, so it shows the mechanism, not how common it is.

`thumb.py` (audit-level: you can follow it, not yet write it) walks markers, finds `Exif`, follows IFD1 to the thumbnail offset and length, and compares at 128×128:

```python
import io, struct, numpy as np
from PIL import Image
E = open('splice_hist.jpg','rb').read(); U = open('orig.jpg','rb').read()

def build_app1(thumb_jpeg):
    hdr = b"II*\x00" + struct.pack("<I", 8)
    ifd0 = struct.pack("<H", 0) + struct.pack("<I", 14)
    thumb_off = 14 + 2 + 3*12 + 4
    ifd1 = struct.pack("<H", 3)
    ifd1 += struct.pack("<HHII", 0x0103, 3, 1, 6)
    ifd1 += struct.pack("<HHII", 0x0201, 4, 1, thumb_off)
    ifd1 += struct.pack("<HHII", 0x0202, 4, 1, len(thumb_jpeg))
    ifd1 += struct.pack("<I", 0)
    body = b"Exif\x00\x00" + hdr + ifd0 + ifd1 + thumb_jpeg
    return b"\xff\xe1" + struct.pack(">H", len(body)+2) + body

def with_thumb(main, src_for_thumb):
    t = io.BytesIO(); Image.open(io.BytesIO(src_for_thumb)).convert('RGB').resize((128,128)).save(t,'JPEG',quality=85)
    return main[:20] + build_app1(t.getvalue()) + main[20:]

def read_exif_thumb(jpg):
    p = 2
    while jpg[p] == 0xFF:
        m = jpg[p+1]; L = struct.unpack(">H", jpg[p+2:p+4])[0]
        seg = jpg[p+4:p+2+L]
        if m == 0xE1 and seg[:6] == b"Exif\x00\x00":
            t = seg[6:]; assert t[:2] == b"II"
            ifd0 = struct.unpack("<I", t[4:8])[0]; n0 = struct.unpack("<H", t[ifd0:ifd0+2])[0]
            ifd1 = struct.unpack("<I", t[ifd0+2+12*n0: ifd0+6+12*n0])[0]
            n1 = struct.unpack("<H", t[ifd1:ifd1+2])[0]; tags = {}
            for k in range(n1):
                tag, typ, cnt, val = struct.unpack("<HHII", t[ifd1+2+12*k: ifd1+14+12*k]); tags[tag] = val
            return t[tags[0x201]: tags[0x201]+tags[0x202]], p, L
        p += 2 + L
    return None

def compare(name, jpg):
    th, off, L = read_exif_thumb(jpg)
    T = np.asarray(Image.open(io.BytesIO(th)).convert('RGB')).astype(int)
    M = np.asarray(Image.open(io.BytesIO(jpg)).convert('RGB').resize((128,128))).astype(int)
    d = np.abs(T-M).mean(axis=2)
    print(f"{name:34s} APP1 at offset {off}, len {L}, thumb {len(th)} B | mean|thumb-main| in box={d[74:104,74:104].mean():5.2f} outside={np.delete(d.ravel(), [r*128+c for r in range(74,104) for c in range(74,104)]).mean():5.2f}")

compare("honest: thumb made from spliced E", with_thumb(E, E))
compare("stale: thumb made from untouched U", with_thumb(E, U))
```

```
honest: thumb made from spliced E  APP1 at offset 20, len 3731, thumb 3667 B | mean|thumb-main| in box= 2.97 outside= 4.13
stale: thumb made from untouched U APP1 at offset 20, len 3532, thumb 3468 B | mean|thumb-main| in box=84.28 outside= 4.10
```

(The box in 128×128 coordinates is 74..104, which is 296..416 divided by 4.) A mismatch localised to one region (84.28 against a background of 4.10) is evidence the main image changed after the thumbnail was written, or that the thumbnail was swapped. An attacker can rewrite the thumbnail too, so a *match* proves nothing, just as uniform ELA proves nothing.

**Ordering reason:** run the thumbnail check *before* ELA. It costs about 2 minutes, and if it localises a region, ELA becomes a targeted second opinion instead of a fishing trip.

### Contrasting Cases

| Case | ELA ratio (q90) | Thumbnail evidence | What it supports | What it does **not** support | Falsifier |
| --- | --- | --- | --- | --- | --- |
| `splice_hist.jpg` (spliced) | **4.36** | — | a region with different compression history | that the region holds data; a *malicious* edit | equal-sized box elsewhere with a similar ratio; the original file |
| `splice_quiet.jpg` (spliced) | 0.94 (also 0.92 at q75, 0.81 at q95) | — | "ELA found nothing at q90/q75/q95" | "unedited" | any probe that finds a mismatch (e.g., a stale thumbnail) |
| `orig.jpg` (untouched, **baseline**) | 0.38 | — | nothing; it is the baseline | "edited" | — |
| `payload.jpg` (**non-example**: payload, no edit) | 0.38, identical to `orig` | — | nothing about the payload | any claim about hidden data | Tier 0 `comment:` and 41 bytes after EOI |

Reading across rows: `orig.jpg` and `payload.jpg` are indistinguishable to ELA, and so are `orig.jpg` and `splice_quiet.jpg` (both below 2.0). Only one of the four files, `splice_hist.jpg`, separates itself, and it does so on edit evidence only.

**Selection-bias warning.** In real use you do not know the box in advance. If you draw it around whatever looks bright, the ratio is inflated by construction, so the falsifier is to measure equal-sized boxes elsewhere first.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In one or two sentences, say what quantity an ELA image displays, and why appended bytes cannot change it.
>
> > [!check]- Answer & Why  
> > It displays the per-pixel difference between the decoded image and the same image after one resave at quality $q$ (recompression error), scaled for visibility. The decoder ignores bytes after EOI and COM segments, so the pixels, and therefore $e(x,y)$, are unchanged. This was the identical-arrays result for `payload.jpg` and `orig.jpg`.

> [!question] 2. Discrimination  
> You get a flat ELA at q90 and q75 (ratios 0.9 and 1.0). Which ledger line is correct? (a) "Image is unedited." (b) "ELA found nothing at q90 and q75; re-triage." (c) "No hidden data."
>
> > [!check]- Answer & Why  
> > (b). `splice_quiet.jpg` was a real splice with a ratio of 0.94, so (a) is falsified by an observed case. (c) is wrong because ELA does not probe payload carriers at all.

> [!question] 3. Novel transfer  
> A challenge says "a stamp was added to this photo; where?" and the file's Tier 0 output shows an editing program in its Software tag. Write your stated reason, your first two probes in order, and a timebox with a stop condition.
>
> > [!check]- Answer & Why  
> > Reason: the question is about edits (not payloads) and the metadata names an editor. Probe 1: EXIF thumbnail vs main, about 2 minutes, because it is cheap and may localise a region. Probe 2: ELA at q90 then q75, timebox 10 minutes. Stop condition: uniform at both qualities, so record "ELA found nothing at q90/q75" and re-triage. You add a control box to avoid selection bias, as above.

> [!question] 4. Spiral link (ch04.it01 and ch01.it02)  
> Name the one JPEG mechanism that both destroys pixel-LSB payloads (ch04.it01) and produces the signal ELA visualises. Then say which ch01.it02 tool would have found `payload.jpg`'s message without ELA.
>
> > [!check]- Answer & Why  
> > Quantisation, the lossy rounding of per-block frequency values: an LSB flip is erased by it, and ELA's resave error is the movement caused by re-rounding. Tier 0 would find the message: `file` printed the comment (observed above), and `strings` would show the plain text. (`exiftool` is the Tier 0 tool; it was not installed in my sandbox, so I used `file` and could not run `exiftool` here.)

### Retention Anchors

- **Primitive:** recompression error $e(x,y)$ = decoded pixels minus pixels after one resave at quality $q$ (shown ×20).
- **Primitive:** ELA is **edit** evidence about *differing compression history*, never payload evidence.
- **Causal edge:** differing history between regions → differing movement on resave → ratio ≥ 2.0 and compact (lab threshold, [Inference]).
- **Causal edge:** appended and COM bytes are skipped by the decoder → ELA identical → use Tier 0 and the EOI check.
- **Refuted:** "bright ELA = hidden data" (`payload.jpg` identical to `orig.jpg`).
- **Refuted:** "uniform ELA = unedited" (`splice_quiet.jpg`, 0.94 / 0.92 / 0.81).
- **Habit:** state the reason before every tool; resave quality is a bounded parameter (q90, q75); the timebox is 10 minutes; a null result is bounded by the probes you ran.

**Next:** ch05.it01 starts the audio side of the sweep.

## Chapter 4 Synthesis: JPEG and the Lossy Domain

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Challenge file arrives<br/>magic bytes = JPEG?"] --> B{"Tier 0 container probes<br/>file / strings / EOI tail"}
    B -->|"appended bytes or COM"| B1["Carrier is container-level<br/>ELA blind to this — use byte forensics"]
    B -->|"clean true JPEG"| C["Where was payload written<br/>relative to last lossy step?"]

    C -->|"before last save<br/>pixel LSB write"| D["ch04.it01: rounding erases ±1<br/>decoder spreads ~4–5 levels<br/>extracted bits ≈ coin flip (47%)"]
    C -->|"after / inside scan<br/>coefficient write"| E["ch04.it02: read stored DCT<br/>coefficients directly"]

    D -.->|"refuted path"| D1["PNG→JPEG→PNG<br/>does NOT preserve LSB"]

    E --> F{"Coefficient histogram<br/>AC-luma bins -4..+4"}
    F -->|"pair equalisation<br/>one-sided bin move<br/>|z1| or |z2| > 4"| F1["JSteg-style family<br/>structural signal"]
    F -->|"zero bin gains = shrinkage<br/>nonzero total falls"| F2["F5-style family<br/>structural signal"]
    F -->|"first-order counts conserved<br/>no flag"| F3["steghide / OutGuess<br/>swap or repair hides counts"]

    F3 --> G{"steghide --info /<br/>stegseek --seed<br/>passphrase prompt?"}
    G -->|"yes"| H["ch04.it03: ordered extraction<br/>empty → context-derived → wordlist<br/>VALIDATE by file header, not exit msg<br/>15-min timebox per file"]
    G -->|"no"| I["Stop at 20 min / double no-flag<br/>re-triage, do not declare clean"]

    H --> H1["Wrong-passphrase decode error<br/>≠ no payload (BN99 counterexample)"]

    A --> J["ch04.it04: ELA — EDIT detector only"]
    J -->|"differing compression history<br/>ratio ≥ 2.0, compact"| J1["evidence of splice/edit"]
    J -->|"uniform ELA"| J2["NOT proof unedited<br/>splice_quiet 0.94/0.92/0.81"]
    J -->|"payload.jpg == orig.jpg"| J3["refuted: bright ≠ hidden data"]

    J1 --> K["State reason before every tool<br/>resave q90/q75 bounded param<br/>10-min ELA timebox"]
    I --> K
    H1 --> K
    K --> L["Next: ch05.it01 audio sweep"]
```

The map encodes the chapter's spine: **the lossy step is a one-way gate for pixel-domain edits but a stable floor for coefficient-domain edits.** Everything in it01 (rounding erases LSBs) sets up why it02 works (integers survive). it02's histogram families split into "structural signal" (JSteg, F5) and "counts conserved" (steghide, OutGuess), and the conserved families are exactly what it03's passphrase gate exists to catch. it04 sits off to the side deliberately — ELA is an *edit* lens, wired into the same reason-before-tool / bounded-parameter / timebox habit but never into the payload path.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | A's failure mode | B's failure mode |
| --- | --- | --- | --- | --- |
| **Pixel-LSB extract (it01) vs. coefficient read (it02)** | File is PNG/BMP (never lossy) | File is a true JPEG and payload must post-date last save | On JPEG: ~47% bit flip, garbage output | On PNG: no DCT coefficients to read; wrong domain |
| **JSteg-family signal vs. F5-family signal (it02)** | Mirror test flags: one-sided bin movement, `|z1|`/`|z2|` > 4 | Zero bin gains exactly the shrinkage count and nonzero total drops by same | Short payload diluted → `|z|` ≤ 2.27, no flag (false clean) | Same dilution problem; needs magnitude histogram, not just mirror |
| **Histogram "no flag" vs. file is clean (it02/it03)** | Probe ran on full image, threshold stated, payload longer than dilution floor | `steghide --info` returns no embedded data | "No flag" only bounds the probe, not the file (steghide sat under clean hist) | `--info` can miss non-steghide payloads |
| **steghide decode error = wrong pass vs. no payload (it03)** | Tool says "corrupted"/"can not uncompress" | `file` on output shows no valid header AND `--info` was negative | Treating error as "no payload" (BN99 counterexample) | Declaring clean without a header check |
| **ELA bright = payload vs. edit (it04)** | Never — this inference is refuted | Region shows ratio ≥ 2.0 and compact → *edit* evidence | `payload.jpg` identical to `orig.jpg`; pure false positive | — |
| **ELA uniform = unedited vs. no signal (it04)** | Never — refuted | splice_quiet 0.94/0.92/0.81 shows uniform-but-edited | Missing a quiet splice entirely | — |
| **ELA vs. Tier 0 for appended/COM bytes (it04 vs. it01 container)** | Appended bytes or COM segment suspected | Edit/splice history in question | ELA identical on appended payload (decoder skips it) | Tier 0 blind to recompression-history edits |

**Rule of thumb:** ask *what domain the payload lives in* (pixels / coefficients / container bytes / edit history), then pick the lens. Never run a pixel extractor on a true JPEG, and never run ELA hoping to find a payload.

### Interleaved Practice Set

> [!question]  
> **Q1 — Mixed triage.** A challenge hands you `mystery.jpg`. `file` confirms JPEG, `strings` shows a clean EOI with 400 trailing bytes after it. A teammate runs an LSB pixel extractor and gets ~48% ones. They conclude "no payload, LSB failed." Using at least two units, explain what is wrong with their reasoning and what you do next.

> [!check]- Answer & Why  
> **Wrong on two counts.** (1) *it01:* a pixel-LSB extractor on a true JPEG is expected to return ~coin-flip bits (≈47% flipped in the lab) because DCT rounding erases ±1 pixel edits and the decoder spreads them ~4–5 levels — the garbage output is *predicted*, not evidence of absence. (2) *it04/it01 container:* the 400 bytes after EOI are the real lead — appended data is skipped by the decoder, so ELA would be identical and pixel extraction irrelevant. **Next:** carve the 400 trailing bytes (`dd`/`binwalk`), `file` them, and check for a payload container. State the reason before each tool; if the tail is a second file, you never needed the pixel domain at all.

> [!question]  
> **Q2 — Histogram reading.** You decode the AC-luma coefficient histogram of `maybe.jpg` over bins −4…+4. The zero bin is normal, but the ±1 and ±2 bins show one-sided movement and your mirror test gives `|z1| = 5.8`. Nonzero total is unchanged. Which embedding family does this fit, which does it *not* fit, and what single check separates the two?

> [!check]- Answer & Why  
> **Fits JSteg-style** (skips 0/1, overwrites LSBs → pair equalisation → one-sided bin movement → broken mirror, `|z1| > 4`). **Does not fit F5-style** — F5 would show the zero bin *gaining* exactly the shrinkage count with nonzero total *falling* by the same number; here nonzero total is unchanged. **Separating check:** compare zero-bin count and nonzero total against the clean baseline — F5's magnitude−1 shrinkage has a signature (zero up, nonzero down) that JSteg's LSB overwrite does not produce. Also confirm the flag isn't a short-payload dilution artifact (166-byte payload only reached `|z| ≤ 2.27` in the lab) by checking whether the whole image or only a prefix was measured.

> [!question]  
> **Q3 — Passphrase gate under time pressure.** `steghide --info cover.jpg` prompts for a passphrase. You try empty (fails), then a context-derived guess from the challenge title (fails). You have a 10M-word list. A teammate says "just run the big list, it's only 10 minutes." What does the chapter's procedure say, and what is the *validation* step you must not skip?

> [!check]- Answer & Why  
> **Order is invariant:** empty → context-derived → *bounded* wordlist. The big list is roulette with a bigger list, not a shortcut; running it before exhausting context-derived candidates inverts the order. The 15-minute wall-clock timebox per file applies; expiry or exhaustion is a **re-triage trigger**, not a reason to extend the same list. **Validation:** never trust the tool's "wrote extracted data"/"Found passphrase" line — run `file` on the output path and confirm a valid header. Also: a "corrupted"/"can not uncompress" decode error is proof of a *wrong passphrase only*, not of no payload (Brooklyn Nine Nine counterexample). If the timebox expires, stop and re-triage rather than conclude clean.

> [!question]  
> **Q4 — ELA interpretation.** You run ELA at q90 on `suspect.jpg`. The top-left region shows a ratio of 2.4 and is compact; the rest is uniform. A teammate says "the bright region is where the payload is hidden." Correct them, and say what the bright region *actually* licenses you to conclude — and what it does not.

> [!check]- Answer & Why  
> **Refuted inference.** "Bright ELA = hidden data" is killed by `payload.jpg` being identical to `orig.jpg` under ELA — a payload does not change recompression error. ELA is **edit evidence about differing compression history, never payload evidence.** The bright, compact region at ratio ≥ 2.0 (lab threshold, [Inference]) licenses: *that region has a different compression history — likely spliced/edited.* It does **not** license: "no payload elsewhere" (uniform ELA ≠ unedited — splice_quiet 0.94/0.92/0.81) and it does **not** find appended/COM bytes (decoder skips them → ELA identical). **Habit:** state reason before the tool, resave quality q90 is a bounded parameter, 10-minute timebox; a null result is bounded by the probes you ran.

### Novel Transfer Challenge

> [!question]  
> **Transfer.** A CTF gives you `final.jpg` (magic bytes JPEG, clean EOI, no trailing bytes). Tier 0 is clean. You run ELA at q75: one corner block is bright and compact (ratio 2.1), everything else uniform — you conclude the corner was spliced in and move on to pixel-LSB extraction on the corner, which returns noise. Re-triage the whole file using all four units: what did you do wrong, what two payload domains are still unexamined, and what is your ordered next-step plan with timeboxes and validation rules?

> [!check]- Answer & Why  
> **What went wrong:** (1) *it04* — ELA bright = *edit* evidence, not payload evidence; concluding "splice → payload is here" conflates two lenses. (2) *it01* — pixel-LSB on a true JPEG returns noise *by design* (~47% flip); the corner's noise is predicted, not exculpatory or incriminating. The splice conclusion itself may be sound (ratio 2.1, compact, [Inference]) but it is orthogonal to payload location. **Two unexamined domains:** *coefficient domain (it02)* and *passphrase-gated coefficient payloads (it03)* — both sit inside the scan and are invisible to ELA and to pixel extractors. **Ordered plan:** (a) decode AC-luma coefficient histogram, run mirror test and zero-bin/nonzero-total check — flag JSteg/F5 families or note "no flag bounds the probe, not the file"; (b) if steghide/OutGuess suspected (counts conserved), run `steghide --info` / `stegseek --seed`; (c) if passphrase prompt, ordered extraction empty → context-derived → bounded wordlist, 15-min timebox, **validate each output with `file`**, treat decode errors as wrong-pass only. Re-triage triggers: 20-minute mark or double "no flag" → fall through to passphrase-gated probe, do not declare clean. ELA's 10-minute timebox already spent; do not re-run it.


# Audio Carriers: Structure, Spectrogram, Samples, Signals

## WAV/RIFF Structure and Sample Encoding

## WAV/RIFF Structure and Sample Encoding

### Advance Organizer

**Where you are.** This is the first unit of the audio-carrier chapter. Before the spectrogram or any signal work, you need to know which bytes of a `.wav` are audio and which are something else.

**What you already have.**

- *Reading a binary header by offset (ch00.it03):* use a `struct` format string and mind endianness (byte order of multi-byte numbers).
- *PNG chunks (ch02.it01):* each chunk is length, type, data, CRC, and `IEND` marks the logical end of the image.
- *Audio is sampled amplitude over time:* a long list of loudness readings.

**The problem this unit solves.** Many people assume a WAV is "44 bytes of header, then samples." Files with extra metadata chunks break that assumption. If you get the layout wrong, every later probe reads the wrong bytes, and anything stored outside the audio is never seen.

**Three new ideas** (introduced, not assumed):

1. The **RIFF chunk list** (RIFF is the container format WAV lives in) and the walk from one chunk to the next.
2. **PCM** (plain uncompressed samples): sample width, channel count, and how channels are interleaved.
3. **`data` length vs file size**, which exposes trailing or unlisted material.

**Where this sits in the sweep.** Order by information gain per second, with a reason stated before each run:

| Order | Probe | Reason you state first | Cost |
| --- | --- | --- | --- |
| 1 | `sha256sum` | Baseline so you can prove you never modified evidence | seconds |
| 2 | `file`, `xxd -l 48` | Type-vs-extension mismatch; read the declared sizes | seconds |
| 3 | **Chunk walk (this unit)** | Accounts for every byte; finds metadata and trailing chunks | ~2 min |
| 4 | Read readable text in any `LIST` chunk | Text in metadata is the cheapest payload | ~1 min |
| 5+ | Entropy-by-offset, then the spectrogram (next unit) | Only after the container is explained | minutes |

**Timebox: 25 minutes** (5 setup and hash, 10 run and read, 10 ledger and decision). **Stop and re-triage if** the walk accounts for every byte and no `LIST` chunk contains readable data. That means the container is clean, so move to step 5 instead of re-reading it.

> [!question] Entry Prediction  
> A lab file has 2 channels, 16-bit samples, and 8000 samples per second per channel. Two quantities are needed:
>
> $$
> \text{byte\_rate}=\text{rate}\times\text{channels}\times\tfrac{\text{bits}}{8}
> $$
>
>
>
> $$
> \text{duration}=\frac{\text{audio bytes}}{\text{byte\_rate}}
> $$
>
> The file is 16,110 bytes. If you assume the 44-byte layout, you compute $(16110-44)/\text{byte\_rate}$. The file's real audio is exactly 0.5 s. **Predict:** will the 44-byte answer be close to 0.5 s? And if it is close, does that confirm samples start at byte 44?
>
> > [!check]- Answer & Why  
> > $\text{byte\_rate}=8000\times2\times2=32000$, so the 44-byte answer is $16066/32000\approx0.502$ s, which is close to 0.5. It still proves nothing. A few dozen extra header bytes shift the answer by only ~2 ms, so a *near*-match is far too insensitive to confirm *where* samples start. A good check must be sensitive to the thing you doubt. Here that means looking at the bytes at the claimed start, or walking the chunks.

### Concrete-to-Abstract Model

> [!note] Artifact provenance (read this)  
> The authoring environment had no network access, so I could not pull a retired, publicly archived CTF audio file and observe real output on it. The sample below is **generated by a 17-line stdlib script** listed in full, with a deterministic hash. Every output shown is observed from running that script. After this unit, run the same walker on a retired audio challenge file you pick from an archive, and log what it says. The unit's author should swap in a vetted archived sample when one is available.

**Concrete: the real bytes.** Observed on Ubuntu 24.04.5, Python 3.12.3, `xxd` and `file` from the distro (authoring sandbox, not the course's pinned image).

```text
$ xxd demo.wav | head -6
00000000: 5249 4646 e63e 0000 5741 5645 666d 7420  RIFF.>..WAVEfmt 
00000010: 1000 0000 0100 0200 401f 0000 007d 0000  ........@....}..
00000020: 0400 1000 4c49 5354 2200 0000 494e 464f  ....LIST"...INFO
00000030: 4943 4d54 1500 0000 6d61 6465 2062 7920  ICMT....made by 
00000040: 6275 696c 645f 6465 6d6f 2e70 7900 6461  build_demo.py.da
00000050: 7461 803e 0000 18fc 18fc 3dfc 4dfc 62fc  ta.>......=.M.b.
```

**Representational: the byte map.** Each row is a chunk: a 4-byte ASCII id, a 4-byte little-endian length, then that many bytes of body.

| Offset | Thing | Detail |
| --- | --- | --- |
| `0x00` | `RIFF` + length `e6 3e 00 00` = 16102 + `WAVE` | 12-byte header; 16102 + 8 = 16110 = file size |
| `0x0c` | `fmt`  chunk, length 16 | ends at `0x24` |
| `0x24` | `LIST` chunk, length 34 | holds `INFO` / `ICMT` text; ends at `0x4e` |
| `0x4e` | `data` header, length `80 3e 00 00` = 16000 | **samples start at `0x56` (86), not 44** |
| `0x3ed6` | `xtra` chunk, length 16 | ends at `0x3eee` = 16110 = file size |

**The `fmt`  fields, decoded from the dump:** format `0100` = 1 (PCM), channels `0200` = 2, rate `401f0000` = 8000, byte_rate `007d0000` = 32000, block_align `0400` = 4, bits `1000` = 16.

**Interleaving, from the real first samples.** *Interleaved* means one frame holds one sample per channel, stored back to back. Little-endian means the low byte comes first. A *frame* is one time-step across all channels, and block_align is the bytes per frame ($2\text{ ch}\times2\text{ bytes}=4$).

| Bytes at `0x56` | `18 fc` | `18 fc` | `3d fc` | `4d fc` |
| --- | --- | --- | --- | --- |
| Value | L₀ = `0xFC18` | R₀ = `0xFC18` | L₁ = `0xFC3D` | R₁ = `0xFC4D` |

Frame count = $16000/4=4000$, and $4000/8000=0.5$ s.

**Abstract: the invariant.**

> Every byte of a RIFF file is either the 12-byte header or part of exactly one chunk. A chunk occupies $8+\text{len}+(\text{len} \bmod 2)$ bytes. Starting at 12 and repeatedly jumping that far must land **exactly** on $8+\text{riff\_len}$, which must equal the file size. Any gap, overrun, or leftover is a finding.

```mermaid
flowchart TD
  A["pos = 12, riff_end = 8 + riff_len"] --> B{"pos + 8 <= riff_end ?"}
  B -- yes --> C["read id and len at pos"]
  C --> D["next = pos + 8 + len + len mod 2"]
  D --> E["write a row to the coverage ledger"]
  E --> F["pos = next"]
  F --> B
  B -- no --> G{"pos == riff_end ?"}
  G -- no --> H["desync or lying length: log it, suspect a missed pad byte first"]
  G -- yes --> I{"file size == riff_end ?"}
  I -- yes --> J["every byte accounted for"]
  I -- no --> K["bytes beyond the container: carve and test"]
```

**Spiral link: PNG vs RIFF.** The shape is the same and the details differ, so don't carry PNG habits over.

|  | PNG (ch02.it01) | RIFF/WAV |
| --- | --- | --- |
| Length byte order | big-endian | **little-endian** |
| Integrity check | CRC32 per chunk | **none** |
| Odd-length chunks | not padded | **padded to even** |
| Logical end | `IEND` chunk | **`riff_len + 8`** from the header |

### Worked -> Faded Practice + Misconception Repair

**Step 0: preserve and hash.** Reason: so later you can say the evidence did not change.

```text
# Base: course-pinned Debian/Kali image; needs python3, xxd, file (use the image's pinned versions).
# Observed here: Ubuntu 24.04.5, Python 3.12.3. Scripts are stdlib-only.
# Mount template (NOT executed in the authoring sandbox):
#   docker run --rm -v "$PWD:/evidence:ro" <course-image> sha256sum /evidence/demo.wav
$ python3 build_demo.py
$ sha256sum demo.wav demo_tail.wav
5a00ffee86cf974d8e8650175a33bf8e5575fde2fbc9d32cf2116d3fa4d44c89  demo.wav
3f2bf99139f8de68b1f5712fb7b2d9a767751f7f669103b15be356be58ea9332  demo_tail.wav
```

```python
# build_demo.py  (audit-level: read it, don't write it)
import struct
rate, ch, bits = 8000, 2, 16
frames = 4000                                   # 0.5 s
data = b"".join(struct.pack("<hh", (i*37) % 2000 - 1000, (i*53) % 2000 - 1000) for i in range(frames))
def chunk(cid, body):
    c = cid + struct.pack("<I", len(body)) + body
    return c + (b"\0" if len(body) & 1 else b"")   # pad odd length to even
fmt  = chunk(b"fmt ", struct.pack("<HHIIHH", 1, ch, rate, rate*ch*bits//8, ch*bits//8, bits))
icmt = chunk(b"ICMT", b"made by build_demo.py")   # 21 bytes: odd
lst  = chunk(b"LIST", b"INFO" + icmt)
dat  = chunk(b"data", data)
xtra = chunk(b"xtra", b"after-data-chunk")        # 16 bytes
body = b"WAVE" + fmt + lst + dat + xtra
wav  = b"RIFF" + struct.pack("<I", len(body)) + body
open("demo.wav", "wb").write(wav)
open("demo_tail.wav", "wb").write(wav + b"TAILTAILTAIL")   # 12 bytes beyond RIFF end
```

**Step 1: `file demo.wav`.** Trigger: any file you were handed. Reason: type-vs-extension costs one second. *Rejected:* playing it in an audio editor (minutes, and it hides non-audio bytes), and `strings` first (finds text but says nothing about structure).

```text
$ file demo.wav
demo.wav: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 8000 Hz
```

**Step 2: run the walker.** Trigger: `file` agrees it is RIFF/WAVE. Reason: the walk is the only probe that accounts for *every* byte. *Rejected:* trusting Python's `wave` module alone. It skips chunks it does not know, so it would never show you `LIST` or `xtra`.

```python
# walk_wav.py  (audit-level)
import struct, sys
b = open(sys.argv[1], "rb").read()
tag, riff_len, form = struct.unpack("<4sI4s", b[:12])
riff_end = 8 + riff_len
print(f"file={len(b)} tag={tag} form={form} riff_len={riff_len} riff_end={riff_end}")
pos, fmt, data_len, data_off = 12, None, None, None
while pos + 8 <= min(len(b), riff_end):
    cid, clen = struct.unpack("<4sI", b[pos:pos+8])
    body = pos + 8
    pad = clen & 1                      # odd length -> one pad byte, NOT counted in clen
    nxt = body + clen + pad
    print(f"  @{pos:#06x} id={cid} len={clen} pad={pad} body@{body:#06x} next@{nxt:#06x}")
    if cid == b"fmt ":
        fmt = struct.unpack("<HHIIHH", b[body:body+16])
    elif cid == b"data":
        data_len, data_off = clen, body
    elif cid == b"LIST":
        print(f"    LIST body: {b[body:body+clen]!r}")
    pos = nxt
print(f"walk ended at {pos}; unaccounted bytes = {len(b) - pos}")
fmt_tag, ch, rate, byte_rate, align, bits = fmt
print(f"fmt: tag={fmt_tag} channels={ch} rate={rate} byte_rate={byte_rate} block_align={align} bits={bits}")
print(f"data: offset={data_off} length={data_len} frames={data_len//align} duration={data_len/byte_rate:.4f}s")
naive = (len(b) - 44) / byte_rate
print(f"naive 44-byte-header duration={naive:.4f}s; naive samples start with {b[44:52]!r}")
```

```text
$ python3 walk_wav.py demo.wav
file=16110 tag=b'RIFF' form=b'WAVE' riff_len=16102 riff_end=16110
  @0x000c id=b'fmt ' len=16 pad=0 body@0x0014 next@0x0024
  @0x0024 id=b'LIST' len=34 pad=0 body@0x002c next@0x004e
    LIST body: b'INFOICMT\x15\x00\x00\x00made by build_demo.py\x00'
  @0x004e id=b'data' len=16000 pad=0 body@0x0056 next@0x3ed6
  @0x3ed6 id=b'xtra' len=16 pad=0 body@0x3ede next@0x3eee
walk ended at 16110; unaccounted bytes = 0
fmt: tag=1 channels=2 rate=8000 byte_rate=32000 block_align=4 bits=16
data: offset=86 length=16000 frames=4000 duration=0.5000s
naive 44-byte-header duration=0.5021s; naive samples start with b'INFOICMT'
```

**Step 3: read the ledger and decide.** Compare what you see against this table. Don't pick a tool until a row matches.

| Observation | Meaning | Next probe (reason) |
| --- | --- | --- |
| Unaccounted bytes = 0, no readable `LIST` text | Clean container | **Stop and re-triage:** go to entropy-by-offset (container is explained) |
| Readable text in `LIST` | Metadata carrier | Decode and run the plausibility check (magic bytes, printable ratio, flag shape) |
| Unknown chunk id (here `xtra`) | Unlisted extra chunk | Carve its body by offset and test it |
| Unaccounted bytes > 0 | Bytes outside the container | Inspect those bytes, carve with `dd skip/count` |
| Walk lands off a chunk boundary | Desync | Suspect a missed pad byte *before* calling it corruption |

For `demo.wav` the row is "unknown chunk `xtra`", so you carve 16 bytes at `0x3ede`. Here that is the harmless text `after-data-chunk` that the script wrote. The `LIST` text is `made by build_demo.py`, so no payload there either.

**Hypothesis ledger (the failed path).**

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| H1: samples start at byte 44 | Duration ≈ 0.502 s looks right | `b[44:52]` is `b'INFOICMT'` (text, not audio); `data` header sits at `0x4e` (78), samples at 86 |

> [!question] Faded Step 1: predict, then check  
> `data` has body at `0x56` and `len=16000`. By hand, find the next chunk's offset and its pad, without running anything.
>
> > [!check]- Answer & Why  
> > $86+16000=16086=\texttt{0x3ed6}$, pad $=16000\bmod2=0$. Matches `next@0x3ed6`. The rule is always body start $+$ len $+$ pad. The 8-byte header is skipped by starting from the *body* offset.

> [!question] Faded Step 2: the second file  
> `demo_tail.wav` is 16,122 bytes. Predict the walker's `riff_end`, and what "unaccounted bytes" will be. Then say what the extra bytes are and what you would do next, with a reason.
>
> > [!check]- Answer & Why  
> > Observed: `riff_len=16102`, `riff_end=16110`, `unaccounted bytes = 12`, and the chunk rows are identical to `demo.wav`. The header's declared size stopped at 16110, so the container ends there. The last 12 bytes lie outside it, exactly like data after `IEND` in a PNG. They are the bytes you wrote in `build_demo.py`. Next probe: `xxd -s 16110 demo_tail.wav` to read them, then the plausibility check. The reason is that they are the only bytes the walk could not explain.

**Misconception repair 1: "a WAV is a fixed 44-byte header, then samples."** That holds only when `fmt`  is 16 bytes and nothing sits between `fmt`  and `data`. Here a `LIST` chunk (42 bytes on disk) pushes the samples from 44 to 86. A writer is free to put metadata before or after `data`.

**Misconception repair 2: "chunk lengths never need padding."** `ICMT` has `len=21` but occupies 22 bytes: the length field excludes the pad byte. `LIST len=34` is $4+8+21+1$, so the outer length *does* include its child's pad. Forgetting the pad byte gives real, observed wrong answers:

```text
ICMT header at 48 b'ICMT' 21
with pad  -> next at 78 b'data'
no pad    -> next at 77 b'\x00dat' len field = 4096097
```

A walker without the pad lands one byte early, reads a bogus id (`\x00dat`) and a length of about 4.1 million. That is 4 MB past a 16 KB file, which looks like corruption but is just a one-byte mistake.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words: why does skipping the chunk walk risk missing a payload, even if the audio plays perfectly? Name the two structural facts the walk uses.
>
> > [!check]- Answer & Why  
> > Players ignore chunks they don't need, so a `LIST` or unknown chunk, or bytes after `riff_end`, never affect playback. A payload can sit there undetected by ear. The walk uses (1) each chunk's length gives the next offset, with padding to even, and (2) the declared `riff_len + 8` must equal the file size. Together they leave no byte unexplained.

> [!question] Novel application  
> A teammate hands you a WAV and says "fmt says 1 channel, 8-bit, 11025 Hz, and the data length is 22050." **(a)** What are `byte_rate`, `block_align`, frames, and duration? **(b)** Your walk finishes at offset 90,000 on an 90,512-byte file, and `riff_end` is 90,000. State the next probe, your reason, and your stop condition. (Numbers here are practice values, not an archived sample.)
>
> > [!check]- Answer & Why  
> > **(a)** $\text{byte\_rate}=11025\times1\times1=11025$, block_align $=1$, frames $=22050$, duration $=22050/11025=2$ s. One byte per frame, so frames equal bytes.  
> > **(b)** 512 bytes sit beyond the container. Run `xxd -s 90000` to read them. Reason: they are the only unexplained region. Then apply the plausibility check (magic bytes, printable ratio). Stop and re-triage if they are neither a known signature nor printable. Note that 22050 is even, so no data-chunk pad applies. An odd `data` length would add one pad byte before the next chunk.

### Retention Anchors

**Core primitives**

- RIFF header: `RIFF`, `riff_len` (little-endian), `WAVE`, 12 bytes. Logical end is $8+\text{riff\_len}$.
- Chunk: id (4) + len (4, little-endian) + body + pad if len is odd. The pad is not in `len`.
- `fmt` : channels, rate, byte_rate, block_align, bits. Duration $=\text{data\_len}/\text{byte\_rate}$.
- Interleaved PCM: one frame holds one sample per channel, low byte first.

**Causal edges**

- Metadata chunk before `data` $\Rightarrow$ sample start moves $\Rightarrow$ the 44-byte assumption fails.
- Pad byte skipped $\Rightarrow$ walk lands off boundary $\Rightarrow$ garbage id and a huge length.
- `riff_len + 8` < file size $\Rightarrow$ bytes outside the container $\Rightarrow$ carve and test.
- A near-match on duration is insensitive $\Rightarrow$ never use it to confirm layout.

**Boundary conditions**

- `fmt`  may be longer than 16 bytes (18, or 40 for the extensible format, tag `0xFFFE`). Walk by `len`, never assume 16.
- Variants exist: `RF64` for very large files, `RIFX` for big-endian. If the tag is not `RIFF`, stop and re-identify.
- Size fields can lie. A length that overruns the file is a finding to log, not truth. [Unverified] which writers leave placeholder sizes when streaming.
- A clean walk is bounded by the probes actually run: "no hidden data" means "none found by these probes."

## Reading a Spectrogram

## Reading a Spectrogram

### Advance Organizer

**Goal.** Decide within **10 minutes and 6 renderings** whether a WAV file hides a picture or text in its spectrogram. Give a reason before each render.

**Two refreshers (one sentence each).**

- *Frequency Intuition (ch00.it05):* a file sampled at $f_s$ can only represent frequencies up to $f_s/2$ (the Nyquist ceiling), and a spectrogram draws time left to right, frequency bottom to top, and brightness as energy.
- *WAV/RIFF Structure (ch05.it01):* a WAV is a list of chunks, and the `data` chunk length should match the number of samples times their width.

**When to use this.** The container is a WAV, and a chunk walk shows every byte is accounted for. That leaves one question: is something *computed from the samples*?

**Three new ideas.** Each is defined where it first appears:

1. the **window size** trade-off,
2. **linear vs log frequency axes** and the band near Nyquist,
3. telling an **image-in-spectrogram** from ordinary music.

**Lab artifact (retired, public).** *24h@CTF 2022, "Cassette track A"*, writeup by fraaa on CTFtime (writeup 32286). I downloaded both files from the author's public repo and ran everything below myself.

> **Environment, stated honestly.** Observed on an **Ubuntu 24.04.5** container, not Debian/Kali. Package: `sox 14.4.2+git20190427-4build4`. Pillow 13.0.0 was already installed. In your pinned Debian/Kali image, run `dpkg -l sox` and pin whatever version it reports. I have not verified that version matches.

---

> [!question] Entry Prediction  
> You render `secret.wav` with default settings. You see a music track, one flat horizontal line near 15.5 kHz, and no letters. Which is the best next move?  
> **(A)** Conclude there is no spectrogram payload. **(B)** Re-render at a different window size. **(C)** Run `binwalk` on the file. **(D)** Run `strings` hunting for embedded image bytes.

> [!check]- Answer & Why  
> **(B).** Option (A) fails because a null result is bounded by the probes you ran, and one render is one probe. Options (C) and (D) test "bytes hidden in the file," but the chunk walk in Step 1 already accounts for every byte, so they have almost no information gain. Running them anyway is the roulette signature: a tool with no stated reason. A second render costs one command and tests a different, still-live hypothesis. (Ground truth for this file: a payload *is* present, and it is masked by the music.)

---

### Conceptual Why + Worked Example

**Concrete: a player-piano roll.** The roll is not a picture, only holes that become notes. Show the notes on a piano-roll display and the holes form shapes. A "picture in audio" works the same way. Someone converts each image row to a frequency and each pixel's brightness to loudness, then adds up the sine waves. The picture exists only when you *plot* the energy, which refutes the second misconception: **nothing in the file is stored as pixels.**

**Representational: the window.** A spectrogram works on a *window*, a short chunk of $N$ samples analysed at once. Think of a camera shutter:

- A **short** window is a fast shutter. It is sharp in time and blurry in frequency.
- A **long** window is a slow shutter. It is sharp in frequency and smears fast events in time. People call this the *narrowband* view because each frequency bin is narrow.

**Abstract: the arithmetic.**

$$
\Delta t = \frac{N}{f_s},\qquad \Delta f = \frac{f_s}{N},\qquad \Delta t \cdot \Delta f = 1
$$

You cannot sharpen both. For $f_s = 44100$ Hz:

| Window $N$ | Time smear $\Delta t$ | Bin width $\Delta f$ |
| --- | --- | --- |
| 256 | 5.8 ms | 172.3 Hz |
| 1024 | 23.2 ms | 43.1 Hz |
| 2048 | 46.4 ms | 21.5 Hz |
| 4096 | 92.9 ms | 10.8 Hz |

**Cost of each extra render.** It uses one of your six timebox slots, about 100 s of reading each ($600\text{ s}/6$). It also commits you to one side of this trade-off.

**Axis choice.**

- sox draws a **linear** axis. I observed 1 kHz ticks equally spaced up to 22 kHz.
- Sonic Visualiser and Audacity (both free) can switch to **log**.
- On a linear axis a 4–6 kHz band takes $2/22.05 \approx 9.1\%$ of the height. On a log axis from 20 Hz to 22.05 kHz it takes $\log_{10}(6/4)/\log_{10}(22050/20) \approx 5.8\%$.
- Log stretches the low end and squeezes the highs.
- Use **linear** when hunting above ~10 kHz or near Nyquist. Use log for low-frequency content.

#### Worked example, Step 1: walk the container first

**Decision.** Walk the chunks before rendering anything. It takes seconds and kills the "bytes hidden in the file" hypothesis. I rejected `binwalk`/`strings` because they have no stated reason yet.

```bash
# Base: Ubuntu 24.04.5 (observed). Package: sox 14.4.2+git20190427-4build4
curl -sSL -o secret.wav "https://raw.githubusercontent.com/francesco-scar/CTF-writeups/main/24h%40CTF/2022-02-05/Cassette_track_A/resources/secret.wav"
curl -sSL -o original.wav "https://raw.githubusercontent.com/francesco-scar/CTF-writeups/main/24h%40CTF/2022-02-05/Cassette_track_A/resources/original.wav"
sha256sum original.wav secret.wav
soxi secret.wav
```

Observed (sha256, then `soxi`):

```
d3ebacfa454e61401c2fe21a4c49872a24a063021ac1004bfa5f8532cbf3ac06  original.wav
9e71b7fedc3e7737f540699aedc4d89ffd0421fae095cc0afe244f7b5b946a33  secret.wav
Channels : 2   Sample Rate : 44100   Precision : 16-bit
Duration : 00:00:58.33 = 2572288 samples
```

```python
# audit-level: read, don't write. Walks RIFF chunks: 4-byte id, 4-byte little-endian length.
import struct
b = open('secret.wav','rb').read(); pos = 12
while pos + 8 <= len(b):
    cid = b[pos:pos+4]; ln = struct.unpack('<I', b[pos+4:pos+8])[0]
    print(f'  @{pos:#x} {cid!r} len={ln}'); pos += 8 + ln + (ln & 1)
```

Observed:

```
  @0xc b'fmt ' len=16
  @0x24 b'data' len=10289152
  @0x9d002c b'LIST' len=40
  @0x9d005c b'id3 ' len=48
```

**Reading it.** $2{,}572{,}288 \times 2\text{ ch} \times 2\text{ B} = 10{,}289{,}152$, which matches `data`. The 104 trailing bytes are tag chunks. I dumped them, and they contain the word `Scandium` four times and nothing flag-shaped.

---

#### Worked example, Step 2: render the cheapest picture first

**Decision.** Render the default view, full band, one channel. `remix 1` keeps only the first channel, so you get one panel instead of two stacked. I rejected a long-window zoom first because I do not yet know where to zoom.

```bash
sox secret.wav -n remix 1 spectrogram -o s_default.png
```

Observed image size: 944×591. I looked at the image:

- It shows music. Its energy fades out around 18.7 kHz.
- A flat line runs across all time near 15.5 kHz. A line that does not change with time is ordinary content, probably a lossy-codec ceiling from the music's source. **[Inference]**
- There are no letters.

**Ledger.**

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| H1: bytes of a picture hidden in the file | none | chunk walk: all bytes accounted for → **killed** |
| H2: picture computed from samples | not yet | needs structure with hard edges |

---

### Step 3: read the cue by number, then vary the window

**Cue by number.** I averaged the 19–22 kHz band power for each second of `secret.wav`, then printed it. The values are dB of power of raw 16-bit samples, not dBFS. This is an excerpt of the script I ran:

```python
import numpy as np, wave
x = np.frombuffer(wave.open('secret.wav').readframes(2572288),'<i2').reshape(-1,2)[:,0].astype(float)
sr, N = 44100, 2048; f = np.fft.rfftfreq(N, 1/sr); w = np.hanning(N)
for t in range(8, 38):
    seg = x[t*sr:(t+1)*sr]
    P = np.mean([abs(np.fft.rfft(seg[i*N:(i+1)*N]*w))**2 for i in range(len(seg)//N)], axis=0)
    print(t, round(10*np.log10(P[(f>=19000)&(f<22000)].mean())))
```

Observed:

| Seconds | 8–11 | 12 | 13–31 | 32 | 33–37 |
| --- | --- | --- | --- | --- | --- |
| Level (dB) | 42 | 43 | 45 | 44 | 42 |

**Reading it.** The floor steps up 3 dB for about 20 s with sharp edges, then steps back. Music does not make a clean rectangle. It is faint on the picture, and I only noticed it once I looked for it. The number is clearer than the image.

**Window sweep (observed).**

| Render | What I saw |
| --- | --- |
| 1024 (default), 0–22 kHz | music only |
| 2048, 0–22 kHz | music only, finer lines |
| 256, 2–8 kHz crop, 11–34 s | music smears into vertical blocks. In a rest near 23–24 s a faint ring-shaped glyph appears |
| 2048, 2–8 kHz crop, also tight range `-z 60 -Z -40` | dense harmonic lines, no letters |
| 4096 (`-Y 2050`), 3–7 kHz crop, 12–34 s | in rests around 20–23 s, short evenly spaced dashes. No readable text |

The 4096 row's window size is inferred from the image height, 2049 = 1 + 2¹¹. **[Inference]** sox has no frequency-range option, so I cropped rows with Pillow. Setting `-y 2049` was refused: "must be between 64 and 1200".

```
```

```mermaid
flowchart TD
  A["Chunk walk: every byte accounted for"] --> B["Render 1: default window, full band"]
  B --> C{"Hard-edged shape or rectangle?"}
  C -->|"music only"| D["Render 2-3: other windows, then band crop"]
  C -->|"faint cue"| E["Zoom: longer window on that band and time slice"]
  D --> F{"3 windows x 2 ranges: any structure?"}
  F -->|"none"| G["Stop: record bounded null, re-triage"]
  F -->|"partial, masked"| H["Ask: does the challenge supply a clean reference?"]
  E --> H
```

---

### Step 4: ledger and decision

H2 is now *supported but not confirmed*: a rectangle in time, a glyph in a rest, and dashes in rests. The stop rule did not fire, because structure exists. But the text was unreadable in every single-file render I inspected.

**The published route.** The author reports that the default resolution is too low. They rendered both files with `-X 200 -Y 2050` and subtracted the original's spectrogram image from the secret's after noting the challenge ships both files. The subtraction removes the music. [ctftime](https://ctftime.org/writeup/32286)

**Ground truth.** I checked where the payload lives by comparing against the supplied `original.wav`, which a real sweep rarely has. The text sits at roughly 4–6 kHz and about 13–33 s. My 2–8 kHz crops had the right band, and the music masked it. The writeup lists the flag as `FLAG{W3lc0m3_t0_4ud10_St3G4n0gr4pHy}`. The pixel font makes 0/O and 4/A easy to misread, so "some patience and guessing" stands.

**Cost/yield of the probes used.**

| Probe | Cost | Yield |
| --- | --- | --- |
| Chunk walk | seconds | settles "bytes in file" |
| Default render | 1 command | loud structure only |
| Window change | 1 command + ~100 s | trades time vs frequency detail |
| Band crop | 1 command + crop script | enlarges thin bands |

**Branch table.**

| Observation | Next step |
| --- | --- |
| Hard-edged shape | long-window zoom on its band |
| Faint cue only | other windows, then band crop |
| Structure, unreadable, reference supplied | subtract reference |
| Nothing after 3 windows × 2 ranges | record bounded null, re-triage |

---

### Faded Example

Two renders are still missing from the 3×2 grid: **256-sample window, full band** and **1024-sample window, 2–8 kHz crop**. Fill in the blanks.

> [!question] Faded Example
>
> 1. For the 256 full-band render, the bin width is ___ Hz and the time smear is ___ ms. What do you expect to see of the hits and of thin horizontal lines?
> 2. For the 1024 crop, what does cropping change about *what you can see* (not about the data)?
> 3. After all six, what state is the ledger in, and which branch of the table do you take for `Cassette_track_A`?

> [!check]- Answer & Why
>
> 1. $44100/256 \approx 172$ Hz bins and $256/44100 \approx 5.8$ ms. Drum hits stay sharp in time, but thin steady lines blur into wide smears. A payload built from thin tone lines would be blurred here, so this render mostly confirms the trade-off.
> 2. Cropping removes nothing from the data. It enlarges the 2–8 kHz rows so a thin band occupies more pixels. It adds reading effort, not information.
> 3. H2 is supported but unread, so the stop rule has not fired. The challenge supplies `original.wav`, so the branch is "structure, unreadable, reference supplied → subtract." Without a reference you would record a *bounded* result: structure suspected, text not recovered by six renders.

---

### Boundary Conditions & Failure Modes

- **Masking.** Loud music can bury a payload in the same band, as it did here. Quiet rests are where it shows. Pick time slices from the rests.
- **Misread ordinary content.** A flat line near 15.5 kHz or a fade near 18.7 kHz is a codec ceiling, not a payload. A line that never changes with time is not an image. Payloads have hard edges that start and stop.
- **Window mismatch.** If the strokes are shorter than $\Delta t$ they vanish, and if they sit closer than $\Delta f$ they merge. Check the arithmetic against the expected stroke size.
- **Orientation.** One writeup says its flag appeared inverted until flipped vertically and then horizontally (reported, not re-run). [github](https://0xfke.github.io/posts/AASTU-CSC-CTF-Echoes-of-Silence)
- **Default sometimes works.** An IceCTF writeup says its flag was immediately visible in a default spectrogram (reported, not re-run). Default settings are the cheapest first probe and sometimes enough, but they do not show everything. [ctftime](https://ctftime.org/writeup/3973)
- **Limits.** Six renders can miss payloads that are too short or too quiet. State the null as bounded.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A stereo WAV is sampled at 48 000 Hz. A teammate suspects a text payload at 17–21 kHz and wants a bin width of at most 25 Hz.  
> (a) What is the Nyquist ceiling, and is 21 kHz representable?  
> (b) What is the smallest power-of-two window that meets 25 Hz, and what is its time smear?  
> (c) You have a 10-minute timebox and six renders. How many seconds per render, and which two ranges would you pick?

> [!check]- Answer & Why  
> (a) Nyquist is $48000/2 = 24$ kHz, so 21 kHz is representable. (b) $N \ge 48000/25 = 1920$, so $N = 2048$, giving $\Delta f = 23.4$ Hz and $\Delta t = 2048/48000 \approx 42.7$ ms. (c) $600/6 = 100$ s each. Use the full band (0–24 kHz) and a 15–24 kHz crop, because the suspect band sits near Nyquist, where a linear axis is the right choice.

> [!question] Transfer  
> A writeup says the flag was visible immediately in a default spectrogram. Does that overturn the misconception that default settings show everything? What does it change about your sweep?

> [!check]- Answer & Why  
> No. The misconception claims defaults show *everything*, and `Cassette_track_A` is a counterexample that needs only one case. The IceCTF report fits the plan: the default render is the cheapest first probe, and when it works you stop early. Record the result in the ledger either way.

---

### Retention Anchors

**Decision triggers**

- Clean RIFF walk + audio → try a spectrogram, with a stated reason.
- Music only → change one parameter (window or range) and say why.
- Hard-edged rectangle or glyph → zoom with a longer window on that slice.
- Structure but unreadable → ask whether a clean reference exists.

**Invariants**

- $\Delta t \cdot \Delta f = 1$: sharper in one means blurrier in the other.
- The picture is computed from samples, not stored as pixels.
- A null result covers only the probes you ran.

**Error traps**

- Reading a flat 15.5 kHz line as a payload.
- Running `binwalk` after a clean chunk walk (roulette).
- Eyeballing a 3 dB step instead of measuring it.
- Concluding "nothing" after one render.

Next unit: ch05.it03 moves from the picture to the sample numbers themselves.

## Sample-LSB, Channel Difference, and Playback Transforms

## Sample-LSB, Channel Difference, and Playback Transforms

### Advance Organizer

**Goal.** Take a stereo 16-bit WAV that has already passed the structure checks (RIFF chunk walk, declared length vs file size). Run three probes in a fixed order: sample-LSB extraction, channel difference, playback transforms. Before each run, state which earlier result justifies it.

**Refreshers (one sentence each).**

- ch03.it01: your image extractor kept bit 0 of each value, packed bits MSB-first, and had two knobs, scan order and channel order.
- ch05.it01: a WAV keeps audio in the `data` chunk. In 16-bit stereo, each *frame* (one left sample plus one right sample) is 4 bytes, and each sample is 2 bytes with the low byte first (little-endian).

**Three new ideas.**

1. **Sample-domain LSB extraction.** Rebuild each 16-bit number from its two bytes, separate the channels, then take bit 0 of each number.
2. **Stereo difference.** Compute $D[n] = L[n] - R[n]$ for every frame $n$. Whatever is identical in both channels cancels to 0. *Phase inversion* means multiplying every sample by $-1$ (flipping the wave upside down). Adding $L$ to an inverted $R$ gives $L + (-R) = L - R$.
3. **Playback transforms.** *Reverse* plays frames last-to-first. *Rate change* rewrites the "samples per second" label, so the same numbers play faster or slower.

**Applies when:** the file is lossless PCM and the RIFF walk shows nothing unlisted. **Does not apply to Probe 1 when:** the carrier is lossy (MP3). A lossy codec re-rounds samples, which erases sample LSBs, for the same reason JPEG quantisation erases pixel LSBs.

**Timebox (novice): 25 min.** Probe 1: 8 min. Probe 2: 7 min. Probe 3: 5 min. Ledger entry: 5 min.

**Stop and re-triage if** no extractor candidate passes the plausibility oracle (below) **and** the channel difference is not near silence. Then go back to your cost/yield table and coverage ledger.

---

> [!question] Entry Prediction  
> You have the ch03.it01 extractor. It reads bytes in order, keeps bit 0 of each, and packs bits MSB-first. You point it, unchanged, at the `data` bytes of a stereo 16-bit WAV. Someone hid a 16-byte text in the LSB of the **left-channel samples only**.
>
> 1. Will you see the text?
> 2. What must the extractor learn about the file before it can?

> [!check]- Answer & Why
>
> 1. **No, you will see noise.** Each frame is four bytes: `L low, L high, R low, R high`. Only the first byte of each frame carries a payload bit. The other three bytes are ordinary audio, so their bit 0 is unrelated to the message. Payload bits get diluted 1-in-4 among junk bits, and the byte boundaries never line up. On my generated fixture `toy_left.wav`, the byte-stream line printed `b'*%_\x00\x08p…'` while the left-sample line printed the text.
> 2. **Sample reassembly and channel separation.** Combine two bytes into one little-endian number, and take every other number for the left channel. Image extractors never needed either step. This is the misconception we refute: *image order does not carry over unchanged to audio*.

---

### Conceptual Why + Worked Example

**Why a sample-domain probe works (concrete → representational → abstract).**

*Concrete.* Picture two microphones writing numbers into one notebook: L, R, L, R. Each number is a whole value from $-32768$ to $32767$. Changing bit 0 moves a sample by 1 step out of $2^{16} = 65{,}536$, about 0.003% of full scale. Nobody hears that, and a lossless WAV keeps it exactly.

*Representational.* The diagram shows two frames and which bytes each probe reads.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 780 200" role="img" aria-labelledby="svgt1" font-family="sans-serif" font-size="12" fill="currentColor">  
<title id="svgt1">Byte layout of two 16-bit stereo frames and which bytes each probe reads (svg_diagram)</title>  
<g stroke="currentColor" stroke-width="1">  
<rect x="10" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="86" y="20" width="72" height="40" fill-opacity="0.05" />  
<rect x="162" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="238" y="20" width="72" height="40" fill-opacity="0.05" />  
<rect x="314" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="390" y="20" width="72" height="40" fill-opacity="0.05" />  
<rect x="466" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="542" y="20" width="72" height="40" fill-opacity="0.05" />  
</g>  
<g text-anchor="middle">  
<text x="46" y="45">L0 low</text><text x="122" y="45">L0 high</text><text x="198" y="45">R0 low</text><text x="274" y="45">R0 high</text>  
<text x="350" y="45">L1 low</text><text x="426" y="45">L1 high</text><text x="502" y="45">R1 low</text><text x="578" y="45">R1 high</text>  
<text x="46" y="76">byte 0</text><text x="122" y="76">1</text><text x="198" y="76">2</text><text x="274" y="76">3</text><text x="350" y="76">4</text><text x="426" y="76">5</text><text x="502" y="76">6</text><text x="578" y="76">7</text>  
<text x="160" y="108">frame 0 (4 bytes)</text><text x="464" y="108">frame 1 (4 bytes)</text>  
</g>  
<g stroke="currentColor"><line x1="10" y1="90" x2="310" y2="90" /><line x1="314" y1="90" x2="614" y2="90" /></g>  
<g>  
<circle cx="46" cy="135" r="5" /><circle cx="350" cy="135" r="5" />  
<circle cx="198" cy="155" r="5" /><circle cx="502" cy="155" r="5" />  
<circle cx="46" cy="178" r="5" /><circle cx="122" cy="178" r="5" /><circle cx="198" cy="178" r="5" /><circle cx="274" cy="178" r="5" />  
<circle cx="350" cy="178" r="5" /><circle cx="426" cy="178" r="5" /><circle cx="502" cy="178" r="5" /><circle cx="578" cy="178" r="5" />  
</g>  
<text x="632" y="139">sample unit, left only</text><text x="632" y="159">sample unit, right only</text><text x="632" y="182">byte unit (every byte)</text>  
</svg>

*Abstract.* For 16-bit PCM with $C$ channels, the low byte of sample $n$ in channel $c$ sits at byte offset

$$
\text{offset}(n, c) = n \cdot (2C) + 2c.
$$

For stereo, the left channel is offsets $0, 4, 8, \dots$ and the right channel is $2, 6, 10, \dots$. A *byte unit* probe reads bit 0 of **every** offset, including the high bytes. A *sample unit* probe reads only the low-byte offsets of the chosen channel(s).

**Why L − R finds what listening cannot.** Suppose both channels carry the same music $m$, and the payload $p$ is split with opposite signs: $L = m + p/2$ and $R = m - p/2$. Then $L - R = p$, because the music cancels. In mono playback, $L + R = 2m$, so the payload cancels instead. A payload can therefore be present while staying inaudible in both channels and in a mono mix. That refutes the second misconception: *a payload must be audible to be present*.

**Why transforms are separate probes.** Reversal reorders frames, and a rate change relabels time. Neither touches bit-level structure, so they only pay off when the content is already speech-like.

---

#### Worked example: three real cases, one decision chain

**Real artifacts used (retired, publicly archived writeups):**

| Probe | Challenge | Public record |
| --- | --- | --- |
| 1 | Defenit CTF 2020, *Baby Steganography* | <https://ctftime.org/writeup/21363> |
| 2 | EasyCTF IV, *Remember Me* | <https://ctftime.org/writeup/8835> |
| 3 | TJCTF 2019, *Othello* | <https://ctftime.org/writeup/14663> |

[Unverified] I could not confirm a stable download link or an official sha256 for any of the three challenge files. Record the sha256 of whatever copy you obtain. The outputs I show for the real challenges are what the writeups report. The outputs I show for code come from my own run on generated fixtures, labelled as such.

**Environment disclosure.** My runs used Ubuntu 24.04.5 and Python 3.12.3, standard library only (`wave`, `struct`, `hashlib`). No apt packages are needed. I did **not** re-run on Kali. For your Debian/Kali pinned image from CTF01, install `python3` from the image's apt and record `python3 --version` in your transcript. Same behaviour is expected [Inference]. Everything here is free.

```bash
# TEMPLATE (no output claimed): run it and paste your own transcript.
# Base image: your pinned Debian/Kali digest from CTF01. Evidence mounted read-only at /evidence.
sha256sum /evidence/chall.wav          # before
python3 lsb_grid.py /evidence/chall.wav
python3 diffcheck.py /evidence/chall.wav
sha256sum /evidence/chall.wav          # after: must match "before"
```

**Step 0, the plausibility oracle (stated before any extraction).** A candidate passes if it starts with a known magic signature, or if its first 8 bytes are all printable ASCII. I use 8 bytes rather than a printable *ratio*. In an earlier run, a 5-byte read of pure noise scored 80% printable, so short reads fool ratios.

**Step 1, `lsb_grid.py`.** This is the ch03 extractor adapted to audio, with the new knobs *unit* and *channel*:

```python
import wave, struct, sys
MAGIC = (b"PK\x03\x04", b"\x89PNG", b"GIF8", b"%PDF", b"\xff\xd8\xff", b"\x1f\x8b", b"OggS")
def pack_msb(bits): return bytes(sum(b << (7-i) for i, b in enumerate(bits[k:k+8])) for k in range(0, len(bits)-7, 8))
def oracle(b): return b.startswith(MAGIC) or (len(b) >= 8 and all(32 <= c < 127 for c in b[:8]))
with wave.open(sys.argv[1], "rb") as w:
    assert w.getsampwidth() == 2, "this probe is for 16-bit PCM"
    nch, raw = w.getnchannels(), w.readframes(w.getnframes())
samples = struct.unpack("<%dh" % (len(raw)//2), raw)           # 16-bit little-endian
chan = {"L": samples[0::nch], "R": samples[1::nch], "L,R alternating": samples}
bytestream = list(raw)
NBITS = 8 * 24                                                  # read 24 bytes per candidate
grid = [("sample", k, v) for k, v in chan.items()] + [("byte", "all bytes", bytestream)]
for unit, name, seq in grid:
    out = pack_msb([x & 1 for x in seq[:NBITS]])
    print("%-6s %-16s %-26r %s" % (unit, name, out[:24], "<-- PASS" if oracle(out) else ""))
```

Reading guide (you only need to follow it, not write it). `"<%dh"` means little-endian signed 16-bit numbers. `samples[0::nch]` means start at 0 and step by the channel count, which gives the left channel. `x & 1` is the AND-mask for bit 0.

**Observed output** on generated fixture `toy_left.wav` (hides a 16-byte text in left-sample LSBs; sha256 begins `b99f135b1c51521d`):

```
sample L                b'DEMO-NOT-A-FLAG!{q_F\xfb\x80d8' <-- PASS
sample R                b'\xe4$\xd2 \xbbz\x9fmV@\x07\xdc:\xae\t0{q_F\xfb\x80d8' 
sample L,R alternating  b't0$2q\xa6$\xaaM\xe75\xeca\xff6q\x19\xb60\x02\x08\xb7qx' 
byte   all bytes        b'*%_\x00\x08p\nX\x7fW\x88x] \xd8\xddp\xa7\xa8\x7f\x0f"\xa8\xf5'
```

The text appears only on the right candidate. The image-style byte stream, which is the ch03 extractor unchanged, is garbage. Everything after the 16 payload bytes is ordinary audio LSB noise. That is why the oracle reads the *start* and why real payloads need framing (length header or terminator).

---

#### Case 1 (Probe 1): a failed path that taught the grid its third knob

*Defenit 2020, Baby Steganography.* The archived writeup says the file had no extension, and a hex viewer showed the RIFF/WAVE/fmt signature. The solver found two channels and 16-bit samples, tried the LSB of each channel and of both channels together, and found nothing. A teammate then tried the LSB of every byte, which was correct. The published code packs bits MSB-first and discards filler bytes with value 0 and the character `#`. [Tags: golang steganography +2](https://ctftime.org/writeup/21363)

- **Trigger for running Probe 1:** the signature plus the 16-bit stereo layout shows lossless PCM, and the challenge text points at a bit-level carrier. (The writeup paraphrases the hint as pointing at a "sub bit".)
- **Rejected alternative:** a spectrogram. It shows frequency energy, and nothing in the task pointed at frequencies.
- **What the failure teaches:** the *unit* (sample vs byte) is a parameter. [Inference] Reading bit 0 of every byte takes the low *and* high byte of every sample. A sample-only reader therefore picks up every second payload bit, which scrambles every byte boundary. My `toy_bytes.wav` (sha256 begins `6abb649e7e856af8`) reproduces exactly this pattern:

```
sample L                b'\x05TD@\xbbz\x9fmV@\x07\xdc:\xae\t0{q_F\xfb\x80d8' 
sample R                b'\x01\x94\x89\x06\xbbz\x9fmV@\x07\xdc:\xae\t0{q_F\xfb\x80d8' 
sample L,R alternating  b'\x00#c0`a \x14\xcf\xcf?\xcc\xc3\xff<\xf33<0\x00\x00?\xf3\xf0' 
byte   all bytes        b'DEMO-NOT-A-FLAG!\xf0\xaf\xa0\xff\xa0\xff\x0f\xaa\xa0\xf5' <-- PASS
```

Here, three sample candidates fail and the byte candidate passes. Without the byte line in the grid, you would log a false null.

---

#### Case 2 (Probe 2): the signal that is "silent" until amplified

*EasyCTF IV, Remember Me.* The file was an MP3 of a song, and `file`, `exiftool` and `binwalk` showed nothing interesting. The hint was about telling left from right, so the solver subtracted one channel from the other in Audacity. The result looked like no signal at all, but amplifying it to the maximum made a voice audible, which read out the flag. [Tags: audacity steganography mp3 +2](https://ctftime.org/writeup/8835)

- **Trigger:** the hint names the channels, and the metadata probes were already null.
- **Rejected alternative:** Probe 1. The carrier is an MP3, which is lossy, so sample LSBs do not survive.
- **Why it works:** if the channels were identical except for the payload, the music cancels and only the payload remains. It is quiet, but it is not zero.
- **Free equivalent:** Audacity (free, open source). The writeup describes two routes: split the stereo track, invert one channel and mix, or use the vocal-reduction effect.

Here is the same measurement as a script. It prints peaks only, and listening or plotting the amplified residue stays with you:

```python
import wave, struct, sys
with wave.open(sys.argv[1], "rb") as w:
    raw = w.readframes(w.getnframes())
s = struct.unpack("<%dh" % (len(raw)//2), raw)
L, R = s[0::2], s[1::2]
D = [l - r for l, r in zip(L, R)]                               # L minus R
pk = lambda x: max(abs(v) for v in x)
print("peak|L|=%d peak|R|=%d peak|L-R|=%d ratio=%.4f%%" % (pk(L), pk(R), pk(D), 100*pk(D)/max(pk(L), pk(R))))
```

**Observed** on my generated fixtures:

```
toy_left.wav : peak|L|=8296 peak|R|=8296 peak|L-R|=1 ratio=0.0121%
toy_bytes.wav: peak|L|=8296 peak|R|=8296 peak|L-R|=257 ratio=3.0979%
toy_diff.wav : peak|L|=8424 peak|R|=8444 peak|L-R|=300 ratio=3.5528%
```

**Working threshold (baseline vs observed): near silence means ratio < 5%.** That value is my starting choice, not a law. Tune it, but state it before you look. All three fixtures count as near silence. The residue differs: in `toy_left.wav` it is $\pm 1$ steps, in `toy_bytes.wav` it is spikes of 1, 256 and 257 (flipped bit 0 and bit 8), and in `toy_diff.wav` it is a smooth tone. Spikes mean bit flips, and a smooth shape means a planted signal.

---

#### Case 3 (Probe 3): transforms, each justified by what you just heard

*TJCTF 2019, Othello.* The audio sounded reversed, so the solver reversed it in Audacity. The result sounded slowed down, so they applied a 3× speed change, and the audio then recited the flag. [ctftime](https://ctftime.org/writeup/14663)

- **Trigger 1:** it *sounds* like speech played backwards. Action: reverse.
- **Trigger 2:** after reversing, it sounds slowed. Action: rate/speed change. Each step is tied to the result of the one before.
- **Rejected alternatives:** the writeup does not record any. [Inference] Bit-level probes were skipped because the content was already intelligible speech.

**Do it on frames, not bytes.** Reversing raw bytes does two kinds of damage. Observed with `frames = [(1,2),(3,4),(5,6)]`:

```
byte-reversed read as (L,R): [(1536, 1280), (1024, 768), (512, 256)]
frame-reversed read as (L,R): [(5, 6), (3, 4), (1, 2)]
```

Byte reversal swaps the bytes inside each number (6 became 1536) **and** swaps left with right. Frame reversal does neither. `playback.py` (from my lab set) does both transforms safely. The reverse function keeps each frame intact. The rate function only rewrites the header:

```
toy_left.wav     rate=8000   frames=4000 pcm_sha256[:12]=926fb8d47194
toy_rev.wav      rate=8000   frames=4000 pcm_sha256[:12]=cefbdfd2594e
toy_rev_rev.wav  rate=8000   frames=4000 pcm_sha256[:12]=926fb8d47194
toy_x3.wav       rate=24000  frames=4000 pcm_sha256[:12]=926fb8d47194
```

Reversing twice restores the original hash. The rate change leaves the sample bytes identical (same hash) and only shortens the playback from 0.5 s to about 0.167 s. Audacity's Change Speed is the free GUI equivalent, and it raises pitch together with speed. `sox` has equivalents, but I did not run them.

---

#### The decision chain

```mermaid
flowchart TD
  S["Entry: stereo 16-bit PCM, structure checks done"] --> P1["Probe 1: sample-LSB grid (unit x channel)"]
  P1 --> O1{"First 8 bytes pass oracle?"}
  O1 -- "yes" --> V["Extract full payload, validate, log in ledger"]
  O1 -- "no" --> P2["Probe 2: L minus R, peak ratio"]
  P2 --> O2{"Ratio below 5 percent?"}
  O2 -- "yes" --> A["Amplify residue, listen or plot"]
  O2 -- "no" --> T["Stop and re-triage"]
  A --> O3{"Speech-like but unintelligible?"}
  O3 -- "yes" --> P3["Probe 3: reverse frames, then rate change"]
  O3 -- "structured but not speech" --> V
  O3 -- "no" --> T
  P3 --> O4{"Intelligible?"}
  O4 -- "yes" --> V
  O4 -- "no" --> T
```

| Result seen | Next step | Rejected alternative | Why |
| --- | --- | --- | --- |
| Lossless PCM and a bit-level hint | Probe 1 grid | Spectrogram | Hint names bits; LSBs survive in WAV |
| No PASS and channels near-identical | Probe 2 | Widening Probe 1 | Cheaper, and the channels are the suspect |
| Ratio < 5% | Amplify and inspect the residue | Declaring "empty" | EasyCTF residue was quiet, not absent |
| Speech-like but unintelligible | Probe 3 | More bit probes | Content is already audible |
| No PASS and loud L−R | Stop and re-triage | Trying more tools | That is roulette |

---

### Faded Example

Generated fixture `toy_diff.wav` (not a CTF artifact; sha256 begins `4a57080df0e2184b`), observed outputs:

- Probe 1 grid: **no line** ended in `<-- PASS` (all four candidates failed).
- `diffcheck.py`: `peak|L|=8424 peak|R|=8444 peak|L-R|=300 ratio=3.5528%`.

**Step 1 (done for you).** Ledger: *Claim: payload in 16-bit sample LSBs. Falsifying artifact: grid output with no PASS. Result: falsified for unit × channel × MSB-first × 1 bit.*

> [!question] Fill in the blanks  
> **Step 2.** Which probe is next, and what *earlier result* is your stated reason?  
> **Step 3.** Apply the 5% threshold. What do you do with the result?  
> **Step 4.** After amplifying, you see a smooth, regular wave rather than spikes. What does that tell you?  
> **Step 5.** Where are you on the clock and the stop rule? Is Probe 3 justified yet?

> [!check]- Answer & Why  
> **Step 2.** Probe 2, L − R. Reason: Probe 1 produced no pass, and the file is stereo with near-equal peaks (8424 vs 8444). Channels that are almost the same make a difference signal cheap to test and informative.  
> **Step 3.** 3.55% is below 5%, so the difference is near silence. That does **not** mean "nothing there". Amplify the residue and inspect it, because EasyCTF's flag was in exactly such a quiet signal.  
> **Step 4.** Spikes of 1, 256 or 257 would suggest bit flips (as in `toy_bytes.wav`). A smooth wave suggests a planted signal, here a 200 Hz tone at amplitude 300. Log it as a hit, then try to decode what the signal carries.  
> **Step 5.** The stop rule requires *both* a failed oracle and a loud difference. The difference is quiet, so you do not stop. Probe 3 is not yet justified, because a smooth tone is not speech-like content. Run it only if the residue sounds like speech.

---

### Boundary Conditions & Failure Modes

- **Wrong sample width.** My script refuses anything but 16-bit (`assert`). In 8-bit PCM, each sample is a single unsigned byte, so the `"<h"` unpacking pairs two samples into one number and gives garbage.
- **Mono files.** There is no L − R. Use Probe 1 with the single channel only.
- **Lossy carriers.** For an MP3, Probe 1 is skipped because the codec re-rounds samples. Probe 2 still works if the channels were nearly identical, as in EasyCTF.
- **Only MSB-first, 1 bit per sample.** The grid does not try LSB-first packing or 2 bits per sample. A null from the grid is bounded by what it tried.
- **Filler and framing.** The Defenit author had to discard filler bytes. A payload can be followed by noise (as mine is), so decide the end by a length header, a terminator, or the oracle failing.
- **False oracle hits.** A 5-byte read can look printable by chance. Use 8 bytes or a magic signature.
- **Reversal by bytes.** See Case 3: it swaps byte order and channels.
- **Stop and re-triage.** If after 25 minutes, or when the stop rule fires, nothing passes, write the null as bounded: *"No 16-bit sample-LSB payload in {L, R, alternating, every byte} × MSB-first; L−R loud; reversal not triggered."* Then go back to the cost/yield table.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You run Probe 1 on `toy_bytes.wav`. Its output is the four lines printed in Case 1.
>
> 1. Which line is the hit?
> 2. What would your ledger say if you had only run the three sample-unit lines?
> 3. `diffcheck.py` printed `peak|L-R|=257 ratio=3.0979%`. What does that tell you about the payload?

> [!check]- Answer & Why
>
> 1. The `byte all bytes` line, which begins with `DEMO-NOT-A-FLAG!` and is marked PASS.
> 2. A **false null**: "no payload". It would be wrong, because the payload sits in bit 0 of *every byte*, including high bytes. Sample-only readers see every second bit. This mirrors Defenit, where the per-channel attempts failed and the per-byte one worked.
> 3. The ratio is under 5%, so the channels are near-identical. A residue of 257 is $256 + 1$, which means a flipped bit 8 (in a high byte) and a flipped bit 0 (in a low byte). That fits a byte-unit embed and agrees with the grid. It is not a planted signal.

> [!question] Transfer (novel case)  
> A challenge gives a stereo **8-bit** PCM WAV with the hint "mind the bits". You run `lsb_grid.py` and it stops with an assertion error. What do you do, using the offset formula? What would you *not* do?

> [!check]- Answer & Why  
> The assertion is correct: the script assumes 16-bit samples. For 8-bit, the sample width is 1 byte, so $\text{offset}(n,c) = n \cdot C + c$ with $C=2$. A sample *is* a byte, so the sample unit and byte unit coincide. The channels alternate byte by byte (L at even offsets, R at odd). Take bit 0 of every second byte for one channel, and of all bytes for both, MSB-first. That reuses the same structure with one parameter changed. Do **not** unpack with `"<h"`, which would merge two samples into one number. Do not force the script past the assertion. State the reason for the change and apply the same oracle. I have no observed output for this case, so run it on your own file and paste the transcript.

---

### Retention Anchors

**Decision triggers**

- Lossless 16-bit PCM and a bit-level hint → Probe 1 grid (unit × channel).
- Stereo, Probe 1 null or lossy carrier, channel hint → Probe 2.
- Ratio < 5% → amplify and inspect; do not declare "empty".
- Speech-like but unintelligible → reverse frames, then rate change.
- No pass and loud difference → stop and re-triage.

**Invariants**

- Low byte first: $\text{offset}(n,c) = n \cdot 2C + 2c$.
- The grid must include **byte** as a unit, not only **sample**.
- $L - R$ cancels what is shared; $L + R$ cancels what is opposite.
- Rate changes leave the sample bytes identical; reversal operates on frames.
- A null result is bounded by the probes actually run.

**Error traps**

- Reusing the image extractor unchanged (garbage until byte order and interleave are fixed).
- Assuming a payload must be audible.
- Trusting a short printable string (5 bytes of noise scored 80%).
- Reversing bytes instead of frames.
- Running a probe with no stated reason (roulette).

## Encoded Signals: DTMF, Morse, and SSTV

## Encoded Signals: DTMF, Morse, and SSTV

### Advance Organizer

**Position.** Chapter 5 (audio carriers), unit 4 of 8. You can already read a spectrogram (ch05.it02: time on x, frequency on y, brightness as energy). This unit adds three *encodings*: signals a person deliberately generated so a machine can read them.

**Problem solved.** The roulette habit is to run `multimon-ng`, then a web decoder, then Audacity, and hope something prints. Here you recognise the encoding from its spectrogram shape first, then run one decoder with a stated reason.

**Concepts introduced (3):**

- **DTMF dual-tone pairs:** each keypad symbol is two sine waves played at once, one from a low "row" group and one from a high "column" group.
- **On-off keying (OOK) and Morse timing:** one tone is switched on and off; the *durations* carry the data.
- **SSTV line-scan structure:** an image sent as sound, one scan line at a time, with brightness encoded as pitch.

**Timebox for a novice: 20 minutes** for the whole procedure. **Stop and re-triage if** the spectrogram matches none of the three signatures below.

**Refresher (ch05.it02).** A spectrogram plots energy by time and frequency, so a steady tone is a horizontal line. A sampled recording can only represent frequencies up to half its sample rate (the Nyquist ceiling).

> [!question] Entry Prediction  
> A WAV is 30 s long, mono, 44.1 kHz. You see short bursts of beeps. In the spectrogram, each burst shows **two** horizontal lines at the same time, one near 0.7–0.9 kHz and one near 1.2–1.7 kHz. Before reading on, predict (a) whether this is noise and (b) how many distinct burst "shapes" you would need to carry 16 different symbols.
>
> > [!check]- Answer & Why  
> > (a) Not noise. Noise fills a *band* of frequencies with no stable lines. Two narrow, stable lines per burst means two deliberately generated sine waves. (b) With one line from a group of 4 low frequencies and one from a group of 4 high frequencies, there are $4 \times 4 = 16$ combinations. That is exactly one hex digit ($2^4 = 16$) per burst. This is the structure we verify below.

### Concrete-to-Abstract Model

**Concrete case.** I ran this on a real retired challenge: **BSidesSF 2022 CTF, "dual-type-multi-format"** (forensics). The public writeup is ctftime.org/writeup/34408 and the file is `hello.webp` from github.com/danieltaylor/ctf-writeups (`bsidessf-22/dual-type-multi-format/`).

**Environment (observed).** Ubuntu 24.04.5 container, `multimon-ng 1.3.0+dfsg-1` and `sox 14.4.2+git20190427-4build4` via `apt-get install -y multimon-ng sox`. On a pinned Debian or Kali image, use the same package names and pin the version printed by `apt-cache policy multimon-ng`. [Unverified] that Debian or Kali ship the same versions. Mount the evidence read-only and `sha256sum` it before and after, as in ch00.

```bash
curl -sSL -o hello.webp https://github.com/danieltaylor/ctf-writeups/raw/main/bsidessf-22/dual-type-multi-format/hello.webp
sha256sum hello.webp
# observed: 005c0e9309f6803823eecfdf1af9a481e81ad69fbf00d0c62b40f6a78f9618a0  hello.webp
file hello.webp
# observed: RIFF (little-endian) data, Web/P image, VP8 encoding, 680x540, ...
```

**Getting to the audio (revision, not new).** The WebP header says its `VP8`  chunk has length `ee3b 0000`, which is little-endian `0x3bee`. The chunk data starts at offset `0x14`, and `0x14 + 0x3bee = 0x3c02`. `xxd -s 0x3bf0 -l 64 hello.webp` shows `RIFF....WAVEfmt` starting exactly at `0x3c02`. The embedded WAV declares `0x00286014 = 2,646,036` bytes. Then $2{,}646{,}036 + 8 + 15{,}362 = 2{,}661{,}406$, the whole file size.

```bash
dd if=hello.webp of=carved.wav bs=1 skip=$((0x3c02)) status=none
file carved.wav
# observed: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 44100 Hz
soxi carved.wav | grep -E "Sample Rate|Duration"
# observed: Sample Rate : 44100 / Duration : 00:00:30.00 = 1323000 samples
```

**Three signatures (the decision).** Pick the row that matches *before* you choose a decoder.

|  | DTMF | Morse (OOK) | SSTV |
| --- | --- | --- | --- |
| Spectrogram | Two lines at once per burst, from two fixed groups | One line, switched on and off | Continuous wavering band 1.5–2.3 kHz, repeating 1.2 kHz dips |
| Timing | Equal-length bursts, equal gaps | Two burst lengths, ratio 1:3 | Long: minutes, not seconds |
| Carries | One of 16 symbols per burst | Letters from burst length and gap length | One image line per repeat |

```mermaid
flowchart TD
  A[Spectrogram of suspect audio] --> B{Lines per burst?}
  B -- two at once --> C{Matches 697-941 Hz plus 1209-1633 Hz?}
  C -- yes --> D[DTMF: multimon-ng -a DTMF]
  C -- no --> X[Re-triage]
  B -- one, on/off --> E{Two burst lengths, ratio about 1:3?}
  E -- yes --> F[OOK Morse: multimon-ng -a MORSE_CW]
  E -- no --> X
  B -- continuous band, minutes long --> G{1200 Hz pulse repeats each line?}
  G -- yes --> H[SSTV: file-based decoder]
  G -- no --> X
```

**Invariant:** the *shape* of the spectrogram picks the decoder. The decoder never picks the interpretation of the signal.

### Worked → Faded Practice + Misconception Repair

**Step 1: look first. Reason:** the sweep order is by information gain per second. One spectrogram image separates all three signatures in about 5 s, which is cheaper than any decoder run.

```bash
sox carved.wav -n trim 0 6 spectrogram -x 900 -y 513 -z 80 -o spec_dtmf.png
```

*Observed:* eight bursts in 6 s, each with exactly two bright lines, all below about 2 kHz. Burst length measured at 0.57 s with 0.18 s gaps (segmenting by energy in Python).

**Step 2: name the pairs. Reason:** the standard keypad grid turns each pair into one symbol, so you can verify the decoder instead of trusting it.

|  | 1209 Hz | 1336 Hz | 1477 Hz | 1633 Hz |
| --- | --- | --- | --- | --- |
| **697 Hz** | 1 | 2 | 3 | A |
| **770 Hz** | 4 | 5 | 6 | B |
| **852 Hz** | 7 | 8 | 9 | C |
| **941 Hz** | `*` | 0 | `#` | D |

I measured the first four bursts with an FFT: 770+1209 → `4`, 697+1477 → `3`, 770+1336 → `5`, 770+1209 → `4`.

**Step 3: decode. Reason:** the pairs match the grid, so DTMF is the hypothesis that fits.

```bash
multimon-ng -t wav -a DTMF carved.wav 2>/dev/null | grep '^DTMF:' | sed 's/DTMF: //' | tr -d '\n'
# observed (40 symbols): 4354467B6469616C5#665#666#725#666C61677D
```

An independent Goertzel decoder I wrote agreed on the first 39 symbols. My segmenter did not close the 40th burst, which runs to the end of the file.

**Step 4: payload plausibility.** The symbols include `B`, `C`, `D`, which are 1633 Hz column symbols, and `#`. Every keypad symbol is one 4-bit value, so read pairs as hex bytes. `43 54 46 7B` is `CTF{`, a flag shape. Replacing `#` with `F` gives:

```bash
echo 4354467B6469616C5F665F666F725F666C61677D | xxd -r -p
# observed: CTF{dial_f_for_flag}
```

The `#`→`F` choice is the challenge's own convention, taken from the writeup: it says `F` sits where `#` sits on the keypad in the image. Its support here is that `5F` is `_` and the result is printable. This file contains no `*`, so `*`→`E` is not exercised. [Inference] by symmetry only.

**Failed path.** The writeup's author tried the keypad as a *cipher* (a cipher-identifier site ranked Nihilist first) because the phone image said "The Matrix". That hypothesis was killed by the hex plausibility oracle: every symbol is a valid hex digit, the length is even, and the first four bytes decode to `CTF{`. Their browser DTMF decoder also *dropped the 1633 Hz tones*. The same writeup gives `435446764696165#665#666#725#66661677` as that decoder's output, with `B`, `C`, `D` missing. The writeup says they found the gap by marking missing tones on a spectrogram. A decoder's alphabet is a probe limit, so a partial decode is not a verdict.

> [!question] Faded step  
> Positions 17–24 of the multimon-ng output are `5#665#66`. Apply the `#`→`F` mapping and decode these four bytes. Then say what would have gone wrong if you had *deleted* `#` instead.
>
> > [!check]- Answer & Why  
> > `5F 66 5F 66` → `_ f _ f`. Deleting `#` leaves `5665 66`: the string length becomes odd, and `56` is `V`, so the bytes drift and stop forming `CTF{...}`. The plausibility oracle (flag shape, even length, printable bytes) rejects the deletion and accepts `F`.

**Morse (introduced, not worked on a retired artifact).** Standard timing: dot = 1 unit, dash = 3, gap inside a letter = 1, gap between letters = 3, gap between words = 7. $t_{unit} = 1.2/\text{wpm}$ seconds, so 20 wpm gives 0.06 s.

I generated my own 20 wpm "CTF" tone file at 700 Hz. It is **synthetic, not a challenge**, and exists only to verify command syntax.

```bash
multimon-ng -t wav -a MORSE_CW morse_ctf.wav
# observed final line: CTF
```

Its spectrogram showed a single line with bursts of two lengths (short ≈ 0.06 s, long ≈ 0.18 s).

**SSTV (introduced, not worked on a retired artifact).** Each image line begins with a 1200 Hz sync pulse, then brightness maps to pitch (1500 Hz black to 2300 Hz white). Before the lines there is a header: a ~1900 Hz leader, then low-rate bits at 1100 or 1300 Hz.

I verified file-based decoding with a **synthetic** Martin M1 file generated by `pysstv 0.5.10` (320×256), decoded with PyPI `sstv 0.2.0`:

```python
import sstv
imgs = sstv.decode_from_wav("sstv_test.wav")
# observed: 1 image, size (320, 256), mode Mode.MARTIN_1, complete True
```

The WAV was 10,160,698 bytes at 44.1 kHz, 16-bit mono, about 115 s. That is the "minutes long" signature. **Environment-limited:** QSSTV is a GUI that needs a sound card or loopback for live receive [Inference], so use the file-based decoder above. The `sstv` package put no CLI on `PATH` in my run.

> [!question] Misconception repair  
> Someone says: "I hear beeps and a hum, so it's noise. I'll run a decoder anyway and see." Name the wrong hypothesis, the artifact that kills it, and the better first move.
>
> > [!check]- Answer & Why  
> > Wrong hypothesis: "beeps and hum are noise." The spectrogram above kills it: two stable lines per burst, at keypad group frequencies. The better first move is to look at the spectrogram and match a signature, then pick one decoder with a stated reason. Running a decoder first fits the signal to the tool. That is the roulette signature this chapter exists to remove.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> (1) In two or three sentences, explain *causally* why DTMF can carry 16 symbols but a single-tone Morse signal cannot do so by pitch alone. (2) New audio is 3 min long. The spectrogram shows a continuous band wandering between about 1.5 and 2.3 kHz, with a sharp dip to 1.2 kHz about every 0.45 s. Which signature is it, what decoder class do you use, and what does the timebox tell you if the dips are absent?
>
> > [!check]- Answer & Why  
> > (1) DTMF uses *two* simultaneous frequencies chosen from groups of four each, so the number of distinguishable symbols is the product, $4 \times 4 = 16$. A single Morse tone has one frequency, so information must go into timing (dot/dash, gap length), not pitch. (2) This is SSTV: long duration, brightness-as-pitch band, and a repeating 1200 Hz sync dip that is the line period. Use a file-based SSTV decoder, because live-audio tools need a loopback in a container. If the dips are absent, you do not have the line-scan structure. The pattern matches none of the three signatures, so stop and re-triage (back to metadata and spectrogram features) rather than forcing the signal into a decoder. If three minutes pass without a signature match, stop and re-triage anyway.

### Retention Anchors

- **Core primitives.** DTMF symbol = one row frequency + one column frequency (697/770/852/941 Hz and 1209/1336/1477/1633 Hz). Morse = on/off durations at 1:3 ratio. SSTV = 1200 Hz sync per line, brightness = 1500–2300 Hz.
- **Causal edges.** Spectrogram shape → signature → one decoder. Decoded output → plausibility check (hex pairs, printable ratio, flag shape) → accept or kill the hypothesis. Partial output → check the decoder's alphabet before blaming the signal.
- **Boundary conditions.** Some decoders drop the 1633 Hz column, so a missing `A`–`D` is a probe limit. Mapping `#`→`F` was this challenge's convention, so state your mapping and check it with the oracle. Environment-limited tools need a file-based substitute.
- **Provenance limits.** The DTMF worked example uses a real retired challenge. The Morse and SSTV audio were generated here to verify syntax only. A worked example on a retired Morse or SSTV challenge should be a follow-up unit. [Unverified] on Debian or Kali package versions.
- **Timebox.** 20 minutes overall. Re-triage if no signature matches.

## Chapter 5 Synthesis: Audio Carriers: Structure, Spectrogram, Samples, Signals

*Scope: novice calibration, about 25 minutes. Every offset and decode below is computed by hand from the stated layout. No command is run and no tool output is shown. Scenarios P1, P3, P4 and the transfer challenge are constructed for practice. The DTMF burst pairs in P2 are chosen to exercise the frequency table, not taken from a retired artifact.*

### Cross-Unit Mental Model Map

```mermaid
graph TD
    A["Audio file arrives"] --> B["Walk RIFF chunks by len, honor pad byte"]
    B -->|"metadata before data moves sample start"| C["Locate fmt fields and data chunk"]
    B -->|"riff_len plus 8 is smaller than file size"| D["Bytes outside container: carve and test"]
    C --> E["Spectrogram with a stated reason"]
    C --> F["Sample probes with a bit-level hint"]
    E -->|"music only"| G["Change one parameter: window or range"]
    G -->|"delta t times delta f equals 1"| E
    E -->|"two simultaneous tones per burst"| H["DTMF decoder"]
    E -->|"one tone keyed on and off at 1 to 3"| I["Morse decoder"]
    E -->|"1200 Hz sync plus 1500 to 2300 Hz sweep"| J["SSTV decoder"]
    F -->|"lossless 16-bit PCM"| K["Probe 1: grid of unit by channel, byte included"]
    K -->|"null, or lossy carrier, with channel hint"| L["Probe 2: L minus R"]
    L -->|"speech-like but unintelligible"| M["Reverse frames, then rate change"]
    H --> N["Plausibility check on decoded output"]
    I --> N
    J --> N
    K --> N
    M --> N
    D --> N
    N -->|"fails or too short"| O["Kill hypothesis, log probe, re-triage"]
    N -->|"passes"| P["Accept finding, record mapping and probes run"]
    O -->|"timebox spent"| Q["Report null bounded by probes actually run"]
```

### Side-by-Side Discrimination Table

| Contrast | Reach for the first when | Reach for the second when | Failure mode if confused |
| --- | --- | --- | --- |
| **Chunk walk** vs **carve / `binwalk`-style scan** | Always first on a WAV. Walk by `len`, add the pad byte for odd lengths. | The walk itself shows a concrete trigger, such as `riff_len + 8` < file size. | Scanning after a clean walk with no trigger is roulette. Skipping the walk means trusting the 44-byte assumption. |
| **Spectrogram** vs **Sample probes** | You have audio, a clean walk and a stated reason. The picture is computed from samples, never stored. | You have a bit-level or channel hint on lossless 16-bit PCM. | Reading a flat 15.5 kHz line as a payload. Running sample probes with no hint. |
| **Wide window (sharp in time)** vs **Long window (sharp in frequency)** | You need to see when a short event starts or stops. | You need to separate close frequencies, such as a glyph edge or the 697 and 770 Hz rows. | One render and "nothing found". Changing window and range at once, so you can't tell which helped. |
| **Probe 1 (sample/byte LSB grid)** vs **Probe 2 (L − R)** | Lossless 16-bit PCM plus a bit-level hint. | Stereo with a channel hint, a null Probe 1, or a lossy carrier. | Reusing the image extractor unchanged. Forgetting **byte** as a grid unit. Trusting a short printable string. |
| **Reverse frames** vs **Reverse bytes** vs **Rate change** | Speech-like but unintelligible: reverse **frames** first (one sample per channel moves together). | Still unintelligible after reversal: change the playback rate. The sample bytes stay identical. | Reversing bytes swaps the low and high byte inside each sample and corrupts the data. |
| **DTMF** vs **Morse** vs **SSTV** | DTMF: each symbol is one row tone plus one column tone, simultaneous. | Morse: a single tone keyed on/off, durations 1:3. SSTV: a 1200 Hz sync per line, with brightness 1500–2300 Hz between. | Sending a one-tone signal to a DTMF decoder. Blaming the signal when the decoder's alphabet is the limit (some drop the 1633 Hz column, so `A`–`D` vanish). |
| **Duration check** vs **Layout check** | Duration, $\text{data\_len}/\text{byte\_rate}$, only sanity-checks the `fmt` fields. | Layout is confirmed only by walking chunk lengths and comparing the logical end ($8+\text{riff\_len}$) with the file size. | A near-match on duration is insensitive and cannot confirm layout. |

### Interleaved Practice Set

> [!question] **Problem 1: Offsets under a metadata chunk**  
> A stereo, 16-bit PCM WAV has chunks in this order: `fmt`  (len 16), `LIST` (len 27), `data`. A hint says the payload sits in the least significant bit of the **right** channel.  
> (a) At what file offset do the samples start?  
> (b) What does a tool that assumes a 44-byte header read instead?  
> (c) At what file offset is the byte whose bit 0 carries the right-channel LSB of sample $n=3$?  
> (d) A teammate's walk reports a garbage chunk id and a huge length right after the `LIST` chunk. What most likely happened?

> [!check]- Answer & Why
>
> - **(a)** The RIFF header takes 12 bytes. The `fmt`  chunk takes $8+16=24$, so `LIST` starts at 36. Its body is 27 bytes, which is odd, so there is 1 pad byte. The next chunk starts at $36+8+27+1=72$, and the samples start at $72+8=80$.
> - **(b)** The 44-byte assumption starts reading 36 bytes too early, inside the `LIST` metadata and the `data` header. Those bytes are treated as samples, so any extractor output is garbage. A metadata chunk before `data` moves the sample start, which breaks the 44-byte assumption.
> - **(c)** With $C=2$, the offset within `data` is $n\cdot 2C+2c = 3\cdot 4+2\cdot 1=14$. The file offset is $80+14=94$. The low byte comes first, so byte 94 is the low byte, and its bit 0 is the LSB.
> - **(d)** The walk skipped the pad byte after the odd-length `LIST` body. It read the next id at offset 71 instead of 72, so it landed off the chunk boundary.

> [!question] **Problem 2: A spectrogram that is almost readable**  
> A file with a clean RIFF walk is rendered as a spectrogram. You see short bursts, each with two simultaneous horizontal lines: (770 Hz, 1336 Hz), (697 Hz, 1209 Hz), (941 Hz, 1477 Hz). A thin line at 15.5 kHz runs through the whole file. In your first render (10 ms window) the lines in each burst look about 100 Hz thick, and the 697 and 770 Hz rows merge in other bursts.  
> (a) Which decoder family do you reach for, and why?  
> (b) What do the three bursts decode to, and should you accept a mapping from them?  
> (c) What do you do with the 15.5 kHz line?  
> (d) What single change fixes the merging, and what limits how far you can push it?

> [!check]- Answer & Why
>
> - **(a)** DTMF. Each burst has exactly one row frequency and one column frequency, simultaneously. The spectrogram shape gives the signature, which selects one decoder.
> - **(b)** 770 Hz + 1336 Hz = `5`, 697 Hz + 1209 Hz = `1`, and 941 Hz + 1477 Hz = `#`. That gives `5 1 #`. Three symbols are far too few for the plausibility check (hex pairs, printable ratio, flag shape). Any `#`→`F`-style mapping is a convention you must state and check against the oracle, not a fact. Do not accept it yet.
> - **(c)** Log it and measure it, but do not treat it as a payload. A flat line is the named error trap, and a constant line carries no symbols to decode.
> - **(d)** Lengthen the window, and say why. Since $\Delta t\cdot\Delta f=1$, a 10 ms window blurs about 100 Hz, which is more than the 73 Hz gap between 697 and 770. A window around 20–30 ms blurs about 33–50 Hz. The limit is burst length: once the window exceeds the burst, you lose when each symbol starts and stops. Change the window only, not the range at the same time, so you can attribute the result.

> [!question] **Problem 3: Probes, playback and the word "empty"**  
> A lossless stereo 16-bit file arrives with a hint that "the two channels disagree." Probe 1 (grid of unit × channel, including byte) is null. Probe 2 (L − R) gives a difference signal at about 2% of the peak. After amplifying it, it sounds speech-like but is unintelligible. Four teammates propose: (i) reverse the **bytes** of the difference signal, (ii) re-run Probe 1 on the other channel, (iii) reverse the **frames**, then try a rate change, (iv) declare the file clean. Rank them and justify.

> [!check]- Answer & Why
>
> - **Best order: (iii).** A ratio under 5% means amplify and inspect, not "empty", and you already did that. Speech-like but unintelligible means reverse frames, then change the rate. A rate change leaves the sample bytes identical, so it only changes playback.
> - **(i) is wrong.** Reversing bytes swaps the low and high byte inside each sample, which is the named error trap. Reversal operates on frames.
> - **(ii) is roulette.** Probe 1's grid already covered both channels. Repeating it adds no new information, and no new reason supports it.
> - **(iv) is premature.** "Clean" would only mean "none found by these probes." If no transform produces anything intelligible, stop and re-triage against the difference signal's loudness. A loud difference with no pass is a trigger to go back, not to conclude.

> [!question] **Problem 4: The duration that "confirms" everything**  
> A 44.1 kHz stereo 16-bit WAV has a clean-looking walk, but `riff_len + 8` = 1,000,000 while the file is 1,000,412 bytes. A colleague says: "Duration from `data_len / byte_rate` matches the expected length, so the layout is fine and there's nothing more to find."  
> (a) What does the size mismatch mean?  
> (b) Evaluate the colleague's claim with numbers.  
> (c) What is your next probe, and why is it not roulette?  
> (d) If the next probe identifies nothing, what do you log?

> [!check]- Answer & Why
>
> - **(a)** 412 bytes sit outside the container's logical end ($8+\text{riff\_len}$), starting at offset 1,000,000. That is a finding about the file, not noise.
> - **(b)** $\text{byte\_rate}=44100\cdot2\cdot2=176{,}400$ bytes/s, so 412 bytes is about 2.3 ms. A duration check cannot see a shift that small. A near-match on duration is insensitive and never confirms layout. The mismatch is visible only by comparing the logical end with the file size.
> - **(c)** Carve the trailing 412 bytes and test them. That means inspecting the opening bytes for a recognizable signature and then testing the hypothesis that fits. It is justified by a concrete trigger from the walk. Scanning with no trigger after a *clean* walk would be roulette. Here the walk did not come out clean.
> - **(d)** Log the offset and length of the trailing region, the probes run on it, and "no identification by these probes." A null result is bounded by the probes actually run, so it does not prove the region is empty.

### Novel Transfer Challenge

> [!question] **A constructed file you have not seen before**  
> *Provenance: this audio and layout are constructed here to check reasoning only. They are not a retired challenge.*  
> A mono, 16-bit, 8,000 Hz WAV has chunks in this order: `fmt`  (len **18**), `LIST` (len **21**), `data`. A clean RIFF walk accounts for the whole file, with no trailing bytes. You have no bit-level or channel hint. A first spectrogram shows a single steady tone around 700 Hz, switched on and off. On-times are 60 ms or 180 ms, and gaps are 60 ms or 180 ms. The opening sequence is: on 60, gap 60, on 180, gap 60, on 60, gap 60, on 60, **gap 180**, on 180, gap 60, on 180, gap 60, on 180.  
> (a) At what file offset do the samples start, and what is the offset of sample $n$?  
> (b) You first suspect DTMF. What kills that hypothesis, and which family fits instead?  
> (c) Decode the opening sequence. Should you accept it as a finding?  
> (d) Should you run a sample-LSB probe? State what you log, your stop condition and your timebox.

> [!check]- Answer & Why
>
> - **(a)** RIFF header is 12 bytes. The `fmt`  chunk takes $8+18=26$, so `LIST` starts at 38. Its 21-byte body is odd, so add 1 pad byte: $38+8+21+1=68$ is the `data` header, and the samples start at $68+8=76$. The `fmt`  length of 18 matters here: assuming 16 would put the expected `LIST` header at 36 and read garbage. For mono 16-bit ($C=1$, $c=0$), sample $n$ is at $76+2n$. The byte rate is $8000\cdot1\cdot2=16{,}000$, so duration is $\text{data\_len}/16{,}000$.
> - **(b)** Each burst contains **one** tone, not a row tone plus a column tone, so the DTMF signature fails. A single tone keyed on and off with 60 ms vs 180 ms on-times (a 1:3 ratio) is a Morse signature. There is also no 1200 Hz sync pulse and no sweep between 1500 and 2300 Hz, so SSTV does not fit either. To resolve 60 ms elements, a window of roughly 10–20 ms is enough, since $\Delta t\cdot\Delta f=1$ and the tone is a single line.
> - **(c)** Take 60 ms as a dit and 180 ms as a dah. The 60 ms gaps separate elements within a letter, and the 180 ms gap (3 units) separates letters. The sequence is `.-..` then `---`, which reads `L` and `O`. Two letters are far too short to accept. Like five bytes of noise that scored 80% printable, a short readable result proves nothing. State your mapping, keep decoding the rest, and apply the plausibility check to the longer output before accepting anything.
> - **(d)** No. Nothing in the scenario gives a bit-level hint, so Probe 1 would be a probe with no stated reason, which is roulette. Log: the sample offset (76), the signature that matched (Morse), the DTMF hypothesis killed and why, and the partial decode with its limits. Stop and re-triage if the full decode fails the plausibility check or no signature matches. Timebox the whole task at 20 minutes. If it runs out, report a null bounded by the probes actually run.


# Documents: PDF, OOXML, and Text-Level Hiding

## PDF Object Model and Incremental Updates

## PDF Object Model and Incremental Updates

### Advance Organizer

**Where you are.** Chapter 6 covers documents. This is the first unit on PDFs, and its job is narrow: given a PDF, say from the bytes how many saved states it holds and what a stream really contains. You need that map before the next unit (ch06.it02) asks what the extra saved states and streams contain.

**Two refreshers.**

- ch00.it03: a binary header is a table of fixed-position fields, and you read a field by jumping to its byte offset (its distance in bytes from the start of the file).
- CTF01: a compression layer wraps bytes that look like noise until you unwrap them. PDFs use the same zlib/deflate family as gzip and zip.

**Three new ideas, pre-trained.**

- **Indirect object**: a numbered box. `2 0 obj … endobj` is box number 2 (the `0` is its generation, a revision counter that is almost always 0). Other boxes refer to it as `2 0 R`, "see box 2".
- **Cross-reference table (xref)**: the file's index. It lists each box number and the byte offset where that box starts.
- **Incremental update**: saving a change by appending new boxes and a new index after the old bytes, instead of rewriting the file. Each appended save ends with its own `%%EOF` marker.

**A third idea, the stream.** A stream is a box holding bulk data. It is usually compressed with a **filter**, here `FlateDecode`, which is deflate.

**Specimen.** A public sample, not an active competition file. It is a regression-test PDF in the Mozilla pdf.js repository (Apache-2.0 licence).

| Item | Value |
| --- | --- |
| Worked example | `annotation-line-without-appearance.pdf`, SHA-256 `9408cc19a56ef122ea956799a2e5a63b2b3cc70bbd307ed76d2ba89fd9c54fc3` |
| Faded practice | `annotation-highlight-without-appearance.pdf`, SHA-256 `ea323f17899de03e7499d0e8531c49e873512a26b40058f357ca399312bf65d6` |
| Exit check | `issue6081.pdf`, SHA-256 `b30ad6dce47693b1880f9119bddd6e57ba4880143199dc5ce3f19f0eb30d128b` |
| Source path | `https://raw.githubusercontent.com/mozilla/pdf.js/master/test/pdfs/<name>` |

The `master` branch can change, so verify the SHA-256 before trusting any offset in this unit.

**Environment, stated honestly.** Every output below was observed in an Ubuntu 24.04.5 LTS sandbox, which is Debian-family but not the pinned `debian:12` or Kali image your lab uses. No Docker daemon was available there, so the pinned-image run is `[Unverified]`. All tools are free.

| Tool | Version observed |
| --- | --- |
| `grep` | 3.11 |
| `strings` (binutils) | 2.42 |
| `file` | 5.45 |
| `dd`, `sha256sum` (coreutils) | 9.4 |
| `qpdf` | 11.9.0 |
| `pdftotext` (poppler-utils) | 24.02.0 |
| Python | 3.13.18 |

To rerun on your own image, mount the evidence read-only, hash it before and after, and paste `dpkg -l` into your transcript instead of trusting my versions:

```bash
# env: [Unverified] debian:12 — not run here (no Docker daemon in the sandbox)
docker run --rm --mount type=bind,source=/abs/path/ev,target=/ev,readonly debian:12 sh -c \
 'apt-get update -qq && apt-get install -y -qq grep binutils file qpdf poppler-utils python3 && sha256sum /ev/*.pdf'
```

**Timebox: 25 minutes for a novice.** Stop and re-triage if there is exactly one `%%EOF` and every stream decodes to ordinary page content. Re-triage means going back to the type, metadata and entropy probes from earlier chapters.

> [!question] Entry Prediction  
> A viewer saves a one-page PDF. Someone then opens it, adds a comment annotation to the page, and saves again. Commit to three answers before reading on.
>
> 1. Does the second save rewrite the file from scratch, or add bytes at the end?
> 2. What will `grep -a -c '%%EOF'` print?
> 3. Is the old definition of the page still physically in the file?

> [!check]- Answer & Why
>
> 1. Many programs append. This file shows it: the first half is unchanged and a second block follows it.
> 2. `2`, one end marker per saved state. You only know this by running the command, which is why you run it.
> 3. Yes. Appending leaves the old bytes alone. The new index decides which copy a reader uses. If you predicted that the second save overwrites in place, you were reasoning about word-processor saves, not this file's structure.

### Concrete-to-Abstract Model

**Concrete: the real markers.** `-a` makes grep treat binary as text, `-b` prints the byte offset, and `-o` prints only the match.

```bash
# env: sandbox (Ubuntu 24.04.5) · grep 3.11-4 · tr from coreutils 9.4
f=annotation-line-without-appearance.pdf
grep -a -b -o -E '%%EOF|startxref|^xref|trailer|/Prev [0-9]+|/Size [0-9]+' $f | tr -d '\r'
# observed:
# 12839:xref
# 13129:trailer
# 13139:/Size 14
# 13301:startxref
# 13317:%%EOF
# 13939:xref
# 14036:trailer
# 14047:/Size 16
# 14115:/Prev 12839
# 14145:startxref
# 14163:%%EOF
```

Each line is `byte-offset:text`. The two `xref` lines are two indexes, and the second trailer carries a `/Prev` that the first lacks.

**Reading one index entry.** In the first index, object 1's entry is `0000012325 00000 n`. Read it as offset 12325, generation 0, `n` for in use. Entries are fixed-width records, 20 bytes each per the PDF specification. This is the same offset-then-check habit as ch00.it03: jump to the offset and confirm the expected shape.

```bash
# env: sandbox · coreutils 9.4 (dd)
dd if=annotation-line-without-appearance.pdf bs=1 skip=12325 count=140 2>/dev/null | tr -d '\r'
# observed (first line):
# 1 0 obj
# <</Type/Page/Parent 4 0 R/Resources 11 0 R/MediaBox[0 0 612 792]/Group<</S/Transparency/CS/DeviceRGB/I true>>/Contents 2 0 R>>
```

The offset landed exactly on `1 0 obj`, so the entry is trustworthy.

**Representational: the file as a layout.**

```mermaid
flowchart LR
  H["header: PDF-1.5<br/>byte 0"] --> B1["revision 1 objects<br/>obj 1 @12325, obj 2 @19, obj 3 @259"]
  B1 --> X1["xref @12839<br/>Size 14, no Prev"]
  X1 --> E1["startxref 12839<br/>EOF marker @13317"]
  E1 --> B2["revision 2 appended<br/>obj 1 again @13323<br/>new obj 14 @13499, obj 15 @13909"]
  B2 --> X2["xref @13939<br/>Size 16, Prev 12839"]
  X2 --> E2["startxref 13939<br/>EOF marker @14163"]
  X2 -. "Prev points back" .-> X1
```

**Abstract invariant.** A reader starts at the end of the file, reads the last `startxref`, and jumps to that index. For any object number it asks the newest index first and falls back through `/Prev` to older ones. The bytes only grow. The newest index decides which copy of an object is live, and it never deletes the old copy.

### Worked → Faded Practice + Misconception Repair

#### Worked example: how many revisions does this file hold?

**Hypothesis ledger** (claim, supporting artifact, falsifying artifact):

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| H1: one revision | none | `grep -c` returning more than 1 (**falsified**, step 1) |
| H2: the two `%%EOF` are a linearized pair (one revision laid out for fast web viewing) | `/Linearized` near the start | `qpdf --check` saying "not linearized" (**falsified**, step 3) |
| H3: two revisions linked by `/Prev` | `/Prev` equals the older index's offset | an offset that does not land on an index (**survives**, steps 4–5) |

**Step 1: count the end markers (3 min).**

- **Trigger:** a PDF of unknown history, and a cheap probe that is a single number.
- **Rejected:** opening it in a viewer, which shows only the newest state. `file` says "1 page(s)" and says nothing about revisions.
- **Why:** an append-only update leaves one `%%EOF` per save.

```bash
# env: sandbox · grep 3.11-4
grep -a -c '%%EOF' annotation-line-without-appearance.pdf
# observed: 2
```

**Step 2: pair each marker with a `startxref` (3 min).**

- **Trigger:** the bytes `%%EOF` can also appear by chance inside compressed data, so a count alone proves nothing.
- **Why:** a genuine end marker follows a `startxref`.
- **Observed:** the step 1 listing shows `startxref` at 13301 and 14145, each directly before an `%%EOF`. That gives two of each, and the second index is at 13939, exactly what the second `startxref` says.

**Step 3: rule out the linearized look-alike (4 min).**

- **Trigger:** two markers in a file with no other evidence of an update.
- **Rejected:** assuming "two markers means an update."
- **Why:** a linearized file also has two markers but is one revision.

```bash
# env: sandbox · qpdf 11.9.0-1.1ubuntu0.1
qpdf --check annotation-line-without-appearance.pdf | sed -n 1,4p
# observed:
# checking annotation-line-without-appearance.pdf
# PDF Version: 1.5
# File is not encrypted
# File is not linearized
```

**Step 4: walk the chain by reading the code (5 min).** You are reading this script, not writing it.

```python
# env: sandbox · Python 3.13.18 — run as: python3 -I walk_xref.py FILE
import re, sys
data = open(sys.argv[1], 'rb').read()
pos = int(re.findall(rb'startxref\s+(\d+)', data)[-1])      # last startxref = newest index
seen, rev = set(), 0
while pos is not None and pos not in seen:                  # stop if /Prev loops back
    seen.add(pos); rev += 1
    chunk = data[pos:pos + 2000]
    t0 = chunk.index(b'trailer')
    t1 = chunk.index(b'startxref', t0)                      # this index's trailer ends at ITS startxref
    trailer = chunk[t0:t1]
    size = int(re.search(rb'/Size\s+(\d+)', trailer).group(1))
    prev = re.search(rb'/Prev\s+(\d+)', trailer)
    print(f"section {rev}: xref at byte {pos}, /Size {size}, /Prev {prev.group(1).decode() if prev else 'none'}")
    pos = int(prev.group(1)) if prev else None
print("xref sections reached by walking /Prev:", rev)
# observed:
# section 1: xref at byte 13939, /Size 16, /Prev 12839
# section 2: xref at byte 12839, /Size 14, /Prev none
# xref sections reached by walking /Prev: 2
```

My first version of this script looped forever. It sliced the trailer past its own `startxref` and picked up the next revision's `/Prev`. Cutting at `startxref` and keeping a visited set fixed it, and the visited set is the same loop guard you will want later.

Cross-check with a second parser, shown trimmed to 4 of 15 lines:

```bash
# env: sandbox · qpdf 11.9.0-1.1ubuntu0.1
qpdf --show-xref annotation-line-without-appearance.pdf | grep -E '^(1|2|14|15)/0'
# observed:
# 1/0: uncompressed; offset = 13323
# 2/0: uncompressed; offset = 19
# 14/0: uncompressed; offset = 13499
# 15/0: uncompressed; offset = 13909
```

Object 1 resolves to 13323 (the new copy), not 12325 (the old one). That is "newest wins."

**Step 5: see what revision 2 changed (5 min).** The old page box at 12325 is the `dd` output shown earlier. The new copy at 13323 is the same page box redefined, and the readable part of that copy contains `/Annots 15 0 R`. Objects 14 (a `/Subtype /Line` annotation) and 15 (the list `[14 0 R]`) are new, which is why `/Size` grew from 14 to 16. The page box had to be rewritten because it is the only place that can point at the new annotation list.

**Step 6: decompress a stream by hand (6 min).**

- **Trigger:** `/Filter/FlateDecode` in object 2's dictionary.
- **Rejected:** `strings` and `grep` on the page text. They read only plain bytes, so the compressed text is invisible to them.
- **Detail:** object 2 declares `/Length 3 0 R`, an indirect length. Index entry 3 gives offset 259, and `dd` there shows `3 0 obj`, `169`, `endobj`.

```bash
# env: sandbox · Python 3.13.18 (zlib 1.3)
python3 -I - annotation-line-without-appearance.pdf <<'EOF'
import sys, zlib
d = open(sys.argv[1], 'rb').read()
print(repr(d[19:19+45]))                                   # obj 2 sits at byte 19 (from the xref)
s = d.index(b'stream\n', 19) + len(b'stream\n')
e = d.index(b'endstream', s)
raw = d[s:e]
print("stream starts at", s, "endstream at", e, "raw bytes between:", len(raw))
print("raw[:2] =", raw[:2].hex(), "(78 9c = zlib header)")
out = zlib.decompress(raw[:169])                           # declared /Length from object 3
print("decompressed length:", len(out))
print(out.decode('latin-1'))
EOF
# observed:
# b'2 0 obj\n<</Length 3 0 R/Filter/FlateDecode>>\n'
# stream starts at 71 endstream at 241 raw bytes between: 170
# raw[:2] = 789c (78 9c = zlib header)
# decompressed length: 251
# 0.1 w
# q 0 0.028 611.971 791.971 re
# W* n
# q 0 0 0 rg
# BT
# 56.8 723.6 Td /F1 12 Tf[<01>3<02>-3<03>8<04>-2<05>-6<06>3<07>6<02>-3<08>1<090A>2<0B>-7<08>1<05>1<0C>4<0D0D04>-10<0C>4<0E>23<0C>-3<030F>5<04>-2<05>-6<10>16<08>1<0E>15<04>-2<0C>4<11>-9<12>]TJ
# ET
# Q
# Q
```

The 170 raw bytes versus the declared 169 are explained by the end-of-line byte before `endstream`. `BT … ET` brackets a text block. `<01>`, `<02>` and so on are **glyph codes** (font-specific numbers, not ASCII letters), and the plain numbers between them are tiny spacing nudges. A reader maps those codes to the characters you see:

```bash
# env: sandbox · poppler-utils 24.02.0 (pdftotext) · binutils 2.42 (strings)
pdftotext annotation-line-without-appearance.pdf - | head -1
strings -n 6 annotation-line-without-appearance.pdf | grep -c -i 'appearance'
# observed:
# Line (without appearance stream)
# 0
```

**Step 7: state the answer (2 min).** Two `%%EOF` markers, two `startxref` values, two index sections linked by `/Prev`, and a file that is not linearized. **The file holds 2 revisions.**

**Branch table: probe result → next step.**

| Probe result | Next step |
| --- | --- |
| exactly 1 `%%EOF` | decode every stream; if all are ordinary page content, stop and re-triage |
| 2 or more `%%EOF`, equal `startxref` count | classify with `qpdf --check`, then walk `/Prev` |
| `%%EOF` count above the `startxref` count | the extra hits are suspect; `dd` the bytes around each before counting |
| qpdf says "linearized" | the first two markers are one revision; count only the markers beyond them |
| qpdf refuses to parse | fall back to the manual walk from the last `startxref` |

#### Misconception repair

**Wrong hypothesis: "a PDF has exactly one `%%EOF`."** Step 1 killed it: `grep -a -c` printed `2`. The faded file below prints `4`. The corollary is that "more than one" does not automatically mean "updated", which is why steps 2 and 3 exist.

**Wrong hypothesis: "text I can't select or search is not in the file."** Step 6 killed the byte-level version. `strings … | grep -c appearance` printed `0`, yet the page text is in object 2, deflated, and even after inflating it appears as glyph codes. Absence from a plain byte search says nothing about presence in the file. A separate general PDF behaviour, `[Established, not demonstrated by a file in this unit]`, is that a viewer can draw glyphs for which there is no mapping back to characters, so nothing is selectable.

> [!question] Faded Step  
> Same procedure, new file (SHA-256 `ea323f17…`), step 4 partly done for you. Observed markers:
>
> 
>
```
13751:xref   14051:/Size 14   14213:startxref   14229:%%EOF
14833:xref   14941:/Size 16   15008:/Prev 13751 15038:startxref  15056:%%EOF
15489:xref   15557:/Size 16   15624:/Prev 14833 15654:startxref  15672:%%EOF
16111:xref   16179:/Size 16   16247:/Prev 15489 16277:startxref  16295:%%EOF
```
>
> The four `startxref` values, in file order, are 13751, 14833, 15489 and 16111. (a) Which xref does a reader open first, and what is its `/Prev`? (b) How many revisions does the file hold, and what would make you doubt that number? (c) Which index has no `/Prev`, and what does that tell you?

> [!check]- Answer & Why  
> (a) The reader starts from the last `startxref`, 16111, whose `/Prev` is 15489. (b) Four. There are four `%%EOF` markers, each preceded by a `startxref`, and the chain 16111 → 15489 → 14833 → 13751 → none visits four indexes. You would doubt it if the file were linearized (`qpdf --check` says it is not, and `file` shows no such flag), or if a `%%EOF` had no matching `startxref`. (c) The one at 13751 has no `/Prev`, so it is the original save. Each later `/Prev` equals the previous index's offset, and `/Size` is 14 for the first save and 16 for the rest.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words: why does an incremental update need a new xref section and a new `/Prev` entry, rather than just editing the old index?

> [!check]- Answer & Why  
> The update only appends. The old index sits at fixed offsets earlier in the file, and rewriting it would shift every byte after it and invalidate every offset. A new index that lists only the changed and added objects, plus `/Prev` pointing back, lets readers find the newest copy of each object without touching old bytes. A strong answer also says that old copies stay in the file, which is why `1 0 obj` appears twice in the specimen.

> [!question] Novel application  
> You are handed `issue6081.pdf` (SHA-256 `b30ad6dc…`). Observed: `grep -a -b -o -E '%%EOF|startxref|^xref|trailer'` gives `xref` at 178, `%%EOF` at 504, `xref` at 2070 and `%%EOF` at 2259. The first object (`3 0 obj`, near the start) contains `/Linearized 1`, and `qpdf --check` prints "File is linearized". (a) How many revisions does it hold? (b) Your timebox expires with a different file that has one `%%EOF` whose streams all decode to ordinary page content. What do you do, and what have you not shown?

> [!check]- Answer & Why  
> (a) One. Two markers plus the `/Linearized` flag and qpdf's verdict mean this is a single laid-out-for-web-viewing save with a first-page index at the front and a main index at the end, not an appended update. Counting markers alone would have given the wrong answer. (b) Stop, record the null result, and re-triage with the earlier probes (type and magic bytes, metadata, entropy by offset). A null result is bounded by the probes you ran. You have shown there is no appended revision and no non-page stream among those you decoded. You have not shown the file is clean.

### Retention Anchors

**Core primitives**

- **Indirect object:** `N G obj … endobj`, referenced as `N G R`.
- **Xref entry:** `offset(10) generation(5) n|f`, a fixed-width record.
- **`startxref` + `%%EOF`:** the newest index's offset, then the end marker.
- **Stream:** a dictionary, `stream … endstream`, and an optional filter. `FlateDecode` is zlib, starting `78 9c` here.

**Causal edges**

- Append-only saves cause one `%%EOF` per revision.
- A changed object forces a new copy, so its referrer must be rewritten too (page 1 → `/Annots`).
- `/Prev` chains new index to old index, so walking it counts revisions.
- Compression causes plain `strings` to miss page text.

**Boundary conditions**

- A linearized file has two markers and one revision; check qpdf's verdict before counting.
- `%%EOF` bytes can occur by chance, so pair every marker with a `startxref`.
- This unit stopped at counting and decoding; what the older copies and extra objects contain is ch06.it02's job.
- Timebox 25 minutes; one marker and all-ordinary streams means stop and re-triage.

## Hidden Content in PDFs: Revisions, Invisible Text, Attachments

## Hidden Content in PDFs: Revisions, Invisible Text, Attachments

### Advance Organizer

**Goal.** Given a PDF, run three bounded probes in a fixed order and stop when they come back empty:

1. Recover earlier revisions.
2. Compare the text the file *stores* with the text a reader *draws*.
3. List embedded files and scripts without running anything.

**Refreshers (one sentence each).**

- **ch06.it01:** A PDF is numbered *indirect objects* (`4 0 obj`) found through a cross-reference table (*xref*, a table of byte offsets). An *incremental update* appends new objects, a new xref and a new `%%EOF` after the old ones, and never rewrites the old bytes.
- **ch02.it04:** Carve by explicit byte offsets, then validate by a full re-parse, not by a signature hit.

**New this unit.**

1. Truncating at an earlier `%%EOF` to read an older revision.
2. *Invisible text*: text that **extraction** returns (a program reads the strings stored in the file) but **rendering** never draws (a reader paints the page to pixels).
3. *Static inspection* of embedded files and JavaScript: read the bytes with tools that never run the file's code.

**Use this when** `file` says PDF and any of these holds:

- more than one `%%EOF` marker;
- page text looks thin or suspicious;
- keyword stats show `/EmbeddedFile`, `/JS` or `/OpenAction`.

**Timebox (novice estimate): 25 min.**

| Stage | Minutes |
| --- | --- |
| Orientation | 3 |
| Revisions | 7 |
| Text vs render | 8 |
| Attachments and JS | 5 |
| Ledger | 2 |

**Stop and re-triage if** the revisions are identical, extracted text equals rendered text, and no embedded-file or script keywords appear. Write down what you ruled out and go back to triage.

> [!question] Entry Prediction  
> A teammate runs `pdftotext practice.pdf -`, sees two lines of text, and concludes: (a) both lines are visible on the page, and (b) the file holds nothing else. Which conclusion do you expect to fail, and what would you check first?

> [!check]- Answer & Why  
> Both can fail. Extraction reads strings from the stored drawing instructions, and it does not check whether those instructions paint anything you can see. So (a) fails if a line is drawn in the page's own background colour. For (b), a PDF edited by an incremental update keeps its old bytes, so older text can still sit in the file even though the newest revision no longer references it. The cheapest first check is counting `%%EOF` markers, because the count decides whether older revisions can exist at all.

---

### Conceptual Why + Worked Example

> [!warning] Evidence status: read before trusting the example  
> This manual requires real artifacts, ideally a retired public challenge. I did not run these probes on a retired challenge file, and I will not quote one from memory with outputs I could not verify. The worked example uses a **fixture built by the generator below**. Every output shown was observed in this session, but the flags are fixture strings, not a competition's. To transfer the skill, run the same probes on a PDF from your own CTF's retired archive.
>
> **Observed on:** Ubuntu 24.04.5 LTS container, not Debian/Kali.  
> **Versions:** qpdf 11.9.0, poppler-utils 24.02.0 (`pdftotext`, `pdftoppm`), tesseract-ocr 5.3.4, pdf-parser 0.7.14.  
> The package names are the same on Debian/Kali, but record your image's versions.  
> [Inference] Outputs should match apart from version banners.

```bash
apt-get install -y qpdf poppler-utils tesseract-ocr          # all free
curl -sS -o pdf-parser.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/pdf-parser.py   # free
sha256sum pdf-parser.py
# observed: a9fa2faa25e88ab0293543d14aa168ff21fc9fd25a0a8ad657b0dad3171214ac  pdf-parser.py
# (upstream "master" moves; if yours differs, record yours)
```

**Why the three probes work.**

- An incremental update only *appends*. Revision 1's bytes are untouched, and its own xref and `startxref` still point correctly inside the prefix. Cutting the file right after an earlier `%%EOF` therefore yields a valid older PDF.
- A reader decides what to draw by executing the page's *content stream* (drawing operators). Extraction tools read the same stream's strings without caring about colour.
- Attachments and scripts are ordinary objects that readers act on. A tool can read them as bytes without acting on them.

```mermaid
flowchart LR
  subgraph R1["Revision 1 (bytes 0-685)"]
    direction LR
    B1["objects 1-5<br/>page text incl. DRAFT line"] --> X1["xref table @503"] --> E1["EOF marker @680"]
  end
  subgraph R2["Revision 2 (bytes 686-1482, appended)"]
    direction LR
    B2["objects 1, 4, 6, 7, 8<br/>new page text, attachment, JS"] --> X2["xref table @1301"] --> E2["EOF marker @1477"]
  end
  E1 -->|"file continues"| B2
  S["reader starts at last startxref = 1301"] --> X2
  X2 -. "/Prev 503" .-> X1
  CUT["truncate after byte 686"] -.-> E1
```

**Build the fixture.** The script hand-writes every byte with no PDF library, so each offset is auditable.

```python
#!/usr/bin/env python3
# make_sample.py -> practice.pdf
import zlib
out = bytearray(); offs = {}
def obj(n, body):
    offs[n] = len(out); out.extend(f"{n} 0 obj\n".encode() + body + b"\nendobj\n")
def stream(d, raw):
    return b"<< " + d + b" /Length " + str(len(raw)).encode() + b" >>\nstream\n" + raw + b"\nendstream"
out.extend(b"%PDF-1.4\n")
obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
obj(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")
c1 = b"BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET\nBT /F1 12 Tf 72 650 Td (DRAFT - admin pw: flag{rev1_deleted_text}) Tj ET"
obj(4, stream(b"", c1))
obj(5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
xref1 = len(out)
rows = [b"0000000000 65535 f \n"] + [f"{offs[i]:010d} 00000 n \n".encode() for i in range(1, 6)]
out.extend(b"xref\n0 6\n" + b"".join(rows))
out.extend(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n" + str(xref1).encode() + b"\n%%EOF\n")
# ---- Revision 2: incremental update ----
o2 = {}
def obj2(n, body):
    o2[n] = len(out); out.extend(f"{n} 0 obj\n".encode() + body + b"\nendobj\n")
obj2(1, b"<< /Type /Catalog /Pages 2 0 R /OpenAction 8 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 6 0 R] >> >> >>")
c2 = (b"0 g BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET\n"
      b"1 g BT /F1 12 Tf 72 650 Td (flag{white_on_white_text}) Tj ET")
obj2(4, stream(b"", c2))
obj2(6, b"<< /Type /Filespec /F (note.txt) /UF (note.txt) /EF << /F 7 0 R >> >>")
emb = zlib.compress(b"attachment says: flag{embedded_stream}\n")
obj2(7, stream(b"/Type /EmbeddedFile /Filter /FlateDecode", emb))
obj2(8, b"<< /S /JavaScript /JS (app.alert\\(\"static inspection only\"\\);) >>")
xref2 = len(out)
out.extend(b"xref\n1 1\n" + f"{o2[1]:010d} 00000 n \n".encode()
           + b"4 1\n" + f"{o2[4]:010d} 00000 n \n".encode()
           + b"6 3\n" + b"".join(f"{o2[i]:010d} 00000 n \n".encode() for i in (6, 7, 8)))
out.extend(b"trailer\n<< /Size 9 /Root 1 0 R /Prev " + str(xref1).encode() + b" >>\nstartxref\n" + str(xref2).encode() + b"\n%%EOF\n")
open("practice.pdf", "wb").write(out)
```

#### Step 0: Fingerprint the evidence (seconds)

**Trigger:** you were handed a file. **Why:** the hash is the before/after baseline, and `file` confirms the type.

```bash
$ sha256sum practice.pdf
fe3029dda8f176b67f1fa793bccab1bb4fcb1e0aeba9e6feb4c17b32e6b6d64a  practice.pdf
$ file practice.pdf
practice.pdf: PDF document, version 1.4, 1 page(s)
```

Only the attachment stream is compressed. [Inference] A different zlib build could produce different bytes there and so a different hash. If yours differs, compare the later outputs instead.

#### Step 1: Count `%%EOF` markers (seconds)

**Trigger:** the file is a PDF.  
**Why first:** it costs one second, and the answer decides whether an older revision can exist.  
**Rejected:** running `pdftotext` first. It shows only the newest revision and cannot tell you whether any history exists.

```bash
$ grep -a -b -o '%%EOF' practice.pdf       # -a binary as text, -b byte offset, -o matched part only
680:%%EOF
1477:%%EOF
$ grep -a -n -A1 startxref practice.pdf
31:startxref
32-503
--
67:startxref
68-1301
```

Two markers, so there are two revisions. The `startxref` values (503 and 1301) are the byte offsets of each xref table. [Inference] Linearized ("fast web view") PDFs also contain two markers, so a count of 2 is a lead, not proof. `qpdf --check` reports linearization. Here it printed `File is not linearized`.

#### Step 2: Keyword triage with pdf-parser (seconds)

**Trigger:** you need to know whether any active or attached content exists before spending minutes on rendering.  
**Why:** `-a` prints counts and object numbers for object types and for risky keywords.  
**Rejected:** opening the file in a desktop reader. A reader acts on `/OpenAction`, which means executing code.

```bash
$ python3 pdf-parser.py -a practice.pdf
Comment: 3
XREF: 2
Trailer: 2
StartXref: 2
Indirect object: 10
Indirect objects with a stream: 4, 4, 7
  3: 4, 4, 8
 /Catalog 2: 1, 1
 /EmbeddedFile 1: 7
 /Filespec 1: 6
 /Font 1: 5
 /Page 1: 3
 /Pages 1: 2
Search keywords:
 /JS 1: 8
 /JavaScript 1: 8
 /OpenAction 1: 1
 /EmbeddedFile 1: 7
```

Three things stand out: an embedded file (object 7), JavaScript (object 8), and an `/OpenAction` (object 1). Objects 1 and 4 each appear **twice**. [Inference] The unlabeled `3: 4, 4, 8` row counts objects that have no `/Type` key.

#### Step 3: Truncate at each `%%EOF` and validate by re-parse

**Trigger:** two markers, so there are two revisions.  
**Why:** this is a carve by offset, as in ch02.it04. Cut at `marker offset + 6` (five marker characters plus one newline).  
**Rejected:** judging a revision by its signature. The marker bytes can occur inside compressed data, so you validate with a parser.

```bash
$ for end in $(grep -a -b -o '%%EOF' practice.pdf | cut -d: -f1); do
    n=$((end+6)); head -c $n practice.pdf > rev_$n.pdf; echo "rev_$n.pdf bytes=$n"; done
rev_686.pdf bytes=686
rev_1483.pdf bytes=1483
$ qpdf --check rev_686.pdf     # verdict line shown; qpdf prints a few more lines
No syntax or stream encoding errors found; the file may still contain
```

`rev_1483.pdf` gave the same verdict. Check the bytes after each marker in a hexdump first: a CRLF file needs a different `+N`. Revision 2 is the whole file, so `rev_1483.pdf` is `practice.pdf` itself.

#### Step 4: Extract text from each revision, then diff

**Why diff the bytes:** with an incremental update, the diff *is* the appended bytes. `cmp` proves the prefix is unchanged.

```bash
$ pdftotext -layout rev_686.pdf -
Public notice: office closed Friday.

DRAFT - admin pw: flag{rev1_deleted_text}
$ pdftotext -layout rev_1483.pdf -
Public notice: office closed Friday.

flag{white_on_white_text}
$ cmp -n 686 rev_686.pdf practice.pdf; echo "cmp exit=$?"
cmp exit=0
$ tail -c +687 practice.pdf | grep -a -v -P '^\x78'   # drops the compressed stream line; trimmed below
1 0 obj
<< /Type /Catalog /Pages 2 0 R /OpenAction 8 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 6 0 R] >> >> >>
endobj
4 0 obj
<<  /Length 132 >>
stream
0 g BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET
1 g BT /F1 12 Tf 72 650 Td (flag{white_on_white_text}) Tj ET
endstream
endobj
6 0 obj
<< /Type /Filespec /F (note.txt) /UF (note.txt) /EF << /F 7 0 R >> >>
endobj
7 0 obj
<< /Type /EmbeddedFile /Filter /FlateDecode /Length 47 >>
stream
endstream
endobj
8 0 obj
<< /S /JavaScript /JS (app.alert\("static inspection only"\);) >>
endobj
[xref subsections omitted]
trailer
<< /Size 9 /Root 1 0 R /Prev 503 >>
startxref
1301
%%EOF
```

**Wrong hypothesis killed:** "deleted objects are gone from the file."

- Revision 2 replaced object 4 and dropped the DRAFT line.
- Revision 1 still holds that line, and `rev_686.pdf` recovers `flag{rev1_deleted_text}`.
- `pdf-parser.py -o 4 practice.pdf` lists object 4 twice, with `/Length 140` and `/Length 132`.

#### Step 5: Extracted text vs rendered text

**Trigger:** the decoded content stream of revision 2 contains `1 g`. `g` sets the fill colour to a grey level, `1` is white, and the page has no coloured background. `BT`/`ET` open and close a text block, and `Tj` shows a string.  
**Why:** extraction does not look at colour, so the stored line exists but may paint nothing visible.  
**Rejected:** trusting OCR alone. OCR is a proxy for a human eye, and a miss is not proof of invisibility.

```bash
$ qpdf --show-object=4 --filtered-stream-data rev_1483.pdf
0 g BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET
1 g BT /F1 12 Tf 72 650 Td (flag{white_on_white_text}) Tj ET
$ pdftoppm -r 150 -png -singlefile rev_1483.pdf render_rev2
$ tesseract render_rev2.png - 2>/dev/null
Public notice: office closed Friday.
```

**Wrong hypothesis killed:** "`pdftotext` output equals what the reader sees." Extraction returned two lines and the render holds one.

**Arbiter:** blank the suspect string with a same-length edit, so the xref offsets stay valid, then render again and compare hashes.

```python
d = open("rev_1483.pdf","rb").read()
needle = b"(flag{white_on_white_text})"
assert d.count(needle) == 1
open("no_hidden.pdf","wb").write(d.replace(needle, b"(" + b" "*(len(needle)-2) + b")"))
```

```bash
$ pdftoppm -r 150 -png -singlefile no_hidden.pdf render_nohidden
$ sha256sum render_rev2.png render_nohidden.png
b48a8d5267a6bbda2f0cca19cad91d5d0d36343e8388b5102e059811151cb253  render_rev2.png
b48a8d5267a6bbda2f0cca19cad91d5d0d36343e8388b5102e059811151cb253  render_nohidden.png
```

The renders are identical, so the hidden string contributes zero pixels.

#### Step 6: Attachments and JavaScript, read statically

**Trigger:** Step 2 listed `/EmbeddedFile`, `/JS` and `/OpenAction`.  
**Why two tools:** `qpdf` follows the catalog's attachment list. `pdf-parser` matches keywords in object bodies wherever they sit.  
**Rejected:** a GUI reader. It would fire the `/OpenAction` script.

```bash
$ qpdf --list-attachments practice.pdf
note.txt -> 7,0
$ qpdf --show-attachment=note.txt practice.pdf     # writes bytes to stdout; runs nothing
attachment says: flag{embedded_stream}
$ python3 pdf-parser.py --search javascript practice.pdf
obj 8 0
 Type: 
 Referencing: 

  <<
    /S /JavaScript
    /JS '(app.alert\\("static inspection only"\\);)'
  >>
$ python3 pdf-parser.py -o 7 -f -d /tmp/emb.bin practice.pdf >/dev/null; sha256sum /tmp/emb.bin
a91aec560d4c53e0304d9fbcadf15ed079bae39c0ff06d6cb264b403d8e2ad9c  /tmp/emb.bin
```

Dumping object 7 gave the same text as `qpdf --show-attachment`. `pdf-parser.py -a` was the only tool run on the evidence apart from `qpdf`, `pdftotext`, `pdftoppm` and `cmp`, and `sha256sum practice.pdf` after the whole sweep matched the Step 0 value.

#### Step 7: Ledger and stop check

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| Revision 1 holds text absent from the final file | `rev_686.pdf` extraction contains the DRAFT line, and `-o 4` lists two object-4 versions | The two revisions' decoded object 4 would be identical |
| Revision 2 holds text that is drawn invisibly | Content stream shows `1 g`, and render hashes are identical with and without the string | The hashes would differ |
| An attachment carries a payload | `qpdf --show-attachment=note.txt` prints `flag{embedded_stream}` | Empty attachment list and no `/EmbeddedFile` keyword |

The stop rule did not fire, because all three probes found something. Had they not, your coverage ledger would read "revisions, text-vs-render, attachments/JS: probed, empty", and that is a null result bounded by those three probes.

---

### Faded Example

Look back at the Step 2 output (`pdf-parser.py -a practice.pdf`).

**Step A (given).** `Indirect object: 10` counts each object every time it appears in the file.

> [!question] Step B (you fill it in)  
> The highest object number anywhere in the file is 8, yet the count is 10. Explain the gap, and name the object numbers that appear twice.

> [!check]- Answer & Why  
> Revision 1 holds objects 1 to 5 and revision 2 holds objects 1, 4, 6, 7 and 8, which makes 10 appearances of 8 distinct numbers. Objects 1 and 4 are the repeats, matching `/Catalog 2: 1, 1` and the stream list `4, 4, 7`. Two copies of the same object number means an older generation was superseded, not erased. That is the evidence against "deleted objects are gone". The first listed copy of object 4 is the older one, with `/Length 140` against 132 in the appended revision.

> [!question] Step C (you fill it in)  
> Which keyword lines in the stats mean "do not open this in a GUI reader", and which command reads each item statically?

> [!check]- Answer & Why  
> `/OpenAction` (object 1) and `/JS` or `/JavaScript` (object 8) mean a reader could execute code on open. Read them with `python3 pdf-parser.py --search javascript practice.pdf`, or with `qpdf --show-object=8` (an alternative; not run in this unit). `/EmbeddedFile` (object 7) is data, not code: use `qpdf --list-attachments` and `qpdf --show-attachment=NAME`, or `pdf-parser.py -o 7 -f -d FILE`. Static tools read bytes and never run an action.

> [!question] Step D (you fill it in)  
> Suppose a different PDF has only one `%%EOF`, none of these keyword lines, and extracted text that matches OCR of its render. State your stop decision and the ledger entry you write.

> [!check]- Answer & Why  
> Stop and re-triage: no revisions, no active or attached content, and no extract-versus-render gap means the three probes are exhausted. Ledger: "revisions, text-vs-render, attachments/JS: probed, empty." That bounds the null result to those probes. It does not say the file is clean, and the next move is a different class of probe from your earlier triage.

---

### Boundary Conditions & Failure Modes

- **One `%%EOF` does not mean no history.** A tool that rewrites the whole file ("Save as", optimisers) typically writes one fresh body and drops unreferenced objects. Check `qpdf --check` and the object counts too. [Inference] I did not run a rewrite in this unit.
- **False `%%EOF` hits.** The marker bytes can occur inside compressed data or inside an attached PDF. If `qpdf --check` rejects a truncated file, treat the hit as a false positive.
- **Compressed xref streams.** Modern PDFs may store the xref as a stream. The truncation idea is the same, but this fixture uses classic xref tables. [Unverified] for xref-stream files.
- **Other ways to hide text.** Not exercised here: text render mode 3 (`3 Tr`), off-page text, text covered by a shape, and optional-content layers. The hash test arbitrates all of them.
- **Invisible does not mean planted.** Searchable scans commonly store OCR text invisibly. Judge by context.
- **Attachment reachability.** [Inference] `qpdf --list-attachments` follows the catalog's list, so an unreferenced `/EmbeddedFile` object might not appear. `pdf-parser -a` counts it anyway, so run both.
- **Time.** Past 25 minutes, stop, log coverage, and re-triage.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> From a blank terminal, generate `practice.pdf`, record its hash, and run the sweep in the fixed order. Write your three-row ledger with the artifact behind each row, and state whether the stop rule fires.

> [!check]- Answer & Why  
> Expected results:
>
> - `%%EOF` at 680 and 1477.
> - `rev_686.pdf` text contains `flag{rev1_deleted_text}`.
> - Revision 2's content stream shows `1 g`; the render hash is identical with the string blanked; `pdftotext` returns `flag{white_on_white_text}`.
> - `qpdf --show-attachment=note.txt` prints `flag{embedded_stream}`, and object 8 is a JavaScript action you read but did not run.
> - The final `sha256sum` equals the first.
>
> The stop rule does not fire, because each probe produced a hit. If your order differed, justify it by cost and yield: the cheap counts come before the render comparison because they change what you do next.

> [!question] Novel case  
> Suppose the generator stored the hidden line with `3 Tr` (text render mode 3, invisible) instead of `1 g`. Predict:
>
> - what `pdftotext` returns;
> - what the render-hash test shows;
> - which artifact becomes your trigger;
> - what benign explanation you must rule out.

> [!check]- Answer & Why  
> I did not run this variant. These predictions rest on how the format works. `pdftotext` should still return the string, because mode 3 only suppresses painting. The render-hash test should still show identical renders with and without the string. Your trigger is `3 Tr` in the decoded content stream instead of `1 g`. The benign explanation to rule out is an OCR text layer from a scanned document. If the page is otherwise an image of text, the invisible layer is expected, not planted.

---

### Retention Anchors

**Decision triggers**

- Two or more `%%EOF` markers: truncate at `offset + 6` and diff the revisions.
- Extracted text differs from OCR of the render: read the content stream for `1 g` or `3 Tr`, and use the render-hash test as arbiter.
- `/EmbeddedFile`, `/JS` or `/OpenAction` in the stats: use `qpdf` and `pdf-parser`, never a GUI reader.

**Invariants**

- An incremental update appends only, so the revision-1 prefix is byte-identical (`cmp -n 686` returned exit 0).
- "Deleted" in a PDF means unreferenced, not erased.
- Hash the evidence before and after, and compare.

**Error traps**

- `pdftotext` output is not what the reader sees.
- A signature hit is not a valid revision; validate with `qpdf --check`.
- A null result is bounded by the probes you actually ran, so log the coverage.

## OOXML Documents as ZIP of Parts

## OOXML Documents as ZIP of Parts

### Advance Organizer

**Goal:** given a `.docx`, `.xlsx`, `.pptx` or `.pptm` file, list its internal parts, compare *which parts the document uses* with *which parts are actually in the archive*, search the XML for hidden-content flags, and extract anything the viewer never shows you.

**Prerequisites (one-line refreshers):**

- *ch02.it03, ZIP read from the end:* a ZIP is read from its End-of-Central-Directory record backwards, so tools like `unzip -l` list entries from that directory without parsing the whole file from the front.
- *ch01.it02, Tier 0:* before reading content, check type (`file`, magic bytes), metadata and strings.

**New terms, defined once:**

- **OOXML (Office Open XML):** the format behind `.docx`, `.xlsx` and `.pptx`. Each file is a ZIP archive whose entries are called **parts**. Most parts are XML text files, and some are images or other binary blobs.
- **Relationship (`.rels`) files:** small XML files that say "this part uses that part". A viewer follows these links to decide what to show.
- **Orphan part:** a part that exists in the ZIP but that no relationship file points to. A viewer never loads it.

**Applies when:** `file` reports an Office document (or ZIP) and the visible content looks ordinary or empty.

**Timebox for a novice: 20 minutes.** **Stop and re-triage if** every part is referenced *and* you found no hidden-text flag, no comment and no tracked change. In that case the payload is probably not in the package structure, so go back to Tier 0 and entropy.

**Environment (all free tools):** Ubuntu 24.04.5 LTS container (Debian family), `unzip` 6.00 (Debian build), Python 3.12.3, GNU coreutils `base64` 9.4. On your pinned Debian/Kali image, install the same packages and record `apt-cache policy unzip python3` in your transcript. You do not need PowerPoint or Word. LibreOffice is a free renderer, but a renderer shows only what the document uses, which is the problem this unit addresses.

---

> [!question] Entry Prediction  
> A 100 KB `.pptm` opens as a 58-slide deck with ordinary-looking slides. A teammate says: *"An Office file can only contain what you can see in it, so there is nothing to find."* You list the archive without opening the deck. What do you predict you will see, and what would count as evidence against your teammate?
>
> > [!check]- Answer & Why  
> > Expect far more entries than slides. The package has relationship files, themes, layouts, properties and a thumbnail, and 58 slides alone do not account for that. The evidence against your teammate is any entry that nothing points to, because a viewer renders only what relationships point to, and only what isn't marked hidden. The listing, not the viewer, is the complete inventory. This file has exactly that entry, as the next section shows.

---

### Conceptual Why + Worked Example

**Why the procedure works.** A viewer (PowerPoint, Word, LibreOffice) starts at `_rels/.rels`, follows links to the main document part, then follows that part's own `.rels` to slides, images, styles and so on. Anything outside that chain is never loaded, but it is still stored in the ZIP and still sits in the central directory that `unzip -l` reads. So there are two sets:

$$
\text{present} = \text{referenced} \cup \text{infrastructure} \cup \text{orphans}
$$

You compute `present` from the archive, `referenced` from the `.rels` files, and the difference is your queue. The diagram shows this for the artifact below.

```mermaid
graph TD
  R["_rels/.rels (root map)"] --> P["ppt/presentation.xml"]
  P --> PR["ppt/_rels/presentation.xml.rels"]
  PR --> S["58 slide parts"]
  PR --> M["slideMaster1.xml"]
  PR --> V["vbaProject.bin (macro blob)"]
  R --> T["docProps/thumbnail.jpeg"]
  H["ppt/slideMasters/hidden - NO incoming arrow"]
```

**Why this order (information gain per second).** `unzip -Z1` takes about a second and shows every part name. The relationship audit takes about a second to run and answers "is anything unused?". Extracting all 153 parts and reading them costs minutes and gives less, because you don't yet know what to read first. Opening the file in Office shows only the referenced, visible subset, which is the misconception this unit refutes.

#### The real artifact

- **Challenge:** picoCTF 2021, *MacroHard WeakEdge* (Forensics, author MADSTACKS). It is retired and publicly archived.
- **File:** `Forensics is fun.pptm`, copied from the public writeup repo `xnomas/PicoCTF-2021-Writeups` (the raw file URL ends `.../MacroHard_WeakEdge/Forensics%20is%20fun.pptm`). The challenge files belong to picoCTF.
- **Provenance:** every output below is from my own run on that file on the date of writing. The file is 100,093 bytes, which matches the size reported in a published writeup.

**Step 0. Identity and evidence hash.**  
*Reason:* Tier 0 comes first. A hash before and after proves you never modified the evidence.

```bash
# image: Ubuntu 24.04.5 (Debian family) · coreutils · file
$ sha256sum Forensics_is_fun.pptm
7cf2cf6a69a9734305e408465eb617a83dab0f77ed0bab4caee137ea0d0e64a2  Forensics_is_fun.pptm
$ file Forensics_is_fun.pptm
Forensics_is_fun.pptm: Microsoft PowerPoint 2007+
```

`file` says Office 2007+, which means ZIP container with OOXML parts. I re-ran `sha256sum` at the end and the hash was identical.

**Step 1. List parts without extracting.**  
*Reason:* it is read-only, takes one second, and shows every part name. *Rejected:* `binwalk -e` (the route most writeups take). It extracts and carves in one go, so you get noise before you have a question. It does win later, when the ZIP does not start at byte 0 (a polyglot, from ch02.it03). *Also rejected:* opening in PowerPoint, which renders only the referenced, visible subset.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00
$ unzip -Z1 Forensics_is_fun.pptm | wc -l
153
$ unzip -Z1 Forensics_is_fun.pptm | grep -v -E '^ppt/(slides|slideLayouts)/'
[Content_Types].xml
_rels/.rels
ppt/presentation.xml
ppt/_rels/presentation.xml.rels
ppt/slideMasters/slideMaster1.xml
ppt/slideMasters/_rels/slideMaster1.xml.rels
ppt/theme/theme1.xml
docProps/thumbnail.jpeg
ppt/vbaProject.bin
ppt/presProps.xml
ppt/viewProps.xml
ppt/tableStyles.xml
docProps/core.xml
docProps/app.xml
ppt/slideMasters/hidden
```

I filtered out the 58 slides and the layout parts because they are repetitive. Two entries look odd at a glance. `ppt/vbaProject.bin` is normal for a `.pptm`, since the "m" means macro-enabled. `ppt/slideMasters/hidden` has no extension, sits among XML files, and is listed last, after all the standard parts.

**Step 2. Check the archive's own metadata for that entry.**  
*Reason:* `zipinfo` shows per-entry attributes and timestamps, which cost nothing extra.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00 (zipinfo)
$ zipinfo Forensics_is_fun.pptm | tail -4
-rw----     2.0 fat      666 b- defS 80-Jan-01 00:00 docProps/core.xml
-rw----     2.0 fat     3784 b- defS 80-Jan-01 00:00 docProps/app.xml
-rw-ah-     2.0 fat       99 t- defN 20-Oct-23 14:31 ppt/slideMasters/hidden
153 files, 237329 bytes uncompressed, 77909 bytes compressed:  67.2%
```

The standard parts carry the ZIP epoch date (1980-01-01). The odd entry has a real 2020 timestamp and the letters `ah` in its attribute string. A Python read of the same entry gave `external_attr = 0x22` (DOS archive bit `0x20` plus hidden bit `0x02`), `create_system = 0` (MS-DOS/FAT) and `date_time = (2020, 10, 23, 14, 31, 58)`. For `docProps/core.xml` it gave `0x0` and 1980-01-01. So the entry carries the DOS *hidden* attribute, and it was added at a different time from the rest of the package.

---

### Worked Example, continued: audit, markup search, and the failed path

**Step 3. Compare referenced with present.** This script is for you to *read*, not write. The comments say what each line does.

```python
# audit_refs.py · python3 3.12.3 (standard library only)
import sys, zipfile, posixpath, re
z = zipfile.ZipFile(sys.argv[1])
present = set(z.namelist())                    # every part stored in the ZIP
referenced = set()
for name in present:
    if not name.endswith(".rels"):
        continue
    # a .rels file in <dir>/_rels/ describes parts relative to <dir>
    folder = posixpath.dirname(posixpath.dirname(name))
    xml = z.read(name).decode("utf-8", "replace")
    for target, mode in re.findall(r'Target="([^"]*)"(?:[^>]*?TargetMode="([^"]*)")?', xml):
        if mode == "External" or "://" in target:
            continue                           # links to the web are not parts
        full = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join(folder, target))
        referenced.add(full)
infra = {"[Content_Types].xml"} | {n for n in present if n.endswith(".rels")}
orphans = sorted(present - referenced - infra)
dangling = sorted(referenced - present)
print("parts in archive      :", len(present))
print("referenced by a .rels :", len(referenced & present))
print("infrastructure parts  :", len(infra & present))
print("ORPHAN (present, unreferenced):", orphans)
print("DANGLING (referenced, missing):", dangling)
```

```bash
# image: Ubuntu 24.04.5 · python3 3.12.3
$ python3 audit_refs.py Forensics_is_fun.pptm
parts in archive      : 153
referenced by a .rels : 79
infrastructure parts  : 73
ORPHAN (present, unreferenced): ['ppt/slideMasters/hidden']
DANGLING (referenced, missing): []
```

The numbers close: $79 + 73 + 1 = 153$. Two misconceptions die here. *"The archive listing shows only parts the document uses"* is false, because one part is present and unused. *"A document holds nothing beyond its visible content"* is false for the same reason. The orphan here is a non-media part, but an unreferenced image under `word/media/` or `xl/media/` shows up in exactly the same way.

There is one more sign it is a stowaway. `[Content_Types].xml` has four `Default` entries (`bin`, `jpeg`, `rels`, `xml`) and zero mentions of `hidden`, so the part has no declared content type. I did not test whether Office tolerates that.

**Step 4. Read the orphan.**  
*Reason:* it is the only item in the queue.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00
$ unzip -q -o Forensics_is_fun.pptm ppt/slideMasters/hidden ppt/vbaProject.bin '[Content_Types].xml' -d out
caution: filename not matched:  [Content_Types].xml
```

Square brackets are a pattern in `unzip`'s name matching. Escape them (`'\[Content_Types\].xml'`) when you name that part. The other two parts did extract.

```bash
# image: Ubuntu 24.04.5 · coreutils 9.4 (xxd, file, wc)
$ wc -c out/ppt/slideMasters/hidden
99 out/ppt/slideMasters/hidden
$ file out/ppt/slideMasters/hidden
out/ppt/slideMasters/hidden: ASCII text, with no line terminators
$ xxd out/ppt/slideMasters/hidden | head -2
00000000: 5a20 6d20 7820 6820 5a20 7a20 6f20 6720  Z m x h Z z o g
00000010: 6320 4720 6c20 6a20 6220 3020 4e20 5520  c G l j b 0 N U
```

It is printable ASCII, with a space after every character. A length check agrees with the listing: the 99 bytes are 50 non-space characters plus 49 spaces ($50 + 49 = 99$).

**Decoding aside (not the focus of this unit).** *Base64* writes arbitrary bytes using only letters, digits, `+` and `/`. A run of such characters is the signature to recognise. Real Base64 is padded with `=` to a multiple of 4 characters; this one is 50 characters long, so it is unpadded.

```bash
# image: Ubuntu 24.04.5 · GNU coreutils base64 9.4
$ tr -d ' ' < out/ppt/slideMasters/hidden | base64 -d
flag: picoCTF{D1d_u_kn0w_ppts_r_z1p5}base64: invalid input
```

`base64` complains about the missing padding, but it still decodes everything before the complaint. The plausibility check passes: the output is printable and has flag shape.

**Step 5. Search the XML for hidden-content flags.**  
*Reason:* the orphan check covers parts nothing uses. This search covers things the document *does* use but doesn't show. It is the unit's second concept, and the table after this block says where each carrier lives.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00 · GNU grep 3.11
$ unzip -q Forensics_is_fun.pptm -d full && cd full
$ grep -l 'show="0"' ppt/slides/*.xml
ppt/slides/slide37.xml
$ grep -o '<a:t>[^<]*</a:t>' ppt/slides/slide37.xml
<a:t>Not the flag </a:t>
<a:t></a:t>
$ find . -iname '*comment*' | wc -l
0
$ grep -rl -E '<w:vanish|<w:del |<w:ins ' . | wc -l
0
$ cat docProps/core.xml | grep -o '<dc:title>[^<]*</dc:title><dc:creator>[^<]*</dc:creator>'
<dc:title>Forensics is fun</dc:title><dc:creator>John</dc:creator>
```

Slide 37 carries the hidden-slide flag `show="0"`, and its text is "Not the flag". There are no comment parts and no Word-style hidden-run or tracked-change tags (those tags only exist in Word files, so the zero is expected here). The properties part names a title and an author and nothing more. (The GNU grep version was not recorded in my run; use whatever your image reports.)

**Step 6. The failed path.**  
*Wrong hypothesis (named):* "a `.pptm` means the payload is in the macro." I tested it by reading the macro blob statically (no execution):

```bash
# image: Ubuntu 24.04.5 · binutils strings
$ strings -n 8 out/ppt/vbaProject.bin | grep -i -E 'sorry|flag|pico'
sorry_but_this_isn't_it
not_flag
```

#### Hypothesis ledger

| Claim | Supporting artifact | Falsifying artifact | Verdict |
| --- | --- | --- | --- |
| Payload is in the macro | extension `.pptm`, `vbaProject.bin` present | strings show only `sorry_but_this_isn't_it`, `not_flag` | Falsified |
| Payload is in the hidden slide | `show="0"` on slide37 | its text is "Not the flag" | Falsified |
| Payload is in the orphan part | listing, audit, DOS hidden attribute, no content type | none found | Supported: decodes to flag shape |

Two decoys sat on the obvious paths, so the unit's ordering matters. The orphan was already in the queue at Step 3, one second of compute after the listing. A reader who skipped the audit and started with the macro would have spent minutes on a decoy.

**Time on this file (realistic novice):** Steps 0 to 2 about 3 min, Step 3 about 4 min (reading the script and numbers), Step 4 about 5 min (including the Base64 decode), Step 5 about 5 min. Total about 17 minutes, inside the 20-minute box. The stop condition (everything referenced, no hidden-content flag, no comment) did not fire, because the audit found an orphan.

---

### Where Hidden Content Lives (recognition table)

The grammar below comes from the OOXML standard (ECMA-376), not from a run on this file, except the `show="0"` row, which I observed.

| Format | Hidden or extra carrier | Where to look | One-line check |
| --- | --- | --- | --- |
| Word | hidden run (text with the "hidden" property) | `word/document.xml`, tag `<w:vanish/>` inside a run's properties | `grep -c '<w:vanish' word/document.xml` |
| Word | tracked change (inserted and deleted text) | `<w:ins>` and `<w:del>`, with deleted text in `<w:delText>` | `grep -c -E '<w:(ins|del) ' word/document.xml` |
| Word | comment | `word/comments.xml`, anchored in `document.xml` by `<w:commentReference>` | `ls word/comments*.xml` |
| Excel | hidden or "very hidden" sheet | `xl/workbook.xml`, attribute `state="hidden"` or `state="veryHidden"` | `grep -o 'state="[a-zA-Z]*"' xl/workbook.xml` |
| PowerPoint | hidden slide (observed) | slide XML, attribute `show="0"` | `grep -l 'show="0"' ppt/slides/*.xml` |
| All | document properties | `docProps/core.xml`, `docProps/app.xml`, sometimes `docProps/custom.xml` | `cat docProps/core.xml` |
| All | embedded or unreferenced media | `word/media/`, `xl/media/`, `ppt/media/` | run the audit script |

Document properties are the OOXML counterpart of the EXIF/ID3 carriers from Tier 0. `exiftool` reads them too, but it wasn't installed in this image, so I read the XML directly.

---

### Faded Example

**Real artifact:** UTCTF 2020, *The Legend of Hackerman, Pt. 2* (Forensics, 50 pts, retired). The challenge supplies a Word file, Hacker.docx, that shows no image when opened; the solver unzipped it, found a pile of images under word/media, and located the flag in one of them (the writeup names image23.png). [ctftime](https://ctftime.org/writeup/18662)

I could not retrieve this file, so no command output appears below. The commands are the ones you would run. You will fill in the reasoning.

**Step A.** Before opening anything, you run `______ Hacker.docx` to see every part. Fill in the command and the reason you prefer it over opening Word.

> [!question] Fill in Step A  
> What is the command, and why list before extracting or viewing?
>
> > [!check]- Answer & Why  
> > `unzip -Z1 Hacker.docx` (or `unzip -l` / `zipinfo`). It is read-only and takes about a second, and it shows all part names, so you can count the media files before reading any of them. Opening Word was rejected because it shows only the rendered, visible content, and that is what the challenge text says fails: "I can't find it."

**Step B.** The writeup says "a bunch" of images but gives no count. You run `unzip -Z1 Hacker.docx | grep ______ | wc -l`. Fill in the pattern, and say what the number changes about your next move.

> [!question] Fill in Step B  
> What pattern, and what does a count of, say, 30 versus 3 change?
>
> > [!check]- Answer & Why  
> > `grep '^word/media/'`. A count of 3 means you can simply look at each image. A count of 30 or more means you need an order, so you list sizes with `unzip -lv` and check which images the document actually uses before opening dozens of them. Scrolling through them blindly is the tool-roulette pattern this topic exists to avoid. (The actual count is [Unverified] here, because the writeup gives none.)

**Step C.** You read `______` (a `.rels` file) and note every `Target=` that points into `media/`. Name the file, then say what the *two* outcomes mean: "all images listed" versus "some images not listed."

> [!question] Fill in Step C  
> Which file, and how do the two outcomes route you?
>
> > [!check]- Answer & Why  
> > `word/_rels/document.xml.rels`. If every image is listed, the images are *referenced*, so the payload may be placed but invisible (tiny, behind other content, or covered). Then read `word/document.xml`, looking at each picture's `<wp:extent>` size and an anchor's `behindDoc` attribute (standard markup, not observed here). If some images are *not* listed, they are orphans and you simply open them directly. The writeup does not say which case applied to image23.png ([Unverified]), which is why you run the check instead of guessing. A related real case: a docx pulled out of a pcap in KnightCTF 2024 hid its flag beneath an image. That kind of flag passes the audit as "referenced" and only shows up when you look at layout. [github](https://warlocksmurf.github.io/posts/knightctf2024)

---

### Boundary Conditions & Failure Modes

**1. Every part is referenced, yet a payload exists.** The audit proves only that no *unused* part exists. It does not prove every *used* part is visible. A hidden run, hidden slide, covered image or comment survives the audit, which is why Step 5 exists. If the audit is clean and Step 5 is clean, your null result is bounded by those probes: it means "no unreferenced part, no hidden-text flag, no comment or tracked change", not "nothing is hidden". That is the stop-and-re-triage condition.

**2. The file is not a ZIP.** An encrypted OOXML file is stored in an older container format and won't unzip, so run `file` first. One CTF writeup decrypts the document with msoffcrypto-tool and a known password first, and only then pulls word/media/image1.png out with unzip. Likewise, legacy `.doc` and `.xls` files are not ZIPs at all. [ctftime](https://ctftime.org/writeup/40741)

**3. Decoys.** This very file had two: a macro full of "sorry" strings and a hidden slide reading "Not the flag". Run the plausibility check (printable ratio, flag shape) before spending time, and mark each decoy as falsified in your ledger.

**4. Listing vs. raw bytes.** `unzip -l` trusts the central directory. A ZIP with data the directory doesn't list can hide content from `unzip -l` that a carving tool such as `binwalk` would still find. This is the polyglot lesson from ch02.it03; use `binwalk` as a cross-check when file size is bigger than the listed sizes add up to. [Inference: how often this occurs in OOXML challenges is not something I measured.]

**5. Never execute.** Macros and embedded objects are read with `strings` and an editor, never opened in Office.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (same real file, your own run)  
> Fetch `Forensics is fun.pptm` from the repo named above (file size 100,093 bytes; sha256 must start `7cf2cf6a`). Using only `unzip`, `grep` and the audit script, answer: (1) How many parts are in the archive, how many are referenced, and how many are infrastructure? (2) Name the orphan and its size. (3) Is any slide hidden, which one, and what does it say? (4) How many slide files are there versus slides declared in `ppt/presentation.xml`, and what does that tell you? (5) State whether the re-triage rule fires and why. Timebox 15 minutes.
>
> > [!check]- Answer & Why  
> > (1) 153 parts, 79 referenced, 73 infrastructure. They sum with the orphan to 153. (2) `ppt/slideMasters/hidden`, 99 bytes uncompressed. (3) Yes: `ppt/slides/slide37.xml` carries `show="0"` and says "Not the flag". (4) 58 slide files on disk, and 58 `<p:sldId` entries in `presentation.xml`, so no slide is orphaned; the only orphan is the one non-slide part. The slide count is a quick check that "extra" parts are not just unlisted slides. (5) It does not fire: the audit found an orphan, so the stop condition (everything referenced and no hidden-content flag) is not met. Also confirm your final sha256 equals the first one.

> [!question] Novel case (transfer)  
> NahamCon CTF 2020, *Microsooft* (Forensics, retired). `file` identifies it as an OOXML document. Extracting it with `binwalk -e` yields a `src/` folder, and searching `oof.txt` inside it for the word "flag" solves it. You have not run anything yet. (a) Which entry in a plain `unzip -Z1` listing would have flagged this in under a minute? (b) Which audit bucket would it fall into? (c) What read-only command shows its contents without extracting?  
> [ctftime](https://ctftime.org/writeup/21531)[gitbook](https://crypt0nite.gitbook.io/writeups/ctfs/nahamcon/forensics/microsooft)
>
> > [!check]- Answer & Why  
> > (a) Any name starting with `src/`: a top-level folder that is not one of the standard package folders (`[Content_Types].xml`, `_rels/`, `docProps/`, `word/`, optionally `customXml/`) should draw your eye immediately. (b) It should land in ORPHAN, because the normal relationship files have no reason to point at a stowaway text file. [Inference: I did not run this file or inspect its `.rels`, so the audit result is predicted, not observed.] (c) `unzip -p microsooft.docx src/oof.txt | head`, which prints the part to the terminal without writing anything. Then check it with the plausibility test, printable text and flag shape, before deciding the next step. The recognition cue is the same one that solved the worked example: a part the package never refers to.

---

### Retention Anchors

**Decision triggers**

- `file` says OOXML (or ZIP with `[Content_Types].xml`): list parts with `unzip -Z1` *before* any viewer.
- A name outside the standard folders, a part with no extension or no declared content type, a DOS hidden attribute, or an odd timestamp: read that part first.
- Audit count `present − referenced − infrastructure` is greater than zero: the orphan list is your queue.
- Audit is clean: run the hidden-content search (`vanish`, `ins`/`del`, comments, `show="0"`, `state="hidden"`/`"veryHidden"`, properties).
- Clock check at 20 minutes, with every part referenced and nothing hidden-flagged: stop and re-triage.

**Invariants**

- A viewer renders only what relationships reach *and* what isn't hidden. The ZIP directory lists everything stored.
- "Referenced" does not mean "visible", and "unreferenced" does not mean "junk".
- A null result is bounded by the probes actually run.

**Common error traps**

- Opening the file in Office first and trusting what you see.
- Extracting everything and reading files at random.
- Assuming the extension tells you where the payload is (`.pptm` does not mean "macro").
- Believing a decoy ("Not the flag", "sorry_but_this_isn't_it") instead of ledgering it.
- Forgetting that `unzip` treats `[` and `]` as a pattern: escape `[Content_Types].xml`.

**Next:** ch06.it04 covers text-level channels inside document content, which this unit's XML search does not detect on its own.

## Whitespace and Zero-Width Unicode Channels

## Whitespace and Zero-Width Unicode Channels

### Advance Organizer

**Goal:** Take a text file that looks blank or normal, make its invisible characters visible, map each symbol to bits, and rebuild the bytes.

**Refreshers**

- *ch00.it02 (bit masks, shifts, bit planes):* a byte is 8 bits, and packing bits into bytes MSB-first means the first bit read becomes the highest-weight bit.
- *ch01.it02 (Tier 0):* `strings` prints runs of printable ASCII, so it is blind to anything outside that range.

**Terms you need**

- A **code point** is the number Unicode assigns to a character, written like `U+2003`.
- **UTF-8** stores that number as 1 to 4 bytes. A plain space is 1 byte (`20`). U+2003 (EM SPACE, a wide space) is 3 bytes (`e2 80 83`).
- A **zero-width character** draws nothing but still occupies bytes.
- A **homoglyph** is a different code point that looks like another letter, such as Cyrillic `е` (U+0435) standing in for Latin `e` (U+0065).

**Applies when:** a text, document-text, or pasted-text artifact looks empty or ordinary but its byte count or behaviour disagrees with what you see.

**Timebox:** 20 minutes for a novice. **Stop and re-triage if** `cat -A` and a code-point census show only ordinary characters.

Reference characters, produced by running the commands (GNU coreutils 9.4 and Python 3.12.3 on Ubuntu 24; Debian bookworm ships coreutils 9.1, same `-A` behaviour, not re-run there):

| Code point | Name | UTF-8 bytes | `cat -A` prints |
| --- | --- | --- | --- |
| U+0020 | SPACE | `20` | (a space) |
| U+2003 | EM SPACE | `e2 80 83` | `M-bM-^@M-^C` |
| U+200B | ZERO WIDTH SPACE | `e2 80 8b` | `M-bM-^@M-^K` |
| U+200C | ZERO WIDTH NON-JOINER | `e2 80 8c` | `M-bM-^@M-^L` |
| U+200D | ZERO WIDTH JOINER | `e2 80 8d` | `M-bM-^@M-^M` |
| U+202C | POP DIRECTIONAL FORMATTING | `e2 80 ac` | `M-bM-^@M-,` |
| U+FEFF | ZERO WIDTH NO-BREAK SPACE | `ef bb bf` | `M-oM-;M-?` |
| U+0435 | CYRILLIC SMALL LETTER IE | `d0 b5` | `M-PM-5` |

`cat -A` marks each byte at or above `0x80` with an `M-` prefix, tabs as `^I`, and line ends as `$`. Anything that prints `M-` is not ASCII.

### Entry Prediction

> [!question] Entry Prediction  
> You are given `whitepages.txt`, a challenge file whose editor view looks completely blank. Before running anything, predict what `cat` and `strings` print. Then name the one cheap command that would let you make progress.

> [!check]- Answer & Why  
> Both print nothing useful. Published writeups report that `cat` showed nothing and that `strings` gave the same empty-looking result. The channel is made of characters you cannot see, so the first move is to make characters visible, not to decode. `cat -A` or `xxd` does that for pennies. Guessing a decoder first would be roulette, because you would not yet know what symbols exist. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/WhitePages)

### Conceptual Why + Worked Example

**Why this works.** A text file stores code points, not pictures. Two characters can render identically and still be different numbers, so the difference lives in the bytes. Any hidden-text scheme needs two things:

1. At least two symbols a reader cannot tell apart.
2. A rule mapping each symbol to a bit (or to a digit, if there are more than two symbols).

So the procedure has a fixed order: see the symbols, count them, map them, pack them, check the result.

**Worked example: picoCTF "WhitePages"** (Forensics, 250 points, retired). A writeup collection lists it under picoCTF 2019 with John Hammond as author. Flags are per-player, so no flag is reproduced here. The file is mirrored in a public writeup repository: `github.com/Nightxade/ctf-writeups/tree/master/assets/CTFs/picoCTF/whitepages.txt`. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)

**Step 0: Setup.** Base image `debian:bookworm`. The evidence stays read-only, with a hash before and after.

```bash
sha256sum evidence/whitepages.txt          # record this value
docker run --rm -it -v "$PWD/evidence:/evidence:ro" debian:bookworm bash
# inside the container:
apt-get update && apt-get install -y --no-install-recommends xxd python3
dpkg-query -W -f='${Package} ${Version}\n' coreutils xxd python3   # record the exact versions
```

I have not recorded the exact bookworm revision strings. Capture them in your transcript.

**Step 1: `cat -A /evidence/whitepages.txt | head -c 200`**

- *Why now:* it is the cheapest command that exposes non-ASCII bytes.
- *Expected output:* `M-bM-^@M-^C` sequences mixed with plain spaces, per the reference table. The writeups did not report this view.
- *Rejected:* `strings` (blind to non-ASCII), and `binwalk`, `zsteg` and `steghide` (they hunt binary-format carriers, and this is plain text).

**Step 2: `xxd /evidence/whitepages.txt | head -5`**

- *Why now:* it shows exact byte values, which confirms what `cat -A` suggested.
- *Observed (reported, not re-run here):* the dump repeats two patterns, `e2 80 83` and `20`. A file of plain spaces would show only `20`, so a 3-byte pattern appearing means the characters are different. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)

**Step 3: census.** Count every unusual character instead of guessing.

```python
# census.py : read-only; prints how often each unusual character occurs
import sys
from collections import Counter
text = open(sys.argv[1], encoding="utf-8").read()
unusual = [c for c in text if ord(c) > 126 or ord(c) < 32 or c == " "]
for ch, n in Counter(unusual).most_common():
    print(f"U+{ord(ch):04X}  count={n}")
```

*Observed (reported):* the file is composed of just two characters, U+2003 and the ASCII space. Two symbols means one bit per symbol. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)

### Worked Example, Continued

**Step 4: map, pack, check.**

```python
# decode2.py : two symbols -> bits -> bytes. CAPS are the parameters you choose.
import sys
text = open(sys.argv[1], encoding="utf-8").read()
ZERO, ONE = "\u2003", " "      # if the output is garbage, swap these two
bits = "".join("0" if ch == ZERO else "1" for ch in text if ch in (ZERO, ONE))
usable = len(bits) - len(bits) % 8
data = bytes(int(bits[i:i+8], 2) for i in range(0, usable, 8))
ok = sum(32 <= b < 127 or b in (9, 10, 13) for b in data)
print(f"bits={len(bits)} leftover={len(bits)-usable} printable={ok}/{len(data)}")
print(data.decode("ascii", errors="replace"))
```

- *Why two polarities:* nothing in the file says which symbol is 0. One writeup used U+2003 as 0 and space as 1, and advises trying both. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)
- *Why the swap is cheap to judge:* ASCII bytes are below `0x80`. Flipping every bit sets the top bit of every byte, so the wrong polarity gives a printable ratio near zero. The right one gives a readable result.
- *Observed (reported):* the decoded text is a fake public-records page ending in the flag. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)
- *Plausibility check:* the printable ratio, plus the flag shape `picoCTF{...}`.

**Hypothesis ledger**

- *Claim:* the file is blank padding.
- *Supporting artifact:* the editor view, a weak one.
- *Falsifying artifact:* `xxd` shows two distinct byte patterns, one of them 3 bytes.

```mermaid
flowchart TD
  A["Text file looks blank or normal"] --> B["cat -A: any M- sequences, ^I, or trailing spaces before $?"]
  B -- "No" --> C["Code-point census: any non-ASCII character?"]
  C -- "No" --> S["Stop: ordinary text. Log the bounded null result and re-triage"]
  B -- "Yes" --> D["Census: count each distinct symbol"]
  C -- "Yes" --> D
  D --> E{"How many distinct symbols form the pattern?"}
  E -- "2" --> F["1 bit per symbol: try both polarities"]
  E -- "4" --> G["2 bits per symbol: base-4 digits"]
  E -- "Other" --> H["Read group size off the dump, then base N"]
  F --> I["Pack bits into bytes, MSB first"]
  G --> I
  H --> I
  I --> J["Plausibility check: printable ratio, magic bytes, flag shape"]
```

**The two misconceptions, refuted.**

- *"Visually identical means identical."* The em-space and ASCII-space gaps in WhitePages look the same on screen. The census separates them.
- *"Steganography needs a binary file."* This one is plain text.

### Faded Example

**Artifact:** YauzaCTF 2021 "Lorem Ipsum" (retired). The challenge file is a Lorem Ipsum excerpt. A writeup reports that the bytes between words were zero-width characters, which a vim view revealed. The writeup's **teaching illustration** of the scheme is not data from the challenge file. It uses four symbols as base-4 digits in increasing order: U+200C=0, U+200D=1, U+202C=2, and a fourth symbol. The writeup prints that fourth symbol as "U+FFEF", but Python reports U+FFEF as unassigned, so the intended character is probably U+FEFF [Inference]. Trust your own census, not the writeup's typing. [github](https://cpurcell31.github.io/2021/09/02/YauzaCTF-2021.html)

The illustration encodes `a` (97) as U+200D U+202C U+200C U+200D, which gives digits 1 2 0 1.

> [!question] Faded Example  
> The same illustration encodes the letter `b` as **U+200D U+202C U+200C U+202C**.
>
> 1. What does `cat -A` print for these four characters?
> 2. Write the four base-4 digits.
> 3. Compute the value, $1\cdot4^3 + \_\cdot4^2 + \_\cdot4^1 + \_\cdot4^0$, and convert it to a character.
> 4. Before decoding the real file, which two parameters must you read off the census and dump?

> [!check]- Answer & Why
>
> 1. `M-bM-^@M-^MM-bM-^@M-,M-bM-^@M-^LM-bM-^@M-,`. Each character is one `e2 80 xx` triple, and only the last byte differs.
> 2. Digits 1, 2, 0, 2.
> 3. $1\cdot64 + 2\cdot16 + 0\cdot4 + 2\cdot1 = 98$, which is `b`. It differs from `a` only in the last digit, 2 instead of 1.
> 4. The symbol alphabet (which code points appear, and how many) and the group size (how many symbols per letter). Count the run between visible words. The writeup's illustration uses four symbols per letter, yet it also describes 8-symbol blocks in the file, and I could not confirm why [Unverified]. That gap is the point: group size is an observation from the dump, never an assumption.

### Boundary Conditions & Failure Modes

**Symptoms of a wrong parameter**

- *Printable ratio near zero:* swap polarity or the digit order.
- *Right length but wrong text:* try LSB-first bit packing.
- *Leftover bits (`leftover` greater than 0):* look for framing, such as a header or terminator, or for a wrong group size.

**False positives**

- A single U+FEFF at the very start of a file is a byte-order mark (BOM, a file-start marker), not a payload.
- U+200C and U+200D appear in legitimate Persian, Indic and emoji text. A handful is not evidence, but a long, regular pattern between words is.
- U+00A0 (non-breaking space) is common in text copied from web pages.

**Ways to destroy the evidence**

- Always read the original bytes with `encoding="utf-8"`.
- Never work from a screenshot or a re-pasted copy. Some editors and chat tools normalise or strip these characters.

**A third family: ASCII-only whitespace**

- *Signal:* spaces and tabs at line ends. `cat -A` shows them as spaces before `$` and as `^I`.
- *Tool:* SNOW, which is free and open source. Debian packages it as `stegsnow` [Unverified for bookworm].

**Homoglyphs**

- *Signal:* non-ASCII letters (`M-P...` in `cat -A`) inside otherwise English words. One possible scheme uses Latin versus lookalike as the bit at each eligible letter [Inference].

**Stop and re-triage if** `cat -A` and the census show only ordinary characters and no trailing space or tab runs. That is a null result bounded by the probes you ran, not proof of absence. Log it and move to the other carriers (metadata, structure).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check  
> **Problem.** The writeup's base-3 illustration uses U+200B=0, U+200C=1, U+200D=2 and encodes `b` as: U+200B U+200B U+200B U+200C U+200B U+200C U+200D U+200D. Decode it. This is a teaching illustration, not challenge data.
>
> **Transfer.** NahamCon 2022 "No Space Between Us" (retired). A writeup reports that, besides ordinary text, there are line breaks and several occurrences of U+200C and U+200D. State your first three actions in order and what each rules in or out. Also say what you would do about not knowing which symbol is 0. [infosecwriteups](https://infosecwriteups.com/nahamcon-2022-ctf-write-up-no-space-between-us-challenge-887965280f77)

> [!check]- Answer & Why  
> **Problem.** The digits are 0 0 0 1 0 1 2 2, so $1\cdot3^4 + 0\cdot3^3 + 1\cdot3^2 + 2\cdot3^1 + 2\cdot3^0 = 81+0+9+6+2 = 98$, which is `b`. Leading zeros are padding, and every letter uses 8 digits in this scheme.
>
> **Transfer.**
>
> 1. `cat -A` on the original file. U+200C and U+200D print as `M-bM-^@M-^L` and `M-bM-^@M-^M`. This confirms the characters are really there.
> 2. The code-point census. Exactly two symbols form the pattern, so the channel is 1 bit per symbol. Check that no BOM or other noise is mixed in.
> 3. Decode with U+200C=0, U+200D=1 in 8-bit groups, then swap and judge both by printable ratio and flag shape.
>
> Do not trust "two symbols" until the census shows nothing else is hiding. The polarity question is settled by the plausibility check, never by guessing.

### Retention Anchors

**Decision triggers**

- A text artifact whose size or behaviour disagrees with its appearance: run `cat -A`, then the census.
- Exactly 2 symbols: bits, with both polarities. Exactly 4: base-4 digits.

**Invariants**

- See the characters before choosing a decoder.
- Parameters (alphabet, group size, polarity, bit order) come from the dump or the plausibility check, never from memory.
- Evidence stays read-only, hashed before and after.

**Error traps**

- Decoding from a pasted or rendered copy.
- Treating a lone BOM or ZWNJ as a payload.
- Trusting a writeup's typed code point over your own census.
- Reading a clean `cat -A` as proof that nothing is hidden.

**Next Steps**

- Next unit: ch07.it01, *Writing the Fixed Sweep Table in Integrated Sweep: Dispatch, Recursion, and Unaided Production*.
- **Related Topics:** ch00.it02 bit packing, ch01.it02 Tier 0 strings and metadata.

## Chapter 6 Synthesis: Documents: PDF, OOXML, and Text-Level Hiding

This chapter has one theme: **what a viewer shows you is a subset of what the file contains.** Each unit gave you a different way to see the rest. In PDFs you walk the append-only structure. In OOXML you compare the ZIP directory to the relationships. In text you look at the actual characters.

---

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Document artifact arrives"] --> B{"Identify type first: file, magic bytes"}
  B -->|"PDF"| P1["Indirect objects, xref entries, startxref"]
  B -->|"OOXML or ZIP with Content_Types"| O1["ZIP directory lists every stored part"]
  B -->|"Text that looks wrong or is the wrong size"| T1["cat -A then symbol census"]

  P1 --> P2["Incremental save appends only"]
  P2 --> P3["One EOF marker per revision"]
  P2 --> P5["Changed object is copied, referrer rewritten"]
  P3 --> P4["Prev chain links new index to old index"]
  P4 --> P6["Count revisions, check with qpdf"]
  P5 --> P7["Old copies stay in file: unreferenced, not erased"]
  P7 --> P8["Truncate at offset plus 6, diff revisions"]
  P1 --> P9["Compression hides page text from strings"]
  P9 --> P10["Decode FlateDecode streams"]
  P10 --> P11["Extracted text differs from render?"]
  P11 --> P12["Read content stream: 1 g or 3 Tr, render-hash test"]
  P1 --> P13["EmbeddedFile, JS, OpenAction in stats"]
  P13 --> P14["Use qpdf and pdf-parser, not a GUI reader"]

  O1 --> O2["Relationships decide what a viewer reaches"]
  O1 --> O3["Audit: present minus referenced minus infrastructure"]
  O2 --> O3
  O3 -->|"greater than 0"| O4["Orphan list is the work queue"]
  O3 -->|"equals 0"| O5["Hidden-content search: vanish, ins/del, comments, show 0, hidden sheets, properties"]

  P10 --> T0["Extracted or stored text content"]
  O4 --> T0
  O5 -->|"XML search cannot see text-level channels"| T0
  T0 --> T1
  T1 --> T2["Census: how many distinct symbols"]
  T2 --> T3["2 symbols: bits, try both polarities. 4 symbols: base-4"]
  T3 --> T4["Alphabet, group size, polarity, bit order come from the dump"]
  T4 --> T5["Decode from the original bytes, never a pasted copy"]

  P6 --> Z["Log probes run: a null result is bounded by coverage"]
  P14 --> Z
  O5 --> Z
  T5 --> Z
```

**How to read the map**

- **Three entry points, one habit.** Identify the type, then use a tool that shows structure (`qpdf`, `unzip -Z1`, `cat -A`) before any viewer.
- **The cross-links matter most.** Decoded PDF streams and OOXML parts both produce text. That text can carry a channel the structural checks cannot detect, which is why the text census comes last.
- **Every branch ends at the same ledger.** Record the probes you ran, so a "nothing found" result states its own limits.

---

### Side-by-Side Discrimination Table

| Confusable pair | Use **A** when… | Use **B** when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **`%%EOF` count** vs **revision count** | A file is a normal incremental PDF: each save appended one marker plus a `startxref`. | `qpdf` reports the file as **linearized**: two markers but only one revision. | Reporting "2 revisions" for a linearized file, or counting a chance `%%EOF` byte sequence that has no `startxref` before it. |
| **"Deleted" object** vs **erased object** | You see an object no longer referenced by the newest index. It is *unreferenced*, and the old bytes remain. | The bytes are actually gone. In an append-only file this does not happen. | Assuming a removed annotation or page is unrecoverable and skipping the older revision. |
| **Extracted text** (`pdftotext`) vs **rendered text** (what the reader sees) | You need what the content stream *contains*, including text drawn white (`1 g`) or invisible (`3 Tr`). | You need what a human sees, such as OCR of a render. Use the render-hash test as the arbiter. | Treating `pdftotext` output as "what the reader sees" and missing, or misreporting, invisible text. |
| **Signature hit** vs **valid revision** | A byte scan finds a marker. This is only a lead. | `qpdf --check` accepts the truncated prefix. This is a validated revision. | Diffing a bogus "revision" and drawing conclusions from garbage. |
| **Present** vs **referenced** vs **visible** (OOXML) | `unzip -Z1` shows a part is *present* in the ZIP. | A relationship *references* it; a hidden flag (`vanish`, `show="0"`, `state="hidden"` or `"veryHidden"`) decides if it is *visible*. | "Referenced, so it's visible" and "unreferenced, so it's junk" are both wrong. Both hide payloads. |
| **Orphan part** vs **hidden-flagged content** | Audit count (`present − referenced − infrastructure`) is **greater than 0**: read the orphan list. | Audit is **0**: run the hidden-content search inside referenced parts. | Searching XML flags when an orphan is sitting unread, or the reverse, and burning the 20-minute clock. |
| **Visible characters** vs **actual characters** | `cat -A` shows what is really in the bytes (including `M-` sequences and `$` line ends). | A viewer, terminal paste, or chat render shows a cleaned-up view. | Decoding from a pasted or rendered copy that dropped the invisible characters. |
| **Lone BOM / ZWNJ** vs **payload** | A single BOM at file start, or one stray ZWNJ, is ordinary text plumbing. | A census shows exactly **2** symbols (bits) or **4** (base-4) repeating across the text. | Reporting a lone BOM as a payload, or ignoring a real two-symbol pattern. |
| **Writeup's code point** vs **your census** | Use it as a hint about where to look. | Trust your own census of the evidence for the actual alphabet. | Decoding with U+200D because a writeup said so when the file contains U+200C. |

---

### Interleaved Practice Set

> [!question]  
> **Problem 1 — Counting honestly.** You run a byte scan on `report.pdf` and find three `%%EOF` markers. `strings` shows no readable page text. Your teammate says "three revisions, and the content must be encrypted since strings finds nothing." What do you check, in what order, and what is wrong with each of their claims?

> [!check]- Answer & Why  
> **Order:**
>
> 1. Hash the file first and keep the evidence read-only.
> 2. Run `qpdf` and check whether it reports the file as linearized. A linearized file has two markers but one revision.
> 3. Pair each `%%EOF` with a `startxref` that precedes it, and follow the `/Prev` chain. Each hop is one index, so walking it counts revisions.
> 4. Validate any truncated prefix (cut at `offset + 6`) with `qpdf --check`.
>
> **Why the claims are wrong:**
>
> - **"Three revisions."** Three byte hits are only leads. Marker bytes can occur by chance, and linearized files carry extra markers. The `startxref` pairing and `/Prev` walk give the real count.
> - **"Strings finds nothing, so it's encrypted."** Compression is the ordinary cause. A `FlateDecode` stream is zlib data (starting `78 9c` in this unit), so plain `strings` cannot read it. Decode the streams with `qpdf` before drawing conclusions.

> [!question]  
> **Problem 2 — Clean audit, odd size.** A `.docx` has 14 parts present in the ZIP, 12 referenced by relationships, and 2 infrastructure parts. Your hidden-content search (`vanish`, `ins`/`del`, comments, properties) finds nothing. But `document.xml` is far larger than the visible text would explain. What is the audit result, what does the search not prove, and what is your next move?

> [!check]- Answer & Why  
> **Audit:** 14 − 12 − 2 = **0**, so there are no orphan parts. The first branch (read the orphan list) does not apply, and you correctly moved to the hidden-content search.
>
> **What the search does not prove:** It looks for XML-level flags. It does not detect **text-level channels**, such as whitespace or zero-width characters inside the visible text of `document.xml`. A clean flag search also does not show that nothing is hidden; it only shows that those probes found nothing.
>
> **Next move:** Take the text from the original `document.xml` (read-only, hashed), run `cat -A` on it, then a **symbol census**. A size that disagrees with the appearance is the trigger. Log which probes you ran, and re-triage at the 20-minute clock check if nothing turns up.

> [!question]  
> **Problem 3 — Two readers disagree.** `pdftotext` on a one-page PDF yields a sentence that OCR of the rendered page does not show. The stats also list one `/EmbeddedFile`. A teammate suggests opening the file in a desktop reader "to see what's really there." What do you do instead, and in what order?

> [!check]- Answer & Why
>
> 1. **Hash the file** and work on a copy.
> 2. **Read the content stream** of the page for `1 g` (white fill) or `3 Tr` (invisible render mode). The extracted text came from there, which explains the mismatch.
> 3. **Use the render-hash test as arbiter** to confirm the invisible text does not change what is drawn.
> 4. **Handle the attachment with `qpdf` and `pdf-parser`**, not a GUI reader. `/EmbeddedFile`, `/JS` and `/OpenAction` are all triggers for that rule.
>
> **Why not the desktop reader:** It shows only the rendered view, which is exactly the view that hides the text, and a GUI may act on scripts or open actions. `pdftotext` output is not what the reader sees, and the render is not everything the file contains. You need both views, so you cannot rely on either alone.

> [!question]  
> **Problem 4 — Decoding the dump.** The text extracted from a document contains exactly two distinct invisible symbols after `cat -A` and a census. Call them **A** (U+200B) and **B** (U+200C). The first eight in dump order are `A B A A A B B A`. A writeup you found says the channel uses U+200D and "A = 1." Which do you trust, and what does the first byte decode to under each polarity?

> [!check]- Answer & Why  
> **Trust your census.** The dump shows U+200B and U+200C, so the writeup's typed U+200D does not match the evidence. Use the writeup only as a hint. Parameters (alphabet, group size, polarity, bit order) come from the dump or the plausibility check, never from memory.
>
> **Exactly 2 symbols means bits, and you try both polarities:**
>
> - **A = 0, B = 1:** `0 1 0 0 0 1 1 0` = `0x46` = **"F"**, printable ASCII, plausible.
> - **A = 1, B = 0:** `1 0 1 1 1 0 0 1` = `0xB9`, not printable ASCII, implausible.
>
> The plausibility check picks A = 0, B = 1. Decode only from the original bytes. A pasted or rendered copy may have lost these characters. Also note that a lone BOM or ZWNJ would not have been a payload; it is the repeating two-symbol pattern that matters.

---

### Novel Transfer Challenge

> [!question]  
> You receive `lecture_notes.epub`. `file` calls it an EPUB document, but you know EPUB files are ZIP containers. You have **20 minutes**. Inside, you have never seen the layout before: there is a `mimetype` file, a `META-INF/container.xml`, a package file listing a **manifest** of content, and several `.xhtml` chapters. One chapter is only 40 lines of visible text but 12 KB on disk. Another part is a PDF named `appendix.pdf`.
>
> Write your plan as a short ordered list. For each step, name the chapter idea you are reusing and give one stop or re-triage condition.

> [!check]- Answer & Why  
> **Plan:**
>
> 1. **Hash the file and work read-only.** (Invariant: evidence stays untouched, compared before and after.)
> 2. **List the parts with `unzip -Z1` before opening any reader.** (OOXML unit: the ZIP directory lists everything stored; a viewer renders only what is reached.) Watch for names outside the expected folders, parts with no extension, odd timestamps, or DOS hidden attributes, and read those first. Escape any bracket characters in names, since `unzip` treats `[` and `]` as a pattern.
> 3. **Run the audit, using the manifest as the "relationships."** Count `present − referenced − infrastructure`. Here the package manifest plays the role OOXML relationships play. The idea transfers even though the file format is new. If the count is **greater than 0**, the orphan list is your queue. Do not trust a decoy name ("not the flag") — ledger it.
> 4. **Treat `appendix.pdf` as a PDF.** Run `qpdf`, check whether it is linearized, count `%%EOF`/`startxref` pairs and the `/Prev` chain, and check the stats for `/EmbeddedFile`, `/JS` or `/OpenAction` with `qpdf` and `pdf-parser`. Decode compressed streams rather than relying on `strings`. If it has more than one revision, truncate at `offset + 6`, validate with `qpdf --check`, and diff.
> 5. **If the audit is clean, run a hidden-content search** (hidden or `display:none`-style flags, comments, metadata). This is the same "referenced is not visible" idea.
> 6. **For the chapter whose size disagrees with its appearance, run `cat -A` and then a symbol census** on the original bytes. Two symbols means bits (try both polarities); four means base-4. Take the parameters from the dump, not from memory, and ignore a lone BOM.
> 7. **Keep a coverage log** of every probe you ran.
>
> **Stop / re-triage condition:** At the 20-minute clock check, if every part is referenced, nothing is hidden-flagged, the PDF has one revision and ordinary streams, and the census shows no repeating symbol set, stop and re-triage. Report the result as "nothing found by these probes," not "nothing exists."
>
> **Why this works:** No step needed EPUB-specific knowledge. Each one comes from a chapter principle: the container lists more than a viewer shows (OOXML), a nested PDF is append-only with "deleted" meaning unreferenced (PDF), and text can carry channels that structural checks do not see (text-level). A null result is bounded by the probes you actually ran.


# Integrated Sweep: Dispatch, Recursion, and Unaided Production

## Writing the Fixed Sweep Table

## Writing the Fixed Sweep Table

### Advance Organizer

You now own about thirty separate **probes** (a probe is one small test whose output you read, such as `file` or a spectrogram). What you don't yet have is an *order*. This unit turns those probes into one written **sweep table**: a single page that says which probe runs next, why, and when to stop. The failure it prevents is **tool roulette**, running whatever tool comes to mind with no stated reason.

One-sentence refreshers of what the table builds on:

- **ch01.it01:** probes are ranked by what they would tell you per second, and a tool run with no stated reason is roulette.
- **ch01.it04:** a probe that finds nothing only rules out what it tested, so a null result is bounded by the probes you ran.
- **ch02.it04:** extra bytes are cut out by explicit byte offsets with `dd` and proven real by a full re-parse, not by a signature hit.
- **ch03.it04:** bits hidden in pixels or samples are tried over a small fixed grid of settings, and each result is judged by a plausibility check.
- **ch04.it03:** passphrase-gated payloads get empty and context-derived passphrases first, then a wordlist under a timebox.
- **ch05.it02:** a spectrogram plots time (x), frequency (y), and energy as brightness.
- **ch06.it02:** a PDF can hide earlier revisions, invisible text, and attachments.

**Three new ideas (the whole budget):**

1. **The five sweep-table columns:** *trigger* (the artifact that makes the row fire), *reason* (the hypothesis it tests), *rejected alternatives*, *timebox*, and *stop condition*.
2. **Ordering by gain per second** across media types.
3. **Reason stated before each tool runs.**

**Timebox:** 40 minutes to write your own table. **Stop and re-triage** (re-sort your plan instead of pushing on) if any row has no reason or no stop condition.

**Environment:** every row runs in your pinned Debian/Kali image from chapter 1. Record each tool's `--version` in your transcript. The published transcripts quoted below don't state theirs, so this unit doesn't claim one.

---

### Entry Prediction

> [!question] Commit before you read on  
> Two hand-written plans for two unknown files:
>
> - `message.wav`: (1) open a spectrogram, (2) run MP3Stego, (3) run `strings`.
> - `report.pdf`: the same three steps in the same order.
>
> Write down (a) what is wrong with both plans, and (b) what you would run first for each file.

> [!check]- Answer & Why  
> Neither plan states a reason, so both are ordered by guess. MP3Stego is built for MP3 files, and nothing in a `.wav` meets that trigger. A spectrogram needs audio samples, and a PDF contains none, so that step cannot yield anything. Both files should start with the *same* cheap steps: hash the file, read its real type, read metadata, run `strings`. The plans should only diverge after those steps. The expensive spectrogram belongs in the WAV plan only, after the cheap rows have run.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1 — Concrete: two real files, two very different sweeps

Both are retired picoCTF 2019 challenges, archived in picoGym with public writeups.

**Case A: `extensions` (`flag.txt`).** A published writeup runs `file` on it and gets back a PNG image, not text, after which renaming it and opening it as an image shows the flag. A second writeup's hexdump shows the PNG signature bytes at the very start of the file. The sweep ended at the second row, because a plausible flag appeared on screen. [github](https://brootware.github.io/posts/extensions)[github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/extensions)

**Case B: `Glory of the Garden` (`garden.jpg`).** One solver's `exiftool` run on this 2.3 MB photo showed no flag or lead in the metadata. `strings` did surface the flag, because the text had been appended as raw text after the image data. The sweep ended at the third row. [ithome](https://ithelp.ithome.com.tw/articles/10390533)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Glory-of-the-Garden)

Neither sweep ended because the probes ran out. Each ended because a **stop condition** (a pre-agreed "enough" signal) was met. Keep that in mind for the second misconception below.

#### Step 2 — Representational: the table, the cost, the order

**Universal rows.** Run these on every file, in this order.

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **U0** `sha256sum`, read-only mount | any new file | Every later claim must point at provably unchanged bytes | Skipping because "I'm only reading": a failed carve or repair is where files get damaged | 2 min | Stop: hash recorded. Re-triage if hash after ≠ before: halt and re-mount |
| **U1** `file` + first 16 bytes in hex | always | Names the type from content, not label, and picks the block below | Trusting the extension; opening in a viewer (viewers silently tolerate damage and trailing bytes) | 3 min | Stop: type named from magic bytes, any mismatch logged. Re-triage if `file` prints only "data": look for a signature at later offsets |
| **U2** `exiftool` | type has metadata carriers (EXIF, ID3, XMP, document properties) | Cheapest *labelled* text carrier; field names say where to look | `strings` first: no field names, nothing decoded | 3 min | Stop: every non-default field read; odd values decoded once and plausibility-checked. Re-triage if implausible: log as a clue or passphrase candidate, move on |
| **U3** `strings -n 8` and `strings -n 8 -e l` (UTF-16LE) | always | Finds appended plain text, flag-shaped text, passphrase candidates | `grep` for one flag format only: assumes format and encoding, discards the clue harvest | 3 min | Stop: head, tail, and flag-shape grep read. Re-triage if pages of junk: that is compressed data, go to U4 |
| **U4** declared length vs file size; logical-end marker; unparsed remainder | always | Shows where extra bytes live and gives a carve target | Whole-file signature scan: hits inside compressed data are false positives | 5 min | Stop: remainder is 0 (record null) or carved with `dd` and re-parsed. Re-triage if bytes are unexplained: entropy-by-offset map (provided script), cap 10 min |

Logical-end markers for U4: PNG `IEND`, JPEG `FFD9`, ZIP End-of-Central-Directory, PDF `%%EOF`, WAV RIFF size. Note that an EXIF thumbnail inside a JPEG has its own `FFD9`, so the first one you see may not close the main image.

**Image block.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **I1** chunk/marker list (`pngcheck -v`, free, for PNG) | PNG or JPEG | `tEXt/zTXt/iTXt`, `APPn`/`COM`, thumbnail, CRC failures: cheap carriers and damage evidence | Pixel extraction first: a damaged structure makes extractors fail silently | 8 min | Stop: every chunk or segment accounted for. Re-triage if CRC fails: at most 2 repair-then-verify cycles |
| **I2** `zsteg` (free Ruby gem) | PNG or BMP (pixels stored exactly) | Tries many channel, bit-order, and scan-order combinations in seconds: a whole grid at once | Writing my own extractor first: slower; only worth it when zsteg's grid lacks my parameters | 5 min | Stop: a line passes plausibility (magic bytes, printable ratio, flag shape) or all lines read. Re-triage if every hit is a "file:" guess on noise |
| **I3** per-channel LSB bit-plane images (Stegsolve, free, or a Pillow script) | I2 null or ambiguous | A structured plane vs a noisy plane; a noisy *prefix* signals sequential embedding | Chi-square first: says "changed", extracts nothing | 10 min | Stop: parameters derived and handed to a bounded grid, or all planes structured (record null) |
| **I4** palette order; alpha under transparent pixels | indexed PNG/GIF; RGBA with transparent areas | Carriers that no display shows | Pixel-LSB on index values: they are palette indices, not intensities | 8 min | Stop: palette and alpha inspected |

**Audio block.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **A1** RIFF chunk walk; `data` length vs file size | WAV | Trailing or unlisted chunks, `LIST` text | Spectrogram first: costs several times more and says nothing about structure | 8 min | Stop: every byte in a listed chunk. Re-triage if `data` length ≠ file size: carve and re-parse |
| **A2** listen once, then spectrogram at two window sizes (free: Sonic Visualizer, Audacity, or `sox … spectrogram`) | audio with no payload yet | One probe covers image-in-spectrogram, SSTV, DTMF, Morse | Sample-domain LSB first (no hypothesis yet); a stego tool by name when its file type isn't present | 12 min | Stop: pattern named, or both windows show only ordinary content. Re-triage if energy sits near Nyquist: log axis and check rate |
| **A3** L−R difference; reverse; speed change (`sox`, free) | stereo, or speech-like content | Cheap transforms expose phase tricks and reversed speech | Skipping to LSB: transforms cost seconds | 6 min | Stop: each transform listened to and viewed |
| **A4** sample-domain LSB, 16-bit little-endian, interleaved, bounded grid | A1 says PCM, A2 null | Last audio probe, because it needs parameters | Unbounded parameter tries | 10 min | Stop: grid size stated up front (e.g. 2 channels × 2 bit counts × 2 bit orders = 8 runs); plausibility check each |

**Document block.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **D1** extracted text vs rendered view (`pdftotext`, free) | PDF; OOXML | Text under black boxes, white-on-white, or off-page | `strings`: PDF streams are usually compressed (FlateDecode), so it sees little | 5 min | Stop: extracted text compared with visible text |
| **D2** count `%%EOF`; truncate at earlier ones; list embedded files and JavaScript **statically** | PDF | Incremental updates keep earlier revisions | Opening in a desktop viewer: it may run script or auto-open attachments | 8 min | Stop: each revision parsed. Never execute anything |
| **D3** `unzip -l`; hidden runs, comments, tracked changes, orphaned media | OOXML (.docx etc.) | OOXML is a ZIP of XML parts | Opening in Word: it renders only what is visible | 8 min | Stop: every part accounted for |
| **D4** `cat -A`, hexdump, Python `ord` | text that looks blank or odd | Reveal trailing space/tab bits, zero-width and homoglyph characters *before* decoding | Decoding by guess | 5 min | Stop: invisible characters listed |

**Gate and close.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **G1** `steghide` (free) with empty and context passphrases, then `stegseek` (free) wordlist | a passphrase-taking carrier (JPEG/BMP/WAV) and cheaper rows null, or U2/U3 produced a candidate | A gated payload is invisible to every row above | Wordlist first: five context strings cost seconds | 10 min wordlist cap | Stop: extracted file's header valid. At timebox: do not extend; write N1 |
| **N1** bounded null statement | all rows run or budget spent | A null is only as wide as the probes run | Writing "nothing found" | 3 min | Stop: sentence lists rows, parameters, and the hash |

[Unverified here: `stegseek` is documented for JPEG; check its README in your pinned image.]

Worst case for a novice, with every row run, is about one hour (16 min universal, up to 36 min for the block, 10 min gate, 3 min close) [Inference].

**Cost and yield: the same probes on two media.** Costs are novice estimates including reading the output [Inference], not measurements. Yield is ordinal: how likely the probe is to change your next move.

| Probe | Cost (s) | Yield on a PDF | Yield on a WAV |
| --- | --- | --- | --- |
| `file` + magic bytes | ~30 | High (catches mismatch, polyglots) | High |
| `exiftool` | ~20 | Medium | Medium |
| `strings -n 8` | ~30 | Low–Medium | Low–Medium |
| extracted vs visible text | ~30 | High | None |
| spectrogram, two windows | ~180 | **None (no samples)** | High |

```mermaid
flowchart TD
  U0["U0 hash, read-only mount"] --> U1["U1 real type from magic bytes"]
  U1 --> U2["U2 metadata"]
  U2 --> U3["U3 strings"]
  U3 --> U4["U4 declared length vs remainder"]
  U4 --> T{"Which block does the type from U1 satisfy?"}
  T -->|"PNG JPEG BMP GIF"| I["I1 to I4"]
  T -->|"WAV"| A["A1 to A4"]
  T -->|"PDF OOXML text"| D["D1 to D4"]
  I --> G["G1 passphrase gate, 10 min cap"]
  A --> G
  D --> G
  G --> N["N1 bounded null statement"]
  X["any row prints a candidate"] --> P{"plausibility: magic bytes, printable ratio, flag shape"}
  P -->|pass| S["STOP: record artifact and hash"]
  P -->|fail| L["log false positive, resume next row"]
```

#### Step 3 — Abstract: three rules

1. **A row exists only with all five columns filled.** One blank means it is not yet a row.
2. **Order rows by gain per second.** Write $g_i = y_i / c_i$, where $y_i$ is your estimate of how likely probe $i$ is to change your next move and $c_i$ is its cost in seconds. Within the rows that apply to this file, run the highest $g$ first.
3. **The reason line is written before the tool runs.** If you cannot write it, the tool does not run.

```text
# R<row> reason: I see <artifact>. That suggests <hypothesis>. <probe> tests it.
#   if <result A> -> <next row>; if <result B> -> <next row>. Timebox <n> min. Stop when <condition>.
```

---

#### Worked Example — writing three rows from three real files

**Row U1 on `extensions`.**

1. **Trigger:** the artifact is a challenge file with a `.txt` extension. The extension is only a label someone typed, and the content is unread.
2. **Reason line (before running):** "Testing 'label matches content'. If not text, the real type picks the block."
3. **Run it.** The output line below is as published in a public writeup, not re-run by this manual. Re-run it in your pinned image and record your own.

```text
# base image: your pinned Debian/Kali image (tool version not stated by the source)
# R-U1 reason: extension says .txt; reading the type tests label vs content. Timebox 3 min. Stop when type named.
$ file flag.txt
flag.txt: PNG image data, 1697 x 608, 8-bit/color RGB, non-interlaced
```

4. **Cross-check with the hexdump.** The other writeup's header bytes after `IHDR` are `0000 06a1` then `0000 0260`. PNG stores these as 4-byte big-endian integers (most significant byte first). Width is $6 \times 256 + 161 = 1697$ and height is $2 \times 256 + 96 = 608$. This matches `file`, so two independent readings agree and you can trust U1's answer.
5. **Rejected:** `cat` or `strings` on a "text" file prints garbage and never names the type. Renaming to `.png` and opening works only after you have already guessed the type, and it skips recording the mismatch.
6. **Stop:** the type is named. Then a viewed image showing flag-shaped text meets the plausibility check, and the whole sweep ends here.

**Row U3 then U4 on `garden.jpg`.**

1. **Trigger:** U2 returned nothing useful, so the next-cheapest explanation for a 2.3 MB photo is extra bytes the image reader never shows.
2. **Causal why:** a JPEG ends logically at `FFD9`, and viewers stop reading there. Anything appended is invisible to the viewer but still printable to `strings`.
3. **Order:** U3 costs about 30 s and U4 about 2 min [Inference], so U3 runs first. Here U3 hit, and it passed the flag-shape check.
4. **If U3 had missed:** U4 would find the main image's `FFD9`, measure the bytes after it (skipping the thumbnail's `FFD9`), carve them with `dd`, and re-parse.

**Row A2 on `m00nwalk`** (a WAV, per the writeups). The challenge asks to decode a message from the moon, and its hint asks how moon-landing pictures were sent back to Earth. Writeups identify slow-scan television (SSTV) as the technique, decoded with the free QSSTV program. [ctftime](https://ctftime.org/writeup/22354)

1. **Reason line:** "Hint plus audio suggests an image sent as sound. SSTV has a line-scan structure visible in a spectrogram. If seen, use an SSTV decoder; if not, go to A3."
2. **Why it outranks sample-LSB:** one spectrogram tests several hypotheses (SSTV, DTMF, Morse, image-in-spectrogram). Sample-LSB tests one, and needs parameters first [Inference].
3. **The failed path.** One published solver first suspected MP3Stego and found nothing. That is the roulette signature. MP3Stego's trigger is an MP3 file, and the writeups describe the file as `message.wav`. No honest reason line could have been written, so under rule 3 the tool never runs. [github](https://bernie6401.github.io/PicoCTF-m00nwalk)
4. **Honesty note:** this manual has not seen the file, so it makes no claim about what rows U1–U4 or A1 return on it, only about the order and the reasons.

---

#### Faded Example 1 — fill in a document row

Same format as above, with blanks. The case is `Redaction gone wrong` (a PDF).

> [!question] Complete row D1  
> **Artifact:** a PDF with black boxes over some text. A published writeup reports that selecting all text and pasting it into a plain editor exposes the covered text, and another uses `pdftotext` to do the same from the command line.  
> [github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/redaction-gone-wrong)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Redaction-gone-wrong)  
> Fill in: **Reason** (one sentence), **Rejected instead** (give two), **Stop condition**. Hint: the writeup's extracted text also contains a line saying it is not the flag.

> [!check]- Answer & Why  
> **Reason:** a black box is drawn *over* text, so the text can still exist underneath. Extracted text and rendered pixels are different things, and comparing them tests "covered text exists".
>
> **Rejected instead:**
>
> - `strings`, because PDF content streams are usually compressed and it sees little [Inference].
> - Screenshot and OCR, because OCR reads only what is visible, which is exactly the part that is covered.
> - A spectrogram, because a PDF has no samples to plot.
>
> **Stop:** extracted text compared with visible text, and a string that passes the flag-shape check is recorded. The decoy line in the extracted text is why the plausibility check is part of the stop condition and not just "I found text".

#### Faded Example 2 — judge a grid result

The case is `St3g0` (picoCTF 2022), a PNG. The published `zsteg` output has several lines. One reads, with the flag elided here:

```text
# as published in public writeups (not re-run here); flag elided by this manual
b1,rgb,lsb,xy .. text: "picoCTF{…}$t3g0"
```

Most other lines are short repeating or random-looking strings. One line labels some of the image data as a "gfxboot compiled html help file". The challenge hint says the message ends with the sequence `$t3g0`. [github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/st3g0)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/St3g0)

> [!question] Apply row I2's stop condition  
> (a) Which line passes the plausibility check, and which kind of line is a false positive? (b) What does `$t3g0` tell you about **payload framing**? (c) Read the label `b1,rgb,lsb,xy` as an extractor parameter set.

> [!check]- Answer & Why  
> (a) The `picoCTF{…}` line passes the flag-shape check. The "gfxboot compiled html help file" line is a signature guess on noise-like data. A signature hit is not validation; only a full re-parse is. Writeups of other challenges likewise describe such `file:` guesses on noise as false positives.  
> [github](https://sarmatae685.github.io/PicoCTF-write-ups/Forensics/MSB)  
> (b) `$t3g0` is a **terminator**: it marks where the payload stops, one of the framing options (length header, terminator, fixed size).
>
> (c) Reading by zsteg's naming: 1 bit per channel, channels R then G then B, least-significant bit first, scan left-to-right then top-to-bottom [Inference: confirm in `zsteg --help` in your image]. That is the extractor parameter set you would hand to your own grid.

---

### First-Principles Mechanism & Misconceptions

**Why gain per second.** Your time is finite and probes differ in cost by a factor of 10 or more. The next second should go where the output is most likely to change your next move. That is the cost/yield idea from ch01.it01, with two columns added.

**Why the reason comes first.** A stated hypothesis can be *falsified* by the output. Without one, any output "kind of looks interesting", and you drift. It also feeds your hypothesis ledger (claim, supporting artifact, falsifying artifact).

**Why every row has a stop condition.** It bounds both the time and the null result. N1 can then say exactly what was ruled out.

**Boundary conditions.**

- Your $y$ values are estimates and may be wrong. Write them in the reason line and update them.
- A strong clue legitimately raises a row, as the moon hint did for A2. That is a *stated reason*, not roulette.
- The re-triage trigger means: when a stop condition fires without success, recompute $g$ for the remaining rows and re-sort. It does not mean "try anything".

**G1 in action (spiral to ch04.it03).** In `m00nwalk2`, the passphrase came from decoding the clue files, then `steghide extract` was run on the WAV. A context-derived passphrase was cheaper and better than any wordlist. [github](https://github.com/HHousen/PicoCTF-2019/blob/master/Forensics/m00nwalk2/README.md)

#### Misconception 1: "One universal order works for every media type"

> [!question] Predict  
> You trust your image sweep (U rows, then pixel extraction) and apply it unchanged to a PDF and a WAV. Predict what happens on each, and say which numbers in the cost/yield table kill the idea.

> [!check]- Answer & Why  
> **Refute:** on the PDF, the pixel and spectrogram rows have yield *None*, because there is no raster and no samples. Their cost (minutes) is pure waste, and `strings` yields little because of compressed streams. On the WAV, text-extraction rows yield *None*. Real archived cases confirm the split: `m00nwalk` fell to a signal-domain probe, and `Redaction gone wrong` fell to text extraction. Swapping the two orders burns your first 15 minutes at zero information.
>
> **Repair:** share the cheap universal prefix (U0–U4), then use the block whose trigger the type from U1 satisfies, ordered by $g$ within that block.

#### Misconception 2: "A longer sweep is a better sweep"

> [!question] Predict  
> You add ten more probes to the end of the table "just in case". Predict three costs.

> [!check]- Answer & Why  
> **Refute:** (1) Each probe adds minutes while later rows have shrinking $y$. (2) Each adds candidate hits that need validating, as in the `St3g0` output where one tool run already produced a noise line posing as a file type. (3) Case A and Case B both *ended early* on a met stop condition, so a long table adds nothing there.
>
> **Repair:** a better sweep is one where every row earns its place by $g$, carries a stop condition, and ends in a bounded N1. Shorter is fine if bounded.

---

### Contrasting Cases

One more real case first. In `Secret of the Polyglot`, `file` reports a PNG for a file named as a PDF, and the PNG shows only half the flag while the PDF text holds the rest. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Secret-of-the-Polyglot)

| Case | Triggering artifact | Rows that fired | What met the stop condition | Lesson |
| --- | --- | --- | --- | --- |
| `extensions` (image) | `.txt` label, PNG magic bytes | U0, U1 | flag-shaped text in viewed image | A mismatch found at U1 can end the sweep in minutes |
| `Glory of the Garden` (image) | JPEG; metadata null | U2 (null), U3 | flag-shaped appended text | A null row still earns its place: it eliminated a carrier |
| `m00nwalk` (audio) | WAV; hint names a signal-in-sound technique | A2 (after cheap rows) | decoded image with flag-shaped text | Expensive but high-yield rows go *after* cheap ones |
| `Redaction gone wrong` (document) | black boxes over text | D1 | flag shape among decoy text | The plausibility check chooses between candidate strings |
| `Secret of the Polyglot` (document) | `.pdf` that `file` calls PNG | U1, then both readings | **not** met on first hit: half a flag, no closing brace | Stop conditions are plausibility checks, not "found something" |
| **Non-example:** MP3Stego tried on `m00nwalk` | none: no MP3 present | none | nothing | Roulette: no trigger and no reason line, so the row cannot exist |

**Side-by-side takeaway:** the five real cases ran *different* rows, but each had a trigger, a reason, and a stop. The non-example had a tool name and nothing else.

---

### Exit Check (Unassisted Production)

> [!question] Q1 — Mechanism recall  
> Name the five columns of a sweep-table row, and say what failure each prevents.

> [!check]- Answer & Why  
> **Trigger:** running a row that doesn't apply (spectrogram on a PDF). **Reason:** roulette, and output that can't falsify anything. **Rejected alternatives:** never having compared the row's cost and yield with a cheaper option. **Timebox:** one row eating the whole budget. **Stop condition:** an unbounded row and an unbounded null result. A row missing any of them triggers the stop-and-re-triage rule.

> [!question] Q2 — Discrimination  
> Which reason line is roulette? (A) "`file` says JPEG but the file is 3 MB; comparing size with the last `FFD9` tests for appended data." (B) "It's in my cheat sheet." (C) "The hint names a moon transmission; a spectrogram tests for line-scan structure." Then say what's wrong with this stop condition: "stop when I run out of ideas."

> [!check]- Answer & Why  
> **B** is roulette: it names no artifact, no hypothesis, and no next step. A and C each name an artifact, a hypothesis, and a test. "Run out of ideas" is not a stop condition, because it is neither measurable nor pre-agreed. It should name a plausibility result or a time.

> [!question] Q3 — Novel transfer (hypothetical file)  
> You are handed `party.gif`, whose origin you don't know. Write rows 1–4 of your sweep for it: probe, trigger, one rejected alternative, timebox, stop condition. Use only rows from this unit, and say which block applies.

> [!check]- Answer & Why  
> **U0** hash (2 min; stop on hash recorded). **U1** `file` + hex (3 min; stop on type named; rejected: trusting extension). **U2** `exiftool` (3 min; rejected: `strings` first). **U3** `strings` (3 min; stop on tail and flag-shape grep read). Then **I4** palette order and any alpha, because GIF is indexed (rejected: pixel-LSB on indices, which are palette positions). I1 and I2 do not apply, because GIF is not PNG or JPEG and not BMP. If all are null, G1 is not triggered (GIF is not a steghide carrier), so write N1. Awarded for: all five columns, the shared prefix first, and a rejected alternative with a reason.

> [!question] Q4 — Unassisted production  
> **Close this page.** In 40 minutes, write your full sweep table for one media type (image, audio, or document) from memory. Defend each row against one rejected alternative. Stop and re-triage if any row has no reason or stop condition.

> [!check]- Answer & Why  
> **Rubric.** (1) Every row has all five columns. (2) The shared U0–U4 prefix comes first. (3) Within the block, rows are ordered by $g$ with a stated cost/yield. (4) At least one stop condition is a plausibility check. (5) G1 is timeboxed. (6) N1 exists. (7) Each row's rejected alternative has a reason. If you missed any, re-read the matching block above and rewrite that row.

> [!question] Q5 — Spiral link (ch01.it04 and ch04.it03)  
> You ran U0–U4, I1–I3, and G1 (empty and context passphrases, then a 10-minute wordlist), with nothing plausible. Write the one sentence you can honestly report.

> [!check]- Answer & Why  
> "On the file with sha256 `<hash>`: U0–U4, I1–I3, and G1 (empty and context passphrases, then wordlist `<name>` for 10 minutes) produced no plausible payload." That bounds the null by the probes run. It does **not** claim there is no payload. Passphrases outside your list, other carrier families, and rows you didn't run remain open.

---

### Retention Anchors

**Lean primitives**

- Sweep-table row = trigger · reason · rejected alternative · timebox · stop condition.
- $g = y/c$: the next second goes to the highest-gain applicable row.
- Reason line written *before* the tool runs; no reason, no run.
- Fixed shape: universal prefix U0–U4, then a type-matched block, then G1, then N1.

**Causal edges**

- Cheap rows first → the type (U1) decides which expensive rows are applicable at all.
- Stop condition + plausibility check → the sweep ends early on a real payload and doesn't end on a false positive.
- Bounded rows → a bounded null statement (N1).

**Refuted misconceptions**

- ~~One universal order fits every media type~~: a spectrogram has no input on a PDF.
- ~~A longer sweep is a better sweep~~: more rows add cost and false leads; real sweeps ended early on a met stop condition.

**Next:** ch07.it02 makes the choice of block from the container formal and handles payloads that are themselves files to sweep.

## Branch Dispatch and Nested Carriers

## Branch Dispatch and Nested Carriers

### Advance Organizer

**Goal.** Take any media file, pick the right branch (image, audio, or document) from what the file *is*, then treat each payload you pull out as a new input to the same sweep. A depth cap and a hash ledger stop the loop. Every tool run needs a reason stated first.

**Refreshers.**

- *ch07.it01:* a fixed sweep table gives each probe a trigger, a reason, rejected alternatives, a timebox, and a stop condition.
- *CTF01:* zip, gzip, and tar wrap files and can be unwrapped one layer at a time.

**Three new ideas.**

1. **Branch selection** by container type and a lossy/lossless flag.
2. **Payload-as-carrier recursion** with a depth cap.
3. **Loop detection** by hashing every extracted artifact.

**Terms, pre-trained.**

- *Carrier:* a file that hides something.
- *Payload:* the hidden thing, which may itself be a carrier.
- *Depth:* how many layers deep you are. The original file is depth 0.
- *Hash:* a fixed-size fingerprint of a file's bytes. Identical bytes give an identical hash, and any changed byte gives a different one.
- *Ledger:* your running list of hashes already seen.

**Timebox: 30 minutes. Stop and re-triage at the depth cap or on any repeated hash.** Re-triage means you stop running tools and write down three things: the last file's hash and type, the probes already run, and the hypotheses still alive. Then you choose the next probe by information gain per second.

**Environment contract.** Two environments appear below, and I keep them separate on purpose.

| Block | Base image | Packages | Status |
| --- | --- | --- | --- |
| Loop and ledger demos (Cox archives) | `ubuntu:24.04`, a Debian-family image. I could run only this one. | gzip 1.12, UnZip 6.00 (Debian build), file 5.45, GNU tar 1.35, coreutils `sha256sum` | **Run by me.** Output is observed. |
| `dolls.jpg` transcript | Kali (the cited run used kali-linux-2021.01) | binwalk v2.2.1 | **Transcribed from public writeups, not re-run by me.** |

Your pinned Debian/Kali tag may print slightly different text. Record yours, because any difference is data.

> [!question] Entry Prediction  
> You carve a ZIP out of `dolls.jpg` and unzip it. It yields exactly one new file, an image. Predict three things:  
> (a) your very next action,  
> (b) how many more times you repeat it,  
> (c) what could make the repetition never end.

> [!check]- Answer & Why  
> **(a)** Treat the new image as a brand-new input. Hash it, identify it by magic bytes, and dispatch it to a branch. It is not a result. It is the same problem one layer down.  
> **(b)** You can't know in advance. In the real challenge below it was three more times, for four peels in total. A cap is how you bound a number you can't predict.  
> **(c)** A file whose extraction yields *itself*. Every step "succeeds" and produces a file, so a rule like "stop when nothing extracts" never fires. You will see this run live in the Conceptual Why section.

### Conceptual Why

**Concrete.** A Matryoshka doll is a set of dolls, each inside the next. Opening one gives you another doll, not the prize. A file can be built the same way.

**Representational.** The diagram shows the whole procedure. It has two exits that are *not* success: the loop exit and the cap exit.

```mermaid
flowchart TD
  A["New input file at depth d"] --> B{"sha256 already in ledger?"}
  B -- yes --> S1["STOP: loop. Re-triage"]
  B -- no --> C["Add hash to ledger"]
  C --> D{"d at the cap?"}
  D -- yes --> S2["STOP: cap. Re-triage"]
  D -- no --> E{"Dispatch on magic bytes and lossy flag"}
  E --> F["Image branch"]
  E --> G["Audio branch"]
  E --> H["Document branch"]
  E --> I["Plain container: unzip, gunzip, tar"]
  F --> J{"Payload carved and validated?"}
  G --> J
  H --> J
  I --> J
  J -- "has file magic bytes" --> K["New input at depth d+1"]
  K --> A
  J -- "text, flag-shaped" --> Z["Plausibility check, then submit"]
  J -- "nothing validated" --> S3["Null result: report probes run"]
```

**Abstract: three rules, each with its reason.**

1. **Dispatch on what the bytes say, never on the extension.** Reading magic bytes takes about 2 seconds. It rules out most of the roughly 25 probes you have learned, so it has the best gain per second of any step.
2. **Every payload goes back through the same front door.** The ledger check and the cap sit *before* dispatch, so they apply to every layer equally.
3. **Hash every artifact, and cap the depth.** The hash catches *repeats*. The cap catches chains that keep changing. You need both, because they stop different failures.

### The Dispatch Table (new idea 1)

The lossy flag matters because a lossy encoder rounds values to save space. A bit you planted in pixel or sample values *before* encoding is not expected to survive that rounding. The same reasoning applies to JPEG quantisation.

| Magic bytes (not the extension) | Lossy? | Branch | Probes it unlocks | Probes it demotes |
| --- | --- | --- | --- | --- |
| PNG `89 50 4E 47`, BMP, GIF | lossless | Image-lossless | chunk walk to IEND, text chunks, pixel LSB planes, palette order, alpha | coefficient histograms (no DCT here) |
| JPEG `FF D8 FF` | lossy | Image-lossy | marker walk to EOI, APPn/COM, EXIF thumbnail, coefficient tools, passphrase attack | pixel LSB planes (rounded away) |
| WAV `RIFF…WAVE` (PCM) | lossless | Audio-lossless | RIFF chunk walk, data length vs file size, sample LSB, spectrogram | none |
| MP3, OGG, AAC | lossy | Audio-lossy | ID3 and metadata, spectrogram, trailing bytes | sample LSB |
| PDF `%PDF-` | n/a | Document | `%%EOF` revisions, streams, embedded files, invisible text | all pixel and sample probes |
| ZIP containing `[Content_Types].xml` | n/a | Document (OOXML) | parts, hidden runs, comments, orphaned media | none |
| Other ZIP, gzip, tar | n/a | Plain container | peel with `unzip`, `gunzip`, `tar`, then re-enter | none |
| Anything else | ? | Unknown | entropy-by-offset map, `strings` with UTF-16LE, then re-triage | none |

### Worked Example: `dolls.jpg`, picoCTF 2021 "Matryoshka doll"

**Provenance.** This is a 30-point forensics challenge from picoCTF 2021. Its competition is over, and many writeups are archived. The file is hosted outside the domains my sandbox can reach, so I could not download it. Every offset and hash below is transcribed from a public writeup, and each is marked as such. [ctftime](https://ctftime.org/writeup/28926)

Three writeups print three *different* flag strings. [Inference] That suggests per-player copies of the challenge. For that reason this unit prints no flag, and your hashes may differ from the ones below. The method transfers even if the bytes don't.

**Step 1. Fingerprint and dispatch.**  
*Reason (stated before running):* it takes about 2 seconds, it decides the branch, and the filename is not evidence.

```bash
# Image: kali (cited run: kali-linux-2021.01). Pin your own tag.
sha256sum dolls.jpg   # ledger row, depth 0
file dolls.jpg
```

*Observed (transcribed):* `file` reports the content as a PNG of 594 by 1104 pixels with 8-bit RGBA colour, even though the name says `.jpg`. [ithome](https://ithelp.ithome.com.tw/articles/10416086)

*Decision:* this is a type-versus-extension mismatch, so use the **Image-lossless** branch.  
*Rejected:* the JPEG branch. Its coefficient probes are sound for real JPEGs, but this file isn't one. Running a pixel-LSB grid first was also rejected: the grid is expensive for a novice, and cheaper structural probes come before it.

**Step 2. Scan for foreign regions.**  
*Reason:* a signature scanner reports every candidate file's offset in one pass. That is far cheaper per second than testing the pixels.

```bash
# binwalk v2.2.1 (version as shown in the cited transcript)
binwalk -e -M dolls.jpg   # -e carve known types, -M recurse into carved files
```

*Observed (transcribed):* A ZIP archive starts at offset 272492 (0x4286C) and contains `base_images/2_c.jpg`. Another transcript names the first carved file `4286C.zip`, which matches that offset, and reports the end-of-archive marker at 651612 (0x9F15C) with a 22-byte footer. [ithome](https://ithelp.ithome.com.tw/articles/10416086)[github](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

*Rejected:* the entropy-by-offset map. It is valid, but slower for this goal, so it is the backup if the scan finds nothing.  
*Alternative flag spellings:* binwalk reports a depth limit in its help text. One transcript shows the recursion depth defaults to 8. Newer binwalk major versions may spell flags differently [Unverified]. Run `binwalk --help` on your tag. [tistory](https://j4sper.tistory.com/49)

**Step 3. Validate the candidate by re-parse.**  
*Reason:* a signature hit can be a false positive inside compressed data. A hit is a hypothesis, and parsing the whole archive is the test. This is the spiral link to ch02.it04.

A footer length of 22 means no archive comment, so the archive should end at $651612 + 22 = 651634$. The carve length is $651634 - 272492 = 379142$ bytes. That is my arithmetic from the transcribed offsets.

```bash
dd if=dolls.jpg of=layer1.zip bs=1 skip=272492 count=379142 status=none
sha256sum layer1.zip
unzip -t layer1.zip     # accept ONLY if it exits 0 with no errors reported
```

I did not run this block on the real file, so there is no observed output to show. The acceptance rule is the exit code of `unzip -t`. If it fails, the hypothesis "this is a ZIP" is dead, and you go back to the backup probe.

**Step 4. Peel, and meet the failed path.**

> **Wrong hypothesis H2: "the first payload is the flag."**  
> **Killed by:** the unzipped file is `2_c.jpg`, another image. The extraction tree in one transcript shows each level holding a zip plus the next image, down to a final level holding `flag.txt`. The first payload was a doll, not the prize. [github](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

**Step 5. Re-enter the sweep at depth 1, then 2, then 3.** For each layer: hash it, add it to the ledger, run `file`, dispatch, and scan.

| Depth | File | MD5 prefix as binwalk printed it | Ledger verdict |
| --- | --- | --- | --- |
| 0 | `dolls.jpg` | 4e20dca6… | new |
| 1 | `2_c.jpg` | 4d6e68a7… | new |
| 2 | `3_c.jpg` | 03116a4e… | new |
| 3 | `4_c.jpg` | 4e139c3a… | new |
| 4 | `flag.txt` | not scanned (not a carrier) | new, but not a container [Author | susie | +3](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16) |

The hash column is MD5, and binwalk prints it for you. MD5 is fine for spotting an *accidental* repeat. For evidence records, keep using sha256, as in earlier units. For `2_c.jpg` and the rest, the transcripts do not show `file` output. You must run `file` on each layer rather than assume it is a JPEG because of its name.

**Step 6. Stop.** At depth 4 the file is plain text, not a carrier. Run the plausibility check: printable-byte ratio, then flag shape (`picoCTF{…}`). Submit the value from *your* copy.

**Why the cap is 6.** The doll needed four peels, so the cap is four plus two spare. The number is a budget I chose. It is not a fact about CTFs.

| Phase | Minutes |
| --- | --- |
| Dispatch plus scan | 5 |
| Layer 1 by hand (carve and validate) | 5 |
| Layers 2–4 at 5 each | 15 |
| Final check | 2 |
| **Total** | **27 of 30** |

That leaves 3 minutes of margin, which is why a novice does the *first* layer by hand and automates the rest.

### Loop Detection Is Real (new ideas 2 and 3)

**Wrong hypothesis H3: "recursion needs no limit if each step makes progress."** Here is the artifact that kills it. Russ Cox published his "Zip Files All The Way Down" post in March 2010. In it, each zip contains another zip named `r/r.zip`. The files `r.gz`, `r.tar.gz`, and `r.zip` are in the public repo `github.com/rsc/quine` under `qzip/`. I cloned it and ran the loop below. [jakechampion](https://hn.jakechampion.name/reader/https://research.swtch.com/zip)[swtch](https://research.swtch.com/zip)

The script is for *reading*, as you can follow the logic without writing it. It is the bookkeeping skeleton. The image, audio, and document branches plug in at the `*)` line.

```bash
#!/usr/bin/env bash
# Image: ubuntu:24.04 | gzip 1.12, UnZip 6.00, file 5.45, tar 1.35
CAP=6
: > ledger.txt
cur=$1
for depth in $(seq 0 "$CAP"); do
  h=$(sha256sum "$cur" | cut -d' ' -f1)
  if grep -q "^$h" ledger.txt; then
    echo "depth=$depth REPEAT ${h:0:12}  -> STOP, re-triage"; exit 3
  fi
  echo "$h  $cur" >> ledger.txt
  echo "depth=$depth ${h:0:12} $(file -b "$cur" | cut -c1-30)"
  case "$(file -b --mime-type "$cur")" in
    application/zip)  rm -rf "L$depth"; mkdir "L$depth"; unzip -q -o "$cur" -d "L$depth"
                      cur=$(find "L$depth" -type f | head -1) ;;
    application/gzip) gunzip < "$cur" > "L$depth.out"; cur="L$depth.out" ;;
    *) echo "depth=$depth not a peelable container -> branch table"; exit 0 ;;
  esac
done
echo "DEPTH CAP $CAP reached -> STOP, re-triage"; exit 4
```

**Observed on `r.zip`** (sha256 `d152d368…`), with the ledger check on:

```
depth=0 d152d368ca2d Zip archive data, at least v2.
depth=1 REPEAT d152d368ca2d  -> STOP, re-triage        (exit 3)
```

**Observed on the same file with the ledger check deleted.** It prints seven identical lines for depths 0 through 6, then `DEPTH CAP 6 reached`, and exits 4. Every `unzip` succeeded and produced a file. That is not progress. It is the same bytes seven times.

The two guards stop different failures. The ledger stops the loop at depth 1, which is cheap. The cap is the backstop for a chain whose bytes keep changing, because a changing chain never repeats a hash.

### Faded Example: a loop with period 2

Real artifact: `r.tar.gz` (346 bytes, sha256 `2edc54ca…`). It is gzip wrapped around tar, so the repeat does not appear one layer down. Run the same ledger idea. I have filled in some lines, and you fill in the rest.

```
depth=0 2edc54ca6852 gzip compressed data, from FAT
depth=1 fb025ad6a120 ______
depth=2 ______
```

Questions:

- **(1)** What does depth 1's `file` say, and which branch or command peels it?
- **(2)** What file does that peel produce, and how do you know it is a loop before the ledger fires?
- **(3)** What is the depth 2 line? Explain why a check that only compares a layer to its *immediate parent* would miss it.

> [!question] Faded Example: fill in the blanks above, then open the answer.

> [!check]- Answer & Why  
> **(1)** `tar archive`. `gunzip` produced it from the gzip layer. The branch is **Plain container**, peeled with `tar -xf`.  
> **(2)** `tar tvf` lists one member, `r/r.tar.gz`, of **346 bytes**. That is the same size as the file you started with. Its sha256 is `2edc54ca…`, identical to depth 0 (both observed).  
> **(3)** `depth=2 REPEAT 2edc54ca6852 -> STOP, re-triage` (exit 3).  
> *Why the ledger and not a parent check:* the chain goes A → B → A. Depth 2 differs from its parent (depth 1) but equals its *grandparent*. Comparing only to the parent would see "different" and continue forever. The ledger compares against *every* earlier hash, so it catches loops of any period.

### Boundary Conditions & Failure Modes

| Failure | What happens | Defence |
| --- | --- | --- |
| Layers change bytes each cycle (a timestamp or counter differs) | The hash never repeats | The **cap** is the only stop. It is a budget, not a proof. |
| Signature hit that isn't a real layer | You "peel" a false positive inside compressed data | Validate by full re-parse (`unzip -t`) before counting it as depth+1. |
| A DOCX treated as a plain ZIP | `unzip` works, so you lose the document-branch probes | List members first. If `[Content_Types].xml` is present, dispatch to Document. |
| Polyglot (valid in two formats) | Two branches both validate | Run both under the timebox, each as its own ledger lineage. |
| Pixel-LSB grid on a JPEG | Noise, because the rounding removed the carrier | The dispatch table demotes it before you spend time. |
| Hostile archive that expands enormously | Fills disk | List compressed and uncompressed sizes (`unzip -l`) before extracting. Extract only into a size-limited scratch volume. |
| Extracted executable or script | Tempting to run | Inspect statically, never execute. The evidence mount stays read-only. |

**Null result.** If every branch runs clean, you report a *bounded* null: "no payload found by these probes, in this order, in this time." You do not report "nothing is hidden."

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem  
> Without running anything, predict what `./sweep_loop.sh r.gz` prints and what exit code it returns. Also state how many rows are in `ledger.txt` afterward. Then say in one sentence why this is a loop and not a deeper layer. Run it to check yourself.

> [!check]- Answer & Why  
> **Observed:**
>
> 
>
```
depth=0 937106999b56 gzip compressed data, was "rec
depth=1 REPEAT 937106999b56  -> STOP, re-triage        (exit 3)
```
>
> The ledger has **1 row**, because the repeat fires before a second row is written.  
> `gunzip` returned bytes whose sha256 equals the input's, and `cmp` agreed (exit 0). Cox's post shows the same check, with `cmp` printing nothing. A layer you can only reach by producing yourself is not deeper. [swtch](https://research.swtch.com/zip)

> [!question] Transfer  
> At depth 2 you extract `layer.bin`. `file` says RIFF WAVE audio, PCM. The ledger holds three distinct hashes, the cap is 6, and 12 minutes are used. Name the branch. Give the first two probes and the *reason* for each. Name one probe you reject for now and why. State the stop condition.

> [!check]- Answer & Why  
> **Branch:** Audio-lossless (RIFF WAVE, PCM).  
> **Probe 1:** RIFF chunk walk, plus data-chunk length against file size. *Reason:* it takes seconds, and trailing or unlisted bytes are exactly where a whole *file* would sit. A file with known magic bytes becomes a new input at depth 3.  
> **Probe 2:** spectrogram. *Reason:* it is one render, and it can show image-in-spectrogram, SSTV lines, or tone patterns without a parameter grid.  
> **Rejected for now:** the sample-LSB extraction grid. It needs many parameter guesses (channels, bit order, scan order), so it has the lowest gain per second, and it comes after the cheap structural probes come back empty.  
> **Stop condition:** a 5-minute share for this layer. If nothing validates, report a bounded null for this branch and re-triage with about 13 minutes left, rather than letting one layer eat the whole timebox.

### Retention Anchors

| Decision triggers | Invariants | Error traps |
| --- | --- | --- |
| New file appears → hash, ledger check, *then* dispatch | Every artifact is hashed before any tool touches it | "First payload = flag" |
| `file` disagrees with the extension → trust `file` | The ledger check and cap sit in front of dispatch | Comparing only to the parent hash |
| Signature hit → validate by re-parse before counting a layer | A reason is stated *before* each tool runs | Treating a successful `unzip` as proof of progress |
| Cap reached or hash repeated → stop and re-triage | Cap = budget; ledger = loop proof | Raising the cap with no stated reason |
| Final file is text → plausibility check, then submit | Retired material only | Copying another writeup's flag. Use your own copy's value. |

Next unit: ch07.it03.

## Timed Unassisted Sweep on Retired Material

## Timed Unassisted Sweep on Retired Material

### Advance Organizer

**Goal.** You are given a media file you have never seen, a 45-minute run cap and a 20-minute write-up cap. You run a fixed-order detection sweep and state a reason before every tool. Then you write a decision record in which every claim has a supporting artifact and a falsifying artifact. Finally you mark which steps wasted time.

**Refresher (ch07.it02).** The container type and the lossy/lossless flag choose the branch of the sweep, and an extracted payload that is itself a carrier re-enters the sweep at Tier 0, capped by a depth limit and loop-detected by hashing each artifact.

**New terms.**

- **Carrier:** the part of a file that hides data.
- **Payload:** the hidden data.
- **Decision record:** your hypothesis ledger from ch00.it06 with two extra columns, *predicted gain* and *actual gain*.
- **Gain per second:** a rough 1-to-3 score (H/M/L) of how much a result narrows what the file can be, divided by how long it takes. It is a judgement aid, not a measured quantity.

**When this applies.** Any retired CTF image, audio or document file where the first question is "where do I even start?"

**Provenance of every artifact below.** I fetched them from a public archive of past CTF challenges, `github.com/ctf-wiki/ctf-challenges`, at commit `18d67d158d0729fca20597723c763f475f7968cd`:

```bash
# base: Ubuntu 24.04.5 LTS (author sandbox, observed) | pkg: git 1:2.43.0-1ubuntu7.4
git clone --depth 1 --filter=blob:none --sparse https://github.com/ctf-wiki/ctf-challenges.git
cd ctf-challenges && git sparse-checkout set misc
```

**Environment honesty.**

- **[Verified]** Every output in this unit was observed in an Ubuntu 24.04.5 sandbox, not in Kali. Versions are given in each block.
- **[Unverified]** The same commands on your pinned Debian/Kali image. Tool versions will differ. Record yours (`dpkg -l <pkg>`) at the top of your transcript. Mount the evidence read-only and take sha256 before and after, as in earlier units.

> [!question] Entry Prediction  
> A friend gets a PNG with no instructions. They run six tools in a row and the flag appears at tool five. Before reading on, write two things:
>
> 1. What would you run first, and what single reason would you write down before running it?
> 2. Does "the flag appeared" tell you the process was good? Name what you would need to see instead.

> [!check]- Answer & Why
>
> 1. A good first tool is the cheapest one that picks the branch. `file` takes a fraction of a second and returns the container and whether it is lossy. A good reason sounds like: "It tells me which carrier classes are even possible."
> 2. No. The flag proves the outcome only. Process quality shows up in how many steps had no stated reason, how many repeated something an earlier step already settled, and how many dead ends were recorded honestly. The worked example below finds the flag and still marks 3 of 10 rows as wasted.

---

### Conceptual Why + Worked Example

**Why a fixed order.** Some probes are cheap and rule out whole branches. Others are slow and only help after the branch is chosen. Running the cheap ones first is information gain per second. A tool run with no stated reason is the roulette signature. The reason column is the guard against it.

Here is the sweep as tiers with timeboxes for a novice. The hard cap is 45 minutes.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 250" role="img" aria-labelledby="t1 d1" font-family="sans-serif" font-size="13" fill="none" stroke="currentColor">  
<title id="t1">Four sweep tiers with timeboxes and a recursion loop (svg_diagram)</title>  
<desc id="d1">Tier 0 identify, Tier 1 structure, Tier 2 carrier branch, Tier 3 recurse on payload, with a loop back to Tier 0 capped at depth 3.</desc>  
<rect x="10" y="40" width="150" height="90" rx="6" /><rect x="190" y="40" width="150" height="90" rx="6" /><rect x="370" y="40" width="150" height="90" rx="6" /><rect x="550" y="40" width="140" height="90" rx="6" />  
<path d="M160 85H188M340 85H368M520 85H548" marker-end="url(#a)" />  
<g fill="currentColor" stroke="none">  
<text x="20" y="62" font-weight="bold">Tier 0 Identify</text><text x="20" y="84">file, exiftool</text><text x="20" y="104">reason: pick branch</text><text x="20" y="122">box: 5 min</text>  
<text x="200" y="62" font-weight="bold">Tier 1 Structure</text><text x="200" y="84">walk chunks/segments</text><text x="200" y="104">declared vs real size</text><text x="200" y="122">box: 10 min</text>  
<text x="380" y="62" font-weight="bold">Tier 2 Carrier</text><text x="380" y="84">pixels / spectrogram /</text><text x="380" y="104">objects, per branch</text><text x="380" y="122">box: 20 min</text>  
<text x="560" y="62" font-weight="bold">Tier 3 Recurse</text><text x="560" y="84">hash payload</text><text x="560" y="104">depth cap 3</text><text x="560" y="122">box: 10 min</text>  
<text x="210" y="222">new artifact: hash it, go back to Tier 0 (stop at depth 3 or a repeated hash)</text>  
</g>  
<path d="M620 130V200H85V132" marker-end="url(#a)" />  
</svg>

Each tier has its own stop condition. When a tier's timebox runs out, you stop, re-triage with the branch table, and write down what that tier did not cover.

| Tier | Trigger | Reason (stated before running) | Rejected alternative | Timebox | Stop condition |
| --- | --- | --- | --- | --- | --- |
| 0 | Any unknown file | Container and lossy/lossless pick the branch | `strings` first: output on compressed data is noise | 5 min | Type known and metadata read |
| 1 | Container known | Declared length vs real size finds appended or unlisted regions | `binwalk` first: it only finds known signatures | 10 min | Parsed region covers the file, or a remainder is located |
| 2 | Structure leaves a carrier | The branch decides which carrier is plausible | Clicking through every tool: roulette | 20 min | One payload passes a plausibility check, or the grid is exhausted |
| 3 | A payload is itself a carrier | Recursion with a cap | Running the payload | 10 min | Depth 3, a repeated hash, or a flag-shaped string |

#### Worked example: `hctf2016-pic-again.png` (HCTF 2016, retired)

Path: `misc/picture/png/hctf2016-pic-again.png`. Its sha256 is `152c7e33c13f1970c794da8bb52c0245e52919a0378090bb4114d950b2997911`.

**Tier 0. Step 1: `file`.**

- *Trigger:* unknown file.
- *Reason:* it picks the branch.
- *Rejected:* `strings` (compressed data gives noise).

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: file 1:5.45-3build1
file hctf2016-pic-again.png
```

```text
hctf2016-pic-again.png: PNG image data, 664 x 586, 8-bit/color RGB, non-interlaced
```

PNG is lossless and truecolour, so pixel least-significant-bit (LSB) carriers are plausible.

**Tier 0. Step 2: `exiftool`.**

- *Reason:* metadata carriers (comments, descriptions) cost almost nothing to check.

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: libimage-exiftool-perl 12.76+dfsg-1
exiftool hctf2016-pic-again.png
```

The output showed only structural fields: size, bit depth, colour type, compression, filter and interlace. It had no comment, description or author field. This negative result covers metadata only.

**Tier 1. Step 3: `pngcheck -v`.**

- *Trigger:* PNG.
- *Reason:* it walks the chunk list. That lets me test two hypotheses at once: H1 "data is appended after IEND" and H2 "an ancillary text chunk (tEXt, zTXt or iTXt) carries it".
- *Rejected:* `binwalk`, which cannot tell me whether the whole file is accounted for.

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: pngcheck 3.0.3-3
pngcheck -v hctf2016-pic-again.png
```

```text
File: hctf2016-pic-again.png (383781 bytes)
  chunk IHDR at offset 0x0000c, length 13
    664 x 586 image, 24-bit RGB, non-interlaced
  chunk IDAT at offset 0x00025, length 65536
    zlib: deflated, 32K window, default compression
  chunk IDAT at offset 0x10031, length 65536
  chunk IDAT at offset 0x2003d, length 65536
  chunk IDAT at offset 0x30049, length 65536
  chunk IDAT at offset 0x40055, length 65536
  chunk IDAT at offset 0x50061, length 55984
  chunk IEND at offset 0x5db1d, length 0
No errors detected in hctf2016-pic-again.png (8 chunks, 67.1% compression).
```

**The wrong hypothesis, and the evidence that kills it.**

- H1 is "the payload sits after IEND".
- pngcheck's offsets point at each chunk's 4-byte type field. IEND's type is at `0x5db1d`, its data length is 0, and its CRC is 4 bytes. So the logical end is $0x5db1d + 4 + 0 + 4 = 383781$, which is exactly the file size.
- The parsed region covers 100% of the file, so there is no remainder.
- H2 is also dead, because the list has no tEXt, zTXt or iTXt chunk.

> [!question] Check your reading  
> `binwalk` is the next tool a roulette player would run. Given the pngcheck output above, what should you predict it will add, and why?

> [!check]- Answer & Why  
> It adds nothing. Once the parsed region covers the whole file, a signature scanner can only re-report what the parse already showed. I ran it anyway and recorded the result: it listed the PNG at offset 0 and a zlib stream at `0x29` (decimal 41), which is the start of the first IDAT data. Nothing new, so it is marked wasted in the post-mortem below.

**Tier 2. Step 4: the pixel LSB probe.**

- *Trigger:* lossless truecolour, no metadata text, and the parsed region leaves no remainder. The pixels are the only unexamined carrier.
- *Reason:* a bounded grid with a plausibility oracle. I try 5 channel selections (R, G, B, RGB, BGR) × 2 bit orders (MSB-first and LSB-first packing), reading in row-major order, and check each result for known magic bytes.
- *Rejected:*
  - Clicking through bit planes by hand. It is slow and has no stopping rule.
  - `zsteg` (a free Ruby tool). It is a fine equivalent and wins when its parameter set already covers the case. It was not installed in the sandbox, so I did not run it. **[Unverified]** that it would find this payload here.

The script is provided code, so you only need to follow it:

```python
# base: Ubuntu 24.04.5 (observed) | python3 3.12.3-0ubuntu2.1, Pillow 13.0.0, NumPy 2.5.4
import sys
from PIL import Image
import numpy as np
im = np.array(Image.open(sys.argv[1]).convert("RGB"))
for ci, c in enumerate("RGB"):                      # ones-ratio of bit 0, top 8 rows vs bottom 8 rows
    p = im[:, :, ci] & 1
    print(c, "ones-ratio top8rows=%.3f bottom8rows=%.3f" % (p[:8].mean(), p[-8:].mean()))
orders = {"RGB":[0,1,2], "BGR":[2,1,0], "R":[0], "G":[1], "B":[2]}
magics = {b"PK\x03\x04":"zip", b"\x89PNG":"png", b"\xff\xd8\xff":"jpeg", b"7z\xbc\xaf":"7z",
          b"Rar!":"rar", b"\x1f\x8b":"gzip", b"%PDF":"pdf"}
for name, idx in orders.items():
    bits = im[:, :, idx].reshape(-1) & 1             # row-major scan, channels interleaved
    for border in ("msb", "lsb"):
        arr = bits[:(len(bits)//8)*8].reshape(-1, 8)
        if border == "lsb": arr = arr[:, ::-1]
        data = np.packbits(arr, axis=1).reshape(-1).tobytes()
        hit = [v for k, v in magics.items() if data.startswith(k)]
        print(name, border, "first8=" + data[:8].hex(), "magic=%s" % (hit or "-"))
```

```text
R ones-ratio top8rows=0.535 bottom8rows=0.469
G ones-ratio top8rows=0.525 bottom8rows=0.521
B ones-ratio top8rows=0.537 bottom8rows=0.456
RGB  msb first8=504b030414000000 ... magic=['zip']
RGB  lsb first8=0ad2c02028000000 ... magic=-
BGR  msb first8=441a461044000000 ... magic=-
BGR  lsb first8=2258620822000000 ... magic=-
R    msb first8=5c00001d5fd1c80e ... magic=-
R    lsb first8=3a0000b8fa8b1370 ... magic=-
G    msb first8=8108000ce630e018 ... magic=-
G    lsb first8=81100030670c0718 ... magic=-
B    msb first8=09500231472e0011 ... magic=-
B    lsb first8=900a408ce2740088 ... magic=-
```

One of 10 combinations hit: RGB channel order, MSB-first packing, with first bytes `50 4b 03 04`, the ZIP local-header signature.

**Reading the ones-ratios.** **[Inference]** R and B differ between the top and bottom rows by about 0.07 to 0.08, while G does not. That is consistent with a noisy prefix region at the top, the signature of sequential embedding. It is not proof; the grid hit is what carries the claim.

**Tier 2. Step 5: validate by full re-parse, not by signature hit.**

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: unzip 6.0-28ubuntu4.1
unzip -l payload_RGB_msb.bin
```

```text
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive. ...
```

The signature hit was **not** validation. The extracted stream is $664 \times 586 \times 3 \div 8 = 145914$ bytes, and a signature search inside it found:

```text
local header [0]   central dir entry [2296]   EOCD [2379]
EOCD fields: entries=1, central-dir size=83, central-dir offset=2296, comment length=0
```

- **[Inference]** `unzip` failed because ZIP readers look for the End-of-Central-Directory record (EOCD) within roughly the last 64 KB. The ZIP comment can be at most 65,535 bytes, so readers look back only that far. Here the EOCD sits $145914 - 2379 = 143535$ bytes from the end, which is further than that. The observed failure matches this explanation.
- Because the EOCD says comment length is 0, the archive ends at $2379 + 22 = 2401$. The payload is 2401 bytes, which fills about 9.6 rows of 664 pixels. That explains why the top rows looked noisy.

**Tier 2. Step 6: carve by explicit byte count, then re-parse.**

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: coreutils 9.4-3ubuntu6.3 (dd), unzip 6.0-28ubuntu4.1, file 1:5.45-3build1
dd if=payload_RGB_msb.bin of=carved.zip bs=1 count=2401
unzip -l carved.zip && unzip -o carved.zip && file 1
```

```text
2401 bytes (2.4 kB, 2.3 KiB) copied
  Length      Date    Time    Name
     8509  2016-10-29 16:46   1
1: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, ... not stripped
```

`carved.zip` has sha256 `337b9a63...4b0f` and the member `1` has sha256 `ee54a827...2d66`. These go in the loop-detection ledger. The carrier chain is PNG → ZIP → ELF, depth 2.

**Tier 3. Step 7: inspect the ELF statically. Never run it.**

- *Reason:* it is an unknown binary from a challenge file. Reading its printable strings answers the question with no execution risk.

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: binutils 2.42-4ubuntu2.10 (strings)
strings -n 6 1 | grep -viE "^(\.|_|GLIBC|GCC|/lib)" | head -25
```

```text
libc.so.6
printf
[]A\A]A^A_
hctf{dd0gf4c3tok3yb0ard4g41n~~~}
crtstuff.c
...
```

- **[Verified]** the string `hctf{dd0gf4c3tok3yb0ard4g41n~~~}` is in the binary and has flag shape (the `hctf{...}` prefix).
- **[Unverified]** that it is the accepted answer, since the competition is retired and I cannot submit it. A flag shape is a plausibility check, not acceptance.

#### The decision record

| # | Step | Reason stated first? | Claim and supporting artifact | Falsifying artifact (what would refute it) | Predicted gain | Actual | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `file` | Yes | PNG, lossless; pixel carriers plausible (`file` output) | `file` reporting JPEG would move the branch to coefficients | H | Branch chosen | Keep |
| 2 | `exiftool` | Yes | No text metadata (observed field list) | A Comment or Description field | M | Negative | Keep |
| 3 | `pngcheck -v` | Yes | H1 and H2 dead (IEND ends at 383781; no text chunks) | A byte after IEND, or a tEXt chunk | H | Killed two hypotheses | Keep |
| 4 | `xxd` tail | No | Repeats the end-of-file arithmetic from row 3 | n/a | L | Zero new | **Wasted** |
| 5 | `strings -n 8` | Weak | Compressed data gives noise | n/a | L | Zero new | **Wasted** |
| 6 | `binwalk` | Weak | Parse already covers 100% of the file | n/a | M | Zero new | **Wasted** |
| 7 | LSB grid | Yes | RGB MSB-first begins `PK\x03\x04` (grid output) | No magic in any of the 10 combinations | H | Found a candidate | Keep |
| 8 | `unzip -l` on stream, then signature search | Yes | The hit was not valid until carved (`EOCD [2379]`) | A clean `unzip -l` on the raw stream | H | Informative failure | Keep |
| 9 | `dd` count=2401, `unzip` | Yes | One 8509-byte ELF member | A CRC or parse error | H | Payload | Keep |
| 10 | `strings` on ELF | Yes | Flag-shaped string (static) | No flag-shaped string | H | Candidate flag | Keep |

#### The post-mortem

Three of ten rows were wasted (rows 4, 5, 6). The flag was found anyway. **This kills the misconception that a successful extraction means the process was sound.** Success and process quality are separate columns. The write-up also lists the dead ends H1 and H2, because **a write-up that omits dead ends hides the fact that rows 4 to 6 were mistakes.**

---

### Faded Example

Now you do the reasoning on the second retired file: `misc/audio/SharifCTF2014-Hear with your Eyes/sound.wav`, with sha256 `afb9228250ab79c79cfa12cc0a7fb23ec592b2641688cb42831b026502b50226`.

**Tier 0 (given).**

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: file 1:5.45-3build1, libimage-exiftool-perl 12.76+dfsg-1
file sound.wav
```

```text
sound.wav: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 44100 Hz
```

`exiftool` showed only technical fields (2 channels, 44100 Hz, 16 bits, 10.00 s). It had no comment or tag fields.

**Tier 1 (given). A Python chunk-length walk, as in earlier units.**

```text
file size 1764044 RIFF declared total 1764044
chunk b'fmt ' len 16 at 12
chunk b'data' len 1764000 at 36
walk ended at 1764044 (file size 1764044 )
```

**Tier 2 (given observations, from one provided script).**

```text
frames 441000 L==R everywhere: True max|L-R| 0
 0- 2000 Hz mean mag 40673.8
 2000- 5000 Hz mean mag 206279.4
 5000-10000 Hz mean mag 22827.3
10000-15000 Hz mean mag 38.3
15000-20000 Hz mean mag 36.8
20000-22050 Hz mean mag 31.5
```

> [!question] Fill in the missing steps  
> **(a)** Which hypothesis does the chunk walk kill, and what number proves it?  
> **(b)** What do `L==R` and the band table jointly rule out, and where is the energy?  
> **(c)** Name the next probe, give your stated reason, and give one rejected alternative.  
> **(d)** Predict whether the result will be H, M or L gain per second, *before* you read the answer.

> [!check]- Answer & Why  
> **(a)** "Extra chunks or trailing bytes hide data." The walk ends at 1764044, which equals the file size, and the only chunks are `fmt`  and `data`. There is no `LIST` chunk and no unlisted region.
>
> **(b)** $L - R = 0$ everywhere, so a stereo-difference or phase-inversion carrier has nothing to cancel into. The band table shows almost no energy above 10 kHz (values near 30 to 38) and a strong band at 2 to 5 kHz. So a near-Nyquist hidden band is ruled out, and the content sits roughly in the 1.5 to 6.5 kHz range.
>
> **(c)** Render a spectrogram.
>
> - *Reason:* it shows the whole file's energy over time and frequency in one picture. That is the cheapest probe that can reveal an image-in-spectrogram carrier, and the band table already pointed to where to look.
> - *Rejected:* sample-domain LSB extraction. It gives one stream with no preview, and I saw no evidence favouring it. I did run the sample LSB ratio: it was 0.416 across the file, and exactly 0.000 over the first 1000 samples. **[Inference]** this means silence at the start and an ordinary signal after it. I did not follow it up, because the spectrogram resolved the question.
>
> 
>
```bash
# base: Ubuntu 24.04.5 (observed) | pkg: sox 14.4.2+git20190427-4build4
sox sound.wav -n remix 1 spectrogram -x 1400 -y 513 -z 90 -o spec_sound.png
```
>
> The image shows text spanning about 0.2 to 9.6 s and about 1.5 to 6.5 kHz. I read it by eye as `flag: e5353bb7b57578bd4da1c898a8e2d767`, which is 32 hex characters. **[Unverified]** it was a visual read with no automatic transcription, so check it yourself.
>
> **(d)** High. One command and a few seconds of looking settled the carrier class. The decision record row would be: reason stated, predicted H, actual H, keep.

---

### Boundary Conditions & Failure Modes

**1. A tool silent is not a file clean.** `tail.jpg` from the same archive is a JPEG. Its last `FFD9` (end-of-image) is at `0x729d`, the file is 29356 bytes, and 13 bytes follow the end marker: `flag{AppLeU0}`. `binwalk` reported only the JPEG at offset 0. The cheap check, last EOI offset against file size, caught what the signature scanner did not.

**2. Signature hits are not validation.** The PNG's `PK\x03\x04` looked like a ZIP but `unzip -l` failed until I carved by the EOCD arithmetic.

**3. Wrong carrier class.** For a JPEG, a pixel-LSB grid is the wrong branch. Quantisation destroys pixel LSBs, so the carriers are appended data, segments, or quantised coefficients. The branch table sends you there from `file`'s "JPEG" claim.

**4. Over-reading a statistic.** A ones-ratio of 0.535 against 0.469 is a hint, not a result. Only the magic bytes and the full re-parse count as evidence.

**5. Never run an extracted binary.** Inspect statically.

**6. Environment drift.** Tool versions on your Kali image will differ from mine. Record them. If outputs differ in wording but agree in meaning, that is fine. If they disagree in substance, log both and trust the file.

**The honest null result.** If your cap runs out, write it like this:

```text
No payload recovered. Bounded by: probes run [list], parameter grid [list],
parsed region [X% of file], not covered: [list]. Re-triage trigger fired at [tier].
```

"Not found" means only "not found by these probes".

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Fetch `misc/picture/tail/zip.jpg` from the same archive and commit (sha256 `c7bba9648b6f02500d85a7a7bb7ec8c37d23045535a58f4834c7d298148355e9`). You have not seen it. Run the sweep within a 15-minute cap, then write the decision record: reason before each tool, supporting and falsifying artifact per claim, and a post-mortem marking wasted steps. For your own full 45-minute run on a different file, pick any other retired item in `misc/picture` (for example `lsb/pig-red0`). **[Unverified]** I did not run those, so your results are yours to log.

> [!check]- Answer & Why  
> A good record has these decisive rows. The author observed each of these commands and outputs. The author did **not** record exiftool output for this file, so treat your Tier 0 metadata row as your own.
>
| Step | Reason | Observed | Falsifier |
| --- | --- | --- | --- |
| `file` | Picks the branch | JPEG, 630×354, baseline | A non-JPEG claim would change the branch |
| Branch decision | JPEG is lossy, so a pixel-LSB grid is the wrong class | Skip the grid | A lossless claim would reopen it |
| Last `FFD9` vs file size | Finds appended data cheaply | `FFD9` at `0x729d`, size 29506, 163 bytes after | Zero bytes after the marker |
| `binwalk` | Signature scan *after* the structure shows a remainder | Zip at `29343` (`0x729F`), footer at `29484` | No signature (then fall back to the raw bytes) |
| `dd skip=29343` then `unzip -l` | Carve by offset and validate by re-parse | `flag.txt`, 13 bytes, dated 2014-11-11 | A parse error on the carved file |
| `cat flag.txt` | Plausibility check | `flag{AppLeU0}` | No flag shape |
>
> Arithmetic: $29343 + 163 = 29506$, and the footer ends at $0x732C + 22 = 29506$. Running `unzip -l zip.jpg` directly also works but warns `29343 extra bytes at beginning or within zipfile`, because ZIP is read from the end and offsets stay usable after a prepended prefix.
>
> The expected post-mortem: only the first rows were needed, so any scanning beyond the structure check was mostly wasted. The wrong hypothesis to record is "the JPEG hides pixel LSBs", killed by the lossy flag on the first row.

> [!question] Novel case  
> A learner ran `file`, `exiftool` and `binwalk` on `tail.jpg` and wrote "clean". `binwalk` listed only the JPEG at offset 0. Rewrite this as a bounded null result, and name the single cheapest probe that would have changed it.

> [!check]- Answer & Why  
> **Bounded null:** "No embedded file signature found by `binwalk`; metadata unread beyond `file`'s header report. Not covered: the region after the final `FFD9`, segment contents, coefficient data."
>
> **Cheapest probe:** compare the last `FFD9` offset with the file size. It shows 13 trailing bytes, and printing them gives `flag{AppLeU0}`. The lesson is that `binwalk` only finds known signatures. Plain text appended after the end marker has no signature, so the structure check, not the scanner, finds it. "Clean" was a claim that went further than the probes run.

---

### Retention Anchors

**Decision triggers**

- Unknown file → `file`, then `exiftool`, with a stated reason each.
- Container known → compare declared end with real size before any scanner.
- Lossless pixels with a covered parse → the bounded LSB grid with a magic-byte oracle.
- Lossy JPEG → skip the pixel grid.
- Payload extracted → hash it, check whether it is a carrier, and stop at depth 3 or a repeated hash.

**Invariants**

- A reason is written before each tool runs.
- A signature hit is validated by a full re-parse.
- A null result is bounded by the probes actually run.
- Nothing extracted is executed.

**Common error traps**

- "The flag appeared, so the process was fine." Mark wasted rows.
- "`binwalk` found nothing, so the file is clean." It only knows signatures.
- Omitting dead ends in the write-up. List H1 and H2 even when they failed.
- Trusting tool versions to match your image. Record yours.

**Next unit.** ch07.it04, *Unaided Production Check: Rebuild the Extractors*.

## Unaided Production Check: Rebuild the Extractors

## Unaided Production Check: Rebuild the Extractors

### Advance Organizer

**Goal.** Write three small extractors from a blank file with no reference open: an LSB bit extractor, a PNG chunk walker, and a WAV header parser. Each must pass a **known-answer test** before you trust it on evidence. A known-answer test is a tiny input whose correct output you can work out by hand before running the code. Until it passes, a prerequisite does not count as refreshed.

**Prerequisite refresher.** In ch07.it03 you ran a timed, unassisted sweep on a retired challenge, so you can already choose probes by information gain per second. This unit checks whether you can build the tools those probes rely on.

**When this applies.** Use it at the start of a session, before real evidence, and whenever you hit a spiral link below that you only remember "following."

**Timebox (novice, 60 min total).**

| Block | Minutes | Stop-and-re-triage trigger |
| --- | --- | --- |
| Setup and fixtures | 5 | Hashes don't match → retype the hex |
| LSB extractor | 15 | Known-answer test fails twice |
| PNG chunk walker | 20 | Known-answer test fails twice |
| WAV header parser | 15 | Known-answer test fails twice |
| Ledger write-up | 5 | n/a |

> [!note] Why the fixtures are synthetic  
> A known-answer test needs an answer you can derive independently, so these three fixtures are tiny files with static bytes you can inspect by hand. They are not challenge artifacts and contain no flag. The real evidence for these extractors is the retired challenge you swept in ch07.it03. Run each extractor on that file only after it passes here.

---

> [!question] Entry Prediction  
> You close every note and open a blank `pngwalk.py`. You remember the loop idea: read a length, read a type, skip the data, skip a checksum, repeat. At which line do you predict you will stall, and why?
>
> > [!check]- Answer & Why  
> > Most learners stall on the first line that reads the length. It needs a **struct format string**, a short code that tells Python how to turn raw bytes into a number. You have to choose two things: the byte order (`>` big-endian or `<` little-endian) and the size (`I` is 4 bytes, unsigned). When you only follow code, you recognise `">I"` as familiar but never had to decide it. The stall is the signal that you followed the code and never produced it.

---

### Conceptual Why + Worked Example

**Why the method works.** Every extractor here is the same three moves:

1. Find the field in a hexdump.
2. Say its width and byte order.
3. Turn that into one format string or one mask.

If you can derive a field from bytes on the screen, you don't need to remember the code. That is why the refresh criterion is **re-derivation from an artifact**, not re-reading. Re-reading checks that you recognise the code. Re-deriving checks that you can make it.

**Setup (do this first).**

```bash
# Base image: your lab's pinned Debian/Kali image (Chapter 0 build).
# Packages: python3, xxd. Pin the versions your image reports with
#   apt-cache policy python3 xxd
# Observed on: Ubuntu 24.04.5, Python 3.12.3. The code is stdlib-only
# and the fixtures are static bytes, so output does not depend on the distro.
echo "1021 3242 5564 7686 98a9 bbca ddec fe0f" | xxd -r -p > kat.lsb
echo "8950 4e47 0d0a 1a0a 0000 000d 4948 4452 0000 0002 0000 0001 0802 0000 007b 40e8 dd00 0000 0b74 4558 7443 6f6d 6d65 6e74 004b 4154 7d21 4a46 0000 000f 4944 4154 789c 63f8 cfc0 c0f0 9f01 0007 ff01 ff01 7f89 a700 0000 0049 454e 44ae 4260 8254 5241 494c" | xxd -r -p > kat.png
echo "5249 4646 3c00 0000 5741 5645 666d 7420 1000 0000 0100 0200 401f 0000 007d 0000 0400 1000 6461 7461 0c00 0000 0100 ffff 0200 feff 0300 fdff 4c49 5354 0400 0000 494e 464f" | xxd -r -p > kat.wav
sha256sum kat.lsb kat.png kat.wav
```

Observed output:

```text
25700027a2393024a813d9cef60c8824cdcaa00eb12b352873f7e0dcf69f550f  kat.lsb
5f5e3cea52aa78425c251d865e3b45075a5002baf36bfb5d33cf51604d4615d1  kat.png
f5cd5c22fc36c87db647501d7f52720acb238e5347a9bb419be13d339d831df0  kat.wav
```

If a hash differs, you mistyped a byte. Fix it before going on, because a wrong fixture makes every later test meaningless.

**The loop you will follow for all three.**

```mermaid
flowchart TD
  A["Blank file, no reference open"] --> B["Write extractor from the field table"]
  B --> C["Run on known-answer fixture"]
  C -->|"output equals hand-derived answer"| D["Mark refreshed, then run on real evidence"]
  C -->|"mismatch, first time"| E["Diff output against expected, fix ONE thing"]
  E --> C
  C -->|"mismatch, second time"| F["STOP: re-triage"]
  F --> G["Open source unit, re-derive from the hexdump by hand"]
  G --> B
```

**Stated reason before each tool runs.** This is the anti-roulette rule from the sweep, applied to your own tools.

| Extractor | Trigger artifact | Reason | Rejected alternative | Timebox | Stop condition |
| --- | --- | --- | --- | --- | --- |
| LSB extractor | Image or PCM samples whose low bits look structured or noisy-prefixed | Tests the sequential-embedding hypothesis with a stated bit order | Run `zsteg` blind; it is a free equivalent, but you can't interpret its result without knowing the parameters | 15 min | Test fails twice |
| PNG chunk walker | `file` says PNG; the file is longer than the parsed region | Length-walking cannot be fooled by signature bytes inside compressed data | `pngcheck`, which does not reveal your own parameters | 20 min | Test fails twice |
| WAV header parser | `file` says RIFF WAVE; the data length may not match the file size | Shows trailing or unlisted chunks | `soxi`, which hides unlisted chunks | 15 min | Test fails twice |

#### Worked example: derive the PNG chunk walker from the artifact

This is the model of the method. Read it once, then close it. You will rebuild this walker from blank in the exit check.

**Step 1: look at the bytes.** First eight bytes of `kat.png`: `89 50 4e 47 0d 0a 1a 0a`. This is the PNG signature (you know it from CTF01).

**Step 2: find the first field.** Bytes 8 to 11 are `00 00 00 0d`. The next four bytes are `49 48 44 52`, which is ASCII `IHDR`. So the layout is length, then type, then data, then a 4-byte CRC32.

**Step 3: decide the format string.** Read `00 00 00 0d` as a number. If the most significant byte is first, it is 13, which is the known IHDR data size. That is big-endian, so the format is `>I`. The failed path below shows the wrong choice.

> [!warning] Failed path: "I can follow my code, so I can write it"  
> The wrong hypothesis is that following earlier code means you can produce it. The evidence that kills it is one wrong character:
>
> 
>
```python
import struct
d = open("kat.png","rb").read()
print(struct.unpack("<I", d[8:12]), struct.unpack(">I", d[8:12]))
```
>
> 
>
```text
(218103808,) (13,)
```
>
> `<I` reads the bytes backwards, which turns `00 00 00 0d` into `0d 00 00 00`, or 218,103,808. A walker that does this tries to skip 218 MB in a 100-byte file. If this is the point where you stalled, you had memorised the shape of the code but not the decision.

**Step 4: what the CRC covers.** CRC32 is computed over the type plus the data, not the length. So the check is `crc32(type + body) & 0xffffffff`.

**Step 5: step to the next chunk.** Each chunk takes `4 + 4 + length + 4`, which is `12 + length` bytes. Stop after `IEND`, because that is the logical end of the image. Anything after it is a remainder to report, not to ignore.

```python
# pngwalk.py  (python3, stdlib only)
import struct, sys, zlib
d = open(sys.argv[1], "rb").read()
assert d[:8] == b"\x89PNG\r\n\x1a\n", "bad signature"
pos = 8
while pos + 12 <= len(d):
    (length,) = struct.unpack(">I", d[pos:pos+4])
    ctype = d[pos+4:pos+8]
    body = d[pos+8:pos+8+length]
    (crc,) = struct.unpack(">I", d[pos+8+length:pos+12+length])
    ok = (zlib.crc32(ctype + body) & 0xffffffff) == crc
    print(f"off={pos:#06x} type={ctype.decode()} len={length} crc_ok={ok}")
    pos += 12 + length
    if ctype == b"IEND":
        break
print(f"remainder: {len(d)-pos} bytes at {pos:#06x}: {d[pos:]!r}")
```

```bash
python3 pngwalk.py kat.png
```

Observed output:

```text
off=0x0008 type=IHDR len=13 crc_ok=True
off=0x0021 type=tEXt len=11 crc_ok=True
off=0x0038 type=IDAT len=15 crc_ok=True
off=0x0053 type=IEND len=0 crc_ok=True
remainder: 5 bytes at 0x005f: b'TRAIL'
```

**Step 6: check the answer by hand, not by trust.** IHDR starts at 8, and 8 + 12 + 13 = 33 = `0x21` ✓. tEXt: 33 + 12 + 11 = 56 = `0x38` ✓. IDAT: 56 + 12 + 15 = 83 = `0x53` ✓. IEND: 83 + 12 = 95 = `0x5f` ✓. The file is 100 bytes, so 100 − 95 = 5 bytes remain, which matches `TRAIL`. Every offset lines up with arithmetic you did without the program, and that is why this counts as a known-answer test.

---

### Faded Example

The WAV header parser has several of its decisions blanked. Remember that WAV (RIFF) fields are **little-endian**, the opposite of PNG.

```python
# wavparse.py  (partial)
import struct, sys
d = open(sys.argv[1], "rb").read()
assert d[0:4] == b"RIFF" and d[8:12] == b"WAVE"
(riff_size,) = struct.unpack("<I", d[4:8])
print(f"RIFF size field={riff_size}, file size={len(d)}, expected={len(d)-8}")
pos = 12
while pos + 8 <= len(d):
    cid = d[pos:pos+4]
    (clen,) = struct.unpack("<I", d[pos+4:pos+8])
    print(f"off={pos:#06x} id={cid.decode()} len={clen}")
    if cid == b"fmt ":
        fmt, ch, rate, byterate, align, bits = struct.unpack("____", d[pos+8:pos+24])  # (1)
        print(f"  format={fmt} channels={ch} rate={rate} bits={bits}")
    pos += ____                                                                       # (2)
print("walk ended at", pos, "of", len(d))
```

> [!question] Fill in (1) and (2)  
> The `fmt`  payload bytes (from `0x14`) are `01 00 02 00 40 1f 00 00 00 7d 00 00 04 00 10 00`.
>
> 1. Write the format string for two 2-byte numbers, two 4-byte numbers, then two more 2-byte numbers, little-endian.
> 2. Write the expression that moves `pos` to the next chunk. Chunks are padded to an even length.
> 3. Predict the `rate` value and the chunk list before you run it.
>
> > [!check]- Answer & Why
> >
> > 1. `"<HHIIHH"`. `<` is little-endian, `H` is 2 bytes, `I` is 4 bytes. The total is 2 + 2 + 4 + 4 + 2 + 2 = 16, which equals the chunk length, so the format consumes the payload exactly.
> > 2. `8 + clen + (clen & 1)`. 8 covers the id and length fields, `clen` the data, and `clen & 1` adds one pad byte when the length is odd.
> > 3. `40 1f 00 00` read little-endian is `0x00001f40` = 8000. Chunks: `fmt` at `0x0c` (len 16), `data` at `0x24` (len 12), `LIST` at `0x38` (len 4).
> >
> > Observed output:
> >
> > 
> >
> > ```text
> > RIFF size field=60, file size=68, expected=60
> > off=0x000c id=fmt  len=16
> >   format=1 channels=2 rate=8000 bits=16
> > off=0x0024 id=data len=12
> > off=0x0038 id=LIST len=4
> > walk ended at 68 of 68
> > ```
> >
> > Check by hand: 3 frames × 2 channels × 2 bytes = 12, which equals the `data` length. The `data` chunk ends at `0x24 + 8 + 12 = 0x38 = 56`, but the file is 68 bytes. The 12 extra bytes are the `LIST` chunk. A walk that ends at `68 of 68` has accounted for every byte, and a gap there would mean unparsed bytes. In this fixture the RIFF size field was set to cover the `LIST` chunk, so those two numbers agree.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Your extractor passes the test but real output is garbage | The test proves your bit packing, not your assumptions about the carrier (channel order, scan order, 1 or 2 bits per channel) | Treat those as the parameter grid from ch03; do not assume the test validated them |
| LSB test returns `\x12\x96` instead of `Hi` | Bit order is reversed (LSB-first packing instead of MSB-first) | Compare against the hand-derived bits; it is a packing bug, not a carrier problem |
| PNG walker prints a huge length or crashes | Wrong byte order, or a truncated or corrupt chunk | Re-derive the length field from the hexdump; add a guard for `pos + 12 + length > len(d)` |
| `crc_ok=False` on a real file | Tampering, corruption, or a chunk the author edited | A fact to record, not a conclusion; run the repair-then-verify loop |
| WAV parser stops early | An odd chunk length without the pad byte, or a non-PCM `fmt` | Recheck the `clen & 1` step; `fmt` sizes above 16 still parse, since you only read the first 16 bytes |
| A test fails twice | Your mental model is wrong, not your typing | Stop. Do not re-read this unit. Re-derive from the hexdump (see below) |

**Re-derivation, not re-reading.** Suppose your PNG test fails twice. Go back to ch02.it01 and open the `kat.png` hexdump. Take the bytes at offsets `0x10`–`0x17`, `00 00 00 02 00 00 00 01`, and decide by hand that they are width = 2 and height = 1 in big-endian. Then write one `struct.unpack` that reproduces that. If you can do that, you have refreshed the concept. If you can't, re-reading the page would not have fixed it either.

| Extractor | Return to | Artifact to re-derive from |
| --- | --- | --- |
| LSB extractor | ch00.it02 (bit masks and shifts), ch03.it01 (LSB mechanics) | The 16 low bits of `kat.lsb` |
| PNG chunk walker | ch02.it01 (PNG chunks and the IEND boundary) | The IHDR bytes of `kat.png` |
| WAV header parser | ch05.it01 (WAV/RIFF structure) | The `fmt`  payload bytes of `kat.wav` |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: rebuild all three  
> Close this page. In 60 minutes total, write `lsb.py`, `pngwalk.py`, and `wavparse.py` from blank files. Do not paste from any earlier notes.
>
> Before running each one, write down the answer you expect from the fixture (state your reason first, as in the table above). The expected LSB result is the two ASCII characters you can read off the low bits of `kat.lsb`. Then run and compare.
>
> > [!check]- Answer & Why  
> > **Pass criterion.** Output that matches, not code that resembles. A passing run is the only evidence of production.
> >
> > **Hand derivation for the LSB fixture.** The bytes are `10 21 32 42 55 64 76 86 | 98 a9 bb ca dd ec fe 0f`. Their low bits are `0 1 0 0 1 0 0 0` and `0 1 1 0 1 0 0 1`. Packed MSB-first these are `0x48` (`H`) and `0x69` (`i`).
> >
> > 
> >
> > ```python
> > # lsb.py  (python3, stdlib only)
> > import sys
> > def lsb_extract(data, nbytes, msb_first=True):
> >     bits = [b & 1 for b in data[:nbytes * 8]]
> >     out = bytearray()
> >     for i in range(0, len(bits), 8):
> >         v = 0
> >         for j, bit in enumerate(bits[i:i+8]):
> >             v |= bit << (7 - j if msb_first else j)
> >         out.append(v)
> >     return bytes(out)
> > if __name__ == "__main__":
> >     d = open(sys.argv[1], "rb").read()
> >     print("MSB-first:", lsb_extract(d, 2, True))
> >     print("LSB-first:", lsb_extract(d, 2, False))
> > ```
> >
> > Observed output of `python3 lsb.py kat.lsb`:
> >
> > 
> >
> > ```text
> > MSB-first: b'Hi'
> > LSB-first: b'\x12\x96'
> > ```
> >
> > The second line is the wrong-bit-order trap: `01001000` reversed is `00010010` = `0x12`, and `01101001` reversed is `10010110` = `0x96`. A test that prints both orders catches a packing mistake immediately.
> >
> > **Pass table.**
> >
> > | Extractor | Required output |
> > | --- | --- |
> > | LSB | `MSB-first: b'Hi'` |
> > | PNG | four chunks with `crc_ok=True` and `remainder: 5 bytes at 0x005f: b'TRAIL'` |
> > | WAV | `fmt` with rate=8000, `data` len=12, `LIST` len=4, `walk ended at 68 of 68` |
> >
> > **If a test failed twice,** you correctly stopped and used the re-derivation table. That counts as the procedure working. Only restart the timer after you have re-derived from the artifact.

> [!question] Transfer: a failing CRC on real evidence  
> Your finished PNG walker runs on the retired-challenge PNG from ch07.it03. The output shows `crc_ok=False` on one `IDAT` chunk and `crc_ok=True` everywhere else. A teammate says "that proves there is a hidden payload." State (1) what the result supports, (2) what it does not, and (3) your next step with a stopping rule.
>
> > [!check]- Answer & Why
> >
> > 1. **Supports:** the stored CRC and the recomputed CRC for that chunk disagree, so the bytes were changed after the CRC was written, or the file is corrupt. That is tamper evidence.
> > 2. **Does not support:** that a payload exists. A changed `IDAT` chunk could be damaged data, an edit, or an LSB-modified image whose CRC was recomputed incorrectly. Record it as a claim with this artifact as the supporting evidence and name what would falsify it.
> > 3. **Next step:** run the repair-then-verify loop. Recompute the CRC over type plus data, patch the 4 bytes, then verify by a full re-parse of the image, not by a signature hit. Stop when the image decodes (success) or after one repair attempt per chunk fails the re-parse (stop and re-triage). Either way, hash the evidence before and after, since the mount is read-only and you work on a copy.

---

### Retention Anchors

**Decision triggers**

| If you see | Do |
| --- | --- |
| A field you can't format-string from memory | Stop; re-derive from a hexdump of the fixture |
| Any extractor not yet tested | Run its known-answer test before touching evidence |
| The same test failing a second time | Stop and return to the source unit; don't retype |
| Wanting to "just re-read the unit" | That is recognition, not production; re-derive instead |

**Invariants**

- PNG fields are big-endian (`>`); WAV (RIFF) fields are little-endian (`<`).
- A PNG chunk is `4 + 4 + length + 4` bytes, and the CRC covers type plus data.
- A RIFF chunk is `8 + length` bytes plus one pad byte if the length is odd.
- A known-answer test proves your code does what you meant, not that your assumptions about the real carrier are right.
- A parse that ends at `N of N` has accounted for every byte; a remainder is evidence.

**Error traps**

- Treating "I recognise the code" as "I can write it." Only a passing blank-file run counts.
- Tolerating a mismatch because the output "looks close." A known-answer test needs an exact match.
- Reading `\x12\x96` as a new finding. It is a bit-order bug.
- Treating `crc_ok=False` as proof of a payload. It is tamper evidence, nothing more.
- Skipping the stated reason. If you can't say why you are running a tool, you are back to roulette.

## Chapter 7 Synthesis: Integrated Sweep: Dispatch, Recursion, and Unaided Production

This chapter built one habit in four layers. The **sweep table** fixes the order of work. **Dispatch and recursion** handle files that contain other files. **Timed unassisted practice** shows whether the habit holds without help. **Rebuilt extractors** are the instruments you trust to do the reading. Everything below mixes these layers on purpose, because a real file doesn't announce which unit it belongs to.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    RULE["Reason written before each tool runs. Retired material only. Nothing extracted is executed"]
    ROW["Sweep-table row: trigger, reason, rejected alternative, timebox, stop condition"]
    GAIN["g = y/c: next second goes to the highest-gain applicable row"]
    PREFIX["Fixed shape: prefix U0-U4, type-matched block, G1, N1"]
    TYPE["U1 type decides which expensive rows are applicable at all"]
    HASH["Hash the artifact, ledger check, cap check, then dispatch"]
    BLOCK["Type block: declared end vs real size, bounded LSB grid on lossless, skip pixel grid on lossy JPEG"]
    HIT["Signature hit or trailing remainder"]
    REPARSE["Full re-parse before counting a layer"]
    EXT["Rebuilt extractors: PNG big-endian, RIFF little-endian, chunk arithmetic"]
    KAT["Known-answer test passes on a fixture before touching evidence"]
    ACCOUNT["Parse ends at N of N, or the remainder is evidence"]
    NEST["Payload is itself a carrier: back to HASH, max depth 3"]
    LOOP["Cap reached or hash repeated: stop and re-triage"]
    TEXT["Payload is text: plausibility check, then submit"]
    NULL["N1: bounded null statement listing probes actually run"]

    RULE --> ROW
    ROW --> GAIN
    GAIN --> PREFIX
    PREFIX --> TYPE
    TYPE --> BLOCK
    HASH --> TYPE
    KAT --> EXT
    EXT --> BLOCK
    EXT --> ACCOUNT
    BLOCK --> HIT
    ACCOUNT --> HIT
    HIT --> REPARSE
    REPARSE -->|"validated"| NEST
    REPARSE -->|"fails"| NULL
    NEST -->|"new hash"| HASH
    NEST -->|"repeat or cap"| LOOP
    NEST -->|"final file is text"| TEXT
    LOOP --> NULL
    BLOCK -->|"all bounded rows exhausted"| NULL
    TEXT -->|"fails plausibility"| NULL
```

**Reading the map.** The top row is the discipline: every tool run needs a stated reason, and every row has its own stop condition. The middle is the flow: hash first, then type, then the matching block. The bottom is what keeps the flow honest: validation by re-parse, a depth and hash cap, and tested extractors. A sweep that finds nothing still ends with a bounded null statement (N1) rather than "clean."

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **Signature hit** vs **validated layer** | A scanner such as `binwalk` reports a magic-byte match at an offset. This is a *lead*. | A full re-parse of the carved bytes succeeds. Only now does it count as a layer. | Counting coincidental magic bytes as layers, or treating a successful `unzip` as proof of progress. |
| **`binwalk` finds nothing** vs **file is clean** | You can say "no known signature found." | You can list the probes you ran (declared-end vs real-size, parse accounting, the LSB grid, and so on). That is a bounded null (N1). | Writing "clean" when you only know the file contains no *known signatures*. |
| **Ledger check** vs **cap** | You need loop proof: this exact hash has been seen, so you are going in circles. | You need a budget: depth 3 reached, so stop and re-triage. | Comparing only to the parent hash misses A→B→A loops. Raising the cap with no stated reason turns a budget into a wish. |
| **`file`** vs **file extension** | They disagree. Trust `file`. | They agree. Proceed, and the reason is still written. | Dispatching a "`.jpg`" that is really a PNG to the wrong block. |
| **Lossless pixels with a covered parse** vs **lossy JPEG** | Run the bounded LSB grid with a magic-byte oracle. | Skip the pixel grid and spend the time on rows that *are* applicable. | Running a spectrogram-style or pixel row on a type where it has no input. This is "one universal order" in action. |
| **Stop condition met** vs **plausibility check** | A row's stop condition tells the *row* to end. | The plausibility check tells you the *payload* is real before you submit. | Stopping on a false positive, or continuing past a real payload. |
| **PNG fields** vs **WAV (RIFF) fields** | Big-endian (`>`). A chunk is `4 + 4 + length + 4` bytes, and the CRC covers type plus data. | Little-endian (`<`). A chunk is `8 + length` bytes, plus one pad byte if length is odd. | Cursor drifts, so every later chunk looks like garbage. |
| **Known-answer test passes** vs **extractor is right about the real carrier** | The test shows your code does what you *meant*. | Only a clean accounting of the real file (N of N, or an evidenced remainder) speaks to the carrier itself. | Believing that a passing test proves your assumptions about the evidence. |
| **`crc_ok=False`** vs **payload found** | It is *tamper evidence*: something differs from what the CRC expects. | A payload is something you carved, re-parsed, and plausibility-checked. | Declaring a find from a bad CRC alone. |
| **Recognition** vs **production** | Re-reading a unit is fine when you are *learning* a new idea. | Only a passing blank-file run, from a hexdump you read yourself, counts as being able to write it. | "I recognise this code" feels like skill but fails the first time a field needs a format string from memory. |
| **Mismatch "looks close"** vs **exact match** | Never acceptable for a known-answer test. | The only acceptable result. | Reading `\x12\x96` as a new finding when it is a bit-order bug. |

### Interleaved Practice Set

These four problems deliberately jump between units. Try each one before opening the answer.

> [!question] Problem 1: The mislabeled image  
> A retired practice file is named `holiday.jpg`. `file` reports it as PNG image data. You haven't yet run anything else. A teammate says, "Just run the LSB grid first, it's quick." Your next row should be which, what must you do before any dispatch, and why not the grid first?

> [!check]- Answer & Why
>
> - **Trust `file`, not the extension.** The file is a PNG, so it goes to the PNG-matched block.
> - **Hash it and do the ledger check *before* dispatch.** Every artifact is hashed before a tool touches it, and the ledger and cap sit in front of dispatch.
> - **Next cheap row: compare the declared end with the real size.** A PNG's declared end (the end of its final chunk) can be compared with the file's byte size before any scanner or pixel work.
> - **The grid comes later, not never.** PNG is lossless, so the bounded LSB grid with a magic-byte oracle is applicable. But cheap rows go first, and the declared-end comparison costs a moment and can settle a lot. The grid is the expensive row and belongs after the cheap ones.
> - **State the reason before each run**, for example: "`file` and extension disagree, so I'm trusting `file` and dispatching as PNG."

> [!question] Problem 2: The tidy loop  
> You carve a signature hit out of a carrier and `unzip` succeeds. Inside is a file whose hash you record as **B**. Carving *that* yields a file with hash **A**, the same hash as the original carrier. Your cap is depth 3 and you are at depth 2. A teammate says: "We have one level of budget left, so let's go one deeper."
>
> What do you do, and what would be a bad reason to proceed?

> [!check]- Answer & Why
>
> - **Stop and re-triage.** A repeated hash is loop proof, which the ledger exists to catch. It means you are going in circles, not descending.
> - **The leftover budget is irrelevant.** Cap and ledger are separate guards. A repeated hash stops the dive regardless of how much cap remains.
> - **Why "unzip succeeded" is not a reason:** a successful `unzip` is not proof of progress. Validate by re-parse and check whether the result is *new*.
> - **Bad reason to proceed:** raising the cap with no stated reason. A bigger budget cannot fix a loop.
> - **Write it up.** The loop and the dead end go in the write-up, because omitting dead ends is itself an error trap.
> - **Comparing only to the parent hash would have missed this** if the loop had been longer (A→B→C→A). The ledger holds every hash.

> [!question] Problem 3: The drifting cursor  
> You are rebuilding a RIFF (WAV) chunk walker. On your known-answer fixture, the first chunk has length 16 and the second chunk (`data`) has length **5**. After the second chunk your walker's cursor lands one byte too early, and the third chunk's four-character type looks like garbage. A teammate suggests loosening the test so "close" output passes so you can move on to the real evidence file.
>
> (a) What is the bug? (b) How many bytes does the second chunk occupy in the file? (c) What do you do about the teammate's suggestion?

> [!check]- Answer & Why
>
> - **(a)** RIFF chunks are padded: **one pad byte follows when the length is odd**. Length 5 is odd, so the walker forgot the pad byte and ended one byte early.
> - **(b)** `8 + length` bytes plus the pad: 8 + 5 + 1 = **14 bytes**.
> - **(c)** Refuse. A known-answer test needs an **exact match**, and tolerating "looks close" hides precisely this kind of bug. Never touch evidence with an extractor that hasn't passed.
> - **If the fix fails again:** the same test failing a second time means stop and return to the source unit. Don't keep retyping; re-derive the rule from a hexdump of the fixture.
> - **Caveat:** even after it passes, the test shows only that your code does what you meant, not that your assumptions about the real carrier are correct.

> [!question] Problem 4: Choosing the next second  
> You are doing a timed, unassisted sweep on a retired file. `file` says JPEG, and `exiftool` has run. You have two candidate rows:
>
> - **Row X:** bounded LSB grid on the pixels. Cost 2 minutes, estimated yield 0.30.
> - **Row Y:** compare declared end with real size. Cost 1 minute, estimated yield 0.20.
>
> Using $g = y/c$ alone, which would you run? Then say what the *correct* choice is and why, and what you write if both rows come up empty.

> [!check]- Answer & Why
>
> - **Arithmetic alone:** X gives 0.30 / 2 = 0.15 per minute. Y gives 0.20 / 1 = 0.20 per minute. Y wins on gain.
> - **But applicability comes first.** The next second goes to the highest-gain *applicable* row. For a lossy JPEG the pixel grid is skipped, so Row X is not applicable at all. Y is correct for a second, stronger reason.
> - **Lesson:** the type (U1) decides which expensive rows exist; the gain formula only ranks rows that survived that filter.
> - **If Y is empty and no other applicable row yields anything,** you write a **bounded null statement (N1)**: for example, "no trailing bytes past the declared end; the pixel grid was skipped because the file is lossy JPEG." You list the probes *actually run*, not "clean."
> - **Do not write "binwalk found nothing, so it's clean."** It only knows signatures.

### Novel Transfer Challenge

> [!question] The unfamiliar carrier  
> You are practising on retired material only. The file is `party.gif`. You haven't built a GIF extractor before, and the course did not cover GIF. `file` agrees with the extension. The file is **4,096 bytes** on disk.
>
> You make a tiny GIF fixture, hexdump it, and from that hexdump write and test a block walker. The GIF specification places a trailer byte `0x3B` as the final byte of a well-formed GIF. Your walker, tested on the fixture with an exact known-answer match, parses the real file and reports it **ends at offset 3,100 with the trailer**, i.e. it accounts for **3,101 of 4,096** bytes.
>
> The remaining bytes begin with the ZIP signature. You carve them out. The archive contains two files: `inner.png` and `viewer.exe`. `inner.png` re-parses cleanly with your PNG walker as **N of N** bytes.
>
> Write the sweep as an ordered list of rows. For each, give the trigger and reason, and say what the next step is. Make sure your answer covers: (1) where the first-principles knowledge about field layout comes from, (2) the remainder, (3) the validation, (4) the nested carrier, (5) the `.exe`, and (6) what you write if everything past this point comes up empty.

> [!check]- Answer & Why  
> **Ordered rows**
>
> 1. **Prefix: hash, `file`, `exiftool`.** Trigger: unknown file. Reason stated first: "establish identity and start the ledger." Record the hash in the ledger at depth 0.
> 2. **Build the extractor from the fixture, not from memory.** Trigger: a field you can't format-string from memory. Reason: "stop and re-derive from a hexdump of the fixture." Run the **known-answer test** to an exact match *before* touching the evidence. Do not assume the byte order of multi-byte fields from PNG or WAV habits (PNG is big-endian, RIFF little-endian, and GIF may differ from both). Read the order off the hexdump.
> 3. **Compare declared end with real size.** Trigger: container known. Reason: "cheap row, before any scanner." Result: the parse ends at 3,101 of 4,096, so **995 bytes remain**. A remainder is evidence, not noise.
> 4. **Carve the remainder and validate by full re-parse.** Trigger: signature hit (ZIP magic). Reason: "a hit is only a lead." The archive re-parses, so it counts as a layer. Hash it, check the ledger (new hash), record **depth 1**.
> 5. **List the archive's contents and hash each member.** Trigger: new layer. Record `inner.png` and `viewer.exe` hashes in the ledger. Both are new.
> 6. **`viewer.exe`: hash, record, and do not run it.** Invariant: nothing extracted is executed. You may identify it with `file` and list it in the write-up, but it is never executed.
> 7. **`inner.png`: is it a carrier?** Yes, it re-parses N of N and is lossless, so the **bounded LSB grid with a magic-byte oracle** applies. Dispatch happens only after the hash and ledger check, with depth now 2, under the cap of 3. The cap is a budget, and it is not raised without a stated reason.
> 8. **If the grid's oracle hits:** validate by re-parse, then, if the payload is text, run the **plausibility check** before submitting. Use *your own copy's* value and never another writeup's flag.
> 9. **If a result is itself a carrier,** it goes back through hash → ledger → dispatch, but stop at depth 3 or on a repeated hash.
>
> **Why this order**
>
> - Cheap rows (identity, declared-end vs real size) run before the expensive pixel grid, and the type decides which expensive rows are applicable.
> - Each row has a stop condition. A real payload that passes the plausibility check ends the sweep early, because a longer sweep is not a better sweep.
>
> **If everything comes up empty (N1).** Write a bounded null statement listing the probes actually run: file identity and metadata, declared-end vs real size (995-byte remainder found and carved), ZIP re-parse, the PNG parse N of N, and the bounded LSB grid with its stated bit-order and parameters. Say *what was not tried*. Do not write "clean." List the dead ends too, and record your own tool versions, since they may not match another image.
>
> **Why the known-answer test matters here:** it proves your walker does what you meant on the fixture. It does *not* prove your assumptions about `party.gif` itself, which is why the "ends at 3,101 of 4,096" accounting, with the remainder treated as evidence, is the check that speaks to the real file.

