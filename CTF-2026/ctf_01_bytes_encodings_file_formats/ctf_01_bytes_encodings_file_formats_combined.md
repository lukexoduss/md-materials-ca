# CTF 01 — Bytes, Encodings & File Formats

## Syllabus

### Lab, Bytes & Tools (Pretraining)
- Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox
- Hex, Binary, ASCII and the xxd Layout
- Bytes in Python: bytes vs str, Indexing, Shift and Mask
- Multi-Byte Integers: Endianness and struct
- Shell Inspection Toolkit: file, xxd, strings, head/tail, dd

### Triage: What Is This Blob?
- Magic Numbers and Signature Tables
- Byte Histograms and Entropy: Text, Compressed, Random
- The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail

### Printable Encodings: Bytes in Disguise
- Hex and Percent-Encoding as Transport
- Base64: Six-Bit Regrouping, Padding, Alphabet Variants
- Base32 and Fingerprinting Across Bases
- Keyless vs Keyed: ROT13 and Single-Byte XOR

### Compression and Archives: Peeling Containers
- Compression as Redundancy Removal: RLE and LZ77 by Hand
- gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer
- zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart
- Archives vs Compressors: tar, ar and Outermost-First Peeling

### Reading Structure: Chunks, Directories and Markers
- PNG Chunk Walking: Length, Type, Data, CRC
- ZIP: Reading From the End
- JPEG Markers and Trailing Data
- Embedded Data and Polyglots: Carving by Signature

### Repair: Mislabelled, Corrupt and Truncated Files
- Minimal-Edit Header Repair and Validation Loop
- Checksum as Oracle: Recovering a Tampered Field
- Truncation and Streaming Recovery
- Resync on Damaged Chunk Tables

### Chains and Timed Integration
- The Peel Loop: Identify, Decode, Re-Identify
- Ambiguity, Order and Backtracking
- Tools as Verifiers: CyberChef Magic Audit
- Timed Triage Drill, Version 2
- Unaided End-to-End Transfer

---

# Lab, Bytes & Tools (Pretraining)

## Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox

## Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox

### Advance Organizer

**Where you are:** Chapter 0, Unit 1 of 29. This is the first unit, so there is no prerequisite. It uses only what you already have: shell basics, running a container, and the idea that a Base64 string sits inside an `Authorization: Basic` header.

**The problem this unit solves:** two things silently ruin competitive security work.

1. **Unreproducible results.** You run a tool on your own machine, get output that differs from the manual's, and can't tell whether you made a mistake or the tool differs.
2. **No finish line.** You decode something, get readable text, and keep going or stop, with nothing objective telling you which.

**Terms pre-trained here:**

- **CTF (capture the flag):** a contest where each challenge hides a secret string called a *flag*.
- **Jeopardy-style:** a board of independent challenges, each worth its own points.
- **Oracle:** the scoreboard's submit box, which only answers "accepted" or "rejected".
- **Regex (regular expression):** a compact pattern that says which strings count as a match.
- **Pinned:** locked to one exact, recorded version.

**Three ideas to introduce:**

1. A pinned lab container.
2. A flag-format regex as the stop condition.
3. Timeboxing with a solve log.

> [!question] Entry Prediction  
> You decode a blob and the output is `Aladdin:open sesame`. It is clean, readable text. Predict: is this the flag? What single check could answer that question without relying on your impression of "readable"?

> [!check]- Answer & Why  
> You can't tell from readability alone. A challenge author chooses the flag's shape in advance, usually an event prefix plus braces, such as `picoCTF{...}` for picoCTF. A pattern describing that shape is a mechanical test. Readable text that fails the test is just readable text. Here it fails, as the worked example shows. Predicting "yes, it's readable, so it's done" is the exact error this unit removes.

### Concrete-to-Abstract Model

**Concrete case (a real, public artifact).** RFC 7617, the IETF standard that defines HTTP Basic authentication, gives a frozen example header value: `QWxhZGRpbjpvcGVuIHNlc2FtZQ==`. It is the Base64 form of the 19-character credential `Aladdin:open sesame`. An RFC is a permanent public archive, so the example can't change or be taken down. It is not a CTF challenge and it contains no flag, which makes it a safe place to practise the *method*.

| Artifact | Length | sha256 (computed in the authoring sandbox) |
| --- | --- | --- |
| `Aladdin:open sesame`, no trailing newline | 19 bytes | `e30592c37ff33ddbcf5bca999e379f4a73dcab070892bddee33aae1d4a02e413` |
| `QWxhZGRpbjpvcGVuIHNlc2FtZQ==`, no trailing newline | 28 bytes | `cf4d418ed3de92d71f767db5391d5a2dacd40e1ce49e75d1137e2ecf4982d844` |

**Structural model: the loop every challenge in this course follows.**

```mermaid
flowchart TD
  A[Blob arrives: start timer, open solve log] --> B[Decode ONE layer by a named method]
  B --> C{Output matches flag regex?}
  C -- yes --> D[Submit to oracle, log time, stop]
  C -- no --> E{Timebox exceeded?}
  E -- yes --> F[Stop: log state, re-triage or move on]
  E -- no --> G{Output still looks like an encoding?}
  G -- yes --> B
  G -- no --> F
```

**Invariant:** the only exit that means "solved" is the regex match. The other exits mean "stopped". "Looks readable" is not an exit at all.

### Worked → Faded Practice + Misconception Repair

#### Step 1: Pin the lab (timebox 10 min; stop and re-triage if the pull or build passes 10 min)

If the build passes 10 minutes, switch to the prebuilt image, as below, and write the difference in your log.

Free-equivalent label: Docker Desktop's licence terms depend on organisation size `[Inference]`. Docker Engine and Podman are free equivalents, and the commands below work with either. For Kali, use `kalilinux/kali-rolling` instead.

```bash
# Host: any machine with Docker Engine (or Podman)
docker pull debian:stable-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:stable-slim
mkdir -p lab && cd lab
docker run --rm -it -v "$PWD:/lab" -w /lab debian:stable-slim bash
```

The `inspect` command prints `debian@sha256:` followed by 64 characters. I did not run Debian in the authoring environment, so I will not print a digest. Record yours as the pin.

```bash
# Inside container. Base image: debian:stable-slim
dpkg -s coreutils | grep -E '^(Package|Version|Architecture):'
dpkg -s grep      | grep -E '^(Package|Version):'
```

Expected shape: `Package: coreutils`, then a `Version:` line, then `Architecture:`. The values are yours to record. Debian's trixie man pages report coreutils 9.7, but I could not confirm the current `-N` revision `[Unverified]`.

#### Step 2: Decode one layer, with the decision shown

Trigger: the artifact came from an `Authorization: Basic` header. You already know that field is Base64 of `user:password`.

| Alternative | Rejected because |
| --- | --- |
| "It's encrypted" | Basic defines no key, so there is nothing to decrypt with. |
| Try every decoder until text appears | Gives an answer without telling you what you recognised. |

```bash
# Debian stable-slim, coreutils (package: coreutils; version: whatever Step 1 recorded)
printf 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' > blob.txt
wc -c < blob.txt
base64 -d blob.txt
base64 -d blob.txt | grep -E 'picoCTF\{[^}]+\}'; echo "exit=$?"
```

Observed output, from `coreutils` 9.4 on Ubuntu 24.04 because the authoring sandbox had no Debian image: `28`, then `Aladdin:open sesame` with no newline, so your prompt follows on the same line, then `exit=1`. Base64 is a fixed standard (RFC 4648), so I expect your Debian run to match byte for byte `[Inference]`. If it doesn't, stop and find the difference before going on.

The `grep` exit status 1 means "no match". The decoded text is readable but fails the regex, so by the invariant you have **not** found a flag.

#### Step 3: Decode once by hand

Take the first four characters, `QWxh`.

| Char | Q | W | x | h |
| --- | --- | --- | --- | --- |
| Base64 alphabet position (A–Z = 0–25, a–z = 26–51, 0–9 = 52–61) | 16 | 22 | 49 | 33 |
| As 6 bits | 010000 | 010110 | 110001 | 100001 |

Join the 24 bits and regroup them into three bytes of 8 bits:

`01000001 01101100 01100001` = 65, 108, 97 = `A`, `l`, `a`.

Four Base64 characters carry three bytes, so 19 bytes become 7 groups (28 characters). The last group holds only one byte, which is why it ends in `==`. Hand time for a novice is about 2 minutes per group, so roughly 14 for all 7 `[Inference]`. The tool takes under a second.

> [!question] Faded Step: Hand Decode, Layer Two  
> Applying `base64` to the string above a second time gives `UVd4aFpHUnBianB2Y0dWdUlITmxjMkZ0WlE9PQo=`. Decode its first group `UVd4` by hand. The alphabet positions are U = 20, V = 21, d = 29, 4 = 56. Character codes you may need: 81 = `Q`, 87 = `W`, 120 = `x`.

> [!check]- Answer & Why  
> The 6-bit forms are 010100, 010101, 011101 and 111000. Joined and regrouped as 01010001 01010111 01111000, they give 81, 87, 120, which is `QWx`. That is the start of the layer-one string you already decoded, so the layer-two output is itself Base64. You recognised another layer because the output had the same alphabet-and-padding shape as the input, not because a tool said so.

> [!question] Faded Step: Hand vs Tool  
> State which of the two decodes was faster, and why you still decoded one group by hand.

> [!check]- Answer & Why  
> The tool was faster by two orders of magnitude. The hand decode earns its cost once, because it shows the 4-to-3 ratio, the `=` padding rule and the alphabet. Those are the features you use to *recognise* an encoding in an unknown blob. A tool that auto-detects the format hides exactly this recognition. Treat CyberChef's Magic mode as a checker you consult only after writing down your own answer. Used first, it is the fluency illusion in tool form.

#### Step 4: The failed path

**Wrong hypothesis:** "I'll run it on my host. Tool versions don't matter."

**Evidence that kills it, observed in the authoring sandbox:**

- `echo 'Aladdin:open sesame' | base64` printed `QWxhZGRpbjpvcGVuIHNlc2FtZQo=`. `printf` printed `...ZQ==`. These are different strings from the same text, because `echo` appends a newline.
- GNU `base64` split a 100-byte input into 2 lines. With `-w0` it produced none.

Other implementations may default differently `[Unverified]`. The rule is that observed output must match the manual's, and any mismatch is logged as a delta before you continue.

#### Misconception repair

**"Any readable string at the end is the flag."** `Aladdin:open sesame` is readable and fails the regex. The regex is the test, not your eyes.

**"More time means closer."** Minutes spent carry no progress information. Points belong to the challenge, not to your effort `[Inference: scoring varies by event]`. Use 5-minute checkpoints and log "layers peeled since last checkpoint". Two zero-progress checkpoints in a row mean re-triage.

```text
# solve.log: one line per action, filled in by you
time_utc | challenge | action | observed (first 60 chars) | regex match? | next
```

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> A teammate says: "I decoded four layers and the output was a clean English sentence, so I'm done." Explain, using the loop, why they might not be done and what to do.

> [!check]- Answer & Why  
> The loop's only "solved" exit is a regex match against the event's flag format. Readability is not that test. The teammate should run `grep -E` with the event pattern on the output. A match gets submitted to the oracle and logged. No match means check the timebox, then either continue if the output still looks like another encoding or log the state and re-triage. The root cause is using human impression as the stop condition.

> [!question] Novel Application  
> You receive `UVd4aFpHUnBianB2Y0dWdUlITmxjMkZ0WlE9PQo=`. This blob was built by running `base64` twice on the RFC 7617 example, so the artifact is real but the chain is constructed. The event uses `picoCTF{...}`, and your timebox is 5 minutes. Describe your decisions, the layer count and the verdict. The command is:  
> `printf 'UVd4aFpHUnBianB2Y0dWdUlITmxjMkZ0WlE9PQo=' | base64 -d | base64 -d`

> [!check]- Answer & Why  
> The first group `UVd4` decodes to `QWx`, which is Base64 shaped. So you decode again, giving two layers. The output is `Aladdin:open sesame`, as observed. It fails `picoCTF\{[^}]+\}`, so the verdict is "no flag here". Log it as RFC 7617's Basic credential example, with a no-match result, and stop. The trailing `Cg==`-style tail in layer two comes from the newline that the first `base64` appended. Stopping is correct because the output no longer looks like an encoding and the regex failed. That is the "no" branch of both diamonds in the loop.

### Retention Anchors

**Core primitives:**

- A pinned container: record the image digest and `dpkg -s` versions.
- A flag regex: prefix plus braces.
- A solve log with timestamps.
- 5-minute checkpoints.

**Causal edges:**

- Pinning makes your observed output comparable to the manual's, so any difference is a real delta rather than noise.
- A regex gives an objective stop, so "readable" can't end a chain early.
- A timebox plus a checkpoint log turns sunk cost into a measurable zero-progress signal.
- Decoding by hand once teaches the shape you later recognise in unknown blobs.

**Boundary conditions:**

- If a pull or build passes 10 minutes, switch to the prebuilt image and note the delta.
- Observed output that differs from the manual's means stop and log.
- Hand decoding is for learning the shape, not for speed. Use the tool for the work.
- Magic-style auto-detection is a checker used after your own answer, never the first move.

**Next unit:** ch00.it02, Hex, Binary, ASCII and the xxd Layout.

## Hex, Binary, ASCII and the xxd Layout

## Hex, Binary, ASCII and the xxd Layout

### Advance Organizer

In ch00.it01 you pinned a container, set a timebox, and kept a solve log. This unit uses all three. Run everything in the pinned container, time each conversion, and log the numbers.

**The schema for this unit:** one byte has three notations (binary, hex, decimal), one lookup table (ASCII) assigns text meaning to some byte values, and one dump format (`xxd`) shows the bytes and their ASCII rendering side by side.

**Specimen:** the credential sample from RFC 7617 (HTTP Basic authentication), the same family of header as the `Authorization: Basic …` you already know. Before Base64 encoding, that credential is the 19-byte text `Aladdin:open sesame`. We append `\r\n` (the line ending HTTP uses) to make 21 bytes.

This is a public spec sample, not a retired CTF challenge. Challenge-based examples start in later units, where there are files and encodings to attach them to.

> [!question] Entry Prediction  
> Before scrolling, predict two things for `Aladdin:open sesame\r\n`: (a) how many hex digits the dump will use for those 21 bytes, and (b) what the right-hand gutter will show for the last two bytes.

> [!check]- Answer & Why  
> (a) 42 hex digits, because every byte is exactly two hex digits (21 × 2). (b) Two dots. `\r` and `\n` are control bytes, not printable characters, so the gutter has no glyph for them. You will see the real dump below.

### Chunked Structure & Dual Coding

**Chunk group A: one byte, three notations.** A byte is 8 bits. Split it into two 4-bit halves called **nibbles** (half a byte). A nibble has 16 possible values, so one hex digit (`0–9`, `a–f`) names one nibble, and a byte is exactly two hex digits. Bit weights inside a nibble are 8-4-2-1, left to right.

| 0–3 | 4–7 | 8–b | c–f |
| --- | --- | --- | --- |
| 0 = 0000 | 4 = 0100 | 8 = 1000 | c = 1100 (12) |
| 1 = 0001 | 5 = 0101 | 9 = 1001 | d = 1101 (13) |
| 2 = 0010 | 6 = 0110 | a = 1010 (10) | e = 1110 (14) |
| 3 = 0011 | 7 = 0111 | b = 1011 (11) | f = 1111 (15) |

**Chunk group B: ASCII.** ASCII is a table assigning characters to byte values. `xxd` only draws the printable ones.

| Byte range | What it is | Gutter shows |
| --- | --- | --- |
| `0x00`–`0x1f` | Control bytes, including `00` NUL (null), `0a` LF (line feed), `0d` CR (carriage return) | `.` |
| `0x20`–`0x7e` | 95 printable characters. Landmarks: `20` space, `30`–`39` digits, `41`–`5a` upper-case, `61`–`7a` lower-case | the character itself |
| `0x7f` | DEL (delete) | `.` |
| `0x80`–`0xff` | Outside ASCII | `.` |

Upper and lower case differ by exactly one bit, worth `0x20`: `A` is `0x41` and `a` is `0x61`.

```mermaid
flowchart LR
  subgraph LINE["one xxd line"]
    O["offset<br/>00000010:<br/>position of first byte on this line, in hex"]
    H["hex columns<br/>616d 650d 0a<br/>2 digits = 1 byte = the truth"]
    G["gutter<br/>ame..<br/>printable: the character, else a dot"]
  end
  O --> H
  H -->|"same bytes, lossy view"| G
```

Real output follows. These commands are not in your lab image yet. Run `dpkg -s xxd` there and record your version.

> **Environment for all outputs below:** Ubuntu 24.04.5 LTS sandbox, package `xxd` 2:9.1.0016-1ubuntu7.20. The course image is Debian stable or Kali-rolling, so confirm the layout matches in your pinned container. I expect it to, since the xxd format is long-standing [Inference]. No licensed tools or hardware are needed.

#### Worked Example: read a dump cold

```bash
printf 'Aladdin:open sesame\r\n' | xxd
```

```
00000000: 416c 6164 6469 6e3a 6f70 656e 2073 6573  Aladdin:open ses
00000010: 616d 650d 0a                             ame..
```

1. **Offset first.** `00000010` is hex for 16, so line 2 starts at byte 16. Line 1 held 16 bytes, which is why the offsets step by 16.
2. **Hex columns.** `41 6c 61 64` is `A l a d`. Check one by hand. `6c` is `0110 1100`, which is 6×16+12 = 108, and 108 falls in `61`–`7a`, so it is lower-case `l`.
3. **Gutter.** `ame` are printable. The two dots sit exactly where the hex column says `0d 0a`.
4. **Length.** 16 + 5 = 21 bytes, which matches our count (19 + 2).

The space between `open` and `sesame` is `20`. It is printable, so the gutter shows a real blank (`open ses`). Spaces are invisible in the gutter, so confirm them in the hex column.

> **Binary view of the same bytes.** `xxd -b` prints binary instead of hex and uses 6 bytes per line, so the offsets step by 6 (`06`, `0c`). The offset still counts bytes.
>
> 
>
```bash
printf 'Aladdin:open sesame\r\n' | xxd -b | head -3
```
>
> 
>
```
00000000: 01000001 01101100 01100001 01100100 01100100 01101001  Aladdi
00000006: 01101110 00111010 01101111 01110000 01100101 01101110  n:open
0000000c: 00100000 01110011 01100101 01110011 01100001 01101101   sesam
```
>
> Compare `6c` with `01101100` and `20` with `00100000`. The bytes are the same, so hex is a notation, not a different kind of data.

#### Faded Example 1: finish the conversion

> [!question]  
> Complete this for the byte `0x65`: high nibble `6` → `0110`; low nibble `5` → ____; full byte ____; decimal 6×16+5 = ____; range check against `61`–`7a` → ____ case; character ____.

> [!check]- Answer & Why  
> `0101`; `01100101`; 101; lower; `e`. This matches the `e` in `sesame` in the dump above. Each nibble converts independently, which is why the 16-entry table is all you need to memorise.

#### Faded Example 2: read a short last line

Here is the last line of a dump of an unknown 39-byte blob:

```
00000020: 101c 6a13 0000 00                        ..j....
```

> [!question]  
> (a) What is the offset in decimal? (b) How many bytes are on this line, and what is the total blob length? (c) Which byte is `j`, and which range tells you it is a letter? (d) Name two different reasons a byte can appear as `.` here.

> [!check]- Answer & Why  
> (a) `0x20` = 32. (b) 7 bytes, so 32 + 7 = 39. (c) `6a`, in `61`–`7a`. (d) `10`, `1c`, `13` and `00` are control bytes below `0x20`. A byte at or above `0x7f` would also print as `.`. The hex column is the only place you can tell these apart.

#### Timebox and stop condition

Budget 25 minutes for a novice:

- 5 minutes: read the two tables above and recite the nibble table.
- 15 minutes: 20 hand conversions at 45 seconds or less each.
- 5 minutes: read the dumps in this unit cold.

**Drill:** convert each byte of `Aladdin:open sesame` by hand (19 bytes), plus `0d`, into binary, decimal and character. Then check against `xxd -b`. Log two times in your solve log: hand per byte, tool per byte.

**Stop and re-triage if** any hand conversion takes more than 45 seconds after 10 repetitions. Stop converting and drill only the 16-entry nibble table until you can recite it in under 60 seconds.

I'm not using CyberChef's magic mode here. It would hide the very skill this unit builds, and you could not tell whether its output was right.

### Discriminative Contrast

| Twin A | Twin B | How to tell them apart |
| --- | --- | --- |
| Gutter `.` = real period (`2e`) | Gutter `.` = any non-printable byte | Read the hex column beside it |
| `0a` LF | `0d` CR | Both are dots. `0d 0a` together is the CRLF line ending |
| Byte `0x30` (character `0`) | Byte `0x00` (NUL) | `30` is printable and `00` is not |
| `A` `0x41` | `a` `0x61` | They differ by `0x20` (one bit) |
| Offset `00000010:` | A byte value | The offset is a position (16), not file content |
| Text dump | Binary dump | Compare the gutter and the hex column. See below |

**Failed path.** The hypothesis is "a `.` in the gutter is a literal period." This is wrong, and a real dump kills it:

```bash
printf 'example.com\n' | xxd
```

```
00000000: 6578 616d 706c 652e 636f 6d0a            example.com.
```

The gutter shows two dots, but they are different bytes. The first is `2e`, a real period. The last is `0a`, a line feed. Only the hex column distinguishes them. This also refutes the misconception that **the gutter shows the real characters**. The gutter has at most 95 glyphs to cover 256 values, so it is lossy and the hex column is the truth.

**Text vs binary.** Here is an unknown blob (the RFC string, compressed with gzip 1.12). The compression step belongs to a later unit, and other gzip versions may produce different header bytes [Inference].

```bash
printf 'Aladdin:open sesame' | gzip -n -9 | xxd
```

```
00000000: 1f8b 0800 0000 0000 0203 73cc 494c 49c9  ..........s.ILI.
00000010: ccb3 ca2f 48cd 5328 4e2d 4ecc 4d05 00f8  .../H.S(N-N.M...
00000020: 101c 6a13 0000 00                        ..j....
```

About two-thirds of the gutter is dots. The few letters (`ILI`, `N-N`) appear by chance. Treat the blob as binary. This is a triage rule of thumb that later units sharpen.

We reject "just open it in a text editor." An editor hides NUL and CRLF bytes, so you would miss exactly the bytes that matter.

```mermaid
flowchart TD
  A["Dump the blob with xxd"] --> B{"Gutter mostly letters, digits, punctuation?"}
  B -- "yes" --> C["Treat as text. Still scan hex for 0d 0a and 00"]
  B -- "no, mostly dots" --> D["Treat as binary. Do not open in a text editor"]
  C --> E["Any dot that matters? Read its hex byte: 2e is a period, 00 0a 0d are not"]
  D --> E
```

### Exit Check (Retrieval & Discrimination)

> [!question]
>
> 1. Convert `0x73` by hand to binary, decimal and character. Then run `printf 's' | xxd -b` to verify. State which was faster for you and why.

> [!check]- Answer & Why  
> `0111 0011`, 115, `s`. After the drill, hand conversion of one byte is plausibly as fast as typing a command, but this timing is your own to log. The tool wins on volume (dozens of bytes). Hand wins for 1–4 bytes mid-dump, and it is the only way to verify the tool.

> [!question]  
> 2. Given `00000010: 616d 650d 0a ame..`, state the offset in decimal, the number of bytes on the line, which bytes are dots, and the total file length.

> [!check]- Answer & Why  
> 16; 5 bytes; `0d` and `0a`; 21 bytes. The offset counts bytes from the start, so length = last offset + bytes on the last line.

> [!question]  
> 3. In `6578 616d 706c 652e 636f 6d0a`, which gutter dot is a real period, and how do you know?

> [!check]- Answer & Why  
> The `.` after `example` is `2e`, which is in the printable range. The final `.` is `0a`. The rule is that a dot is ambiguous until you read its hex.

> [!question]  
> 4. `M` is `0x4d`. Write its lower-case partner in hex and binary, and say which bit changed.

> [!check]- Answer & Why  
> `0x6d` (`m`). `0100 1101` → `0110 1101`. The bit worth `0x20` flipped from 0 to 1. This is the same `m` you saw in `sesame`.

> [!question]  
> 5. A dump's gutter is `..........s.ILI.` over most of its length. Text or binary, and why not "open it in an editor"?

> [!check]- Answer & Why  
> Binary, because dots dominate and the letters are coincidental. An editor hides NUL and CRLF bytes, which you need to see.

### Retention Anchors

- **One byte = two hex digits = two nibbles = 8 bits.** Nibble weights are 8-4-2-1.
- **Printable ASCII is `0x20`–`0x7e` (95 values).** Digits are `30`–`39`, upper-case `41`–`5a`, lower-case `61`–`7a`. Case flips with the bit worth `0x20`.
- **Control bytes:** `00` NUL, `0a` LF, `0d` CR. `0d 0a` is CRLF.
- **Contrast pairs:** `.` as `2e` vs `.` as non-printable; `0x30` ('0') vs `0x00` (NUL); the offset (position) vs a byte value; hex (notation) vs binary (same bytes, different notation).
- **xxd line = offset, hex columns, gutter.** The hex column is the truth and the gutter is lossy.
- **Decision rule:** a gutter that is mostly dots means binary; mostly letters means text. We reject the text editor because it hides NUL and CRLF.
- **Stop-and-re-triage trigger:** more than 45 seconds per hand conversion after 10 reps means drill the 16-entry nibble table first.
- **Failed path:** "a gutter dot is a literal period." Killed by `2e` vs `0a` in `example.com`.

## Bytes in Python: bytes vs str, Indexing, Shift and Mask

## Bytes in Python: bytes vs str, Indexing, Shift and Mask

### Advance Organizer

**Goal.** Write, from a blank file and unaided, a short script that reads a file as bytes, prints its first 16 bytes as hex, splits byte 0 into its two nibbles with shift and mask, and round-trips `bytes.fromhex(x.hex())`.

**Refresher (ch00.it02).** One byte is two hex digits (two nibbles), and `xxd` shows the offset, the hex columns, and an ASCII gutter. Today you produce those same values yourself, in code.

**When this applies.** Use `xxd` when you only need to *look* at a blob. Switch to Python when you need to *compute* on it: pull out a field, test a bit, compare two slices, or convert between hex text and raw bytes.

**New terms, pre-trained.**

- *Byte string* (`bytes`): an immutable sequence of 8-bit numbers (0–255). Python writes it with a `b` prefix: `b'AB'`.
- *Text string* (`str`): a sequence of characters. `'A'` is a character, not a number.
- *Shift* (`>>`): slide every bit to the right, dropping bits that fall off the end.
- *Mask* (`&`): keep only the bits where the mask has a 1; clear the rest.

**Artifacts used.**

- The credentials from the RFC 7617 `Authorization: Basic` example, `Aladdin` and `open sesame`. The RFC is public and permanent. You already met the header it belongs to, and today you use only the plaintext side.
- `/bin/ls` from the lab image, a real binary every learner can reproduce.
- No CTF challenge file is needed, because this unit teaches language mechanics rather than a challenge technique.

> **Environment note.** Every output below was observed on **Ubuntu 24.04.5**, `python3 3.12.3-0ubuntu2.1`. The pinned lab image is Debian stable or Kali-rolling, so re-run once there and record `dpkg -s python3`. The semantics used here are stable across Python 3. Exact error wording and the `/bin/ls` byte offsets can differ by build.

**Timebox.** Reading plus the worked example takes about 20 minutes for a novice. The four production drills in the Exit Check take 30 minutes.

### Entry Prediction

> [!question] Entry Prediction  
> Without running anything, predict the three values printed by:
>
> 
>
```python
a = b'AB'
print(a[0] == b'A', a[0:1] == b'A', a[0] == 65)
```
>
> Then say what you expect from `"abc" + b"def"`.
>
> > [!check]- Answer & Why  
> > **Observed:** `False True True`. The concatenation raises `TypeError`.
> >
> > - **`a[0]` is the integer 65, not `b'A'`.** Indexing a `bytes` object hands back *one number*, so `a[0] == b'A'` compares an `int` to a `bytes` and is `False`, while `a[0] == 65` is `True`.
> > - **`a[0:1]` is a `bytes` of length 1.** A slice always returns the same kind of container, so `a[0:1] == b'A'` is `True`.
> > - **`str` and `bytes` do not mix.** Python refuses to guess which encoding you meant, so it stops with a `TypeError`.
> >
> > If you predicted `True` for the first value, you were treating `bytes` as a string with a different prefix. That is misconception #1, and the worked example below kills it with evidence.

### Conceptual Why + Worked Example

#### Part 1: `bytes` and `str` are different kinds of thing

A `str` holds *characters*, which are human-level symbols. A `bytes` holds *numbers 0–255*, which is what a file actually contains. Converting between them needs a rule that maps characters to numbers, and the name of that rule is an *encoding*. `encode` and `decode` are the only legal crossing points.

```mermaid
flowchart LR
  S["str: 'A' (a character)"] -- ".encode('utf-8')" --> B["bytes: b'A' (8-bit numbers)"]
  B -- ".decode('utf-8')" --> S
  B -- "b[0]  (index)" --> I["int: 65"]
  B -- "b[0:1]  (slice)" --> B2["bytes: b'A'"]
```

```python
# base: Ubuntu 24.04.5 · python3 3.12.3-0ubuntu2.1
print(repr(b'A'), repr('A'), b'A' == 'A')
print("é".encode("utf-8"), b"\xc3\xa9".decode("utf-8"))
```

```text
b'A' 'A' False
b'\xc3\xa9' é
```

**Why this matters for a file.** One *character* (`é`) became *two bytes* (`\xc3\xa9`). Byte count and character count are different quantities, and a file on disk is only ever bytes. The notation `\xc3` is Python's way of printing a byte that is not a printable ASCII character: `\x` followed by its two hex digits.

#### Part 2: indexing gives an `int`, slicing gives `bytes`

```python
# base: Ubuntu 24.04.5 · python3 3.12.3-0ubuntu2.1
print(b'AB'[0], b'AB'[0:1], type(b'AB'[0]), type(b'AB'[0:1]))
cred = b"Aladdin:open sesame"          # RFC 7617 §2 example credentials
print(len(cred), cred[0], hex(cred[0]), cred[:7], cred[7], cred[8:])
```

```text
65 b'A' <class 'int'> <class 'bytes'>
19 65 0x41 b'Aladdin' 58 b'open sesame'
```

**Reading the evidence.**

- `cred[0]` is `65`, which is `0x41` in hex, the same pair of digits you read in the `xxd` dump column last unit.
- `cred[7]` is `58`, which is `0x3a`, the `:` that separates user from password. It is the same delimiter your HTTP header anchor uses.
- `cred[:7]` is `b'Aladdin'`, with the `b` prefix because it is a slice.
- The rule: **a number picks one item, so you get an item (an `int`). A range keeps the container, so you get a container (`bytes`).**

**Failed path (the wrong hypothesis).** "A `bytes` object is a string with a different prefix, so `b'AB'[0]` should be `b'A'`." The evidence that kills it is the first line above: `65`, type `int`. This is the misconception both this and the next unit's tools depend on getting right.

#### Part 3: hex text and raw bytes, both directions

```python
# base: Ubuntu 24.04.5 · python3 3.12.3-0ubuntu2.1
print(cred[:4].hex(), cred.hex())
print(bytes.fromhex("416c6164"), bytes.fromhex(cred.hex()) == cred)
```

```text
416c6164 416c616464696e3a6f70656e20736573616d65
b'Alad' True
```

`.hex()` turns bytes into a `str` of two-digit pairs. `bytes.fromhex()` turns that `str` back. The final `True` is your round-trip check: if converting there and back changes nothing, you handled the data without loss.

> [!question] Hand vs tool (required for every encoding)  
> Decode `416c6164` **by hand** first, using the ASCII table from ch00.it02 (pair → decimal → character). Then decode it with `bytes.fromhex`. State which was faster and why.
>
> > [!check]- Answer & Why  
> > By hand: `41` is 65, which is `A`; `6c` is 108, which is `l`; `61` is 97, which is `a`; `64` is 100, which is `d`. That gives `Alad`, in roughly 30–60 seconds with the table in view. By tool it takes about 2 seconds.
> >
> > **The tool wins on speed once you know the call exists and the input is clean.** The hand pass is not wasted, though, because it is what lets you *recognise* `41 6c 61 64` in a dump as text without running anything. It is also how you diagnose a failure. `bytes.fromhex("abc")` raised `ValueError ... at position 3`, and you can only explain that if you know one byte is *two* digits, so three digits cannot be whole bytes.
> >
> > CyberChef's Magic mode is deliberately not used here. It would print `Alad` without teaching you either reading or diagnosis.

#### Part 4: shift and mask pull a byte apart

Take byte 0 of `cred`, which is `0x41`.

| Step | Bits | Meaning |
| --- | --- | --- |
| `x` | `0100 0001` | the whole byte |
| `x >> 4` | `0000 0100` | slide right 4 places; the low nibble falls off, leaving the **high nibble** |
| `0x0f` | `0000 1111` | the mask: a 1 means *keep this bit* |
| `x & 0x0f` | `0000 0001` | AND with the mask clears the high half, leaving the **low nibble** |

```python
# base: Ubuntu 24.04.5 · python3 3.12.3-0ubuntu2.1
x = cred[0]
print(hex(x), bin(x), hex(x >> 4), hex(x & 0x0f))
print(0xAB >> 4, 0xAB & 0x0F, 0xAB & 0xF0, 0xAB >> 7, (0xAB >> 3) & 0b111)
```

```text
0x41 0b1000001 0x4 0x1
10 11 160 1 5
```

**Reading the evidence.**

- `0x41` splits into `0x4` and `0x1`, exactly the two hex digits `xxd` printed. The hex digits *are* the nibbles, so shift and mask only recompute what you could already read off.
- `bin(x)` printed `0b1000001`: seven digits, because `bin` drops leading zeros. Pad mentally to eight.
- The last expression is the general recipe for any bit field. Shift right by *where the field starts*, then mask by *how many bits wide it is*. Here `(0xAB >> 3) & 0b111` takes the 3 bits starting at bit 3 and gives `5`.

**Decision and rejected alternatives.** To split a byte into nibbles, use `>> 4` and `& 0x0f`. The rejected alternative is slicing the hex string (`x.hex()[0]`). It works for whole nibbles, but it fails the moment a field is 3 bits wide and crosses a nibble boundary.

### Faded Example

> [!question] Fill in the blanks  
> `cred.bin` was created with `printf 'Aladdin:open sesame' > cred.bin`, which is 19 bytes. Fill in each `____`.
>
> 
>
```python
data = open("cred.bin", "____").read()    # 1: which mode?
print(data[:16].____())                   # 2: which method?
b0 = data[__]                             # 3: which index? what type is b0?
hi = b0 >> __                             # 4: shift by how much?
lo = b0 & 0x__                            # 5: which mask?
print(bytes.fromhex(data.hex()) == data)  # 6: predict the output
```
>
> > [!check]- Answer & Why
> >
> > 1. `"rb"`, because the file is data, not text. Text mode would translate newlines and can raise `UnicodeDecodeError` (see Boundary Conditions).
> > 2. `.hex()`, which gives `416c616464696e3a6f70656e20736573` (16 bytes, so 32 digits).
> > 3. `0`; `b0` is an `int` (65), because you indexed.
> > 4. `4`, which discards the low nibble.
> > 5. `0f`, which keeps only the low four bits.
> > 6. `True`, since the round trip loses nothing.
> >
> > Printing `hex(hi)` and `hex(lo)` gives `0x4 0x1`. If you missed #3's type, re-read Part 2.

### Boundary Conditions & Failure Modes

**Stop and re-triage if** you are guessing between `rb` and `r`, or between `[i]` and `[i:i+1]`, for more than a minute. Run `print(repr(x), type(x))` on the thing in hand and let the evidence decide.

| Situation | What happens (observed) | Why |
| --- | --- | --- |
| `"abc" + b"def"` | `TypeError: can only concatenate str (not "bytes") to str` | Mixing kinds is refused. Python will not pick an encoding for you. |
| `b"abc" + "def"` | `TypeError: can't concat str to bytes` | The same refusal in the other order. |
| `b"AB"[5]` | `IndexError: index out of range` | Indexing demands the item exist. |
| `b"AB"[5:6]` | `b''` (no error) | Slicing quietly returns less. A wrong end offset can fail silently. |
| `bytes.fromhex("abc")` | `ValueError ... at position 3` | An odd number of digits cannot form whole bytes. |
| `b"\xff".decode("utf-8")` | `UnicodeDecodeError ... invalid start byte` | Unknown bytes are not necessarily text, so `.decode` is not a safe first move on an unknown blob. |
| `b"A" == 65` | `False` | A one-byte `bytes` is not the number 65. Only `b"A"[0] == 65` is `True`. |

#### The text-mode failure, with evidence

```python
# base: Ubuntu 24.04.5 · python3 3.12.3-0ubuntu2.1
open("crlf.bin", "wb").write(b"A\r\nB")
print(open("crlf.bin", "rb").read(), open("crlf.bin").read().encode())
open("/bin/ls").read()
```

```text
b'A\r\nB' b'A\nB'
UnicodeDecodeError: 'utf-8' codec can't decode byte 0xd8 in position 96: invalid continuation byte
```

**Reading the evidence.**

- Text mode silently turned `\r\n` (`0d 0a`) into `\n`. Your data changed *without any error*, which is the more dangerous failure.
- The second line is the loud failure: a real binary is not valid UTF-8, so text mode crashes. The position 96 and byte `0xd8` are specific to this `/bin/ls` build. Yours will differ, but the exception class will not.
- **Decision: always open with `'rb'`.** Text mode is rejected because it mangles newlines and raises on non-UTF-8 bytes. The `encoding='latin-1'` workaround is also rejected. It avoids the exception but still returns `str` and still translates newlines by default, so you end up debugging the tool instead of the file.

**Scope limit.** This unit works one byte at a time. Combining several bytes into one number is the next unit's job (ch00.it04).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Four production drills (30-minute timebox, blank file each time)  
> Create `cred.bin` with `printf 'Aladdin:open sesame' > cred.bin`. Close every other window, then write each drill from scratch.
>
> - **D1.** Read `cred.bin` as bytes and print its first 16 bytes as hex.
> - **D2.** Print the high and low nibble of byte 0.
> - **D3.** Round-trip `bytes.fromhex(data.hex())` and print whether it equals `data`.
> - **D4.** Predict `b'AB'[0]`, then fix a script that does `"id=" + b"\x41"` so it runs.
>
> **Stop-and-re-triage trigger.** If any drill needs the previous solution on screen, stop. Redo that drill a day later from a blank file.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> > data = open("cred.bin", "rb").read()     # D1: rb, never text mode
> > print(data[:16].hex())                    # 416c616464696e3a6f70656e20736573
> > b0 = data[0]                              # D2: indexing gives an int
> > print(hex(b0 >> 4), hex(b0 & 0x0f))       # 0x4 0x1
> > print(bytes.fromhex(data.hex()) == data)  # D3: True
> > ```
> >
> > **D4.** `b'AB'[0]` is `65`, an `int`. Fix the concatenation by staying in one kind: `b"id=" + b"\x41"`, or `"id=" + b"\x41".decode("ascii")`. The first keeps everything as bytes, which is the better choice when the data is not known to be text.
> >
> > Your slice `data[:16]` is `bytes`, which is why `.hex()` works on it directly. If D2 printed `0x41` and `0x41`, you forgot that `>>` and `&` need to be applied to the *int* `b0`, not the whole file.

> [!question] Transfer: a different artifact  
> Run `open("/bin/ls", "rb").read(16)`. Its first four bytes are `7f 45 4c 46`.
>
> 1. Without running it, predict `bytes.fromhex("7f454c46")[1]` and `bytes.fromhex("7f454c46")[1:2]`.
> 2. Predict the high and low nibble of that byte.
> 3. For `/bin/ls`'s byte 0, predict the two nibbles in decimal.
>
> > [!check]- Answer & Why
> >
> > 1. `69` (an `int`) and `b'E'` (a `bytes`). Index versus slice, again.
> > 2. `0x45` is `0100 0101`, so the high nibble is `0x4` and the low nibble is `0x5`.
> > 3. Byte 0 is `0x7f`, which is `0111 1111`, giving `7` and `15`. This was observed as `7 15`.
> >
> > You applied the same procedure to a completely different blob and never needed to know what the file was. The bytes `45 4c 46` are ASCII `E`, `L`, `F`. Why those bytes lead a program file is a later unit's question, so for now they are only characters you can read.

### Retention Anchors

**Decision triggers**

- You need to *compute* on a blob, so reach for Python bytes. You only need to *look*, so use `xxd`.
- You are about to open an unknown file, so use `'rb'`.
- You are converting between hex text and raw data, so use `.hex()` and `bytes.fromhex()`, then check the round trip with `==`.

**Invariants**

- `b[i]` gives an `int`. `b[i:j]` gives `bytes`.
- `str` and `bytes` never mix without `encode` or `decode`.
- One hex digit is one nibble. `x >> 4` is the high nibble and `x & 0x0f` is the low nibble.
- `bytes.fromhex` needs an even number of digits.

**Common error traps**

- Expecting `b'AB'[0]` to be `b'A'` (misconception #1).
- Believing `bytes` is "a string with a different prefix" (misconception #2).
- Trusting text mode on data. Newline translation is silent, and non-UTF-8 bytes raise.
- Using an out-of-range slice and getting `b''` instead of an error.
- Reading `bin()` output without padding to eight digits.

## Multi-Byte Integers: Endianness and struct

## Multi-Byte Integers: Endianness and struct

### Advance Organizer

**Where you are.** Chapter 0 (Lab, Bytes & Tools), unit 4 of 29. Your goal for the chapter is to identify an unknown blob and take it apart by hand, with no recipe lookup.

**What you already have.**

- **Hex and `xxd` (ch00.it02):** one byte is two hex digits, and `xxd` shows offset, hex columns and an ASCII gutter.
- **Bytes in Python (ch00.it03):** indexing `bytes` gives an `int`, slicing gives `bytes`, and `>>` and `&` extract bit fields.

**The problem this unit solves.** A single byte holds 0–255. File and protocol headers store bigger numbers (lengths, widths, counts) across 2, 4 or 8 consecutive bytes. The same four bytes can mean 256 or 65,536 depending on one convention you must identify. Guess wrong and every later step of a decode or repair inherits the error.

**Three ideas, all introduced below.**

1. *Endianness* is the order in which a multi-byte integer's bytes are laid out.
2. *`struct` format strings* are a compact way to say "read these fields, in this order, at these widths".
3. *Fixed-offset field extraction* means a field is located by three facts: **offset** (where it starts), **width** (how many bytes) and **order** (which end comes first).

**Sandbox note.** Commands run in the pinned lab container (Debian stable or Kali-rolling). Everything here uses only the Python 3 standard library plus `xxd`, so output is deterministic. I captured the outputs below in an **Ubuntu 24.04.5** authoring sandbox with `python3 3.12.3-0ubuntu2.1`, `git 1:2.43.0-1ubuntu7.4` and `coreutils 9.4-3ubuntu6.3`. Record your own versions with `dpkg -s python3 | grep Version`. If a number differs from mine and you cannot explain why, stop (see the timebox rule at the end).

> [!question] Entry Prediction  
> The four bytes `00 00 01 00` sit in a file, and the file's format says "this is one 4-byte unsigned integer".
>
> 1. What value do you get if the **first** byte written is the **most** significant (biggest place value)?
> 2. What value do you get if the first byte written is the **least** significant?
>
> Work it out from place values (a byte at position $k$ from the least significant end is worth $256^k$ times its value). Commit to two numbers before opening the answer.
>
> > [!check]- Answer & Why
> >
> > 1. **256.** The only non-zero byte is `01`, in the third position from the left, so it is second from the right, so it is worth $1 \times 256^1 = 256$.
> > 2. **65,536.** Reversing the order moves that `01` to the third place from the least significant end, worth $1 \times 256^2 = 65{,}536$.
> >
> > The bytes did not change, only the reading rule did. That is the whole subject of this unit. If you got 256 and 65,536 the wrong way round, re-read the place-value sentence above: it is the most common slip.

### Concrete-to-Abstract Model

**Concrete.** We write decimal numbers most-significant-digit first: `1,024` has the thousands digit written first. A computer must pick an order for bytes in memory or on disk. Two conventions exist:

- **Big-endian:** the most significant byte is stored at the lowest offset (written first). `00 00 01 00` reads as 256.
- **Little-endian:** the least significant byte is stored at the lowest offset. `00 00 01 00` reads as 65,536.

*Endian* is just the jargon: "which end comes first". Nothing in the bytes tells you which convention was used. The format specification does.

**Representational.**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 250" role="img" aria-label="(svg_diagram) Same four bytes read big-endian vs little-endian">   
<title>(svg_diagram) The same four bytes at offsets 0 to 3, mapped to place values under each byte order</title>   
<g font-family="monospace" font-size="13" fill="currentColor" stroke="currentColor" stroke-width="1.5">   
<text x="10" y="22" stroke="none">file offset</text>   
<text x="150" y="22" stroke="none">0</text><text x="260" y="22" stroke="none">1</text><text x="370" y="22" stroke="none">2</text><text x="480" y="22" stroke="none">3</text>   
<rect x="120" y="32" width="100" height="34" fill="none" /><text x="158" y="54" stroke="none">00</text>   
<rect x="230" y="32" width="100" height="34" fill="none" /><text x="268" y="54" stroke="none">00</text>   
<rect x="340" y="32" width="100" height="34" fill="none" /><text x="378" y="54" stroke="none">01</text>   
<rect x="450" y="32" width="100" height="34" fill="none" /><text x="488" y="54" stroke="none">00</text>   
<text x="10" y="54" stroke="none">bytes</text>   
<text x="10" y="120" stroke="none">big-endian</text>   
<text x="128" y="120" stroke="none">256^3</text><text x="238" y="120" stroke="none">256^2</text><text x="348" y="120" stroke="none">256^1</text><text x="458" y="120" stroke="none">256^0</text>   
<text x="10" y="150" stroke="none">= 256</text>   
<text x="10" y="200" stroke="none">little-endian</text>   
<text x="128" y="200" stroke="none">256^0</text><text x="238" y="200" stroke="none">256^1</text><text x="348" y="200" stroke="none">256^2</text><text x="458" y="200" stroke="none">256^3</text>   
<text x="10" y="230" stroke="none">= 65,536</text>   
<line x1="170" y1="68" x2="170" y2="105" stroke-dasharray="3 3" /><line x1="280" y1="68" x2="280" y2="105" stroke-dasharray="3 3" /><line x1="390" y1="68" x2="390" y2="105" stroke-dasharray="3 3" /><line x1="500" y1="68" x2="500" y2="105" stroke-dasharray="3 3" />   
</g>   
</svg>

**Abstract (the invariant).** Offsets always run left to right as the file is stored. The only thing that flips is which offset carries the biggest place value. The first byte in the file is **not** automatically the most significant byte.

**Tools that apply the rule.**

```python
# Run in: pinned lab container, python3 (stdlib only)
import struct
b = bytes.fromhex('00000100')
print(int.from_bytes(b, 'big'), int.from_bytes(b, 'little'))
print(struct.unpack('>I', b), struct.unpack('<I', b))
print(struct.calcsize('>I'), struct.calcsize('<H'), struct.calcsize('>4s'))
```

Observed (Python 3.12.3):

```
256 65536
(256,) (65536,)
4 2 4
```

**How to read a `struct` format string.** The first character sets byte order, and the rest are field codes.

| Piece | Meaning | Width |
| --- | --- | --- |
| `>` | big-endian |  |
| `<` | little-endian |  |
| `B` | unsigned byte | 1 |
| `H` | unsigned short | 2 |
| `I` | unsigned int | 4 |
| `4s` | exactly 4 raw bytes, returned as `bytes` | 4 |

`struct.unpack(fmt, data)` returns a **tuple**, even for one field, which is why you see `(256,)`. `struct.calcsize(fmt)` tells you how many bytes the format consumes. Compare it against the field widths in the spec before you trust a format.

**Always write `<` or `>` explicitly.** With no prefix, `struct` uses your machine's native order and may insert padding bytes to align fields:

```python
print(struct.calcsize('@BHI'), struct.calcsize('<BHI'))   # observed: 8 7
```

The explicit prefix removed one byte of silent padding. For file formats that is the correct behavior.

**Decision: which tool?**

```mermaid
flowchart TD
    A["Spec says: field at offset O, width W, order X"] --> B{"How many fields<br/>in one fixed record?"}
    B -->|"one field"| C["slice + int.from_bytes(d[O:O+W], X)"]
    B -->|"several adjacent fields"| D["struct.unpack with one format string"]
    A --> E{"Width unclear?"}
    E -->|"yes"| F["STOP: reopen spec table, do not guess"]
    G["Hand arithmetic"] -.->|"rejected beyond 2 bytes: slow, error-prone"| B
```

Alternatives rejected: hand arithmetic past two bytes (one dropped factor of 256 silently changes the answer), and "try both orders and pick the plausible one" (plausibility is how you land on the failed path below).

### Worked -> Faded Practice + Misconception Repair

#### Worked example 1: a real exploit's length field (CVE-2014-0160, "Heartbleed")

**Artifact.** The public proof-of-concept `ssltest.py` by Jared Stafford, circulated in April 2014 (retired; the bug is fixed). It sends this heartbeat request, written as hex:

```
18 03 02 00 03
01 40 00
```

**Why this artifact triggers `struct`.** The PoC itself parses replies with `struct.unpack('>BHH', hdr)`, so the author already treats the first 5 bytes as a fixed record: a header of type, version and length. This is layered encapsulation: a header says how to read the payload that follows. The `>` is there because network protocols (TLS here) conventionally put the most significant byte first. That is a convention of these protocols, not a law of nature.

**Step by step, with the reason for each step.**

1. *Count the bytes first.* There are 8, and `struct.calcsize('>BHHBH')` should give 8. This catches width mistakes before any value is read.
2. *Split by field.* Type `0x18`, version `03 02`, record length `00 03`, heartbeat type `01`, payload length `40 00`.
3. *Decode with the declared order.*

```python
# Run in: pinned lab container, python3 (stdlib only)
import struct
hb = bytes.fromhex('18 03 02 00 03 01 40 00'.replace(' ', ''))
print(len(hb), struct.calcsize('>BHHBH'))
print(struct.unpack('>BHHBH', hb))
print(struct.unpack('<BHHBH', hb))   # the rejected hypothesis, for contrast
```

Observed:

```
8 8
(24, 770, 3, 1, 16384)
(24, 515, 768, 1, 64)
```

**Reading the result.** Big-endian says the heartbeat claims a 16,384-byte payload (`0x4000`) while the record length says only 3 bytes follow. That mismatch between a claimed length and the bytes actually present is the vulnerability. The little-endian reading turns the record length into 768, which contradicts the 3 bytes the message actually contains.

> [!question] Hand versus tool  
> Decode `40 00` by hand now, as a big-endian 2-byte integer. Then confirm with the `struct` line above. State to yourself which was faster and why. Then decide: for the 8-byte record above, which approach wins, and what is the rule you should adopt?
>
> > [!check]- Answer & Why  
> > By hand: $0x40 \times 256 + 0 = 64 \times 256 = 16{,}384$, which matches the `struct` output. For two bytes, hand is fast and fine. For the 8-byte record above, hand work means five separate conversions with five chances to slip, so the tool wins. That is why the rule is "hand arithmetic beyond two bytes is rejected". Doing it once by hand also gives you a prediction to check the tool against, so you never accept a tool's answer you could not have predicted.

> [!question] Look-alike trap  
> A second PoC variant in the same public gist uses `01 ff ff` instead. What does `>BH` give, and what does `<BH` give? What does that teach you about testing an endianness hypothesis?
>
> > [!check]- Answer & Why  
> > Both give `(1, 65535)`. Observed: `(1, 65535) (1, 65535)`. The two bytes are identical, so reversing them changes nothing. A test value like `ff ff` or `00 00` **cannot** distinguish the orders. Always check your hypothesis on a field whose bytes differ (such as `40 00`, which gave 16,384 versus 64).

#### Worked example 2 and the failed path: a PNG chunk length at offset 8

**Artifact.** `/usr/share/gitweb/static/git-logo.png`, a 206-byte image shipped with the Debian/Ubuntu `git` package (observed in `git 1:2.43.0-1ubuntu7.4`, sha256 `803d4dfe…bcc08`). Your lab image may carry a different build of this file. If its hash differs, the width and height below will differ. The length at offset 8 will not, because the PNG spec fixes it at 13 for the first chunk.

**Recognition step.**

```bash
# Run in: pinned lab container; xxd comes from package xxd (Debian) -- record with dpkg -s xxd
xxd -l 48 /usr/share/gitweb/static/git-logo.png
```

Observed:

```
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0048 0000 001b 0803 0000 00e8 2939  ...H..........)9
00000020: 2c00 0000 1850 4c54 45ff ffff 6060 5db0  ,....PLTE...``].
```

What to notice, with no memorizing needed: the first 8 bytes are a fixed prefix (a later unit teaches how to use it for identification, so here we only count it as 8 bytes). The PNG specification says the first chunk begins at **offset 8** with a 4-byte length, then a 4-byte type name. Read `xxd`'s offset column: offset 8 is the third pair of hex digits on the first line, `0000 000d`.

**Hypothesis A (big-endian, matches the PNG spec's "network byte order"):**

```python
# Run in: pinned lab container, python3 (stdlib only)
import struct
def len_at8(path):
    with open(path, 'rb') as f:
        data = f.read(12)
    return struct.unpack('>I', data[8:12])[0]
print(len_at8('/usr/share/gitweb/static/git-logo.png'))
```

Observed: `13`.

**Hypothesis B (the failed path, "files are little-endian like my CPU"):**

```python
d = open('/usr/share/gitweb/static/git-logo.png', 'rb').read()
print(int.from_bytes(d[8:12], 'little'), len(d))
```

Observed: `218103808 206`.

**Evidence that kills B.** B claims the first chunk is 218,103,808 bytes long. The entire file is 206 bytes. A chunk cannot be larger than the file containing it, so B is impossible. The same bytes read as `00 00 00 01` little-endian give 16,777,216, the "absurd 16-million-byte chunk" you will see when a one-byte chunk length is misread this way.

**Cross-check (the structure then agrees with itself).**

```python
off = 8
while off < len(d):
    ln, typ = struct.unpack('>I4s', d[off:off+8])
    print(off, typ, ln)
    off += 8 + ln + 4
```

Observed:

```
8 b'IHDR' 13
33 b'PLTE' 24
69 b'IDAT' 113
194 b'IEND' 0
```

The chunk hops land exactly on the end of the file (the last chunk starts at 194, and $194 + 8 + 0 + 4 = 206$). Self-consistency like this is how you confirm an endianness hypothesis, instead of trusting a plausible-looking number.

#### Misconception repair

| Misconception | Why it is wrong | Evidence you just saw |
| --- | --- | --- |
| "Network or file order is always little-endian, like my CPU." | Network protocols conventionally use big-endian ("network byte order"). File formats choose individually: PNG is big-endian, and formats such as ELF carry a flag saying which they use. Your CPU's native order is irrelevant to what the file's author chose. | PNG length `00 00 00 0d` is only sensible as 13, not 218,103,808. |
| "The first byte in the file is the most significant byte." | The first byte is just the one at the lowest offset. It is the most significant only under big-endian. | `00 00 01 00` gives 256 or 65,536 from the same first byte. |

#### Faded practice (you do the key step)

Same PNG, same reading rule. The first chunk's data (its payload) begins at offset 16 and is 13 bytes: a 4-byte width, a 4-byte height, then 5 one-byte fields.

> [!question] Faded step  
> From the `xxd` output above, bytes at offsets 16–23 are `00 00 00 48 00 00 00 1b`. Write the one-line `struct.unpack` that returns the width and height, state the format's `calcsize`, and give the two values. Which order and why?
>
> > [!check]- Answer & Why  
> > `struct.unpack('>II', d[16:24])` returns `(72, 27)`, with `struct.calcsize('>II')` equal to 8. Big-endian because the PNG spec uses network byte order, the same order that gave a sane 13 at offset 8. Check by hand: `0x48 = 4×16 + 8 = 72` and `0x1b = 16 + 11 = 27`. Offset, width and order were all supplied by the spec, none guessed. If you had been unsure of the width of the width field, the correct move is to reopen the spec table, not to try 2 and 4 and see which looks nicer.

The full 13-byte IHDR record is one fixed layout, so one format string covers it: `struct.unpack('>IIBBBBB', r[16:29])`. Observed: `(72, 27, 8, 3, 0, 0, 0)` with `calcsize` 13.

### Exit Check (Production & Transfer)

> [!question] Production  
> **(a) Write, unaided,** a function `be32_at(path, offset)` that returns the 4-byte big-endian unsigned integer at the given offset of a file. Then say what `be32_at('/usr/share/gitweb/static/git-logo.png', 8)` should return and why a 218-million answer would be wrong.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> > import struct
> > def be32_at(path, offset):
> >     with open(path, 'rb') as f:
> >         f.seek(offset)
> >         data = f.read(4)
> >     return struct.unpack('>I', data)[0]
> > ```
> >
> > It returns `13`. `struct` is correct here because it is a single fixed-width field read with a known order; `int.from_bytes(data, 'big')` works equally well for one field. The 218-million answer would come from the wrong order (`<I`) and is impossible in a 206-byte file. Common errors: `'>I'` applied to fewer than 4 bytes (raises `struct.error`, which means your offset or width is wrong), forgetting the `[0]` (you get a tuple), and using `'rb'` incorrectly as text mode.

> [!question] Transfer (novel format)  
> ELF is Linux's executable file format (an example is `/bin/true`, from `coreutils 9.4-3ubuntu6.3` in my sandbox). Byte 5 of an ELF file says which byte order the file uses: `01` means little-endian, `02` means big-endian. In `/bin/true`, byte 5 is `01`. The 4 bytes at offsets 16–19 are `03 00 3e 00`, which are two 2-byte fields: first the file's type, then its target machine.
>
> 1. Give the `struct` format and the two values.
> 2. What would you get if you ignored byte 5 and used `>HH`?
> 3. State your stop-and-re-triage condition if the values looked wrong.
>
> > [!check]- Answer & Why
> >
> > 1. `struct.unpack('<HH', d[16:20])` gives `(3, 62)`. The `<` is mandated by byte 5 being `01`, so the file declared its own order and you had to read it before decoding anything else.
> > 2. `>HH` gives `(768, 15872)` (observed). Both numbers are nonsensical for small enumerated codes, which is the clue that your order is wrong.
> > 3. If fields are implausible, or if your offset arithmetic does not land on the structure described in the spec (as the PNG chunk hop did at offset 206), stop and reopen the spec's field table. Do not try the opposite order until something looks plausible, because wrong answers can look plausible (see the `ff ff` trap).
> >
> > Machine note: my sandbox is `x86_64`. On an ARM lab container the machine code in the second field will differ, but the *order* logic is identical.

**Timebox for a novice: 35 minutes** for the whole unit: about 10 for the model and entry prediction, 15 for the two worked examples, 10 for faded practice and exit check. **Stop and re-triage if** the field width is unclear, if your `calcsize` disagrees with the field widths you wrote down, or if a chunk-hop walk does not land exactly on the file size. Go back to the format spec's table. Do not guess.

### Retention Anchors

**Core primitives**

- A multi-byte integer is a run of bytes plus a **byte order**. The bytes alone never tell you the order.
- `struct` format string = order prefix (`>`/`<`) plus field codes (`B`=1, `H`=2, `I`=4 bytes, `4s`=4 raw bytes). `calcsize` confirms you consumed what you intended.
- A fixed-offset field is defined by **offset + width + order**, all three from the spec.

**Causal edges**

- Wrong order leads to a plausible-looking but wrong number, which leads to a wrong skip distance, which leads to every later field being misread.
- Explicit `<`/`>` removes native-alignment padding (`@BHI` was 8 bytes, `<BHI` was 7).
- Self-consistency (chunk hops landing on the file size; length smaller than the file) is what kills a bad hypothesis, not how reasonable a value looks.

**Boundary conditions**

- Network protocols conventionally use big-endian, but each file format decides for itself. Some formats declare their order inside the file (ELF byte 5).
- Test fields with identical bytes (`ff ff`, `00 00`) cannot discriminate between orders.
- Use `struct` for several adjacent fields in one fixed record; use a slice with `int.from_bytes` for a single field; avoid hand arithmetic beyond two bytes.
- Hand-versus-tool habit: decode once by hand, once by tool, and say which was faster and why. Never accept a tool's answer without being able to predict it.

**Spiral links.** `xxd`'s offset column (ch00.it02) tells you where a field starts; indexing versus slicing and `bytes.fromhex` (ch00.it03) are the building blocks inside every snippet above. The next unit (ch00.it05) assembles the shell toolkit that puts these offsets in front of you quickly.

## Shell Inspection Toolkit: file, xxd, strings, head/tail, dd

## Shell Inspection Toolkit: file, xxd, strings, head/tail, dd

> [Unverified] This label covers the whole unit because one part cannot be verified from where I wrote it. I observed every output below myself, but on **Ubuntu 24.04.5 LTS**, not your pinned Debian stable or Kali-rolling image. I also had no network, so I could not fetch a retired CTF challenge. The "free equivalent" is a real file from a public distribution package (named below). I cannot verify identical versions or bytes on your image. Re-run each block, and trust your terminal over this page.

### Advance Organizer

**Goal.** Given an unknown file, run four commands (`xxd | head`, `file`, `strings -n 8`, `tail -c 64 | xxd`). Say what each one could be wrong about, then cut an exact range of bytes out of the file with `dd`.

**Prerequisites (one-line refreshers).**

- *ch00.it01:* you work inside a pinned container, keep a solve log, and stop when your timebox ends.
- *ch00.it02:* an `xxd` row is `offset: hex bytes ASCII gutter`. Printable bytes (0x20–0x7e) show as themselves in the gutter, and everything else shows as `.`.

If a row like `00000010: 93d0 9fd0 9b00 036d …` does not turn into "byte 16 is 0x93, byte 21 is 0x00" in your head, go back to ch00.it02 first. Everything below depends on it.

**New in this unit (three ideas):**

1. `file` reports a guess from a database of patterns.
2. `strings` finds runs of readable bytes, and its minimum length is a dial.
3. Bytes can be cut out by position with `head -c`, `tail -c` and `dd`.

**Timebox.** About 5 minutes for the four commands on one blob as a novice. About 30 minutes for this whole unit.

> [!question] Entry Prediction  
> You are handed `blob.bin`. `file blob.bin` prints only `data`.  
> (a) What do you conclude, and what do you run next?  
> (b) The file contains `0x00` bytes and bytes above `0x7e`. If you run `strings -n 8 blob.bin`, do you expect any output? Commit to both answers before reading on.

> [!check]- Answer & Why  
> (a) Conclude nothing yet. `data` means no rule in `file`'s database matched. That is silence, not a statement that the bytes are random. Next, look at the raw bytes with `xxd`.  
> (b) Yes. `strings` does not need a "text file". It only looks for stretches of consecutive printable bytes, and those can sit between binary bytes. The worked example shows this on exactly such a file.

### Conceptual Why + Worked Example

**The artifact.** I copied `/usr/share/gst-plugins-base/1.0/license-translations.dict` (package `libgstreamer-plugins-base1.0-0`, version `1.24.2-1ubuntu0.7`) to `blob.bin`. The new name removes the `.dict` hint, because a file's type does not depend on its extension. [Inference] Debian ships the same source package, but I cannot verify the bytes match there.

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (cp, wc, sha256sum)
mkdir -p ~/lab && cd ~/lab
cp /usr/share/gst-plugins-base/1.0/license-translations.dict blob.bin
sha256sum blob.bin; wc -c blob.bin
# observed:
# 25ebb771dd2bc53bedf66e1b4bee7e6169bd5c0eee84621e7c4ac2d91f9826c2  blob.bin
# 44604 blob.bin
```

**The order, and why it is not arbitrary:**

```mermaid
flowchart TD
  A["Unknown blob"] --> B["xxd blob, first lines: raw bytes, nothing interpreted"]
  B --> C["file blob: a second opinion, only a guess"]
  C --> D["strings -n 8 -t d blob: readable runs and where they start"]
  D --> E["tail -c 64 blob piped to xxd: does the end look like the start?"]
  E --> F{"Readable run at a known offset?"}
  F -- "yes" --> G["dd bs=1 skip=OFF count=N, then verify with a second method"]
  F -- "no, or 60 s of strings with no signal" --> H["Stop. Re-triage: xxd of head and tail"]
```

**Step 1: `xxd` first.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: xxd 2:9.1.0016-1ubuntu7.20
xxd blob.bin | head -4
# observed:
# 00000000: 4750 4c00 6166 0041 504c 0003 6d6b 00d0  GPL.af.APL..mk..
# 00000010: 93d0 9fd0 9b00 036d 7300 4750 4c20 284c  .......ms.GPL (L
# 00000020: 6573 656e 2041 7761 6d20 416d 2900 037a  esen Awam Am)..z
# 00000030: 685f 7477 00e9 809a e794 a8e5 85ac e585  h_tw............
```

- **What triggers it:** every blob. You have no hint yet, and this command interprets nothing.
- **Rejected alternatives:**
  - `file` first would anchor you on its verdict. It also never says which bytes it relied on.
  - `strings` first can bury you in noise (shown below).
  - `cat` can send control bytes to your terminal, which may interpret them as commands.
- **What to read:** the gutter at offset 0 already holds `GPL`, `af`, `APL`, `mk`. The dots in the gutter are not all alike. After `zh_tw` the dot is a real `00`, but the dots after that are `e9 80 9a …`, which are not zeros. A dot means "not printable", so check the hex column.

**Step 2: ask `file`, then read its answer correctly.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: file 1:5.45-3build1 (file-5.45)
file --version | head -2
file blob.bin
# observed:
# file-5.45
# magic file from /etc/magic:/usr/share/misc/magic
# blob.bin: data
```

`file` checks your bytes against a **signature database**: a long list of rules of the form "if the file contains these bytes, call it type X". Here, no rule matched, so it printed `data`.

> **Failed path (name it, kill it).** *Wrong hypothesis:* "`file` says `data`, so this is random or encrypted. Skip it." *Killed by:* Step 1, where readable `GPL` sits at the very first byte. Bytes chosen at random would almost never start with three printable letters, a zero, then more letters. *Misconception corrected:* `file` output is a guess from a database, not an authority. `data` is where the database ran out.

**Step 3: `strings`.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: binutils 2.42-4ubuntu2.10 (strings)
strings -n 8 blob.bin | head -2
for n in 4 8 20; do printf 'n=%s lines=%s\n' $n $(strings -n $n blob.bin | wc -l); done
strings -t d -n 8 blob.bin | head -3
# observed:
# GPL (Lesen Awam Am)
# LGPL (Lesen Awam Am Yang Lebih Kecil)
# n=4 lines=1037
# n=8 lines=784
# n=20 lines=473
#      26 GPL (Lesen Awam Am)
#     111 LGPL (Lesen Awam Am Yang Lebih Kecil)
#     202 Attribution-NonCommercial-NoDerivs
```

- `-n 8` means "only report runs of at least 8 readable bytes". It is a dial: lower values give more output, higher values give less.
- `-t d` prints each run's starting **offset** in decimal, which is how far it sits from the first byte (the first byte is offset 0). This is the number you need for carving.
- `blob.bin` has zero bytes and bytes above `0x7e`, yet `strings` found 784 runs. That settles the second misconception: `strings` works on any file.

**Step 4: the other end.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (tail), xxd 2:9.1.0016-1ubuntu7.20
tail -c 64 blob.bin | xxd
# observed (last row shown):
# 00000030: ca73 ff76 d38f f491 9295 36ab cdac 0eae  .s.v......6.....
# (the other three rows likewise show no readable run longer than 3 characters, "Jan")
```

`tail -c 64` means the last 64 **bytes**, not lines. `head -c N` is the same from the front. The tail looks nothing like the head. [Inference] The blob has at least two kinds of region. I cannot verify what the later region is with these tools.

> [!warning] Stop and re-triage if  
> You have read `strings` output for 60 seconds and nothing looks like a word, a path or a pattern you expected. Switch to `xxd` of the head and tail instead of reading on.

### Cutting bytes out: `dd`, `head -c`, `tail -c`

You want the string `strings` placed at offset 26. Count it by hand from Step 1 before trusting the tool:

- Row `00000010` starts at offset 16. The `G` is the 11th byte of that row (index 10), so it sits at 16 + 10 = **26**.
- The closing `)` is at offset 44 and the next byte (45) is `00`. A cut is the half-open range **[off, off+n)**, the same convention as Python's `d[26:45]`. So n = 45 − 26 = **19**.
- `strings -t d` said 26, which agrees with the hand count.

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (dd, head, tail, cmp), python3 3.12.3
dd if=blob.bin bs=1 skip=26 count=19 2>/dev/null | tee carve_dd.bin | xxd
head -c 45 blob.bin | tail -c 19 > carve_ht.bin; cmp carve_dd.bin carve_ht.bin && echo "dd == head|tail"
python3 -c "d=open('blob.bin','rb').read(); print(d[26:45]); open('carve_py.bin','wb').write(d[26:45])"
cmp carve_dd.bin carve_py.bin && echo "dd == python"
# observed:
# 00000000: 4750 4c20 284c 6573 656e 2041 7761 6d20  GPL (Lesen Awam
# 00000010: 416d 29                                  Am)
# dd == head|tail
# b'GPL (Lesen Awam Am)'
# dd == python
```

`dd` reads in blocks. `bs=` sets the block size in bytes, `skip=` is how many blocks to jump over, and `count=` is how many blocks to copy. With `bs=1` every number is a plain byte count. That is why it is "unambiguous for novices". It is slow because it makes one read per byte.

**Hand vs tool.** No encodings appear in this unit, so there is nothing to decode. The same discipline applies to offsets: count once by hand, then let a tool check you. CyberChef's Magic mode is never a substitute for understanding. When encodings arrive in later units, every one is decoded once by hand and once by tool.

### Faded Example

Same `blob.bin`. Goal: carve the string `strings -t d` listed at offset **202**. Step A is given. You do B to D.

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (dd), xxd 2:9.1.0016-1ubuntu7.20
dd if=blob.bin bs=1 skip=202 count=40 2>/dev/null | xxd
# observed (Step A, given):
# 00000000: 4174 7472 6962 7574 696f 6e2d 4e6f 6e43  Attribution-NonC
# 00000010: 6f6d 6d65 7263 6961 6c2d 4e6f 4465 7269  ommercial-NoDeri
# 00000020: 7673 0061 6600 4572                      vs.af.Er
```

> [!question] Fill in the blanks  
> **B.** The string ends just before the first `00`. What is that byte's index within this 40-byte window, and what is its absolute offset?  
> **C.** What is `count`?  
> **D.** Write the command, and name one independent check.

> [!check]- Answer & Why  
> **B.** In the last row, `7673 00` puts `00` at index 0x20 + 2 = 34 in the window. The window starts at 202, so the `00` is at absolute offset 236.  
> **C.** n = 236 − 202 = **34**. The `00` is the first byte *not* included, as in [off, off+n).  
> **D.** `dd if=blob.bin bs=1 skip=202 count=34`. Observed: `Attribution-NonCommercial-NoDerivs`, and a one-byte read at offset 236 returned `00`. For an independent check, compare against `d[202:236]` in Python, as in the previous section.  
> *Why this works:* you used the same rule as before. The end is the first excluded byte, and the length is end minus start.

### Boundary Conditions & Failure Modes

| Failure | Evidence (observed) | Consequence |
| --- | --- | --- |
| **`file` returns `data`** | `blob.bin: data`, with readable text at offset 0 | `data` means "no database rule matched". Keep going with `xxd`. |
| **Missing `bs`** | `dd if=blob.bin skip=26 count=19` copied 9728 bytes starting `20ec a080…`, not the 19-byte string | The default block is 512 bytes. You skipped 26 × 512 = 13312 bytes and copied up to 19 × 512 = 9728. |
| **Noise in `strings`** | On a second real file, `/usr/share/directfb-1.7.7/cursor.dat` (package `libdirectfb-1.7-7t64` 1.7.7-11.1ubuntu2), `file` also says `data`. `-n 4` gives 9 lines and `-n 8` gives 3, such as `'~~~9wwwT`. | A threshold shrinks noise but does not remove it. You still have to judge the lines. |
| **Real text missed** | Offsets 53–76 of `blob.bin` hold bytes above `0x7e`. `strings -t d -n 4` printed `zh_tw` (47), then jumped to  `(GPL)` (77). | By default `strings` only sees ASCII, so those bytes never appear. The `xxd` row shows them. |
| **Dial too high** | `zh_tw` is 5 characters long, so `-n 8` would drop it. | Short real strings vanish at high `n`. |
| **`bs=1` speed** | One run each, carving 40,000 bytes: 0.036 s with `bs=1` against 0.003 s with `bs=4096` (GNU `iflag=skip_bytes,count_bytes`). Same `sha256sum`. | [Inference] The gap grows with size, but I only measured one size. Use `bs=1` for small carves. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> On `blob.bin`, `strings` never showed the bytes at offsets 53–76. **1.** Carve exactly those 24 bytes with `dd`. **2.** Say why `strings` skipped them. **3.** Write one sentence stating whether finding an offset was faster by hand or by tool, and why.

> [!check]- Answer & Why  
> **1.** `dd if=blob.bin bs=1 skip=53 count=24 2>/dev/null | xxd` gave observed output:  
> `e980 9ae7 94a8 e585 ace5 85b1 e68e 88e6`  
> `ac8a e6a2 9de6 acbe`  
> with an all-dot gutter. (A count other than 24 would stop short or run into  `(GPL)` at 77.)  
> **2.** Every byte is above `0x7e`, outside `strings`' default readable range, so no run forms.  
> **3.** `strings -t d` is faster for readable runs: one command gives the offset. By hand is the only way for these bytes, because the tool is blind to them. This is why you do both.  
> *Bonus (uses bytes vs str):* decoding with Python `d[53:77].decode('utf-8')` printed `通用公共授權條款`, so these bytes were text all along.

> [!question] Novel case (different file, same procedure)  
> Real file: `/usr/share/javascript/jquery/jquery.min.js.brotli`, copied to `b.bin` (package `libjs-jquery` 3.6.1+dfsg+~3.5.14-1, 28002 bytes). `file b.bin` prints `data`. `strings -n 4` gives 340 lines and `-n 8` gives 9 lines, starting `vnimij_<;U`. Row 0 of `xxd` reads `8162 de8a 2882 8d03 …` with a gutter of `.b..(...`. What do you conclude, and what do you do within the timebox?

> [!check]- Answer & Why  
> No readable text, no words or paths in the `strings` lines, and no recognizable pattern in the gutter. This looks like the noise case, not the `blob.bin` case. Do not conclude "random", because `file` saying `data` is silence. Do not trust the name either, since an extension is only a hint. With only these tools, the honest log entry is "unknown, nothing readable". Stop after 60 s of `strings` and compare `xxd` of the head with `tail -c 32 | xxd`, which here also shows no readable text. Then move on within the timebox. Naming what the bytes are takes tools from later units.

### Retention Anchors

**Decision triggers**

- Unknown blob → `xxd | head` first.
- `file` says `data` → keep going, since it only means no rule matched.
- `strings` shows no signal after 60 s → switch to `xxd` of head and tail.
- You need bytes [a, b) → `dd bs=1 skip=a count=b−a`, then verify with a second method.

**Invariants**

- Offset 0 is the first byte.
- A cut is the half-open range [off, off+n).
- `dd` units are blocks of `bs`.
- `strings -t d` gives the start offset of each run.

**Error traps**

- Forgetting `bs=1`.
- Off-by-one on the end byte.
- Reading `data` as "random".
- Trusting a gutter dot to mean `00`. Check the hex column.
- Reading `strings` output past 60 s hoping for signal.

## Chapter 0 Synthesis: Lab, Bytes & Tools (Pretraining)

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  subgraph LAB["Unit 1: Lab and CTF mechanics"]
    A["Pinned container: digest + dpkg -s versions"] -->|"makes output comparable"| B["Differences from the manual are real deltas"]
    B -->|"differs: stop and log"| LOG["Solve log: timestamps + 5-min checkpoints"]
    TB["Timebox"] --> LOG
    LOG -->|"flat checkpoints"| ZP["Measurable zero-progress signal"]
    RX["Flag regex: prefix + braces"] -->|"objective stop"| DONE["Done only when the regex matches"]
  end

  subgraph LOOK["Units 2 and 5: Look at bytes"]
    BLOB["Unknown blob"] --> XXD["xxd then head"]
    XXD --> HEXC["Hex column is truth, gutter is lossy"]
    HEXC --> TXT["Mostly dots = binary, mostly letters = text"]
    XXD --> FS["file and strings: quick signals only"]
    FS -->|"file says data, or strings flat after 60 s"| XXD2["xxd of head and tail"]
  end

  subgraph COMPUTE["Unit 3: Compute on bytes"]
    PY["Python bytes: b[i] is an int, b[i:j] is bytes"] --> SM["Shift right 4 = high nibble, mask with 0x0f = low nibble"]
  end

  subgraph MULTI["Unit 4: Multi-byte fields"]
    FIELD["Field = offset + width + byte order, all from the spec"] --> ST["struct or int.from_bytes"]
    FIELD -->|"wrong order"| WN["Plausible but wrong number"]
    WN --> WS["Wrong skip distance"]
    WS --> WL["Every later field misread"]
    ST --> SC["Self-consistency: hops land on the file size"]
    SC -->|"kills a bad order hypothesis"| FIELD
  end

  HEXC -->|"need to compute, not just look"| PY
  HEXC -->|"offset column says where a field starts"| FIELD
  SM --> FIELD
  ST --> CUT["dd bs=1 skip=a count=n, range [a, a+n)"]
  CUT --> V["Verify with a second method"]
  V --> DONE
  ZP -->|"re-triage"| XXD
  A -.->|"leave pinned image after 10 min: note the delta"| B
```

Read it left to right as one workflow. The lab rules (Unit 1) wrap the whole loop: look with `xxd` (Units 2 and 5), compute in Python (Unit 3), interpret fields (Unit 4), cut with `dd`, verify, and stop only when the regex matches.

### Side-by-Side Discrimination Table

| Pair (A vs B) | Reach for A when | Reach for B when | Failure mode if you pick wrong | Discriminating check |
| --- | --- | --- | --- | --- |
| `xxd` vs Python `bytes` | You only need to **look** at an unknown blob | You need to **compute** (offsets, lengths, nibbles, round trips) | Doing hand arithmetic on long fields, or writing code before you have seen the data | Ask: "Am I looking or computing?" |
| Hex column vs gutter | You need the true byte values | You want a quick text-or-binary impression | Reading a gutter dot as a literal period or as `00` | `2e` (period) and `0a` (LF) both show as `.` only if non-printable, so check the hex |
| `file`/magic vs your own read | **After** you have your own answer, as a checker | Never first | Reading `data` as "random" (it only means no rule matched) | Did you form a hypothesis from `xxd` before running `file`? |
| `strings` vs `xxd` of head and tail | Text runs are plausible and signal appears quickly | `strings` shows nothing useful after 60 s | Burning time reading noise | Check the clock, not your hope |
| `b[i]` vs `b[i:j]` | You want one byte as an `int` | You want a run of bytes as `bytes` | `b'AB'[0]` is `65`, not `b'A'`; an out-of-range slice gives `b''` silently | `type()` the result |
| `str`/text mode vs `bytes`/`'rb'` | Text you know is text | **Any** unknown file | Silent newline translation (CRLF), or a decode error on non-UTF-8 bytes | Round trip with `.hex()` and `bytes.fromhex()`, then `==` |
| `>` (big) vs `<` (little) | The spec says big-endian | The spec says little-endian | A plausible wrong number, then a wrong skip, then every later field wrong | Self-consistency: hops land on the file size, lengths fit inside the file |
| `struct` vs `int.from_bytes` | Several adjacent fields in one fixed record | A single field from a slice | Native alignment padding sneaking in without an explicit prefix | `calcsize` equals the bytes you meant to consume |
| `dd` skip/count vs the hex offset column | You need bytes `[a, b)`, using `bs=1` and decimal numbers | n/a (it is a conversion step) | Typing hex `24` as decimal `24`, forgetting `bs=1`, or an off-by-one on the end | Verify with a second method, such as a Python slice |
| Pinned image vs prebuilt fallback | Pull or build finishes within 10 minutes | Pull or build passes 10 minutes | Losing time to the pull, or silently comparing against the manual from a different environment | Did you write the delta in the log? |

### Interleaved Practice Set

Try each problem on paper first. Everything needed is in the chapter's earlier units, but the problems deliberately mix them.

> [!question] Problem 1: The toy `CTF1` file  
> A spec says: bytes 0–3 are the magic `CTF1`, byte 4 is a version, bytes 5–6 are the payload length (width 2), then the payload follows. It does **not** say the byte order of the length. The file is 16 bytes. You see:
>
> 
>
```
00000000: 4354 4631 0100 0966 6c61 677b 6162 637d  CTF1...flag{abc}
```
>
> **(a)** Offsets 4, 5 and 6 all show as `.` in the gutter. Are they the same byte? Which column do you trust?  
> **(b)** Read the length field both ways. Which order survives a self-consistency check?  
> **(c)** Write the `struct` format for the 7-byte header (with its `calcsize`), and a `dd` command that cuts the payload.  
> **(d)** The flag regex is `flag\{[a-z]+\}`. When do you stop?

> [!check]- Answer & Why  
> **Units blended:** hex/xxd layout, endianness/struct, `dd`, flag regex.
>
> **(a)** No. The hex column gives `01`, `00`, `09`, which are three different non-printable bytes (version 1, NUL, tab). The gutter is lossy, so the hex column is the truth.
>
> **(b)** Big-endian `00 09` gives 9. Little-endian `09 00` gives `0x0900` = 2304. The header is 7 bytes, so 7 + 9 = 16 matches the file size exactly. A length of 2304 cannot fit in a 16-byte file. Self-consistency rejects little-endian, not how "reasonable" 9 looks. Note that `00 09` is asymmetric, so it can discriminate (a pair like `00 00` could not).
>
> **(c)** `'>4sBH'` is 4 + 1 + 2 = 7 bytes, and the explicit `>` means no alignment padding. `struct.unpack('>4sBH', data[:7])` gives `(b'CTF1', 1, 9)`. The payload is the half-open range [7, 16), so `dd if=toy.bin bs=1 skip=7 count=9`. Confirm with a second method: `data[7:16]`.
>
> **(d)** When the extracted bytes `flag{abc}` match the regex. Readable-looking text alone is not a stop condition.

> [!question] Problem 2: Minute 12 in the lab  
> You start pulling the pinned image at minute 0. At minute 12 it is still pulling. You switch to a prebuilt image. Your first check, `xxd sample.bin | head -n 1`, shows `0d0a` at a position where the manual's output shows `0a`. You have decoded a chain by hand and it produced the readable text `next: look at the tail`. You have no regex match. Your log shows no new facts at your minute-10 and minute-15 checkpoints.
>
> **(a)** What should have happened at minute 10, and what do you write down now?  
> **(b)** Why is the `0d0a` versus `0a` difference not something to shrug off?  
> **(c)** Is `next: look at the tail` your answer?  
> **(d)** What does the log let you say at minute 15, and what does Chapter 0 prescribe as the exact next action?

> [!check]- Answer & Why  
> **Units blended:** pinned container, solve log/checkpoints, hex layout (CR/LF), regex stop, shell triage.
>
> **(a)** A pull or build that passes 10 minutes means switching to the prebuilt image and noting the delta. You are past that point, so switch now (you already did) and record in the log that you left the pinned image, plus the digest and `dpkg -s` versions of what you are actually running. Leaving the pinned image weakens comparability with the manual, so the delta must be written down.
>
> **(b)** Observed output that differs from the manual's means stop and log. `0d 0a` is CRLF and `0a` is LF, so it is one extra byte, and one extra byte shifts every later offset by one. That would make a `dd` skip silently wrong. You cannot tell from here whether it is a real delta in the file or an artifact of the environment switch, so you log it instead of assuming.
>
> **(c)** No. The regex is the objective stop, and "readable" cannot end the chain. It is a hint, not a flag.
>
> **(d)** Two flat checkpoints in a row are a measurable zero-progress signal, so "I've put so much time into this" becomes a fact rather than a feeling. I cannot verify that Chapter 0 prescribes one specific action after zero progress. The closest stated rule is from the shell unit: if `strings` shows no signal after 60 s, switch to `xxd` of the head and tail. Using the log as evidence for a re-triage fits that habit.

> [!question] Problem 3: Debug a teammate's script  
> A capture begins with the bytes `48 69 0d 0a`. Your teammate writes:
>
> 
>
```python
data = open('capture.bin', 'r').read()   # line 1
print(data[0] == b'H')                    # line 2
raw = bytes.fromhex('48690d0')            # line 3
```
>
> **(a)** What is wrong with each line?  
> **(b)** With `b = bytes.fromhex('48690d0a')`, give `len(b)`, `b[0]`, `b[0:1]`, `b[2:]`, `b[1] >> 4`, `b[1] & 0x0f`, and the 8-digit binary of `b[0]`.  
> **(c)** If the byte `0x69` ('i') loses its `0x20` bit, which character results?

> [!check]- Answer & Why  
> **Units blended:** bytes vs str, indexing, nibbles, ASCII case bit, CRLF.
>
> **(a)** Line 1: text mode translates newlines silently (`0d 0a` comes back as a single `\n`) and raises on non-UTF-8 bytes. Use `'rb'` for any unknown file. Line 2: `data[0]` is an `int` (72) in `'rb'` mode, or a `str` in text mode, and `str` and `bytes` never mix. Compare with `0x48` or use `data[0:1] == b'H'`. Line 3: seven hex digits is an odd count, and `bytes.fromhex` needs an even number, so it raises `ValueError`.
>
> **(b)** `len(b)` is 4. `b[0]` is `72`. `b[0:1]` is `b'H'`. `b[2:]` is `b'\r\n'`. `b[1] >> 4` is `6` and `b[1] & 0x0f` is `9` (`0x69` has nibbles 6 and 9). `format(b[0], '08b')` gives `'01001000'`, while `bin(b[0])` gives `'0b1001000'`, which is 7 digits because it has no padding.
>
> **(c)** `0x69` is `0110 1001`. The `0x20` bit is `0010 0000`, and clearing it gives `0100 1001` = `0x49` = `I`.

> [!question] Problem 4: Cutting a field by offset  
> A spec says: a 4-byte **little-endian** length sits at offset `0x24`. The file is 512 bytes. `xxd firmware.bin` shows this line:
>
> 
>
```
00000020: 6162 6364 2c01 0000 0000 0000 0000 0000  abcd,...........
```
>
> **(a)** Which byte of this line starts the field, and what is its offset in decimal?  
> **(b)** Write the `dd` command and the half-open range it covers.  
> **(c)** Compute the value read both ways. Which fits the file?  
> **(d)** A teammate ran `dd if=firmware.bin bs=1 skip=24 count=4`. What went wrong?  
> **(e)** Name a second method to verify your cut.

> [!check]- Answer & Why  
> **Units blended:** xxd offset column, `dd`, endianness, Python verification.
>
> **(a)** `0x24 = 0x20 + 4`, so it is the 5th byte of that line (index 4). The decimal offset is 36. The gutter shows a comma there because `0x2c` is printable, which is a reminder to read the hex column.
>
> **(b)** `dd if=firmware.bin bs=1 skip=36 count=4` covers [36, 40), and the last byte is at offset 39 (`0x27`). The bytes are `2c 01 00 00`.
>
> **(c)** Little-endian: `0x0000012c` = 1×256 + 2×16 + 12 = **300**. Big-endian: `0x2c010000` = 738,263,040, far larger than a 512-byte file, so it is rejected. The spec already named the order here, so this is a sanity check rather than a discovery.
>
> **(d)** They typed the hex offset `24` as decimal. Decimal 24 is `0x18`, so they cut [24, 28), which is 12 bytes too early. The xxd offset column is hex and `dd` counts in plain decimal, so convert first.
>
> **(e)** `int.from_bytes(data[36:40], 'little')` should give 300, or `struct.unpack('<I', data[36:40])[0]`. Do the hand decode once and the tool once, and be able to predict the tool's answer before you run it.

### Novel Transfer Challenge

> [!question] The unfamiliar `ZX2` file  
> You have never seen this format. The task sheet gives only this spec:
>
> - Bytes 0–2: the magic `ZX2`.
> - Byte 3: a byte-order flag. `01` means all multi-byte fields are little-endian, `02` means big-endian.
> - Bytes 4–7: record count (4 bytes).
> - Then `count` records, each **6 bytes**: a 2-byte id followed by 4 bytes of data.
> - The flag is the concatenation of the data parts. The flag regex is `flag\{[a-z0-9_]+\}`.
>
> The file is 26 bytes. You are at minute 3 of a timebox.
>
> 
>
```
00000000: 5a58 3202 0000 0003 0001 666c 6167 0002  ZX2.......flag..
00000010: 7b68 6578 0003 5f34 327d                 {hex.._42}
```
>
> **(a)** What is your first move, and why not run a magic-style detector first?  
> **(b)** Determine the byte order and the record count, and show why the other order fails.  
> **(c)** Write a `dd` command that cuts the second record (index 1). Give its offsets and its six bytes in hex.  
> **(d)** Sketch Python that assembles the flag and checks it, and say when you stop.  
> **(e)** What goes in the log?

> [!check]- Answer & Why  
> **Units blended:** lab mechanics (regex, log, checkpoint), xxd layout, bytes in Python, endianness/struct, `dd`.
>
> **(a)** `xxd file | head`, which has already been done above. Magic-style detection (`file`) is a checker for after you have your own answer. If it says `data`, that only means no rule matched, and it would not teach you the layout anyway.
>
> **(b)** Byte 3 is `02`, so the spec says big-endian. Bytes 4–7 are `00 00 00 03`, which is 3. Read as little-endian they would be `0x03000000` = 50,331,648 records, which is absurd for a 26-byte file. Self-consistency also confirms big-endian: header 8 + 3 × 6 = 26, which equals the file size. (In this scenario the spec defines byte 3. Some real formats also declare their order inside the file, as in the ELF example from the endianness unit.)
>
> **(c)** Record *i* starts at 8 + 6*i*, so record 1 covers [14, 20): `dd if=zx2.bin bs=1 skip=14 count=6`. The bytes are `00 02 7b 68 65 78` (id 2, data `{hex`). Offset 14 is `0x0e`, so the record straddles two xxd lines: the id sits at the end of the first line and the data at the start of the second.
>
> **(d)** One way to do it:
>
> 
>
```python
import re, struct
data = open('zx2.bin', 'rb').read()
e = '>' if data[3] == 2 else '<'
count = struct.unpack(e + 'I', data[4:8])[0]        # 3
assert 8 + 6 * count == len(data)                    # 26: self-consistency
payload = b''.join(data[8 + 6*i + 2 : 8 + 6*i + 6] for i in range(count))
print(payload)                                       # b'flag{hex_42}'
print(re.fullmatch(rb'flag\{[a-z0-9_]+\}', payload)) # match object, not None
```
>
> Fragments like `flag` and `{hex` in the gutter are readable but do not satisfy the regex. You stop only when the assembled `flag{hex_42}` matches. As a second check, `dd` the other records and compare with the Python slices.
>
> **(e)** A timestamped line such as "minute 3: byte 3 = 02, so big-endian; count = 3; 8 + 18 = 26 matches the file size; assembled `flag{hex_42}`, regex matched." Add the checkpoint at minute 5, and note any difference from the manual, if one existed, instead of assuming it is harmless.


# Triage: What Is This Blob?

## Magic Numbers and Signature Tables

## Magic Numbers and Signature Tables

### Advance Organizer

You already know three things this unit joins together. A byte is two hex digits, and `xxd` shows the offset, the hex columns, and the ASCII gutter (ch00.it02). `file`, `xxd`, `strings`, `head`/`tail` and `dd` are your inspection tools (ch00.it05). And a header sits in front of a payload, as in network layering.

A **magic number** is the file-format version of that header idea. It is a fixed run of bytes at a known position that names the format. You will meet three ideas:

1. **Magic number:** fixed leading bytes that identify a format.
2. **Signature offset:** the position of that run is not always 0.
3. **Extension vs content:** the filename is a label someone typed. The bytes are the evidence.

**Timebox (novice):** 30 minutes for this unit. When you triage a real blob, the signature check gets about 60 seconds of your 3-minute budget.

> [!question] Entry Prediction  
> A file is named `report.txt`. The first line of `xxd report.txt` is `8950 4e47 0d0a 1a0a 0000 000d 4948 4452`. Using only the ASCII range you learned (0x20–0x7e), predict two things. (a) Does the file begin with plain text? (b) Which bytes look like letters?
>
> > [!check]- Answer & Why  
> > (a) No. The very first byte, 0x89, is above 0x7e, so it is not printable ASCII. A text file would not start with it. (b) `50 4e 47` is "PNG" and `49 48 44 52` is "IHDR". Letters are tucked inside binary bytes. The extension said text, but the bytes say otherwise, and the bytes are what the file actually contains.

### Chunked Structure & Dual Coding

**Environment, stated honestly.** Every output below was observed in an **Ubuntu 24.04.5** sandbox, not Debian stable or Kali. The versions were `file 1:5.45-3build1`, `xxd 2:9.1.0016-1ubuntu7.20`, `binutils 2.42-4ubuntu2.10` (provides `strings`), `python3 3.12.3`, `gzip 1.12`, `zip 3.0`, and `tar 1.35`. The bzip2 version was not recorded. In your Debian/Kali lab container, re-run each block, record versions with `dpkg -s file xxd`, and log any differences. All tools are free, and nothing here needs a licensed product.

**Ten signatures, in three groups of four or fewer.** "Observed" means I produced that sample and dumped it myself.

| Group A: pictures and documents | Signature bytes | Offset | Observed? |
| --- | --- | --- | --- |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | 0 | yes |
| GIF | `47 49 46 38 39 61` ("GIF89a"; older: "GIF87a") | 0 | yes |
| JPEG | `FF D8 FF` | 0 | no, from format specs |
| PDF | `25 50 44 46 2D` ("%PDF-") | 0 | yes |

| Group B: archives and compression | Signature bytes | Offset | Observed? |
| --- | --- | --- | --- |
| ZIP | `50 4B 03 04` ("PK") | 0 | yes |
| gzip | `1F 8B` | 0 | yes |
| bzip2 | `42 5A 68` ("BZh") | 0 | yes |
| tar | `75 73 74 61 72` ("ustar") | **257** | yes |

| Group C: programs and other archives | Signature bytes | Offset | Observed? |
| --- | --- | --- | --- |
| ELF (Linux executable) | `7F 45 4C 46` (0x7F then "ELF") | 0 | yes |
| 7-Zip | `37 7A BC AF 27 1C` | 0 | no, from format specs |

The two "no" rows come from published format descriptions and I did not run them. Treat them as `[Unverified]` until you build a sample in your lab.

**What `file(1)` is.** It is a lookup table of rules, each with three columns: *offset*, *pattern*, *label*. I wrote a three-rule table and pointed `file` at it with `-m`:

```text
# my.magic  (offset  type  pattern  label)
0    string   \x89PNG\x0d\x0a\x1a\x0a   my-rule: PNG signature at offset 0
257  string   ustar                     my-rule: tar signature at offset 257
0    beshort  0x1f8b                    my-rule: gzip signature at offset 0
```

```bash
file -m my.magic pic.png notes.txt a.gz h.txt
# observed:
# pic.png:   my-rule: PNG signature at offset 0
# notes.txt: my-rule: PNG signature at offset 0
# a.gz:      my-rule: gzip signature at offset 0
# h.txt:     ASCII text
```

`notes.txt` is `pic.png` copied under a new name, so it got the same verdict. The rule never looked at the name. One quirk: `t.tar` printed `POSIX tar archive` and my "ustar at 257" label never appeared. `[Inference]` `file` runs a built-in tar check before it consults rule files.

```mermaid
flowchart TD
  A[Unknown blob] --> B[xxd first line: look at offset 0]
  B --> C{Bytes match a signature at 0?}
  C -- yes --> D[Hypothesis: format X]
  C -- no --> E{Check offset 257 for ustar}
  E -- match --> D
  E -- no --> F[STOP: re-triage with next unit's byte statistics]
  D --> G[Parse the NEXT field of format X]
  G --> H{Next field plausible?}
  H -- yes --> I[Working belief: format X, keep going]
  H -- no --> J[Hypothesis dead: back to B]
```

#### Worked Example: the PNG signature, decoded by hand, then by tool

The PNG specification defines the 8-byte signature, and each byte has a job. Here is the standard reading of it, from the spec's design rationale:

| Byte | Meaning | Why it is there |
| --- | --- | --- |
| `89` | non-ASCII high byte | breaks any transfer that strips the top bit; stops text tools treating it as text |
| `50 4E 47` | "PNG" | human-readable label |
| `0D 0A` | CR LF | a line-ending conversion would damage it visibly |
| `1A` | DOS end-of-file (Ctrl-Z) | stops a DOS `type` listing |
| `0A` | LF | catches the opposite line-ending conversion |

**Step 1: build the fixture.** The script below creates a 1×1 PNG. *Read it; you do not need to write it.* It follows the PNG layout of length, type, data, then checksum for each chunk.

```bash
python3 - <<'EOF'
import struct, zlib
def chunk(t,d):
    c=struct.pack('>I',len(d))+t+d
    return c+struct.pack('>I',zlib.crc32(t+d)&0xffffffff)
sig=bytes.fromhex('89504e470d0a1a0a')
ihdr=struct.pack('>IIBBBBB',1,1,8,0,0,0,0)
idat=zlib.compress(b'\x00\x00')
open('pic.png','wb').write(sig+chunk(b'IHDR',ihdr)+chunk(b'IDAT',idat)+chunk(b'IEND',b''))
EOF
cp pic.png notes.txt
xxd pic.png | head -3
```

```text
# observed
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0001 0000 0001 0800 0000 003a 7e9b  .............:~.
00000020: 5500 0000 0a49 4441 5478 9c63 6000 0000  U....IDATx.c`...
```

**Step 2: by hand.** The first 8 bytes equal the PNG row of Group A, so the hypothesis is PNG. This took one glance.

**Step 3: confirm by parsing the next field.** After the signature comes a 4-byte big-endian length and a 4-byte type. Using `>I4s` from your `struct` unit:

```bash
python3 -c "
import struct
b=open('notes.txt','rb').read()
print(struct.unpack('>I4s', b[8:16]))"
# observed: (13, b'IHDR')
```

A PNG's first chunk must be IHDR with a 13-byte body, and this one is. The hypothesis survives.

**Step 4: by tool.**

```bash
file notes.txt     # observed: notes.txt: PNG image data, 1 x 1, 8-bit grayscale, non-interlaced
file -i notes.txt  # observed: notes.txt: image/png; charset=binary
```

**Decision record.** The trigger was byte `89` (not printable) plus "PNG" in the first line. I rejected three alternatives:

- Trusting `.txt`, because an extension is just a typed label.
- Trusting `file` alone, because it is a rule table that can guess wrong.
- Opening it in an image viewer, because that is slow and runs a parser on untrusted data.

> [!question] Hand vs tool  
> State which was faster for you, the by-hand reading in Step 2 or the tool run in Step 4, and say why.
>
> > [!check]- Answer & Why  
> > For a signature you have memorized, reading the first line by hand is usually faster than typing a command, because it is one glance with no tool to run. The tool's real advantage is that it also reads the next field for you (here, the 1 x 1 dimensions). If the signature is not one you know, the tool wins on speed too. Either way, note which you used, because the tool hides which bytes it keyed on.

#### Real artifact: picoCTF 2019 "extensions" (retired; picoGym archive)

This is a 150-point Forensics challenge whose description calls the supplied file a weird text file. Public write-ups show that the file starts with the PNG signature bytes and that `file` reports it as a 1697 x 608 PNG. That is the same mislabelling as `notes.txt` above, in the wild. [brootware.github.io +2](https://brootware.github.io/posts/extensions)

**Not verified here:** my sandbox has no network, so I did not download the file or compute its sha256. In your lab, fetch it from picoGym, run `sha256sum flag.txt`, and write the hash in your solve log before you start.

#### Faded Example 1: find the 257

You dump a suspect archive with `xxd -s 256 -l 16 t.tar` and get `00000100: 0075 7374 6172 0030 3072 6f6f 7400 0000`.

> [!question] Step A  
> The line starts at offset `0x100`. At what decimal offset does the letter `u` of "ustar" begin?
>
> > [!check]- Answer & Why  
> > 257. `0x100` is 256 and holds byte `00`. The next byte, `75` ("u"), is at `0x101` = 257. The dump hides this because the "offset" label names the start of the row, not each byte.

> [!question] Step B  
> Write the `dd` command that extracts just those 5 bytes, then say what you expect to see.
>
> > [!check]- Answer & Why  
> > `dd if=t.tar bs=1 skip=257 count=5 2>/dev/null | xxd`. Observed output: `7573 7461 72`. `skip` counts blocks of `bs` bytes to jump over, so with `bs=1` it equals the offset. That matches the "ustar" row of Group B.

#### Faded Example 2: read dimensions yourself

The public write-up's `xxd` shows IHDR's first bytes as `0000 06a1 0000 0260`. Width and height come first, 4 bytes each, big-endian.

> [!question] Step A  
> Convert `00 00 06 a1` and `00 00 02 60` to decimal.
>
> > [!check]- Answer & Why  
> > `0x06a1` = 6×256 + 161 = **1697**. `0x0260` = 2×256 + 96 = **608**. That equals the `file` report in the write-up. Your own arithmetic confirmed the tool's claim, which is the point of reading the next field.

### Discriminative Contrast

| Twin A | Twin B | The deciding evidence |
| --- | --- | --- |
| Signature at offset 0 | Signature at offset 257 (tar) | Most formats start at 0, but tar's `ustar` is 257 bytes in. Check both before you give up. |
| ZIP | `.docx` / `.jar` | `d.docx` printed `PK 03 04` and `file` said "Zip archive data". The signature names the container family, not the document type. Look inside for names like `word/document.xml`. |
| gzip `1F 8B` | ZIP `50 4B 03 04` | Different first two bytes, different tools (`gunzip` vs `unzip`). |
| Signature match | Valid file | Next section. |

**Name collision.** `file(1)` and CyberChef's *Magic* operation both guess from patterns. Neither replaces checking the first line yourself and then the next field.

#### Failed path: "a match proves the file is valid"

I built four files and recorded what `file` said about each.

| Sample | What it is | `file` verdict (observed) |
| --- | --- | --- |
| `fake.dat` | 8 PNG-signature bytes + ASCII text | `data` |
| `half.dat` | signature + `00 00 00 0d` + `IHDR` + zeros + "junk" | `PNG image data, 0 x 0, 0-bit grayscale, non-interlaced` |
| `trunc.png` | first 40 of 67 bytes of `pic.png` | `PNG image data, 1 x 1, 8-bit grayscale, non-interlaced` |
| `broken.png` | `pic.png` with its first byte removed | `data` |

> [!question] Retrieval check  
> Which sample proves that `file` can report a clean image description for something that is not a usable image, and what does that tell you about trusting a match?
>
> > [!check]- Answer & Why  
> > `half.dat` is the sharpest case: `file` reports a 0 × 0 image, which cannot exist, so it believed the header without validating it. `trunc.png` shows the same weakness from the other side, since it is truncated yet reported as a clean 1 x 1 image. A match only means the leading fields look right. It does not mean the whole file is intact, so you still need to parse the next field or run a real decoder before trusting it.

Three lessons come out of this:

- `fake.dat` shows that `file` wants more than the 8-byte signature. `half.dat` shows that it accepts the length and IHDR as well. The compiled database also contains the strings `IHDR` and `png-ihdr` `[Inference: the PNG rule chains onto IHDR]`.
- `half.dat` is not a real image: a 0 × 0 picture cannot exist. `file` believed the header and never checked it.
- `trunc.png` is damaged, yet `file` reports a clean 1×1 image.

A signature match raises a hypothesis. Only the next field, or a failed parse, tells you whether to keep it.

### Exit Check (Retrieval & Discrimination)

> [!question] 1. Recognition  
> Name the format for each first line of bytes: (a) `1f8b 0800 0000 0000 0003 cb48`, (b) `504b 0304 0a00 0000 0000`, (c) `425a 6839 3141 5926`.
>
> > [!check]- Answer & Why  
> > (a) gzip (`1F 8B`, followed by `08`). (b) ZIP (`50 4B 03 04`). (c) bzip2 ("BZh" = `42 5A 68`). All three are from the observed samples. If you hesitated, redo the Group B table from memory before moving on.

> [!question] 2. Misconception check  
> `xxd` shows no recognizable bytes in the first 16 bytes of a blob. A teammate says "so it's unknown, give up." What is the next move, and what is the stop rule?
>
> > [!check]- Answer & Why  
> > Look at offset 257 for `ustar` (tar), since not every format starts at 0. If neither offset matches, stop guessing signatures. Move to the next unit's byte-statistics approach, as the diagram's STOP node says. A third and fourth guess burns timebox without new evidence.

> [!question] 3. Discrimination  
> `file x.bin` says `data`, but the first 8 bytes of `x.bin` are `89 50 4e 47 0d 0a 1a 0a`. Give two competing explanations and the check that separates them.
>
> > [!check]- Answer & Why  
> > Either the file is a corrupted PNG, or it is something that merely begins with those bytes (like `fake.dat`). Parse the next field: bytes 8–15 should be length 13 and type `IHDR`. If they are, the header may be intact and damage is further in. If not, the signature was misleading, like `fake.dat`. The tool's verdict is `data` in both cases, so the next field is the evidence.

> [!question] 4. Hand vs tool  
> You decode one signature by hand and one with `file`. Which is faster for a signature you have memorized, and when does the tool win?
>
> > [!check]- Answer & Why  
> > By hand wins for a memorized signature, because it is one look at the first line. The tool wins when you need the next fields too (like dimensions) or the signature is not one you know. The tool also hides what it keyed on, which is why you must know the offsets yourself.

### Retention Anchors

- **Magic number** = fixed bytes naming the format; **extension** = typed label.
- Recite: PNG `89 50 4E 47`, GIF "GIF89a", JPEG `FF D8 FF`, PDF "%PDF-", ZIP `50 4B 03 04`, gzip `1F 8B`, bzip2 "BZh", ELF `7F 45 4C 46`, 7z `37 7A BC AF`, tar "ustar" at **257**.
- `file(1)` = a table of (offset, pattern, label).
- Match → hypothesis. Next field → evidence.
- Contrasts: offset 0 ≠ always 0 · ZIP ≠ DOCX · match ≠ valid.
- No match at 0 or 257 → stop and re-triage.

## Byte Histograms and Entropy: Text, Compressed, Random

## Byte Histograms and Entropy: Text, Compressed, Random

### Advance Organizer

**Where you are.** Chapter 1 (Triage: What Is This Blob?), unit 7 of 29. You can already read a file's first bytes with `xxd` and match a magic number (`1f 8b` means gzip). That tells you what a blob *claims* to be. This unit adds a second, independent measurement of what the bytes *contain*: how evenly their values are spread out.

**Refresher (ch00.it03).** Iterating over a Python `bytes` object yields integers 0–255 (`b"AB"[0]` is `65`), so a `Counter` over a blob counts byte values directly.

**Problem solved.** The signature is missing, wrong, or unconvincing, and you want a one-number answer to "is there structure to find?" in seconds.

**Timebox (novice).** 40 minutes for the unit, including about 10 minutes to write the function from a blank file. Applying it to a blob afterwards takes about 2 minutes.

**Artifacts.** All archived files come from the public `sajjadium/ctf-archives` repository, commit `5bc289a4df1304c05effa7dfe63635511b2f5afb`. Every challenge is from a finished event.

| Short name | Size (bytes) | Path in the repository |
| --- | --- | --- |
| `auth.c` | 2,579 | `ctfs/picoCTF/2019/pwn/messy-malloc/auth.c` |
| `flag.png` | 43,257 | `ctfs/picoCTF/2019/crypto/Flags/flag.png` |
| `initramfs.cpio.gz` | 811,204 | `ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz` |
| `win-exec-1.exe.xz` | 156,916 | `ctfs/picoCTF/2019/rev/B1ll_Gat35/win-exec-1.exe.xz` |
| `body.enc.ppm` | 4,661,744 | `ctfs/picoCTF/2019/crypto/AES-ABC/body.enc.ppm` |
| random bytes | any | `os.urandom(n)`: generated here, not archived, so values vary slightly per run |

```bash
# Base image observed: Ubuntu 24.04.5 LTS (NOT the pinned Debian/Kali image; see Provenance below)
# Packages: git (network needed), python3 3.12.3, file 5.45, xxd 2:9.1.0016-1ubuntu7.20,
#           gzip 1.12, xz-utils 5.4.5, ent 1.2debian-3 (optional cross-check)
git clone --filter=blob:none --no-checkout --depth 1 https://github.com/sajjadium/ctf-archives.git
cd ctf-archives && git sparse-checkout init --no-cone
git sparse-checkout set 'ctfs/picoCTF/2019/pwn/messy-malloc/auth.c' \
  'ctfs/picoCTF/2019/crypto/Flags/flag.png' 'ctfs/picoCTF/2019/crypto/AES-ABC/body.enc.ppm' \
  'ctfs/picoCTF/2019/rev/B1ll_Gat35/win-exec-1.exe.xz' \
  'ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz'
git checkout
# Observed: the five files exist with the sizes in the table above.
```

### Entry Prediction

Two terms first.

- **Histogram**: 256 counters, one per possible byte value (0x00 to 0xff), each holding how many times that value occurs in the file.
- **Entropy**: one number computed from that histogram, measured in bits per byte. 0 means every byte is identical. 8 means all 256 values are equally common.

> [!question] Entry Prediction  
> Give a number between 0 and 8 for each of these four, then say whether any would surprise you.
>
> 1. `auth.c`, a C source file (2,579 bytes)
> 2. `flag.png`, a PNG image (43,257 bytes)
> 3. `initramfs.cpio.gz`, a gzip file (811,204 bytes)
> 4. `os.urandom(65536)`, 65,536 random bytes
>
> Then commit to a yes or no: "A number near 8 means the file is encrypted."

> [!check]- Answer & Why  
> Measured on the pinned artifacts ([Confirmed], one run each):
>
| File | Entropy |
| --- | --- |
| `auth.c` | 5.006 |
| `flag.png` | **7.484** |
| `initramfs.cpio.gz` | 7.998 |
| `os.urandom(65536)` | 7.9972 |
>
> The surprise is `flag.png`. A PNG's pixel data is already compressed, so many people predict about 7.98, and that is what a second PNG from the same archive gives (`the_numbers.png`, 100,721 bytes, 7.980). This one sits lower for a reason we will measure in the worked example.
>
> The answer to the yes/no is **no**. Two of the four files near 8 are not encrypted: one is a gzip file, and one is random bytes with no meaning. Why this holds is the point of the unit.

### Concrete-to-Abstract Model

**Concrete: eight bytes, counted by hand.** Take `AAAAAAAB`. The histogram has two non-empty counters: `A` (0x41) = 7 and `B` (0x42) = 1. The other 254 counters are 0. Now take `ABCDEFGH`: eight counters of 1.

**Representational: from counts to one number.** Each non-empty counter becomes a probability $p_i = c_i / n$, where $c_i$ is the count and $n$ the file length. You then apply this formula. Use it as given; deriving it is not needed here.

$$
H = -\sum_{i=0}^{255} p_i \log_2 p_i
$$

In words: for every byte value that occurs, take its share of the file, multiply by the base-2 logarithm of that share, add them up, and flip the sign. Skip counters that are 0. Pre-training for the logarithm: $\log_2 8 = 3$ because 8 halves three times to reach 1, and $\log_2 256 = 8$.

| Input | Histogram shape | $H$ (by hand) |
| --- | --- | --- |
| `AAAAAAAA` | one counter holds everything | 0 |
| `AAAAAAAB` | $p_A = 7/8$, $p_B = 1/8$ | 0.544 |
| `AAAABBBB` | two counters, 4 each | 1 |
| `ABABABAB` | the same two counters | 1 |
| `ABCDEFGH` | eight counters, 1 each | 3 |

**Abstract: four rules that follow from the formula.**

1. $0 \le H \le 8$. The maximum is reached only when all 256 counters are equal.
2. For a short blob, $H \le \log_2 n$. Eight bytes can never exceed 3. A 100-byte random sample printed 6.289 ([Confirmed]; the ceiling is $\log_2 100 \approx 6.64$). **Do not read entropy off blobs under about 256 bytes.**
3. `AAAABBBB` and `ABABABAB` score the same. The histogram ignores byte *order*.
4. The histogram ignores byte *meaning*. It sees counts, not text or images.

**Invariant:** entropy measures how evenly the 256 counters are filled. Nothing else.

### Concrete-to-Abstract Model, Part 2: The Bands

Entropy bands (rough, for whole files over a few kilobytes):

| Band | What lives there | Measured example |
| --- | --- | --- |
| near 0 to about 3 | one value dominates | 4,096 zero bytes: `-0.000` (negative zero, equal to 0) |
| about 4–5 | English text, source code | `auth.c`: 5.006 |
| 5.5–7.5 | **mixed**, structured binary | `initramfs.cpio` (the gzip contents, inflated): 6.088 |
| near 8 | compressed, encrypted, random | `.gz` 7.998, `.xz` 7.999, urandom 7.997 |

> [!warning] The decision this number does and does not make  
> Entropy answers "is there structure to find?" It does **not** answer "what is it?" The signature check stays first. When it matches, you still use entropy to learn what state the *payload* is in.

```mermaid
flowchart TD
  A["Unknown blob"] --> B{"Signature at offset 0? (xxd -l 16)"}
  B -->|"match"| C["Type is claimed. Verify it with a format check"]
  B -->|"no match"| D["Compute H over the whole blob"]
  C --> D
  D --> E{"H"}
  E -->|"below 5.5"| F["Lopsided histogram. Read the bytes: text or sparse binary"]
  E -->|"5.5 to 7.5"| G["Mixed. STOP and re-triage: 256-byte windows, plot H per window"]
  E -->|"above 7.5"| H["No byte-level pattern. H cannot separate the causes"]
  H --> I["Look for a decoder that validates: gzip -t, xz -t, raw inflate"]
```

**Timebox and stop condition.** From blank: about 10 minutes to write and test the function. On a blob: about 2 minutes. **Stop and re-triage if** $H$ lands in 5.5–7.5 or the blob is under 256 bytes. In the first case the blob is probably mixed, so split it into 256-byte windows and plot $H$ per window.

### Worked → Faded Practice + Misconception Repair

#### Worked example A: the function, then four files

The function is 6 lines (`ent.py:3-8`). Its histogram is the list `hist`, the entropy is `h`.

```python
import math, sys                                  # ent.py:1
from collections import Counter                   # ent.py:2
def hist_entropy(data: bytes):                    # ent.py:3
    counts = Counter(data)    # byte value (int 0-255) -> occurrences          ent.py:4
    hist = [counts.get(i, 0) for i in range(256)] # the 256 counters           ent.py:5
    n = len(data)                                 # ent.py:6
    h = -sum(c / n * math.log2(c / n) for c in hist if c)   # skip zero counters   ent.py:7
    return hist, h                                # ent.py:8
```

```bash
# Base image observed: Ubuntu 24.04.5 (Debian/Kali: [Unverified]). Python 3.12.3, ent.py as above,
# plus a 4-line __main__ that prints H, length and path (ent.py:9-12).
$ python3 ent.py ctf-archives/ctfs/picoCTF/2019/pwn/messy-malloc/auth.c \
    ctf-archives/ctfs/picoCTF/2019/crypto/Flags/flag.png \
    ctf-archives/ctfs/picoCTF/2019/rev/B1ll_Gat35/win-exec-1.exe.xz \
    ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz
5.006       2579  .../auth.c
7.484      43257  .../flag.png
7.999     156916  .../win-exec-1.exe.xz
7.998     811204  .../initramfs.cpio.gz
$ ent ctf-archives/ctfs/picoCTF/2019/pwn/messy-malloc/auth.c | head -1    # ent 1.2debian-3
Entropy = 5.006107 bits per byte.
```

`ent` is the free cross-check. It agrees with the function to three decimals on `auth.c`, and also on `flag.png` (7.484146).

**Step-by-step rationale.**

1. **Signature first.** `xxd -l 16` shows `1f 8b 08 00` for the gzip file, `89 50 4e 47 0d 0a 1a 0a` for the PNG, `fd 37 7a 58 5a 00` for the xz file, and `23 69 6e 63` (`#inc`) for `auth.c`. Those are claims about format.
2. **Then entropy.** It says how the *payload* is behaving: 5.0 is lumpy and text-like, 7.998 is flat.
3. **Alternatives rejected.** `strings` on `auth.c` would work, but it fails on a blob that is not text and tells you nothing about compressed data. `ent` is equivalent, so we write our own function to see the histogram too, not only the number.

#### Failed path: "high entropy means encrypted"

**Hypothesis:** `initramfs.cpio.gz` (7.998) is encrypted. **Evidence that kills it:**

```bash
# Base image observed: Ubuntu 24.04.5. gzip 1.12, python3 3.12.3
$ gzip -t ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz; echo "exit=$?"
exit=0
$ gzip -l ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz
         compressed        uncompressed  ratio uncompressed_name
             811204             1589248  49.0% ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio
$ python3 -c "import gzip; d=gzip.decompress(open('ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz','rb').read()); print(len(d))"
1589248
```

A valid gzip signature at offset 0 plus a passing integrity test means a compressor made these bytes, not a cipher. After inflating, the content has $H = 6.088$, and 27.1% of bytes are `0x00` ([Confirmed]). That is the lopsided shape of structured binary data.

**Which was faster, tool or hand? (Course rule: decode every encoding once each way.)**

> [!question] Faded step 1  
> You decoded the gzip file once with `gzip -t` / `gzip -l` and once with `gzip.decompress` in Python. State which was faster and why.

> [!check]- Answer & Why  
> `gzip -t` is faster to type, and it is the right first check because it needs no code. The Python route is slower to start, but it yields the actual bytes, so you can then measure the inflated entropy (6.088) and its top byte. Neither route is "the understanding". The by-hand route is what generalises when a tool refuses the input, as the next case shows.

#### Failed path, second kill: raw DEFLATE with no signature

DEFLATE is the squeezing algorithm inside gzip. "Raw DEFLATE" is its output with no gzip wrapper, so no `1f 8b` at all. I made one from `auth.c` (derived by me, not an archived artifact):

```bash
# Base image observed: Ubuntu 24.04.5. python3 3.12.3, file 5.45, gzip 1.12
$ python3 -c "import zlib; s=open('auth.c','rb').read(); c=zlib.compressobj(9,zlib.DEFLATED,-15); open('auth.raw','wb').write(c.compress(s)+c.flush())"
$ xxd -l 8 auth.raw
00000000: 8d56 6d4f eb36 14fe                      .VmO.6..
$ file -b auth.raw
data
$ gzip -dc < auth.raw > /dev/null; echo "exit=$?"
gzip: stdin: not in gzip format
exit=1
$ python3 -c "import zlib; print(zlib.decompress(open('auth.raw','rb').read(), -15)[:19])"
b'#include <stdio.h>\n'
```

Entropy of `auth.raw` is 7.820 over 1,018 bytes ([Confirmed]), which is already "high". Here the tool arm failed and the by-hand arm worked, so the hand method is the one that matters when there is no signature.

> [!question] Faded step 2  
> `file` says `data`, and `gzip -dc` rejects the stream. Name the one measurement that still told you something was worth decoding, and the one that proved it.

> [!check]- Answer & Why  
> Entropy (7.820) said "no byte-level pattern, compressed or encrypted or random are all possible", which justified spending time on decoders. The proof was that `zlib.decompress(..., -15)` returned readable C. Entropy suggested; the validating decoder confirmed.

#### Misconception repair

| Misconception | Evidence | What is actually true |
| --- | --- | --- |
| "High entropy means encrypted" | `.gz` 7.998 (`gzip -t` exit 0), `.xz` 7.999 (`xz -t` exit 0, signature `fd 37 7a 58 5a 00`), raw DEFLATE 7.820, urandom 7.997 | High $H$ means a flat histogram, which compressed, encrypted and random data all produce. Only a validating decoder or a format check separates them. |
| "Low entropy means plaintext" | 4,096 zero bytes: 0. `flag.png` pixel data after inflating: 0.434, with 95.1% of its 5,395,065 bytes equal to `0xff`. `auth.c` as UTF-16LE (every second byte `0x00`): 3.503 | Low $H$ means a lopsided histogram. That is a picture, padding, or wide-character text, not necessarily English. |

> [!danger] Fluency-illusion guard  
> Do not paste a blob into CyberChef's Magic mode and treat its guess as the answer. A guess is not a measurement. In this unit the verifier was `gzip -t`, `xz -t`, or an inflate that returns readable bytes. CyberChef Magic was **not run** here, so nothing in this unit depends on its output.

#### Worked example C: the PNG that lands in the middle

`flag.png` scores 7.484, which is inside the 5.5–7.5 re-triage band. Stop and window it rather than trusting one number:

```bash
# Base image observed: Ubuntu 24.04.5. python3 3.12.3, ent.py as above (hist_entropy)
$ python3 - <<'EOF'
from ent import hist_entropy
d = open("ctf-archives/ctfs/picoCTF/2019/crypto/Flags/flag.png","rb").read()
print([round(hist_entropy(d[i:i+4096])[1],2) for i in range(0,len(d),4096)])
EOF
[7.81, 7.81, 7.78, 7.78, 7.79, 7.78, 7.81, 7.8, 7.01, 2.31, 2.84]
```

The first eight windows sit near 7.8. The last windows crash to 2.3 and 2.8. The last window is partial (2,297 bytes). Inside the PNG, the compressed pixel data is a single 43,150-byte chunk labelled `IDAT` (file offsets 91–43,240). Its first 6,000 bytes score 7.819 and its last 6,000 bytes score 2.660, with 53.8% `0x00` ([Confirmed]).

**Why?** [Inference] The top of the image has varied content, so the compressed bytes look random. The bottom is a solid white area, and the compressor emits near-identical output for it, which gives a lopsided histogram even though the stream is still compressed. Inflating the chunk supports this: 95.1% of the decompressed bytes are `0xff` ([Confirmed]).

**Failure-mode lesson:** one whole-file number averaged two very different regions. That is exactly the situation the re-triage rule is for.

**Calibrating the windows.** For random data the 256-byte windows do **not** read 8:

```bash
# Base image observed: Ubuntu 24.04.5. python3 3.12.3. 500 draws each of os.urandom(W)
W=256 : mean 7.177  min 7.022  max 7.360
W=4096: mean 7.955  min 7.943  max 7.967
```

Because of rule 2 (small samples cap $H$ below 8), "random-looking" at 256 bytes means about 7.2, and at 4,096 bytes about 7.95. Read the profile against the window size you chose.

> [!question] Faded step 3: windows on a mixed blob  
> I built a teaching blob from two archived files: `blob = auth.c + first 2560 bytes of initramfs.cpio.gz + auth.c` (7,718 bytes, whole-file $H = 6.566$). Its 256-byte windows, in order, are:
>
> `[5.0, 4.9, 4.8, 4.7, 4.5, 4.4, 4.6, 4.7, 4.8, 4.3, 7.1, 7.1, 7.1, 7.2, 7.1, 7.1, 7.1, 7.0, 7.1, 7.2, 5.4, 4.9, 4.9, 4.8, 4.5, 4.5, 4.6, 4.7, 4.9, 4.3]`
>
> (a) Between which windows does the compressed region start and end? (b) What byte-offset range does that give you, and which two bytes would `xxd` show at its true start? (c) Why does the compressed part read 7.1 and not 8?

> [!check]- Answer & Why  
> (a) Windows 10 through 19 are the flat ones (about 7.0 to 7.2); window 20 (5.4) is a boundary window. (b) The compressed region covers roughly offsets 2,560–5,375. True boundaries ([Confirmed] by construction): it starts at 2,579 and ends at 5,139. At offset 2,579 `xxd` shows `1f 8b`, the gzip signature, because the blob was built from the file's first bytes. (c) 256-byte windows cannot reach 8 even for random data; the baseline is 7.18. So 7.1 is "random-looking", not "slightly structured". Window 10 and window 20 straddle a boundary, so they mix text and compressed bytes and read between the two bands.

**Timebox and stop condition.** Windowing a blob: about 3 minutes. **Stop and re-triage if** the window profile is non-flat anywhere you did not expect, or if no window matches a known band after you apply the window-size calibration.

### Exit Check (Production & Transfer)

> [!question] Production, then transfer  
> **Part 1 (blank page, no lookup, 10 minutes).** Write a function of at most 10 lines that returns the 256-count histogram and the entropy of a file's bytes. Run it on `os.urandom(65536)`. Then predict the band (not the exact value) for a text file, a PNG, a gzip file, and `os.urandom` output.
>
> **Part 2 (transfer).** `body.enc.ppm` (4,661,744 bytes, from picoCTF 2019 `AES-ABC`) has these facts. `file(1)` says `Netpbm image data, size = 1895 x 820, rawbits, pixmap`. Its first 15 bytes are the plain ASCII text `P6\n1895 820\n255`. Whole-file $H = 7.9992$. The first eight 256-byte windows are `[7.14, 7.15, 7.26, 7.28, 7.19, 7.21, 7.19, 7.18]`. Answer: (a) Does entropy prove this body is encrypted? (b) What do the window values tell you? (c) What is your next check?

> [!check]- Answer & Why  
> **Part 1.** Reference version:
>
> 
>
```python
import math
from collections import Counter
def hist_entropy(data):
    counts = Counter(data)
    hist = [counts.get(i, 0) for i in range(256)]
    n = len(data)
    return hist, -sum(c / n * math.log2(c / n) for c in hist if c)
```
>
> Expected: `os.urandom(65536)` prints about 7.997. If you see about 5.54, you used the natural logarithm (`math.log`) instead of `math.log2`; $7.997 \times \ln 2 \approx 5.54$. Bands: text 4–5.5, gzip about 7.98–8.0, random about 7.997 at 64 KiB. A PNG is usually 7.5–8, but `flag.png` showed it depends on the image content, so window it if it lands under 7.5.
>
> **Part 2.** (a) **No.** Entropy near 8 is also what a compressor produces. (b) All eight windows fall inside the 256-byte random baseline (7.02–7.36), so the first window, which includes 15 bytes of ASCII header, is indistinguishable from the rest. The *body* is flat. (c) Next check is for a validating decoder. [Inference] A raw, uncompressed P6 pixmap of a picture would normally show lopsided pixel histograms, not a flat one, so a flat body under a plain `P6` header suggests the pixel bytes were transformed. But entropy cannot tell compression from encryption, and the header is plain ASCII, so the decisive evidence is whether any decoder validates, as with `gzip -t` earlier.

### Retention Anchors

**Core primitives.**

- A histogram is 256 counters, one per byte value. $H = -\sum p_i \log_2 p_i$, in bits per byte from 0 to 8 (`ent.py:3-8`).
- Bands: about 4–5 text; 5.5–7.5 mixed or structured binary; near 8 compressed, encrypted or random.

**Causal edges.**

- A compressor or cipher flattens the histogram, so $H$ rises toward 8. That makes high $H$ **consistent with** encryption, never evidence of it.
- A lopsided histogram (zeros, `0xff`, padding) pushes $H$ down regardless of meaning, so low $H$ never proves text.
- A whole-file $H$ is an average, so a mixed blob lands in the middle and hides its regions.

**Boundary conditions.**

- Under about 256 bytes, $H \le \log_2 n$ makes the number unreadable.
- Window size changes the baseline: random reads about 7.18 at 256 bytes and about 7.96 at 4,096.
- Entropy is blind to order and meaning; the signature check stays first.
- The 5.5–7.5 band is a re-triage trigger, not a verdict (`flag.png` at 7.484 is a valid PNG).

> [!note] Provenance and open decisions  
> **Measured on Ubuntu 24.04.5, not the pinned Debian/Kali lab image.** The entropy values come from Python's `math.log2` and `Counter`, so they should not depend on the image, but `file`'s wording and package versions can. [Unverified] on Debian stable and Kali.
>
> **Open question 1:** should the unit be re-run on the pinned Debian-stable image before release? **Recommendation:** yes, and record `dpkg -s` for `file`, `xxd`, `gzip`, `xz-utils` and `ent`.
>
> **Open question 2:** the chapter's 5.5–7.5 rule is for whole files, yet the 256-byte window baseline for random data is about 7.18. Should the rule be restated per window size? **Recommendation:** keep the whole-file rule as written and teach the window calibration as this unit does.
>
> **Open question 3:** the "decode once by hand, once by tool" rule used `gzip(1)` and `xz(1)` as the tool arm. CyberChef was not run. Should a CyberChef comparison appear in this unit? **Recommendation:** no; introduce it in the first encoding unit, where learners record Magic's suggestion as [Unverified] and confirm it by hand.

## The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail

## The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail

### Advance Organizer

**Goal.** Given an unknown blob (a file with no trusted label), run four byte-level steps in a fixed order. After each step, write a one-line hypothesis and name the observation that would kill it. You also write the stop-and-retriage trigger *before* you start.

**Prerequisites (one-line refreshers).**

- *Magic numbers (ch01.it01):* fixed leading bytes such as `FF D8 FF` or `89 50 4E 47` name a format, and `file(1)` only guesses from a table of them.
- *Entropy (ch01.it02):* Shannon entropy $H = -\sum_{i=0}^{255} p_i \log_2 p_i$ is bits per byte, 0 to 8. English text is about 4–5 and compressed or encrypted data is near 8.
- *Toolkit (ch00.it05):* `xxd`, `strings -n`, `head -c`, `tail -c` and `dd` are the only tools used here.

**New vocabulary.**

- **Triage:** a quick sort into "what is this, and what do I do next". It is not a full analysis.
- **Hypothesis:** one sentence you could be wrong about.
- **Trailer:** bytes after the point where the format says the file is over.
- **Carve:** copy a byte range into its own file.
- **EOI (End Of Image):** the JPEG marker `FF D9`. Its counterpart `FF D8` is SOI (Start Of Image).

**Applies when** you have a blob and no trustworthy description of it. This unit decodes nothing. Decoding chains start in Chapter 2, and triage tells you whether you need one.

```mermaid
flowchart TD
  A["Write stop trigger, start timer"] --> B["1 head -c 48 | xxd"]
  B --> H1["Hypothesis 1: which format?"]
  H1 --> C["2 strings -n 8"]
  C --> H2["Hypothesis 2: where is readable text?"]
  H2 --> D["3 entropy: whole, head, tail windows"]
  D --> H3["Hypothesis 3: plain, structured or compressed?"]
  H3 --> E["4 tail -c 96 | xxd"]
  E --> H4["Hypothesis 4: does the file end where the format ends?"]
  H4 --> F{"Do two consecutive hypotheses contradict?"}
  F -- yes --> B
  F -- no --> G["Act: carve, decode or repair"]
```

*The contradiction check runs after every hypothesis. It is drawn once to keep the figure readable.*

> [!question] Entry Prediction  
> You run `head -c 48 blob.bin | xxd` and see `ff d8 ff e0 … JFIF`. You then compute whole-file entropy and get **7.946**. Your friend says, "High entropy plus a JPEG header: it's a clean image, we're done."  
> (a) Can those two observations see anything stored *after* the image ends? (b) Which single byte-level step would you add, and where does it look?

> [!check]- Answer & Why  
> (a) No. `head` sees only the first 48 bytes. Entropy is one average over every byte, so a small block of extra bytes barely moves it. (b) Add `tail`. A JPEG parser stops at `FF D9`, so anything after it is ignored by viewers and invisible to "does it open?" tests. That makes the end of the file a natural hiding place. The wrong prediction is "all the interesting content is at the start", and the unit builds the habit that corrects it.

### Conceptual Why + Worked Example

#### Why this order

Each step's output changes how you read the next one.

- **Head before entropy.** The format you named at the head tells you which entropy to *expect*. A JPEG is already compressed, so ≈ 7.9 is normal for it. The same number on a file claiming to be text would be a red flag.
- **Strings before entropy.** Readable passages from `strings` and the entropy value give two independent views of "is this plain or packed".
- **Tail is inside the 3 minutes, not saved for when stuck.** Formats end logically before the file ends. A viewer or parser reads up to the end marker and stops.

This is the layered-encapsulation idea from networking. A header says how long the payload is. If more bytes arrive than that length covers, the receiver ignores the surplus, so anything left there is invisible to the intended reader.

#### The real case: `garden.jpg`

This is **picoCTF 2019, "Glory of the Garden"** (Forensics). It is retired and still listed on picoGym.

- The listing gives a 50-point challenge whose attachment is garden.jpg, solved by running strings and grepping for "pico". [github](https://djm89uk.github.io/picogym_f.html)
- One writeup explains that the flag is not in the visible image. It is raw text appended after the image data, and it was the last line strings printed. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Glory-of-the-Garden)
- The writeups I checked print different flag suffixes, which suggests flags are per-instance. I do not quote one, because you should capture your own. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Glory-of-the-Garden)
- **[Unverified]:** I could not download `garden.jpg` here (the sandbox has no network), so I have not hashed or run it. Download it from picoGym, run `sha256sum garden.jpg`, and put the hash in your solve log.

**Practice fixture (labelled as such).** The outputs below are real, but they come from a file I built, not from the challenge.

- `base.jpg` is a stock JPEG that ships inside a TeX Live package. Its sha256 is `fb078fc9…7224df`.
- `blob.bin` is `base.jpg` plus one line of text I appended. Its sha256 is `10241f5a…d04bd` and it is 18,088 bytes.
- The appended line is a canary, not a flag.
- Any JPEG you have works; your offsets will differ.

```bash
# Observed on: Ubuntu 24.04.5 (my sandbox; not the pinned Debian/Kali lab image)
# Packages: xxd 2:9.1.0016-1ubuntu7.20, file 1:5.45-3build1, binutils 2.42-4ubuntu2.10 (provides strings), Python 3.12.3
# In your pinned Debian/Kali container run: dpkg -s xxd file binutils   and record YOUR versions.
cat base.jpg trailer.txt > blob.bin
```

### Step-by-step on `blob.bin`

**Step 1: head.** *Trigger:* any unknown blob. *Rejected:* opening it in an image viewer, because a viewer renders what it can parse and hides the rest. Running `file` first is also rejected as the ground truth. It is a signature-table guess, so use it as a cross-check *after* you have read the bytes.

```bash
# Observed on Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
head -c 48 blob.bin | xxd
```

```
00000000: ffd8 ffe0 0010 4a46 4946 0001 0101 0048  ......JFIF.....H
00000010: 0048 0000 fffe 0013 4372 6561 7465 6420  .H......Created 
00000020: 7769 7468 2047 494d 50ff db00 4300 0101  with GIMP...C...
```

`FF D8 FF E0` is the JPEG start. `4a 46 49 46` at offset 6 spells `JFIF`. The cross-check `file blob.bin` printed `JPEG image data, JFIF standard 1.01 … comment: "Created with GIMP" … 280x140`.  
**H1:** "JPEG/JFIF, 280×140." *Abandon if* the bytes after the magic don't fit that format or `file` disagrees on size.

**Step 2: strings.** *Trigger:* you want to know where readable text sits. *Rejected:* jumping straight to `grep` for a flag pattern. That finds only what you already expect. In triage you want the *shape* of the printable text first.

```bash
# Observed on Ubuntu 24.04.5, binutils 2.42-4ubuntu2.10
strings -n 8 blob.bin | head -5; echo ...; strings -n 8 blob.bin | tail -3
```

```
Created with GIMP
"A$%234a
0PHYwb5kP
 uz2<c>P
24L	s]j$i
...
<[M*YHqF
tsMl-sI=
PRACTICE-FIXTURE: appended after EOI, not a challenge flag
```

Compressed data produces accidental printable runs, so lines like `0PHYwb5kP` are noise. Raising the threshold is what keeps the noise manageable. `-n 8` gave **9** lines and `-n 4` gave **245**. `strings` prints in file order, so the last line is the last readable run in the file. That line is a full English sentence, and it is the only readable thing after the header.  
**H2:** "One readable line at the very end, after compressed data." *Abandon if* it is just more noise on closer reading.

### Step 3 and Step 4

**Step 3: entropy.** *Trigger:* you need to know plain, structured or compressed. Audit this script (reading, not writing, is the skill here). `Counter(b).values()` is the 256-slot byte-frequency count from ch01.it02.

```python
# Observed on Python 3.12.3 (stdlib only)
import sys, math
from collections import Counter
def H(b):
    n = len(b); return -sum(c/n*math.log2(c/n) for c in Counter(b).values())
d = open(sys.argv[1], 'rb').read()
print("whole-file  bytes=%d  H=%.3f" % (len(d), H(d)))
for name, s in (("first 4096", d[:4096]), ("last 4096", d[-4096:])):
    print("%-11s bytes=%d  H=%.3f" % (name, len(s), H(s)))
```

```
whole-file  bytes=18088  H=7.946
first 4096  bytes=4096  H=7.829
last 4096   bytes=4096  H=7.870
```

Near 8 everywhere fits compressed data, and H1 said JPEG, so this *agrees* with H1. Note what it cannot do. The last 4,096 bytes contain the 59-byte text, yet H is still 7.870, so entropy is blind to a trailer this small. Also, a window of $n$ bytes can never exceed $\log_2 n$ bits (64 bytes caps at 6.0), so never compare tiny windows to the 0–8 bands.  
**H3:** "Compressed image data throughout; entropy can't see the end." *Abandon if* the first or last window sits far from the rest (for example about 4.5 against 7.9), which would mean a different kind of data.

**Step 4: tail.** *Trigger:* always. *Rejected:* trusting "it opens fine" as proof that the file ends where it should.

```bash
# Observed on Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
tail -c 96 blob.bin | xxd
```

```
00000000: c71c 71c7 1c71 c71c 71c7 1c71 c71c 71c7  ..q..q..q..q..q.
00000010: 1c71 c71c 71c7 1c71 c71c 71c7 1c71 c71c  .q..q..q..q..q..
00000020: 71c7 1cff d950 5241 4354 4943 452d 4649  q....PRACTICE-FI
00000030: 5854 5552 453a 2061 7070 656e 6465 6420  XTURE: appended 
00000040: 6166 7465 7220 454f 492c 206e 6f74 2061  after EOI, not a
00000050: 2063 6861 6c6c 656e 6765 2066 6c61 670a   challenge flag.
```

`ff d9` (EOI) is followed by printable ASCII. **H4:** "The image ends at `FF D9`, and 59 bytes of readable text sit beyond it."

**Hand versus tool.** Locating the boundary by eye took one command. The tool version is below.

```bash
# Observed on Ubuntu 24.04.5, Python 3.12.3
python3 -c "d=open('blob.bin','rb').read(); i=d.rfind(b'\xff\xd9'); print(i, len(d), len(d)-(i+2))"
# my run printed the equivalent: last FF D9 at offset 18027, file length 18088, bytes after EOI: 59
```

**Carve.** Offset 18027 is the `FF`, so the trailer starts at 18029 (zero-indexed).

```bash
# Observed on Ubuntu 24.04.5 (coreutils tail, dd)
tail -c +18030 blob.bin | xxd | head -3     # +N counts from 1, so 18029 + 1
dd if=blob.bin of=carved.out bs=1 skip=18029 status=none; ls -l carved.out; cmp carved.out trailer.txt && echo IDENTICAL
```

```
00000000: 5052 4143 5449 4345 2d46 4958 5455 5245  PRACTICE-FIXTURE
00000010: 3a20 6170 7065 6e64 6564 2061 6674 6572  : appended after
00000020: 2045 4f49 2c20 6e6f 7420 6120 6368 616c   EOI, not a chal
-rw-r--r-- 1 root root 59 Dec  4 06:30 carved.out
IDENTICAL
```

Triage is recursive. Run the head step on the carved piece, and here it shows plain ASCII.

```svg
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 170" role="img" aria-label="Layout of blob.bin and what each triage step can see">
  <title>(svg_diagram) Layout of blob.bin: JPEG data, EOI marker, trailer, and which triage step sees which part (not to scale)</title>
  <rect x="20" y="50" width="440" height="40" fill="none" stroke="currentColor" />
  <text x="240" y="75" text-anchor="middle" font-size="13" fill="currentColor">JPEG data, offsets 0 to 18026</text>
  <rect x="460" y="50" width="50" height="40" fill="none" stroke="currentColor" stroke-width="3" />
  <text x="485" y="75" text-anchor="middle" font-size="12" fill="currentColor">FF D9</text>
  <rect x="510" y="50" width="170" height="40" fill="none" stroke="currentColor" stroke-dasharray="5 3" />
  <text x="595" y="75" text-anchor="middle" font-size="12" fill="currentColor">trailer, 59 bytes</text>
  <text x="20" y="30" font-size="12" fill="currentColor">1 head: first 48 bytes</text>
  <line x1="20" y1="38" x2="70" y2="38" stroke="currentColor" stroke-width="3" />
  <text x="440" y="30" font-size="12" fill="currentColor">4 tail: last 96 bytes</text>
  <line x1="420" y1="38" x2="680" y2="38" stroke="currentColor" stroke-width="3" />
  <text x="20" y="118" font-size="12" fill="currentColor">3 entropy: one average over all 18,088 bytes (the trailer is under 0.4% of it)</text>
  <text x="20" y="138" font-size="12" fill="currentColor">2 strings: scans everything, but lists only printable runs of 8 or more bytes</text>
  <text x="485" y="108" text-anchor="middle" font-size="11" fill="currentColor">offset 18027</text>
</svg>
```

### Faded Example

Same `blob.bin`. You are given two facts: the file is **18,088 bytes** and the last `FF D9` is at **offset 18027** (zero-indexed). Fill in the blanks *without* looking back.

1. The trailer's first byte is at offset ____.
2. The trailer length is ____ bytes.
3. `tail -c +____ blob.bin` prints just the trailer.
4. `dd if=blob.bin of=out bs=1 skip=____` carves it.
5. Write H4 and one observation that would kill it.

> [!question] Fill the blanks, then open the key  
> Commit to your five answers first.

> [!check]- Answer & Why
>
> 1. **18029.** The marker is two bytes (`FF` at 18027, `D9` at 18028), so the next byte is 18029.
> 2. **59.** 18088 − 18029 = 59.
> 3. **18030.** `tail -c +N` counts from **1**, so it needs one more than the zero-indexed offset.
> 4. **18029.** `dd skip` counts from 0 blocks, and with `bs=1` each block is one byte.
> 5. Example: "JPEG ends at `FF D9`; 59 bytes of readable text follow." Abandon if the carved bytes re-triage to something with a magic number (then it is a second container), or if a later `FF D9` turns up beyond offset 18029.
>
> Blanks 3 and 4 are the off-by-one trap: both tools address the same byte with numbers that differ by 1. My run confirmed both carve routes give the same bytes (`cmp` printed `IDENTICAL`).

### Boundary Conditions & Failure Modes

**The failed path, named.** *Wrong hypothesis:* "Entropy 7.946 means this is encrypted. Hunt for a key." The head magic and `file` kill it. A JPEG is already compressed, so ~7.9 is its normal value. *Second wrong hypothesis:* "The image is the whole file, so the payload must be in the pixels." The 59 bytes after `FF D9` kill that. *Time-sink version:* 10 minutes on the head and never looking at the last 64 bytes.

**Two misconceptions refuted.**

- *"The interesting content is at the start."* Here the only readable payload is at the very end.
- *"Triage means trying encodings until one works."* None of the four steps attempts a decode. Each one yields a hypothesis, and the decoding that follows comes afterwards. CyberChef's Magic mode skips the hypotheses and so skips the skill you are building. Whenever you use it, decode the same thing once by hand and once by tool, then state which was faster and why.

| Situation | What breaks | Do this |
| --- | --- | --- |
| Trailer longer than the tail window | `FF D9` is not in the last 96 bytes, so your eyes miss the boundary | Use the `rfind` script instead of the eye |
| Trailer itself contains `FF D9` bytes | `rfind` returns a position inside the trailer | Treat it as a hypothesis and run `xxd` on what follows |
| Magic is not at offset 0 | Head shows no known signature | Check known non-zero offsets (tar's `ustar` is at 257) before declaring "unknown" |
| Text stored with a `00` between letters | Default `strings` shows nothing | Look for the `00` pattern in the `xxd` gutter |
| Tiny entropy windows | Capped at $\log_2 n$ | Use only the whole file or windows of ≥ 4,096 bytes |

**Stop-and-retriage trigger (write it down first).** Restart from `xxd` if the readable `strings` lines account for much of the file but entropy is ≥ 7.5. That contradiction means your format hypothesis is wrong. In this fixture the strings were noise, not readable text, so there is **no** contradiction.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (≤ 10 minutes, week-1 budget)  
> Take any JPEG. Append **300 random bytes** with `head -c 300 /dev/urandom >> test.jpg` (rename the copy first). Run all four steps and write one hypothesis per step. Then locate the trailer start twice, once by eye from `tail -c 96 | xxd` and once with the `rfind` one-liner, and write which was faster and why.

> [!check]- Answer & Why  
> Expect these results from the reasoning, not from a recorded run.
>
> - Head and `file` still say JPEG.
> - `strings -n 8` will most likely show nothing new at the end, since random bytes rarely form 8-character printable runs.
> - Entropy stays near 7.9 and cannot see 300 bytes.
> - **Tail is where it breaks.** 300 random bytes means `FF D9` is *not* in the last 96, so the eye route fails and `rfind` wins. With a trailer under about 90 bytes (the fixture's 59) the eye route is faster, since it is one command and no script.
> - `rfind` should give a trailer of exactly 300 bytes, apart from a small chance (about 0.5%) that the random bytes contain `FF D9` themselves.
>
> The lesson is that the tool wins when the window assumption fails, and by-eye wins when it holds.

> [!question] Transfer (real artifact)  
> **picoCTF 2019 "extensions"** is a retired 2019 Forensics challenge worth 150 points. As I recall it, the attachment is named `flag.txt`, which I have **not** verified. If it is not text, which of the four steps kills "it's a text file" first, and what exact bytes would you expect to see? [github](https://github.com/jon-brandy/CTF-WRITE-UP)

> [!check]- Answer & Why  
> **Step 1** kills it first. A file named `.txt` can hold any bytes, and the extension is only a label. If it is a PNG, `head -c 48 | xxd` shows `89 50 4E 47 0D 0A 1A 0A`. Your written hypothesis would be "PNG, mislabelled", and you would abandon it if the first 8 bytes were anything else. `file` is only the cross-check. This mirrors the "extension vs content" idea from ch01.it01: trust the bytes you read, not the name.

### Retention Anchors

**Decision triggers**

| Trigger | Action |
| --- | --- |
| Unknown blob | `head -c 48 | xxd`, then write H1 |
| Any "it opens fine" claim | Still run `tail -c 96 | xxd` |
| Entropy near 8 | Interpret it using the format from step 1 |
| Printable run at the end | Treat it as a trailer candidate and locate the end marker |
| Two hypotheses contradict | Restart from `xxd` |

**Timebox (novice).** Week 1: head 2 + strings 3 + entropy 3 + tail 2 = 10 minutes. Target: 0:30 + 0:45 + 1:00 + 0:45 = 3 minutes. If any step runs over twice its budget, record what you have and move on.

**Solve-log line:** `blob | sha256 | step | observation | hypothesis | kills-it-if`.

**Invariants**

- File type is a property of the bytes, not the name.
- A format ends where its end marker says. A file can end later.
- `strings` order equals file order.

**Error traps**

- `tail -c +N` is 1-indexed and `dd skip` is 0-indexed.
- Don't trust entropy on tiny windows.
- Don't read a noise line as text.
- Don't use Magic mode in place of a hypothesis.

*Next:* ch02.it01, where hex and percent-encoding appear as printable stand-ins for bytes.

## Chapter 1 Synthesis: Triage: What Is This Blob?

> [!note] Provenance and labels  
> **Source scope:** This sheet uses only the three unit anchors you supplied. The provenance note in the entropy unit was cut off mid-sentence ("`xz-util`…"), so I did not complete it.  
> **[Unverified]** All `file`, `xxd` and `xz` wording and package versions on the pinned Debian/Kali lab image. The anchors say the entropy values were measured on Ubuntu 24.04.5 only.  
> **Scenario numbers:** Offsets, file sizes and entropy readings in the practice problems are invented for practice. They are not measurements. The only measured values used are 7.18, 7.96 and 7.484, which come from your anchors.

### Cross-Unit Mental Model Map

Read the diagram top to bottom. The left spine is the procedure (Unit 3), the signature branch is Unit 1, and the entropy branch is Unit 2.

```mermaid
flowchart TD
    A["Unknown blob"] --> B["head -c 48 | xxd"]
    B --> C["Signature table: offset, pattern, label (file 1)"]
    C -->|"match at 0 or 257"| D["H1: hypothesis only (match is not valid)"]
    C -->|"no match at 0 or 257"| R["Stop and re-triage"]
    D --> E["strings (order = file order)"]
    E --> F["Whole-file entropy H"]
    F --> G["Interpret H using the format from H1"]
    G --> T["tail -c 96 | xxd"]
    D --> T
    T -->|"printable run at end"| U["Trailer candidate: find the end marker"]
    U --> V["Format ends at the marker; file may end later"]
    V --> W["Carve: tail -c +N (1-indexed) or dd skip (0-indexed)"]
    X["Compressor or cipher"] -->|"flattens histogram"| Y["H rises toward 8"]
    Y -->|"consistent with, never evidence of"| Z["Encryption"]
    Q["Lopsided histogram (zeros, 0xff, padding)"] -->|"pushes H down"| L["Low H does not prove text"]
    M["Mixed blob"] -->|"whole-file average"| N["Lands mid-band, hides regions"]
    N -->|"band 5.5-7.5 = trigger"| R
    G -.->|"two hypotheses contradict"| B
    R -.-> B
    W --> S["Solve-log: blob | sha256 | step | observation | hypothesis | kills-it-if"]
```

**Why the map has this shape.** The order matters because each step is only interpretable using the one before it. Entropy ("near 8") has no meaning until step 1 gives you a format, and the tail check matters only once you know what a clean ending looks like.

### Side-by-Side Discrimination Table

| Pair | Reach for **A** when… | Reach for **B** when… | Failure mode of mixing them up |
| --- | --- | --- | --- |
| **Magic number** vs **extension** | A: deciding what the bytes are. | B: reading what someone typed on the name. | Trusting `report.pdf` that starts `50 4B 03 04`. File type belongs to the bytes, not the name. |
| **Signature match** vs **validity** | A: forming H1 ("this looks like format X"). | B: confirming the structure holds, by checking the next field and the tail. | Treating a match as proof. A matching header says nothing about the rest of the file. |
| **Offset 0** vs **offset 257** | A: nearly every signature in your table. | B: tar, where "ustar" sits at 257. | Checking only the start and missing tar. "Offset 0" does not mean "always 0". |
| **ZIP** vs **DOCX** | A: naming the container the signature proves. | B: naming the specific document type, which needs more evidence than the first four bytes. | Calling it DOCX from `50 4B 03 04` alone. |
| **Head** vs **tail** | A: identifying the format (`head -c 48`). | B: checking the ending and anything appended (`tail -c 96`). | Believing "it opens fine" and skipping the tail. |
| **Format end** vs **file end** | A: where the end marker says the format stops. | B: where the file actually stops. | Assuming the file stops where the format does, and missing a trailer. |
| **High H** vs **"encrypted"** | A: "consistent with compressed, encrypted or random". | B: only after step 1 gives a format that explains the number. | Writing "encrypted" in the log. High H is consistent with encryption, never evidence of it. |
| **Low H** vs **"text"** | A: "histogram is lopsided". | B: only if `strings` and `xxd` confirm readable bytes. | Zeros, `0xff` or padding drag H down regardless of meaning. |
| **Whole-file H** vs **windowed H** | A: a quick first read of a roughly uniform blob. | B: a blob with a mid-band (5.5–7.5) reading, where you need to see regions. | Reading an average as a description of any one region. |
| **Window 256 B** vs **4,096 B** | A: only as a rough baseline, since random reads about 7.18. | B: a steadier baseline, since random reads about 7.96. | Comparing numbers from different window sizes. Under about 256 bytes, $H \le \log_2 n$ makes the number unreadable. |
| **`tail -c +N`** vs **`dd skip`** | A: N counts from 1. | B: skip counts from 0. | An off-by-one when carving. |
| **`strings` run** vs **text** | A: a long printable run, which is a candidate. | B: a short noise line, which is not text. | Reading a noise line as text. |

### Interleaved Practice Set

> **Prerequisite checkpoint before you start.** Without looking back, can you (1) recite the signature for PNG, ZIP, gzip and ELF, (2) say what $H$ measures and its range, and (3) name the four steps in order? If any answer is shaky, go back to that unit first. A shaky foundation is usually why the problems below feel confusing.

> [!question] **Problem 1: The mislabeled report**  
> A teammate hands you `report.pdf`. `head -c 48 | xxd` begins `50 4B 03 04`. Whole-file entropy reads near 8. They say: "It's a PDF, and the high entropy means it's encrypted." Write your H1, say what the entropy does and doesn't tell you, and name your next step.

> [!check]- Answer & Why
>
> - **H1:** a ZIP container. The first bytes match ZIP's `50 4B 03 04`, while a PDF would start with "%PDF-". The extension is a typed label and the magic number names the format, so the bytes win.
> - **Entropy:** near 8 is consistent with compressed content, and a ZIP is a compressed container. That explains the number without invoking encryption. High H is consistent with encryption but is never evidence of it.
> - **Next step:** the next field is the evidence, so read further into the structure. Still run `tail -c 96 | xxd`, then log it: `report.pdf | <sha256> | head | 50 4B 03 04 | H1 = ZIP | kills-it-if next field is not a valid ZIP structure`.
> - **Why this combines units:** Unit 1 (extension vs magic, match → hypothesis) decides how Unit 2's number is read, under Unit 3's ordering.

> [!question] **Problem 2: The valid PNG with a strange number**  
> `flag.png` starts `89 50 4E 47`. Whole-file entropy is 7.484. A teammate says: "That's in the 5.5–7.5 mixed band, so it can't be a plain PNG, or it's corrupt." Meanwhile `strings` shows a long printable run in the last 100 bytes of the file. What do you conclude, and what do you do about the printable run?

> [!check]- Answer & Why
>
> - **The band is a trigger, not a verdict.** The anchor's own example is that `flag.png` at 7.484 is a valid PNG. Re-triage means look closer, not declare corruption.
> - **A match is a hypothesis, and so is "valid".** Neither the header nor the number settles whether the structure is intact.
> - **The printable run at the end is a trailer candidate.** Find the PNG's end marker. The format ends where its marker says, and the file may end later.
> - **Order of work:** keep the signature check first, since entropy is blind to order and meaning. Then run `tail -c 96 | xxd` even though "it opens fine" (that claim always triggers a tail check).
> - **Why this combines units:** the band logic (Unit 2), the trailer rule (Unit 3) and match ≠ valid (Unit 1) all apply at once.

> [!question] **Problem 3: The tiny sample**  
> You get a 200-byte blob. It has no signature match at offset 0, and you can't find "ustar" at offset 257. Entropy over the whole blob reads 6.9. A teammate says it is "high, probably encrypted." What is wrong with this reasoning, and what do you do?

> [!check]- Answer & Why
>
> - **The 257 check is vacuous.** A 200-byte file has no byte at offset 257, so the absence of "ustar" there tells you nothing. Don't count it as a negative result.
> - **The entropy number is unreadable.** Under about 256 bytes, $H \le \log_2 n$. Here $\log_2 200 \approx 7.64$, so 6.9 is bounded by sample size, not by the data's nature. Also, 6.9 sits in the 5.5–7.5 band, which is a trigger, not a verdict.
> - **No match at 0 or 257 means stop and re-triage.** Use `strings` (order equals file order, and a noise line is not text) and `xxd` on the whole blob, since it is small enough to read directly. Record each observation with a "kills-it-if" condition.
> - **Why this combines units:** the boundary condition (Unit 2), the offset rule (Unit 1) and the stop-and-restart rule (Unit 3).

> [!question] **Problem 4: The overrunning timebox**  
> You're on step 3 (entropy). Your novice budget for that step is 1:00 and you're at 3:00 with an unclear reading. A teammate says to skip `head` next time because `file` already told them the type. What do you do now, and how do you answer the teammate?

> [!check]- Answer & Why
>
> - **Now:** the budget is 1:00, and the rule is that a step running over twice its budget gets recorded and left. At 3:00 you are past 2:00, so write down what you have (value, window size, caveats) and move on to `tail`.
> - **To the teammate:** `file(1)` is a table of (offset, pattern, label). A match gives a hypothesis, and the evidence is the next field. Using `file`'s output in place of your own H1 from `xxd` is the "Magic mode in place of a hypothesis" trap. Also, `file`'s wording can differ across images, which is [Unverified] on the pinned Debian and Kali image per the provenance note.
> - **Why this combines units:** the timebox (Unit 3) interacts with the entropy limits (Unit 2) and with `file` as a signature table (Unit 1).

### Novel Transfer Challenge

> [!question] **The two-part blob**  
> You receive `capture.bin`, 40,000 bytes. Scenario facts:
>
> - `head -c 48 | xxd` begins `89 50 4E 47`.
> - Whole-file entropy is 6.9. The teammate who ran it says it is "between text and random, so probably half-encrypted."
> - You locate the PNG's end marker. Its **last byte is at 0-indexed offset 11,999**.
> - The bytes immediately after begin `50 4B 03 04`.
>
> (a) What is your H1, and what are your next two hypotheses? (b) Why does 6.9 not describe either part? (c) Write two commands that carve out everything after the PNG, one with `tail` and one with `dd`. (d) Write the solve-log line for the second part.

> [!check]- Answer & Why  
> **(a)** H1 is a PNG (signature `89 50 4E 47`, a hypothesis only until the next field and tail agree). The format ends where its end marker says, and the file continues. So H2 is that the remaining 28,000 bytes (40,000 − 12,000) start a ZIP (`50 4B 03 04`). Treat that, too, as a hypothesis that the next field must confirm. H3 is a trailer: ZIP ≠ DOCX, so the container type is the most you can claim yet.
>
> **(b)** A whole-file $H$ is an average, so a mixed blob lands in the middle and hides its regions. 6.9 is in the 5.5–7.5 band, which triggers re-triage and does not give a verdict. "Half-encrypted" is unsupported: high H is consistent with encryption but not evidence of it, and the signatures already offer a simpler explanation (two formats concatenated). To see regions, compute entropy over windows rather than the whole file, keeping window size fixed for comparison, since window size changes the baseline.
>
> **(c)** The PNG occupies bytes 0 through 11,999, which is 12,000 bytes. The remainder starts at 0-indexed offset 12,000.
>
> - `tail -c +12001 capture.bin > rest.bin` (`tail -c +N` is **1-indexed**, so offset 12,000 becomes N = 12,001).
> - `dd if=capture.bin of=rest.bin bs=1 skip=12000` (`dd skip` is **0-indexed**).
> - Check both agree and that `head -c 4 rest.bin | xxd` shows `50 4B 03 04`. The two index conventions are the classic off-by-one trap.
>
> **(d)** `capture.bin (tail part) | <sha256 of rest.bin> | head of carved part | 50 4B 03 04 at offset 12000 | H2 = ZIP container | kills-it-if next field is not a valid ZIP structure`.
>
> **Which units combined:** signatures at a non-zero offset and match ≠ valid (Unit 1), an averaged mid-band entropy that hides regions (Unit 2), and end-marker versus file-end plus 1- versus 0-indexed carving, recorded in the solve-log (Unit 3).


# Printable Encodings: Bytes in Disguise

## Hex and Percent-Encoding as Transport

## Hex and Percent-Encoding as Transport

### Advance Organizer

**Where you are:** Chapter 2, Unit 9. Chapter 1 taught you to read raw bytes. Chapter 2 covers *printable encodings*: ways to write arbitrary bytes using only characters that survive an email, a URL, or a chat window.

**Prerequisites, one line each:**

- *Hex, binary, ASCII, xxd (ch00.it02):* one byte is two hex digits (two 4-bit nibbles), and ASCII maps byte values `0x20`–`0x7e` to printable characters.
- *Bytes in Python (ch00.it03):* `bytes.fromhex()` and `.hex()` convert between hex text and bytes, and indexing a `bytes` object gives an `int`.

**Problem this unit solves:** you are handed a blob of text that looks like noise. You must decide in seconds whether it is hex, then decode it, and know when your decoder is lying to you.

**New terms:**

- **Transport encoding:** a way of writing bytes as safe printable characters so they can travel through text-only channels. Nothing is hidden or secured; the bytes are just dressed up.
- **Alphabet:** the set of characters an encoding is allowed to use. Hex uses 16 of them: `0-9`, `a-f`, `A-F` (decoders ignore case).
- **Percent-encoding:** a way to write only some bytes as `%` plus two hex digits.

**Timebox:** 20 minutes for a novice. **Stop and re-triage if** the string has an odd length. It is then not clean hex, so check for truncation or a prefix.

> [!question] Entry Prediction  
> The string `666f6f626172` is 12 characters long. (1) How many bytes do you expect it to decode to, and why? (2) If you feed it to a *base64* decoder instead, do you expect an error?

> [!check]- Answer & Why  
> (1) **6 bytes.** Each byte is two nibbles, and each nibble is one hex character, so bytes = characters ÷ 2.  
> (2) **No error.** Every hex character is also a legal base64 character, so a base64 decoder accepts the string and returns different bytes. "The decoder ran" says nothing about what the input really was. You will see this below.

### Concrete-to-Abstract Model

**Concrete case:** the test vector in RFC 4648 §10 (the public standard that defines these encodings). The ASCII text `foobar` is written in hex as `666F6F626172`. The RFC prints uppercase, and lowercase decodes identically. [Verified: recalled RFC test vector; the decode is confirmed by the tool run below.]

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 270" role="img" aria-label="(svg_diagram) Each byte splits into two nibbles; each nibble becomes one hex character; percent-encoding adds a % marker before the same two characters">  
<title>(svg_diagram) Byte → two nibbles → two hex characters, and the %XX variant</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5" font-family="monospace" font-size="15">  
<text x="140" y="30" text-anchor="middle" fill="currentColor" stroke="none">'f' = byte 0x66</text>  
<rect x="20" y="45" width="120" height="36" /><rect x="140" y="45" width="120" height="36" />  
<text x="80" y="68" text-anchor="middle" fill="currentColor" stroke="none">0110</text>  
<text x="200" y="68" text-anchor="middle" fill="currentColor" stroke="none">0110</text>  
<line x1="80" y1="81" x2="80" y2="119" marker-end="url(#ah)" /><line x1="200" y1="81" x2="200" y2="119" marker-end="url(#ah)" />  
<rect x="55" y="121" width="50" height="36" /><rect x="175" y="121" width="50" height="36" />  
<text x="80" y="145" text-anchor="middle" fill="currentColor" stroke="none">6</text>  
<text x="200" y="145" text-anchor="middle" fill="currentColor" stroke="none">6</text>

```
<text x="480" y="30" text-anchor="middle" fill="currentColor" stroke="none">'o' = byte 0x6f</text>
<rect x="360" y="45" width="120" height="36" /><rect x="480" y="45" width="120" height="36" />
<text x="420" y="68" text-anchor="middle" fill="currentColor" stroke="none">0110</text>
<text x="540" y="68" text-anchor="middle" fill="currentColor" stroke="none">1111</text>
<line x1="420" y1="81" x2="420" y2="119" marker-end="url(#ah)" /><line x1="540" y1="81" x2="540" y2="119" marker-end="url(#ah)" />
<rect x="395" y="121" width="50" height="36" /><rect x="515" y="121" width="50" height="36" />
<text x="420" y="145" text-anchor="middle" fill="currentColor" stroke="none">6</text>
<text x="540" y="145" text-anchor="middle" fill="currentColor" stroke="none">f</text>

<text x="320" y="182" text-anchor="middle" fill="currentColor" stroke="none">1 byte → 2 characters, so hex text is always 2× the byte count (even length)</text>
<line x1="20" y1="195" x2="620" y2="195" stroke-dasharray="4 4" />

<text x="20" y="232" fill="currentColor" stroke="none">space = byte 0x20</text>
<line x1="170" y1="228" x2="235" y2="228" marker-end="url(#ah)" />
<rect x="245" y="210" width="40" height="36" /><rect x="285" y="210" width="40" height="36" /><rect x="325" y="210" width="40" height="36" />
<text x="265" y="233" text-anchor="middle" fill="currentColor" stroke="none">%</text>
<text x="305" y="233" text-anchor="middle" fill="currentColor" stroke="none">2</text>
<text x="345" y="233" text-anchor="middle" fill="currentColor" stroke="none">0</text>
<text x="385" y="226" fill="currentColor" stroke="none">% = escape marker;</text>
<text x="385" y="244" fill="currentColor" stroke="none">"2 0" = the same hex pair</text>
```

</g>  
</svg>

**The invariant:** a byte is a number from 0 to 255, and two hex characters can name exactly that range ($16 \times 16 = 256$ values). Hex does not change the bytes. It spells them out. Percent-encoding uses the same spelling but applies it *selectively*: bytes that are safe stay as they are, and bytes that are not get a `%` in front of their two hex digits.

### Worked → Faded Practice + Misconception Repair

#### Worked example: RFC 4648 `foobar`

**Artifact in hand:** `666f6f626172`.

**Step 1: Fingerprint it.**

- Every character is in `[0-9a-fA-F]`.
- The length is 12, which is even.
- Both conditions hold, so the string is a candidate for hex.

**Step 2: Decide.**

| Candidate | Verdict | Why |
| --- | --- | --- |
| Hex | **Try first** | The alphabet and even length fit, and a hex decode is cheap to check. |
| Base64 | Rejected as first guess | Hex digits are a subset of its alphabet, so it would "succeed" on this string even if it were wrong. |
| Plain text | Rejected | The string is printable, but a decode that yields readable text is the test of the hex hypothesis. |

**Step 3: Decode by hand.** Split into pairs: `66 6f 6f 62 61 72`. Use the ASCII anchor that `0x61` is `a`, so `0x6N` is the N-th letter.

- `66` is the 6th letter, `f`.
- `6f` is the 15th letter, `o`.
- `62` is `b`.
- `61` is `a`.
- `72`: `0x70` is `p`, so `0x72` is `r`.

Result: `foobar`.

**Step 4: Decode by tool.**

```bash
# Base image: Debian stable (pinned lab image). Package: xxd (record version: dpkg -s xxd)
echo -n 666f6f626172 | xxd -r -p | xxd
```

```text
00000000: 666f 6f62 6172                           foobar
```

```python
# Base image: Debian stable. Package: python3 (record version: dpkg -s python3)
print(bytes.fromhex('666f6f626172'))
```

```text
b'foobar'
```

[Verified: observed on Ubuntu 24.04.5, Python 3.12.3, xxd 2:9.1.0016-1ubuntu7.20. I did not run these on a Debian stable image; the output is byte-deterministic, so I expect it to match. [Inference]] Record your own `dpkg -s` versions in your solve log.

**Step 5: Which was faster, and why?**

- By hand, cost scales with length: each byte needs one lookup and one composition.
- By tool, there is a fixed cost to type the command, then near-zero per byte.
- So **hand wins below about 8 bytes and the tool wins beyond that.** [Inference: heuristic crossover; time yourself and log your own number.]
- Do not hand the decode to CyberChef's "Magic" operation. It would return an answer without teaching you why it is hex.

#### The failed path

```python
# Base image: Debian stable. Package: python3 (stdlib base64)
import base64
print(base64.b64decode('666f6f626172'))
```

```text
b'\xeb\xae\x9f\xe9\xfe\xb6\xeb^\xf6'
```

[Verified: observed, same environment as above.]

- The decoder returned 9 bytes with no error. Why it takes 9 instead of 6 is the subject of the next unit.
- Eight of the nine bytes fall outside the printable range `0x20`–`0x7e`.
- **Evidence that kills the base64 hypothesis:** the hex decode gives clean printable text and the base64 decode gives binary garbage. Choose by whether the *output* is meaningful, not by whether the decoder complained.

> [!question] Faded Step: Percent-encoding, by hand then by tool  
> This path comes from CVE-2021-41773, an Apache HTTP Server 2.4.49 path-traversal bug where `.%2e` slipped past a filter looking for `..`. [Unverified: recalled from memory, not re-fetched; confirm on NVD.] You are only *decoding* the string:
>
> `/cgi-bin/.%2e/.%2e/etc/passwd`
>
> (a) Decode it by hand. `0x2e` is the ASCII character just before `/` (`0x2f`). (b) Then decode `%2e%2E%252e` by hand, **one pass only**. (c) Log which was faster, hand or tool, and why.

> [!check]- Answer & Why  
> (a) `/cgi-bin/../../etc/passwd`. `%2e` is byte `0x2e`, which is `.`, so `.%2e` becomes `..`. I ran the four-segment form of this path through Python's `urllib.parse.unquote` and it gave `/cgi-bin/../../../../etc/passwd`. [Verified: observed.]  
> (b) `..%2e`. Hex case does not matter, so `%2e` and `%2E` both give `.`. But `%25` decodes to a literal `%`, and the `2e` after it stays as plain text. [Verified: observed in the same Python run.] A second pass would turn that into `.`. Decode once, then re-check the result for more `%XX`.  
> (c) For a handful of triplets, hand wins because there is no setup cost. For a long encoded URL, the tool wins for the same fixed-versus-per-byte reason as in Step 5.

#### Misconception repair

**"If a decoder runs without error, the input was that encoding."** The base64 run above is the counterexample. The tool also fails *quietly* in the other direction:

```bash
# Base image: Debian stable. Package: xxd
echo -n 666f6f62617 | xxd -r -p | xxd
```

```text
00000000: 666f 6f62 61                             fooba
```

[Verified: observed, same environment.] This string is 11 characters long, and `xxd -r -p` returned `fooba` with no error, silently dropping the trailing `7`. Python's `bytes.fromhex` refuses the same input with `ValueError: non-hexadecimal number found in fromhex() arg at position 11`. [Verified: observed.] Treat an odd length as your stop-and-re-triage trigger, because some tools will not warn you.

**"Percent-encoding is a separate scheme unrelated to hex."** It is the same two-hex-digits-per-byte spelling, with `%` as an escape marker so a decoder can tell encoded bytes from literal characters. Because `%` is itself the marker, a literal percent sign must be written `%25`, which is why `%252e` decodes to `%2e` in one pass.

Encoding shows the "selective" part:

```python
# Base image: Debian stable. Package: python3 (stdlib urllib.parse)
from urllib.parse import quote
print(quote('100% a/b?c=d e'))
```

```text
100%25%20a/b%3Fc%3Dd%20e
```

[Verified: observed.] The `%`, space, `?` and `=` bytes (`0x25`, `0x20`, `0x3f`, `0x3d`) got escaped, while letters, digits and `/` stayed as they were. Which bytes get escaped depends on the encoder; this function keeps `/` by default. [Verified: observed.]

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Causal explanation.** A teammate says: "`xxd -r -p` didn't error, so the blob must be valid hex." Using the alphabet and length fingerprint, explain in two sentences what is wrong with that reasoning and what they should have checked first.
>
> **Novel application.** (A) Decode `%48%65%6c%6c%6f%2520W` by hand, one pass only. Anchors: `0x41` is `A` and `0x61` is `a`. (B) You receive `48656c6c6f2`. Decode what you can by hand, say what the leftover character tells you, and name your next action.

> [!check]- Answer & Why  
> **Causal.** Tool success only means the input was accepted, and a decoder can accept input that is not what it claims to be, or silently drop a dangling nibble. The check that matters comes *before* decoding: is every character in `[0-9a-fA-F]` and is the length even? Afterwards, check that the output is meaningful.
>
> **(A)** `0x48` is `H` (`A`=`0x41`, so `0x48` is 7 letters on). Then `65`=`e`, `6c`=`l`, `6c`=`l`, `6f`=`o`. `%25` is `%`, and `20W` stays literal. One pass gives `Hello%20W`. A second pass would give `Hello W`, but you decode only as many times as the evidence supports. [Verified by hand against the ASCII table; I did not run this specific string.]
>
> **(B)** The 11-character length is odd, so this is not clean hex. The first 10 characters are `48 65 6c 6c 6f`, which is `Hello`. The leftover `2` is half a byte: it could be the start of any `0x2_` byte (space, punctuation) and cannot be recovered. [Inference: truncation is the likeliest cause, but a stray prefix or suffix is also possible.] Next action: do not trust the tool's output as the whole message. Look at the source for a truncated copy, and keep the clean `Hello` as a partial result in your solve log.

### Retention Anchors

**Core primitives**

- Hex: one byte is two hex characters, so n bytes become 2n characters.
- Hex fingerprint: only `[0-9a-fA-F]`, and the length is even.
- Percent-encoding: `%` plus two hex digits, applied only to the bytes that need escaping.
- Decision rule: an even-length, hex-only string gets a hex decode first, and base64 is not the first guess.

**Causal edges**

- Two characters name 256 values, so a hex pair can spell any byte.
- Hex digits are a subset of the base64 alphabet, so a base64 decoder accepts hex text and returns garbage.
- `%` is the escape marker, so a literal `%` must itself be written `%25`.
- Hand cost scales per byte while tool cost is mostly fixed, so hand decoding wins on short strings.

**Boundary conditions**

- Odd length means stop and re-triage, because the string is truncated or carries a prefix.
- Decode once, then re-inspect. Do not loop the decoder until it stops complaining.
- Verify with output meaning (printable text or a known header), never with "no error".

## Base64: Six-Bit Regrouping, Padding, Alphabet Variants

## Base64: Six-Bit Regrouping, Padding, Alphabet Variants

### Advance Organizer

**Where you are.** Chapter 2/7 (Printable Encodings: Bytes in Disguise), unit 10/29. Two refreshers:

- **Hex (ch02.it01):** it writes every byte as two characters from `[0-9a-fA-F]`, so the text is exactly twice as long as the bytes.
- **xxd (ch00.it02):** it shows bytes as offset, hex columns and an ASCII gutter.

**Problem this unit solves.** Text-only channels such as HTTP headers, URLs, JSON strings and email bodies cannot carry raw bytes. Hex works but doubles the size. Base64 carries the same bytes in 4/3 of the size, and you have already met it inside `Authorization: Basic`. Three new ideas:

- **regrouping:** re-cutting the same bits into different-sized pieces
- **padding:** filler `=` characters added at the end
- **alphabet variant:** a different list of allowed symbols

Two terms first: an *alphabet* is the fixed list of symbols an encoding may use, and an *index* is a number 0–63 that picks one symbol from that list.

**Lab record.** Every output below was captured in one environment.

| Item | Value |
| --- | --- |
| Image the outputs came from | Ubuntu 24.04.5 LTS sandbox, **not** your pinned Debian/Kali image |
| Packages | `coreutils 9.4-3ubuntu6.3` (`base64 (GNU coreutils) 9.4`), `xxd` (version not recorded), Python 3.12.3 |
| Your action | Re-run in your pinned container and record `dpkg -s coreutils | grep Version`. [Unverified] whether error wording and partial-output behaviour are identical on Debian stable or Kali; compare. |
| Licensed tools | None needed. CyberChef is deliberately not used (rule below). |
| Artifacts | RFC 4648 §9–§10 samples, the RFC 7617 Basic-auth example and the RFC 7515 App. A.1 JWS sample. These are public standards samples. No CTF challenge is cited because I did not verify a specific retired one. |

**Timebox (novice): 35 min.** Spend about 10 on the prediction and model, 15 on the hand work, and 10 on the tool run and exit check.

**Stop and re-triage if** any of these happen:

- `-` or `_` appears.
- Length mod 4 is not 0.
- A character falls outside the alphabet.
- The decoder errors.

> [!question] Entry Prediction  
> `foobar` is 6 bytes, which is 12 hex characters. Before reading on, predict:  
> (a) How many base64 characters will `foobar` become?  
> (b) For the 4-byte string `foob`, will the output length be a multiple of 4? Explain using bit counts.

> [!check]- Answer & Why  
> (a) 8 characters, versus 12 for hex. (b) Yes, 8 characters, ending in `==`.  
> 6 bytes is 48 bits, which is exactly 8 groups of 6 bits. 4 bytes is 32 bits, which is 5 full 6-bit groups plus 2 leftover bits. Those 2 bits become a 6th symbol, filled out with zeros. `==` then pads the output to a multiple of 4.  
> The observed outputs are `Zm9vYmFy` and `Zm9vYg==` (Block 1 below).

### Concrete-to-Abstract Model

**Concrete.** Here are the real bytes of `foobar`:

```bash
# env: Ubuntu 24.04.5 | xxd (version not recorded)
printf 'foobar' | xxd
```

```text
00000000: 666f 6f62 6172                           foobar
```

Take the first three bytes, `66 6f 6f`, which is 24 bits. Read them as three 8-bit groups, or as four 6-bit groups. It is the same bits cut differently:

`01100110 01101111 01101111` is `011001 100110 111101 101111`

| 6-bit group | 011001 | 100110 | 111101 | 101111 |
| --- | --- | --- | --- | --- |
| index | 25 | 38 | 61 | 47 |
| symbol | Z | m | 9 | v |

**Representational: the table.** Standard base64 maps indices 0–25 to A–Z, 26–51 to a–z, 52–61 to 0–9, 62 to `+` and 63 to `/`. `=` is a 65th symbol reserved for padding. So `Z` is 25, `m` is 26+12 = 38, and `9` is 61. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

**Abstract: why 3 becomes 4.** One symbol carries 6 bits because $2^6 = 64$. One byte carries 8. 24 is the smallest bit count that both 6 and 8 divide evenly, so 3 bytes map to 4 symbols. The RFC describes exactly this: 24-bit input groups become 4 characters. The output length is $4\lceil n/3\rceil$ for $n$ input bytes. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

> [!note] Why the output looks scrambled  
> A symbol's six bits straddle byte boundaries. For example, `m` (100110) is the last 2 bits of `f` plus the first 4 bits of `o`. Each symbol therefore depends on two neighbouring bytes, and nothing in the text resembles the input. That is why `foo` comes out as `Zm9v`.

**Padding is the leftover.** When the final group has only 8 or 16 bits, zero bits are added on the right to complete 6-bit groups, then `=` fills the output to a multiple of 4. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

| $n \bmod 3$ | leftover bits | symbols from last group | `=` | RFC 4648 §10 example |
| --- | --- | --- | --- | --- |
| 0 | 0 | 4 | 0 | `foo` → `Zm9v` |
| 1 | 8 | 2 | 2 | `foob` → `Zm9vYg==` |
| 2 | 16 | 3 | 1 | `fooba` → `Zm9vYmE=` |

The number of `=` is $(3 - n \bmod 3) \bmod 3$. So `=` records $n \bmod 3$.

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 (base64)
for s in f fo foo foob fooba foobar; do printf '%-7s -> ' "$s"; printf '%s' "$s" | base64; done
```

```text
f       -> Zg==
fo      -> Zm8=
foo     -> Zm9v
foob    -> Zm9vYg==
fooba   -> Zm9vYmE=
foobar  -> Zm9vYmFy
```

These match the RFC 4648 §10 test vectors (Block 1). [ietf](https://www.ietf.org/rfc/rfc4648.txt)

**Alphabet variants.** The URL-and-filename-safe alphabet is identical except for the last two symbols: index 62 is `-` instead of `+`, and index 63 is `_` instead of `/`. The RFC names it base64url and says it should not be called plain "base64". The reason connects to ch02.it01: `+` (0x2B), `/` (0x2F) and `=` (0x3D) are awkward inside URLs and file names. The RFC notes that `=` is usually percent-encoded in a URI, or skipped when the data length is known. [www.ietf.org +2](https://www.ietf.org/rfc/rfc4648.txt)

**Spiral link: bytes in Python (ch00.it03).** Read and audit this excerpt. Indexing `bytes` gives ints, `<<` places each byte, and `& 63` is a mask keeping 6 bits.

```python
# env: Ubuntu 24.04.5 | Python 3.12.3 (excerpt of the script I ran)
T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
b = b"foo"
n = (b[0] << 16) | (b[1] << 8) | b[2]
idx = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63]
print(hex(n), idx, "".join(T[i] for i in idx))
```

```text
0x666f6f [25, 38, 61, 47] Zm9v
```

### Worked -> Faded Practice + Misconception Repair

#### Worked Example 1: decode `Zm9vYmFy` by hand, then by tool

The blob is the RFC 4648 §10 vector for `foobar`.

**Step 1: decide before decoding.**

- *Trigger:* 8 printable characters.
- *Length check:* 8 mod 4 = 0.
- *Alphabet check:* all characters are in `[A-Za-z0-9+/=]`.
- *Padding check:* there is no `=`, so $n \bmod 3 = 0$ and $n = 8/4 \times 3 = 6$ bytes.
- *Rejected: hex.* `Z`, `m`, `v` and `y` are not hex digits.
- *Rejected: percent-encoding.* There is no `%`.
- *Rejected: base32.* It is a sibling encoding from the next unit, built from upper-case letters only, so the lower-case letters rule it out.

**Step 2: look up each symbol.** `Z`=25, `m`=38, `9`=61, `v`=47, then `Y`=24, `m`=38, `F`=5, `y`=50.

**Step 3: write each index as 6 bits.**

- `011001 100110 111101 101111`
- `011000 100110 000101 110010`

**Step 4: join and re-cut at 8.**

- `01100110 01101111 01101111`
- `01100010 01100001 01110010`

**Step 5: read bytes.** `66 6f 6f 62 61 72` is `foobar`.

- *Why this works:* step 3 undoes the table, and step 4 undoes the 3-to-4 regrouping. The cut points differ because the unit is 6 bits wide, not 8.
- *Stop condition:* the output is printable ASCII. If you had a flag-format regex, you would test it here.

**Tool pass:**

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3
echo 'Zm9vYmFy' | base64 -d
```

```text
foobar
```

> [!question] Hand vs tool  
> Record your own two times, then state which was faster and why. Also state when the slower method is still worth doing.

> [!check]- Answer & Why  
> The tool is faster for any realistic length. It does the table lookups and regrouping mechanically, while by hand each group of 4 characters needs four lookups and a careful 24-bit re-cut. [Inference] I did not time either; expect minutes by hand versus seconds to type the command.  
> The hand pass pays off when the tool fails or misleads. The failed path below shows `base64` erroring on stripped padding and on `-`. Only someone who knows the regrouping can see what is wrong and repair it.  
> **Course rule:** CyberChef's "Magic" mode is not allowed as the identification step. It names a result without teaching you the fingerprint, which gives you fluency without understanding.

#### Worked Example 2: recognition in the wild (HTTP Basic)

RFC 7617 defines Basic authentication as sending user-id and password pairs encoded in Base64. Its example sends user `Aladdin` and password `open sesame` as `Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==`. The RFC 7617 page itself returned only fragments in my search, so I cross-checked the example against a second quoting source. [rfc-editor](https://rfc-editor.org/rfc/rfc7617.html)[ietf](https://www.ietf.org/archive/id/draft-ietf-httpauth-basicauth-update-07.xml)

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3
echo 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' | base64 -d; echo
printf 'Aladdin:open sesame' | wc -c
printf 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' | wc -c
```

```text
Aladdin:open sesame
19
28
```

| Decision step | Reasoning |
| --- | --- |
| Trigger artifact | The value follows `Authorization: Basic`. |
| Length | 28 is divisible by 4, so $\lceil n/3\rceil = 7$ and $19 \le n \le 21$. |
| Padding | `==` means $n \bmod 3 = 1$, so $n = 19$. Observed: 19. |
| Rejected: hex | `Q`, `W` and `G` are not hex digits. |
| Rejected: base32 | Lower-case letters are present. |

Run hex first, because every hex string also passes the base64 alphabet test. A hex string whose length is divisible by 4 would otherwise "decode" into garbage.

#### Decision flow

```mermaid
flowchart TD
  A["Unknown printable blob"] --> B{"Only 0-9 a-f A-F and even length?"}
  B -- yes --> H["Hex: decode as ch02.it01"]
  B -- no --> C{"Contains - or _ ?"}
  C -- yes --> U["STOP, re-triage: URL-safe alphabet. Translate - to + and _ to / before decoding"]
  U --> D
  C -- no --> D{"All chars in A-Z a-z 0-9 + / = ?"}
  D -- no --> X["Not base64. Re-triage: head xxd, strings, entropy, tail"]
  D -- yes --> E{"Length mod 4 equals 0?"}
  E -- yes --> F["Decode by hand once, then base64 -d"]
  E -- "mod 4 is 2 or 3" --> P["Padding stripped: restore = up to a multiple of 4, then decode"]
  E -- "mod 4 is 1" --> T["Impossible for valid base64: truncated or not base64. Re-triage"]
  P --> F
  F --> G{"Output printable, matches flag regex, or has a known magic?"}
  G -- yes --> OK["Done"]
  G -- no --> N["Output is another layer: re-triage it from the top"]
```

#### Failed path: strip the `=` and decode anyway

**Wrong hypothesis:** "The `=` is decoration, so `Zm9vYg` is just as good as `Zm9vYg==`."

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 | Python 3.12.3
printf 'Zm9vYg' | base64 -d; echo " [exit=$?]"
printf 'Zm9vYg==' | base64 -d; echo " [exit=$?]"
python3 -c "import base64; base64.b64decode('Zm9vYg')"   # Python excerpt
```

```text
foobbase64: invalid input
 [exit=1]
foob [exit=0]
```

For the Python call, my run printed `Error - Incorrect padding` for `Zm9vYg` and for `Zm9vYmE`. The type name shown was `Error`, which is Python's `binascii.Error`, and I printed it through a try/except wrapper. The exact wording came from that wrapped run, not from the one-liner above.

**Evidence that kills it:** two different decoders rejected the stripped string. GNU `base64` also emitted `foob` before failing, so a pipeline that ignores the exit status would keep truncated output. After the `==` was restored, the exit status was 0.

#### Faded step 1: finish `YmE=`

> [!question] Faded step 1  
> The RFC vector `Zm9vYmE=` splits as `Zm9v` (which is `foo`) plus `YmE=`. Given Y=24, m=38, E=4:  
> (1) Write each as 6 bits.  
> (2) Join them and cut into 8-bit bytes. How many full bytes are there, and how many bits are left over?  
> (3) What must the leftover bits be, and what is $n \bmod 3$?  
> (4) What is the full decoded text?

> [!check]- Answer & Why  
> (1) 011000, 100110, 000100.  
> (2) 18 bits make `01100010 01100001` plus 2 leftover bits `00`, which is 2 full bytes: 0x62 `b` and 0x61 `a`.  
> (3) The leftover bits must be zero. The RFC requires encoders to zero the unused bits and allows decoders to reject data where they are not zero. Since 2 bytes were left over, $n \bmod 3 = 2$, which matches the single `=`.  
> (4) `fooba`.  
> My run's bit string ended `...011000100110000100`, which agrees. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

#### Faded step 2: a URL-safe sample with less support

The JWS example in RFC 7515 gives a signature value of `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`. JWS uses base64url encoding for its parts. I verified this sample through secondary sources quoting RFC 7515 App. A.1 and the JOSE/JWT drafts. I did not open the final RFC text. [academia](https://www.academia.edu/123919178/JSON_Web_Signature_JWS_)[ietf](https://www.ietf.org/archive/id/draft-jones-json-web-signature-03.html)

> [!question] Faded step 2  
> No index values are given; compute them from the alphabet table.  
> (1) Which alphabet is it, and which characters prove it?  
> (2) The string is 43 characters long. What is missing, and how many bytes does it decode to?  
> (3) Hand-decode only `dBjf`.  
> (4) Write the shell steps to decode it with `base64 -d`.

> [!check]- Answer & Why  
> (1) URL-safe, because of `-` and `_`.  
> (2) 43 mod 4 = 3, so one `=` was stripped. Restoring it gives 44 characters, which is 11 groups. The last group has 3 symbols, so $10 \times 3 + 2 = 32$ bytes. That is also the size of a SHA-256 output, a sanity check rather than something this unit teaches.  
> (3) d=29, B=1, j=35, f=31 gives `011101 000001 100011 011111`, then `01110100 00011000 11011111`, which is `74 18 df`.  
> (4) Translate the two symbols and restore the padding:
>
> 
>
```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 | xxd
SIG='dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
printf '%s' "$SIG" | wc -c
printf '%s' "$SIG" | base64 -d | xxd
S2=$(printf '%s' "$SIG" | tr '_-' '/+')=
printf '%s' "$S2" | base64 -d | xxd
printf '%s' "$S2" | base64 -d | wc -c
```
>
> 
>
```text
43
base64: invalid input
00000000: 7418 dfb4 9799 e025 4f                   t......%O
00000000: 7418 dfb4 9799 e025 4ffa 607d d8ad bbba  t......%O.`}....
00000010: 16d4 254d 69d6 bff0 5b58 0558 5384 8d79  ..%Mi...[X.XS..y
32
```
>
> The raw attempt stops at `-` after 9 bytes. The translated, re-padded string gives all 32.  
> For contrast, the header `eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9` is 40 characters with no `-` or `_`. It decodes directly to 30 bytes, namely `{"typ":"JWT",` then `0d 0a`, a space and `"alg":"HS256"}`. That header is also from the same source.

#### Misconception repair

**Claim 1: "Padding is optional decoration with no information."**

> [!question] Predict  
> You delete the `==` from `Zm9vYg==`. What happens in a strict decoder, and is any information actually lost?

> [!check]- Answer & Why  
> It is rejected, as observed above in the failed-path block. `==` records that the last group held 1 byte ($n \bmod 3 = 1$).  
> The RFC says padding is needed when the data size cannot be assumed, and implementations must include it unless the referring specification says otherwise.  
> The nuance is that the information moves into the string length. With the complete string in hand, length mod 4 tells you how many `=` are missing. That is why the 43-character JWS signature is still decodable once you restore its `=`. Padding is redundant only when you know exactly where the string ends. Strict decoders do not assume that. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

**Claim 2: "It looks scrambled, so base64 is encryption."**

> [!question] Predict  
> Can you recover the password in `QWxhZGRpbjpvcGVuIHNlc2FtZQ==` without any secret, and does the output get bigger or smaller than the input?

> [!check]- Answer & Why  
> Yes, and it gets bigger. The decode in Worked Example 2 needed only the public table and one command. It produced `Aladdin:open sesame`, going from 19 bytes to 28 characters.  
> The RFC's security section says base encoding hides data from casual reading but gives no confidentiality, and that this has caused incidents where passwords were leaked.  
> The scrambled look comes only from the 6-bit regrouping shown earlier. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

### Exit Check (Production & Transfer)

> [!question] Production  
> A constructed exercise (not a published sample): a 36-character string uses only `[A-Za-z0-9+/=]` and ends with exactly one `=`. Without running anything, state how many bytes it decodes to and explain why from bit counts. Then say what `=` count you would expect if the string had been exactly 36 characters long from 27 bytes of input.

> [!check]- Answer & Why  
> 36 characters is 9 groups of 4. Eight full groups give 24 bytes. The last group has 3 symbols (18 bits, of which 16 are data and 2 are zero fill), giving 2 bytes. The total is 26 bytes.  
> Check: $26 \bmod 3 = 2$, which implies one `=`, and $4\lceil 26/3\rceil = 36$.  
> For 27 bytes, $27 \bmod 3 = 0$ and $4\lceil 27/3\rceil = 36$, so the length is the same but there is no `=`. The same length can therefore come from different $n$, and the `=` count is what separates them.

> [!question] Transfer  
> RFC 4648 §9 shows input `0x14fb9c03d97e` encoding to `FPucA9l+`. Suppose the same bytes arrive in a URL query as `FPucA9l-`, with `+` swapped for `-` per the URL-safe table. That spelling is derived by swapping one symbol, not a published sample.  
> (a) Which alphabet is it?  
> (b) What does a bare `base64 -d` do: how many bytes come out, and what is the exit status?  
> (c) What is the fix, and what are the correct bytes? [ietf](https://www.ietf.org/rfc/rfc4648.txt)

> [!check]- Answer & Why  
> (a) URL-safe, because `-` is index 62 in that alphabet.  
> (b) The decoder emits the 5 bytes it could decode before the bad character, then errors with exit status 1. It loses the last byte.  
> (c) Translate `-` to `+` and `_` to `/`, then decode, which gives all 6 bytes.
>
> 
>
```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 | Python 3.12.3
printf 'FPucA9l+' | base64 -d | xxd -p
printf 'FPucA9l-' | base64 -d | xxd -p
printf 'FPucA9l-' | tr '_-' '/+' | base64 -d | xxd -p
python3 -c "import base64;print(base64.urlsafe_b64decode('FPucA9l-').hex())"
```
>
> 
>
```text
14fb9c03d97e
base64: invalid input
14fb9c03d9
14fb9c03d97e
14fb9c03d97e
```
>
> **Why truncation:** `FPuc` gives 3 bytes. `A9l` is 18 bits, which gives 2 bytes. Then `-` is not in the standard alphabet and decoding stops.  
> **Why the exit status is easy to miss:** in a pipe, the status you see is `xxd`'s unless you use `set -o pipefail` or check `PIPESTATUS`. My run printed `exit=1` using `PIPESTATUS`.  
> **Why re-triage first:** at the first `-` or `_`, switch alphabets before blaming the data.

### Retention Anchors

**Core primitives**

- Base64 regroups 3 bytes (24 bits) into 4 six-bit indices that pick symbols from a 64-character table.
- Output length is $4\lceil n/3\rceil$.
- `=` count is $(3 - n \bmod 3) \bmod 3$, so it encodes $n \bmod 3$.
- Standard and URL-safe alphabets differ only at indices 62 and 63 (`+ /` versus `- _`).

**Causal edges**

- 6 and 8 share a common multiple of 24, so 3 bytes map to 4 symbols.
- A symbol straddles byte boundaries, so the text looks scrambled. That is not encryption, and the table is public.
- Stripping `=` removes the explicit $n \bmod 3$. Strict decoders reject it; you can restore it from the length only if the string is complete.
- A `-` or `_` means the URL-safe alphabet, and a bare `base64 -d` will truncate silently if you ignore the exit status.
- Decode once by hand and once by tool. The hand pass is what lets you repair a failure the tool cannot explain.

**Boundary conditions and stop rules**

- Hex is checked before base64 because hex digits are a subset of the base64 alphabet.
- Length mod 4 = 1 cannot occur in valid base64, because 1 symbol holds only 6 bits. That points to truncation or a different encoding.
- `base64` rejecting padding stripped by a spec such as JWS is expected. Restore the `=` and re-translate the alphabet before concluding the data is corrupt.
- A printable blob whose symbols are base64 text has at most $\log_2 64 = 6$ bits of entropy per byte. [Inference] Random-looking input will sit near 6 rather than the ~8 of raw compressed or encrypted bytes. I did not measure this here.
- Timebox 35 minutes. Re-triage at `-`/`_`, a length mod 4 other than 0, a character outside the alphabet, or a decoder error.

**Next:** ch02.it03 (Base32 and Fingerprinting Across Bases).

## Base32 and Fingerprinting Across Bases

## Base32 and Fingerprinting Across Bases

Checked the RFC 4648 vectors and the classifier script in a sandbox; writing the unit now.

### Advance Organizer

**Where you are:** ch02 (Printable Encodings: Bytes in Disguise), unit 11/29. **Refresher:** in ch02.it02, Base64 regrouped every 3 bytes (24 bits) into 4 six-bit indices, used `=` to record the leftover, and came in standard (`+ /`) and URL-safe (`- _`) alphabets.

**Problem solved:** you are handed a text blob and must name its encoding in under 30 seconds. You do this by alphabet and length, not by feel.

**New in this unit (3 concepts):**

1. Group width as a variable: each character carries $k$ bits, and base32 uses $k=5$.
2. The base32 alphabet (`A–Z`, `2–7`) and its padding to a multiple of 8.
3. A fingerprint table covering hex, base32 and base64.

**Timebox:** 30 minutes. **Stop and re-triage if** two fingerprints both fit. Do not guess; go to ch06.it02 (ambiguity rules).

**Environment label:** outputs below were observed in an Ubuntu 24.04.5 LTS sandbox with coreutils `9.4-3ubuntu6.3` and Python `3.12.3`. Your lab is pinned Debian stable or Kali-rolling. These commands are deterministic, so re-run them and record `dpkg -s coreutils python3`. Any difference in output is a finding to log.

**Artifact source:** the RFC 4648 §10 test vectors (`foobar` and its prefixes). They are a public standard sample. [Unverified] No retired-CTF base32 string was confirmed while authoring this unit, so none is quoted. In the lab you add one you can verify yourself.

> [!question] Entry Prediction  
> Base64 maps 3 bytes to 4 characters. Suppose an encoding has only 32 symbols. (a) How many bits does each character carry? (b) How many input bytes make one complete block with no leftover bits? Commit to both numbers first.
>
> > [!check]- Answer & Why  
> > (a) 5 bits, because $\log_2 32 = 5$. (b) 5 bytes. A block must be a bit count that both 8 (bits per byte) and 5 (bits per character) divide evenly, and the smallest such count is $\mathrm{lcm}(8,5)=40$ bits. That is 5 bytes in and 40/5 = 8 characters out.

### Concrete-to-Abstract Model

**Concrete.** Take the six ASCII bytes of `foobar`: `66 6f 6f 62 61 72`. Look at the first five bytes (40 bits) and cut them into eight 5-bit slices instead of base64's 6-bit slices:

```
01100110 01101111 01101111 01100010 01100001      (f o o b a)
01100 11001 10111 10110 11110 11000 10011 00001   (regrouped, 5 bits each)
  12    25    23    22    30    24    19     1    (index values)
   M     Z     X     W     6     Y     T     B
```

Index 30 is shown as `6` because indices 26–31 are written as the digits `2`–`7`, so a digit's index is the digit plus 24.

**Representational.** The base32 alphabet is `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`. Because 5 bytes make 8 characters, the output length is always padded up to a multiple of 8 with `=`.

**Abstract invariant:** for $k$ bits per character, one block is $\mathrm{lcm}(8,k)$ bits.

| Encoding | bits per char $k$ | block (bits) | bytes in | chars out | `=` possible? |
| --- | --- | --- | --- | --- | --- |
| hex | 4 | 8 | 1 | 2 | never |
| base64 | 6 | 24 | 3 | 4 | 0, 1 or 2 |
| base32 | 5 | 40 | 5 | 8 | 0, 1, 3, 4 or 6 |

[Inference] The digits `0`, `1`, `8`, `9` are probably left out to avoid look-alikes of `O`, `I`, `B`, `g`. What you can rely on is the alphabet itself, not the reason for it.

**Padding rule.** Input length mod 5 decides the padding:

| input bytes mod 5 | data bits | chars needed | `=` added | RFC 4648 §10 vector |
| --- | --- | --- | --- | --- |
| 1 | 8 | 2 | 6 | `f` → `MY======` |
| 2 | 16 | 4 | 4 | `fo` → `MZXQ====` |
| 3 | 24 | 5 | 3 | `foo` → `MZXW6===` |
| 4 | 32 | 7 | 1 | `foob` → `MZXW6YQ=` |
| 0 | 40 | 8 | 0 | `fooba` → `MZXW6YTB` |

Run this and compare with the table:

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3 (provides base32)
for s in f fo foo foob fooba foobar; do printf '%s' "$s" | base32; done
```

```text
# observed
MY======
MZXQ====
MZXW6===
MZXW6YQ=
MZXW6YTB
MZXW6YTBOI======
```

The pad counts 0, 1, 3, 4 and 6 are the only ones base32 can produce. A trailing run of exactly 2 or 5 `=` is therefore not base32, and a run of 3 or more is not base64.

### Worked -> Faded Practice + Misconception Repair

**Worked example: decode `MZXW6YTBOI======` by hand** (the RFC 4648 §10 `foobar` vector).

1. **Fingerprint (target: 20 s).** Length 16, and 16 mod 8 = 0. Strip the six `=`, leaving 10 characters, all inside `A–Z2–7`. Six `=` is a legal base32 pad count, and base64 allows at most 2, so base64 is rejected.
2. **Look up each character's 5-bit value.** Use the alphabet index, then write it in binary.

| char | M | Z | X | W | 6 | Y | T | B | O | I |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| index | 12 | 25 | 23 | 22 | 30 | 24 | 19 | 1 | 14 | 8 |
| 5 bits | 01100 | 11001 | 10111 | 10110 | 11110 | 11000 | 10011 | 00001 | 01110 | 01000 |

3. **First 8 characters give 40 bits.** Cut into bytes: `01100110 01101111 01101111 01100010 01100001` = `66 6f 6f 62 61` = `fooba`.
4. **Last 2 characters give 10 bits.** `01110 01000` is `0111001000`. Take the first 8 bits, `01110010` = `0x72` = `r`. The final 2 bits (`00`) are filler and are discarded. The six `=` mean the input was 5k + 1 bytes, which matches 6 bytes.
5. **Tool check:**

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3 (base32); python3 3.12.3 (stdlib base64)
printf 'MZXW6YTBOI======' | base32 -d; echo
python3 -c "import base64; print(base64.b32decode('MZXW6YTBOI======'))"
```

```text
# observed
foobar
b'foobar'
```

> [!question] Speed Audit (required for every encoding)  
> Write down your hand time and your tool time for this blob. State which was faster and why. Then give one situation where the slower method still wins.
>
> > [!check]- Answer & Why  
> > The tool wins on speed. [Inference] A novice's hand decode of 16 characters takes minutes, while the tool takes as long as typing the command. The lookup and regrouping are mechanical, and a machine does them instantly. The hand method wins when the tool's answer cannot be trusted. Below, `base64 -d` gives wrong bytes on a base32 string, with no warning in one case. Only the fingerprint knowledge tells you the output is wrong.

> [!warning] Magic mode is not understanding  
> CyberChef's Magic operation picks a decode chain for you. You get bytes without knowing which fingerprint fired or which alternatives were rejected. That is the fluency illusion in tool form. In this course, decode once by hand and once with a named tool before you use Magic as a cross-check.

**Failed path (wrong hypothesis):** "`MZXW6YTBOI======` is all letters and 16 is divisible by 4, so it's base64." Decode it as base64 and look at the evidence:

> [!question] Prediction  
> Before you look at the observed output below, predict whether `base64 -d` will succeed on `MZXW6YTBOI======`. If it fails, will it have written any output bytes first?
>
> > [!check]- Answer & Why  
> > It fails. The string ends in six `=`, and base64 permits at most two, so the padding is invalid for base64. The GNU decoder still emits the bytes it decoded before it reached the bad input (observed: 7 bytes), so a non-empty output file does not mean the decode succeeded. Check the exit code and the pad count, not just whether bytes came out.

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3; python3 3.12.3
printf 'MZXW6YTBOI======' | base64 -d > /tmp/o.bin; echo "rc=$?"; xxd /tmp/o.bin
python3 -c "import base64; base64.b64decode('MZXW6YTBOI======', validate=True)"
```

```text
# observed
base64: invalid input
rc=1
00000000: 3195 d6e9 84c1 38                        1.....8
```

Python's strict decode raised `binascii.Error: Excess data after padding`. Two lessons follow. The pad count of 6 kills base64. And the CLI still wrote 7 bytes before failing, so partial output is not a decode.

**A second, quieter failure.** `MZXW6YTB` (the `fooba` vector) fits both fingerprints:

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3
printf 'MZXW6YTB' | base64 -d | xxd
printf 'MZXW6YTB' | base32 -d | xxd
```

```text
# observed
00000000: 3195 d6e9 84c1                           1.....
00000000: 666f 6f62 61                             fooba
```

Python's strict base64 decode also raised no error here. Success without an error does not confirm the decode. This is exactly the "two fingerprints fit" stop condition.

**Misconception repair**

- **"All base-N encodings pack 6 bits per character."** Refuted by the table: hex packs 4, base64 packs 6, base32 packs 5. Block size is $\mathrm{lcm}(8,k)$ bits, so only $k=6$ gives 3 bytes → 4 characters.
- **"Upper-case-only means rot13 or a cipher."** Upper-case is a property of the alphabet, not evidence of a scrambling cipher. `MZXW6YTBOI======` decodes with no key to `foobar`. (rot13 arrives in ch02.it04 and is not needed here.)

> [!question] Faded Step  
> Hand-decode `MZXW6YQ=` (`Q` has index 16). How many data characters are there? How many bits are leftover, and what text do you get? Then check with a tool.
>
> > [!check]- Answer & Why  
> > There are 7 data characters (one `=` stripped), so 35 bits. Cut into 8-bit bytes: `01100110 01101111 01101111 01100010` plus 3 leftover bits `000`. That is `66 6f 6f 62` = `foob`. Python's `base64.b32decode('MZXW6YQ=')` returned `b'foob'`. The `=` count of 1 matches input length 4 (mod 5), as in the padding table.

### The Fingerprint Table and Decision

| Test | hex | base32 | base64 (standard) |
| --- | --- | --- | --- |
| Allowed characters | `0-9a-fA-F` | `A-Z2-7` then `=` | `A-Za-z0-9+/` then `=` |
| Length rule | even | multiple of 8 when padded | multiple of 4 when padded |
| `=` count | none | 0, 1, 3, 4 or 6 | 0, 1 or 2 |
| Quick kill | any `g–z`, any `=` | lowercase, or any of `0 1 8 9` | any `-`, `_` (that's URL-safe) |

Here is the script behind the table. Read it before running it:

```python
import re, sys

def fits(s):
    s = "".join(s.split())            # 1. strip all whitespace
    n = len(s)
    body = s.rstrip("=")
    pad = n - len(body)
    out = []
    if re.fullmatch(r"[0-9a-fA-F]*", s) and n % 2 == 0:
        out.append("hex")
    if re.fullmatch(r"[A-Z2-7]+", body) and n % 8 == 0 and pad <= 6:
        out.append("base32")
    if re.fullmatch(r"[A-Za-z0-9+/]+", body) and n % 4 == 0 and pad <= 2:
        out.append("base64")
    return n, out or ["none of the above -> escalate"]

for line in sys.stdin:
    line = line.rstrip("\n")
    print(f"{line!r:22} len={fits(line)[0]:<3} fits={fits(line)[1]}")
```

**Audit notes (by reading the code, not by running it):**

- Lowercase base32 fails the `[A-Z2-7]` regex.
- The script does not accept URL-safe base64, and it does not accept unpadded input.
- The base32 test allows any pad up to 6, so the non-allowed counts 2 and 5 pass through. You must check those by hand.

> [!question] Prediction  
> Before running the script, predict which fingerprints fit each of these blobs: `MZXW6YTB`, `666F6F626172` and `W^Zp|VR8`. Commit to a list for each one.
>
> > [!check]- Answer & Why  
> > `MZXW6YTB` fits base32 and base64: it is 8 characters, all upper-case letters plus `6`, and every one of those characters is legal in both alphabets. `666F6F626172` fits hex and base64: it has only hex digits and even length, and since 12 is divisible by 4 and digits and upper-case letters are all in the base64 alphabet, base64 also fits. `W^Zp|VR8` fits nothing: `^` and `|` are outside the hex, base32 and base64 alphabets. Overlapping alphabets are the reason a single test is never enough, and any blob with two matches triggers the stop condition.

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: python3 3.12.3 (stdlib re, sys, base64); save the script above as fp.py
printf '%s\n' 'MZXW6YTBOI======' 'MZXW6YTB' 'Zm9vYmFy' '666F6F626172' \
  "$(python3 -c 'import base64;print(base64.b85encode(b"foobar").decode())')" | python3 fp.py
```

```text
# observed
'MZXW6YTBOI======'     len=16  fits=['base32']
'MZXW6YTB'             len=8   fits=['base32', 'base64']
'Zm9vYmFy'             len=8   fits=['base64']
'666F6F626172'         len=12  fits=['hex', 'base64']
'W^Zp|VR8'             len=8   fits=['none of the above -> escalate']
```

`Zm9vYmFy` and `666F6F626172` are the RFC 4648 §10 base64 and base16 vectors for `foobar`. `W^Zp|VR8` is Python's `b85encode(b"foobar")` output. It contains `^`, `|` and punctuation outside every alphabet above, so it is "none of the above".

```mermaid
flowchart TD
  A["Strip whitespace, count n, count trailing equals"] --> B["Test hex, base32 and base64 fingerprints in parallel"]
  B --> C{"How many fingerprints fit?"}
  C -- "0" --> D["None of the above: log it, escalate to a labelled free tool"]
  C -- "1" --> E["Decode by hand rule, confirm with tool, apply flag regex"]
  C -- "2 or more" --> F["STOP: log each candidate decode, go to ch06.it02"]
```

**Alternatives rejected (and why):**

- **Run `base64 -d` and see if it errors.** Rejected: it succeeds silently on `MZXW6YTB` (observed).
- **Run `file(1)` on the blob.** Rejected: it guesses from a signature database and a base32 string has no magic number, so you learn "text" and nothing about the encoding.
- **Open CyberChef Magic first.** Rejected: see the warning above.

**Boundaries and escalation:**

- **Base85** is not hand-decoded. Escalate to a free tool and label it in your solve log: Python's stdlib `base64.b85decode` or CyberChef's explicit From Base85 operation run from a local copy. [Unverified] Which base85 variant a blob uses is not knowable from the string alone, so expect to try more than one.
- **Percent-encoding:** a `%` in the blob means ch02.it01's `%XX` escapes, not these three encodings.
- **Base32hex** (RFC 4648 §7) uses `0-9A-V`. If you see `0 1 8 9` next to upper-case letters, log it and escalate.

**Solve-log line (copy per blob):** `time | blob (first 16 chars) | n | fingerprints fit | decode method (hand/tool) | flag regex hit?`

**Lab step (20 min, within the 30-minute unit timebox).** Find one base32 blob in a retired, publicly archived challenge. Record its URL and your fingerprint, decode it by hand and by tool, and log the times. Do not quote a string from memory.

### Exit Check (Production & Transfer)

> [!question] Causal  
> In two or three sentences, explain why a 3-byte input produces exactly 5 base32 characters followed by 3 `=`. Predict the padding for a 3-byte input before you look at the earlier table.
>
> > [!check]- Answer & Why  
> > 3 bytes are 24 bits. Five characters carry 25 bits, so 5 characters are the minimum and 1 bit is filler. The output must reach a multiple of 8 characters, so 8 − 5 = 3 `=` are added. This matches `foo` → `MZXW6===` (observed).

> [!question] Transfer  
> Classify `MZXQ====`, `Zm9vYg==` and `666F6F` using the fingerprint table, then name the decoded text. Finally, `MZXW6YQ=` fits two fingerprints. What do you do, and what is your stop condition?
>
> > [!check]- Answer & Why  
> > `MZXQ====` is base32: 8 characters, 4 `=` (legal), alphabet match. It decodes to `fo`. `Zm9vYg==` is base64: it contains lowercase and digits `9`, and has 2 `=`. It decodes to `foob`. `666F6F` is hex: even length, only hex digits. It decodes to `foo`. All three classifications and decodes were observed with the classifier and Python's `b32decode`, `b64decode` and `b16decode`. `MZXW6YQ=` fits both base32 and base64 (observed). Do not pick one. The stop condition fires: log both candidate decodes, then follow ch06.it02. In this unit, base32 gives `foob` (observed), which you can confirm in the xxd ASCII gutter.

### Retention Anchors

- **Core primitives:** bits per character $k$; block size $\mathrm{lcm}(8,k)$ bits; base32 uses $k=5$ (5 bytes → 8 characters), alphabet `A–Z2–7`, padded to a multiple of 8 with 0, 1, 3, 4 or 6 `=`.
- **Causal edges:** input length mod 5 determines the pad count. Pad count alone can rule out base64 (more than 2) and base32 (2 or 5). A silent tool success proves nothing, because a base32 string like `MZXW6YTB` also parses as base64.
- **Boundary conditions:** two fingerprints fit means stop and log. Zero fit (for example `W^Zp|VR8`) means escalate to a labelled free tool. Hex-only strings of length divisible by 4 also fit base64. Lowercase, unpadded and URL-safe forms need a separate check by hand.
- **Spiral links:** ch02.it01 supplies hex and percent-encoding as transport. ch02.it02 supplies the 6-bit regrouping this unit generalises.
- **Next:** ch02.it04, Keyless vs Keyed: ROT13 and Single-Byte XOR in Printable Encodings: Bytes in Disguise.

## Keyless vs Keyed: ROT13 and Single-Byte XOR

## Keyless vs Keyed: ROT13 and Single-Byte XOR

### Advance Organizer

**Position:** Chapter 2/7 (Printable Encodings), unit 12/29. You have peeled hex, Base64 and Base32 layers. This unit covers what is left when a layer decodes cleanly but the result still looks like noise.

**Refreshers (one line each):**

- *Base64 (ch02.it02):* it regroups 3 bytes into four 6-bit characters, pads with `=`, and has a recognisable alphabet and length rule.
- *Byte histograms and entropy (ch01.it02):* entropy measures how evenly the 256 byte values are used. English text sits around 4–5 bits per byte and compressed or encrypted data sits near 8.

**Problem solved:** some transforms are not encodings in the Base64 sense. Two families matter here:

- **Keyless reversible transform (ROT13):** the algorithm is the whole secret, so anyone who recognises it can undo it.
- **Keyed transform (XOR with one byte):** you need the key. A one-byte key has only 256 possible values, so you can search for it instead of guessing.

**Environment for every block below.**

- Lab target: pinned Debian stable or Kali-rolling. Record your versions with `dpkg -s coreutils python3 xxd`.
- Author's observed output came from Ubuntu 24.04.5 (`coreutils 9.4-3ubuntu6.3`, `python3 3.12.3-0ubuntu2.1`, `xxd 2:9.1.0016-1ubuntu7.20`).
- `tr`, `base64` and Python `bytes` behave the same on both [Inference]. If your Debian output differs, log the difference as a finding.
- No licensed tools are used. CyberChef (free, open source, from GCHQ) is mentioned once, as a comparison.

**Timebox (novice):** 40 min total: 10 min ROT13, 20 min the XOR worked example, 10 min the faded drill.

**Stop and re-triage if:** no key gives readable output or a matching crib. The key is then probably longer than one byte, which is deferred to a later arc. Stop immediately if the transform changes non-letter bytes and you were assuming ROT13.

> [!question] Entry Prediction  
> Take a 34-byte English sentence and XOR every byte with the same one-byte key. Will the entropy go up toward 8, go down, or stay exactly the same? Commit to an answer and a reason before opening the check.

> [!check]- Answer & Why  
> It stays exactly the same. XOR with a fixed key sends each byte value to a different value, one-to-one. The 256 histogram counts are relabelled, not changed, so the entropy formula gives the same number. Observed: `3.9147` before and after the key `0x58`.
>
> This has a consequence: entropy cannot tell you the key. It can only tell you the blob is *not* strongly compressed or encrypted. Low entropy plus unreadable bytes points to a simple transform.

### Concrete-to-Abstract Model

**Concrete: a keyless case.** This is the retired picoGym practice challenge `13` (Cryptography). Its prompt gives the string below. Some writeups attribute different years to it, so I make no claim about the year [Unverified].

```
cvpbPGS{abg_gbb_onq_bs_n_ceboyrz}
```

**Trigger:**

- The punctuation `{ } _` is intact, and the shape is 4 lowercase + 3 uppercase + braces. That matches the flag-format regex `picoCTF{...}` from your triage routine.
- The letters are wrong but the *positions* are right.

**Rejected alternatives:**

- *Base64:* its alphabet has no `{`, `}` or `_`, and the length does not fit.
- *XOR:* it would also change `{`, `}` and `_`, and they are untouched here.

**By hand.** Write the alphabet as two rows and swap rows. ROT13 means rotate each letter 13 places. The alphabet has 26 letters, so 13 is exactly half.

```
A B C D E F G H I J K L M
N O P Q R S T U V W X Y Z
```

- `c` is in the top row, so it becomes `p`.
- `v` is the 9th letter of the bottom row, so it becomes the 9th of the top row, `i`.
- Continuing gives `cvpbPGS` → `picoCTF`.
- Because the swap is symmetric, applying ROT13 twice returns the original. This is why no key is needed.

**By tool:**

```bash
# image: Debian stable/Kali (pinned) | pkg: coreutils | observed on Ubuntu 24.04.5, coreutils 9.4-3ubuntu6.3
echo 'cvpbPGS{abg_gbb_onq_bs_n_ceboyrz}' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
echo 'Hello' | tr 'A-Za-z' 'N-ZA-Mn-za-m' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
# observed:
# picoCTF{not_too_bad_of_a_problem}
# Hello
```

> [!question] Hand vs Tool Log (ROT13)  
> Time yourself decoding only the first 7 characters by hand, then the full string with `tr`. Write down which was faster and why.

> [!check]- Answer & Why  
> Record your own times. The expected pattern is that `tr` wins on the full string, and the 7-character hand decode wins as a *test* of the hypothesis. Seven characters against the known `picoCTF` prefix confirm ROT13 in seconds, before you type a command [Inference]. The hand pass is what builds recognition. A tool that only prints an answer does not.

**Representational: a keyed case.** XOR compares two bits and outputs 1 when they differ.

| a | b | a XOR b |
| --- | --- | --- |
| 0 | 0 | 0 |
| 0 | 1 | 1 |
| 1 | 0 | 1 |
| 1 | 1 | 0 |

A byte is 8 bits, so XOR works bit by bit:

```
0x1b  = 0001 1011   (cipher byte)
0x58  = 0101 1000   (key)
XOR   = 0100 0011 = 0x43 = 'C'
```

Applying the same key twice cancels out: $(c \oplus k) \oplus k = c$.

```mermaid
flowchart TD
  A["Blob decodes cleanly but is unreadable; entropy not near 8"] --> B{"Crib available? flag format or file magic at offset 0"}
  B -- yes --> C["key = cipher byte XOR crib byte; test all crib bytes"]
  B -- no --> D["Try all 256 keys; rank by letters+space ratio"]
  C --> E{"Every crib byte matches?"}
  D --> F{"One key clearly beats the rest?"}
  E -- yes --> G["Apply key to whole blob; re-identify result"]
  F -- yes --> G
  E -- no --> H["Re-triage: key longer than 1 byte, or wrong format guess"]
  F -- no --> H
```

**Invariant:**

|  | ROT13 | Single-byte XOR |
| --- | --- | --- |
| Secret | none, the algorithm itself | one byte, 256 possibilities |
| Touches | letters only | every byte |
| Histogram | letters rotated within A–Z | all 256 values relabelled (not a shift) |
| Recovery | recognise it | search or crib |

### Worked → Faded Practice + Misconception Repair

**Worked example: Cryptopals Set 1, Challenge 3 ("Single-byte XOR cipher").** This is a public, archived exercise set. The ciphertext is:

```
1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736
```

**Step 1: fingerprint.** It is 68 characters, all `[0-9a-f]`, and the length is even. That is hex, so 34 bytes.

**Step 2: failed path.** The hypothesis is: "the hex decode produced unreadable bytes, so it was the wrong decoding."

The evidence against it is that the fingerprint fits perfectly. The bytes also include `0x1b`, a control byte. ROT13 only touches A–Z and a–z, so it cannot turn that byte into text. That points to a transform that changes every byte.

A caution about entropy on short blobs: with 34 bytes the maximum possible entropy is $\log_2 34 = 5.087$. A low entropy number therefore carries less information here than on a long file.

**Step 3: by hand, using frequency.** Under a fixed key the most common byte is the relabelled most common plaintext byte. Counting gives `0x78` six times, then `0x37` five times. In English the most common byte is usually space, `0x20`. So the guess is $k = 0x78 \oplus 0x20 = 0x58$.

Check with the bit arithmetic above: `0x1b ^ 0x58 = 0x43 = 'C'` and `0x37 ^ 0x58 = 0x6f = 'o'`. The text starts with "Co".

**Step 4: by tool.** Decision first. A crib was not available because the plaintext is unknown. So score all 256 keys. Two scorers were tried:

- *Rejected:* printable ratio (fraction of bytes in `0x20–0x7e`). It cannot separate the candidates.
- *Chosen:* letters-plus-space ratio.

```python
# image: Debian stable/Kali (pinned) | pkg: python3 | observed on Ubuntu 24.04.5, Python 3.12.3
ct = bytes.fromhex("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")

def printable_ratio(b):
    return sum(0x20 <= x <= 0x7e for x in b) / len(b)

def texty_ratio(b):
    return sum((0x41 <= x <= 0x5a) or (0x61 <= x <= 0x7a) or x == 0x20 for x in b) / len(b)

ties = [k for k in range(256) if printable_ratio(bytes(c ^ k for c in ct)) == 1.0]
print("keys tied at printable==1.0:", [hex(k) for k in ties])
rows = sorted(((texty_ratio(bytes(c ^ k for c in ct)), k) for k in range(256)), reverse=True)
for s, k in rows[:4]:
    print(f"texty={s:.3f} key=0x{k:02x} ({k}) {bytes(c ^ k for c in ct)!r}")
```

```
# observed:
keys tied at printable==1.0: ['0x47', '0x4a', '0x4d', '0x4f', '0x50', '0x51', '0x53', '0x55', '0x56', '0x58', '0x59', '0x5a', '0x5b', '0x5c', '0x5d', '0x5e', '0x5f']
texty=0.971 key=0x58 (88) b"Cooking MC's like a pound of bacon"
texty=0.794 key=0x78 (120) b'cOOKING\x00mc\x07S\x00LIKE\x00A\x00POUND\x00OF\x00BACON'
texty=0.794 key=0x5f (95) b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
texty=0.765 key=0x7f (127) b'dHHLNI@\x07jd\x00T\x07KNLB\x07F\x07WHRIC\x07HA\x07EFDHI'
```

**What the output teaches:**

- Printable ratio alone leaves 17 keys tied, so it cannot find the key.
- Key `0x58` wins clearly on the letters-plus-space score.
- Key `0x78` differs from `0x58` by one bit (`0x20`). It flips letter case but turns spaces into `0x00`, so it scores lower. Always look at the top few rows, not only the first.
- The hand method and the tool agree on `0x58`.

**Timebox and stop condition for this procedure.** Give this search 20 minutes. If no key scores far above the rest, stop and re-triage. The key is probably longer than one byte, which is deferred.

> [!question] Hand vs Tool Log (XOR)  
> Which was faster here, the hand frequency guess or the 256-key script? State why.

> [!check]- Answer & Why  
> Record your own times. The expected pattern is that the hand guess is fastest *when you already know a byte is probably a space*, since it takes one subtraction and two checks. The script is faster when you have no guess, and it is the safer check because it tests all 256 keys instead of trusting one hunch [Inference].
>
> The CyberChef "Magic" mode can name a likely decode in one click. It does not show which artifact triggered the choice or which alternatives it rejected. Use it only after you can do the same job by hand, otherwise you are practising the tool and not the skill.

**Faded step: a crib instead of a score.**

This is a **synthetic drill**. I built it from the public PNG signature (`89 50 4e 47 0d 0a 1a 0a`) and XOR'd it with `0x5a`. It is *not* a retired challenge and is not presented as one. Here is the blob, in Base64:

```
0woUHVdQQFA=
```

The first two steps are done for you:

1. Fingerprint. It has 12 characters, ends in one `=`, and has no `-` or `_`. That is standard Base64 for 8 bytes.
2. Decode. Observed on `coreutils 9.4`: `xxd` shows `d30a 141d 5750 4050`.

> [!question] Faded Step  
> Failed-path check first: "the Base64 decode looks like garbage, so the alphabet must be wrong." What evidence kills that hypothesis? Then write a loop that finds which single-byte key turns the first four decoded bytes into the PNG signature's first four bytes.

> [!check]- Answer & Why  
> **Why the hypothesis fails.** The length and padding match (8 bytes ≡ 2 mod 3, so one `=`). The URL-safe decode gives identical bytes (observed `True`), because no `-` or `_` occurs. The Base64 layer is right. The garbage is the *next* layer's output.
>
> **The loop:**
>
> 
>
```python
# image: Debian stable/Kali (pinned) | pkg: python3 | observed on Ubuntu 24.04.5, Python 3.12.3
ct = bytes.fromhex("d30a141d57504050")
sig = bytes.fromhex("89504e47")
print([hex(k) for k in range(256) if bytes(c ^ k for c in ct[:4]) == sig])
# observed: ['0x5a']
```
>
> A crib is faster than scoring here because four bytes give a unique answer.

**Misconception repair.**

- **"Anything that decodes to garbage has the wrong decoding."** Wrong. A correct Base64 or hex decode can produce garbage if the decoded bytes are themselves transformed. Judge the decode by the alphabet-and-length fingerprint, not by whether the result is readable.
- **"XOR obfuscation needs the key guessed."** Wrong. A one-byte key has 256 candidates, which is trivial to search. If you know the file type, one crib byte gives the key directly: $k = c \oplus p$.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (Causal)  
> Why does XOR with a fixed one-byte key leave the entropy unchanged yet change the printable ratio? And why did 17 keys tie in the worked example?

> [!check]- Answer & Why  
> The key relabels byte values one-to-one, so the *counts* are unchanged and the entropy is too (observed `3.9147` before and after). The *values* move, so which bytes fall in `0x20–0x7e` changes. For this ciphertext, 17 keys happen to map every byte into that range, so printable ratio cannot separate them. Letters and spaces are a much narrower target, which is why `0x58` stands out.

> [!question] Exit Check 2 (Transfer)  
> **Synthetic drill (built from the public ZIP magic `50 4B 03 04`, not a challenge):** a blob decodes to bytes starting `43 58 10 17`, and `file` says `data`. Give the key, the evidence, and your stop condition.

> [!check]- Answer & Why  
> Take the first byte: $0x43 \oplus 0x50 = 0x13$. Check the other three: `58^4b = 13`, `10^03 = 13`, `17^04 = 13`. All four give `0x13`, so the key is `0x13` (the search confirmed it is the only key matching the 4-byte crib). Apply it to the whole blob and re-identify the result.
>
> The crib beats scoring because four bytes at a known offset give a unique match. **Stop condition:** if the first byte fits but the second does not, stop. The key is longer than one byte or the format guess is wrong, and you should re-triage.

### Retention Anchors

**Core primitives:**

- ROT13 rotates letters by 13 and leaves everything else alone. It is its own inverse.
- XOR with key $k$ is its own inverse, and a one-byte key has 256 possibilities.
- Plaintext scoring: letters-plus-space ratio. Known-header crib: $k = c \oplus p$ at offset 0.

**Causal edges:**

- Fixed-key XOR relabels byte values, so entropy stays put and key recovery needs a crib or a score.
- Printable ratio is too weak (17 ties), and letters-plus-space separates the candidates.
- A crib, when you can guess the type, is faster than scoring.

**Boundary conditions:**

- Entropy on very short blobs is capped at $\log_2 n$.
- Keys differing by one bit give near-miss outputs, so check the top few rows.
- No readable result and no crib means re-triage. A key longer than one byte is deferred.

**Next:** ch03.it01, Compression as Redundancy Removal: RLE and LZ77 by Hand.

## Chapter 2 Synthesis: Printable Encodings: Bytes in Disguise

### Cross-Unit Mental Model Map

```mermaid
graph TD
  A["Bytes: 8 bits each"] --> B["Hex: 2 chars per byte, so even length"]
  A --> C["Regroup bits: k bits per character"]
  A --> T["Text bytes: letters and punctuation"]

  B --> K["Percent-encoding: percent sign plus hex pair, only for bytes that need escaping"]
  K -->|"percent sign is the escape marker"| K2["A literal percent sign must be written as 25 after a percent sign"]

  C --> D["Base64: k = 6, 3 bytes to 4 chars"]
  C --> E["Base32: k = 5, 5 bytes to 8 chars"]
  C --> F["Block size = lcm of 8 and k"]
  F -->|"leftover bytes set"| G["Padding count records input length remainder"]
  G --> I["Fingerprint = alphabet + length + padding"]

  B -->|"hex digits are a subset of base64 alphabet"| H["Overlap: a wrong decoder can succeed silently"]
  D --> H
  E --> H
  H -->|"forces"| J["Check hex first, then log every fingerprint that fits"]
  I --> J

  T --> L["ROT13: keyless, letters only, self-inverse"]
  A --> M["Single-byte XOR: keyed, 256 possible keys"]
  M -->|"relabels byte values"| N["Entropy unchanged, so use a crib or a plaintext score"]

  J --> P["Decode once, then re-inspect"]
  L --> P
  N --> P
  P --> Q["Verify by meaning, never by no error"]
  Q -->|"no fit and no crib"| R["Re-triage, then escalate to a labelled free tool"]
```

Read the map from top to bottom. Every encoding starts as bytes, then either regroups the bits (hex, base64, base32), escapes selected bytes (percent-encoding), or relabels the bytes (ROT13, XOR). The overlap between alphabets is why a fingerprint can fit more than one encoding, and why the verification step is "does it mean something?" and not "did the tool complain?".

### Side-by-Side Discrimination Table

**Table 1: What each form looks like and how it fails**

| Form | Fingerprint | Length rule | Reverse it with | Classic failure mode |
| --- | --- | --- | --- | --- |
| Hex | Only `[0-9a-fA-F]` | Even, output is 2n chars | Hex decode, by hand on short strings | Odd length means truncated or prefixed. A base64 decoder accepts hex and returns garbage. |
| Percent-encoding | `%` followed by two hex digits, mixed with plain text | No fixed rule, since only some bytes are escaped | Decode each `%XX` back to its byte | A literal `%` must be `%25`. Decoding twice by habit corrupts data. |
| Base64 (standard) | `A–Z a–z 0–9 + /`, `=` only at the end | $4\lceil n/3\rceil$, never length mod 4 = 1 | Base64 decode, then re-inspect | Stripped `=` makes strict decoders reject it. Length mod 4 = 1 means truncation or another encoding. |
| Base64 (URL-safe) | Same, but `- _` replace `+ /` | Same as standard, padding often stripped | Restore `=`, translate `- _` to `+ /`, then decode | A bare `base64 -d` can truncate silently if you ignore the exit status. |
| Base32 | `A–Z 2–7`, padded with `=` to a multiple of 8 | $8\lceil n/5\rceil$, with 0, 1, 3, 4 or 6 `=` | Base32 decode | `MZXW6YTB` also parses as base64, so tool success proves nothing. |
| ROT13 | Readable-looking letters, with spaces and punctuation intact | Same length as input | Apply ROT13 again (self-inverse) | Applying it to digits or symbols does nothing, so don't expect them to change. |
| Single-byte XOR | Arbitrary bytes, often shown as hex | Same length as input | XOR with the key, found by a crib or a score | Entropy cannot reveal the key. Keys one bit apart give near-miss outputs. |

**Table 2: Which one to try, and what goes wrong if you pick the other**

| Pair | Choose A when… | Choose B when… | Mistake if swapped |
| --- | --- | --- | --- |
| Hex vs base64 | Even length, only `[0-9a-fA-F]` (hex first) | Other letters, `+ /`, `- _` or `=` appear | Base64-decoding hex "works" but returns garbage. |
| Base64 vs base32 | Has lowercase, `+ /` or `- _`, or has 1–2 `=` | Uppercase only with digits 2–7, or has 3, 4 or 6 `=` | Both can parse the same string. Stop and log when two fit. |
| Encoding vs keyed transform | The decoder needs no secret (hex, base64, ROT13) | A fixed key is involved (XOR) | Hunting for a "decoder" when the data needs a key or crib. |
| Hand decode vs tool decode | The string is short, or the tool failed and you need to know why | The string is long and the format is confirmed | A tool alone can't explain a failure. A hand pass alone is slow on long data. |
| Crib vs scoring | You can guess the file type (known header at offset 0) | The plaintext is likely English text | Letters-plus-space scoring on a binary header separates nothing. |

**Triage order:** hex check, then length and padding rules, then alphabet check, then log every fit. Decode once, re-inspect, and verify by meaning. If nothing fits and you have no crib, re-triage before reaching for a tool.

### Interleaved Practice Set

> [!question] **Problem 1: A hex string that decodes to something odd**  
> You find `55727979622c20504753`.  
> (a) What is your first move, and why?  
> (b) After one decode you see `Uryyb, PGS`. Is this finished? What do you try next, and what tells you it worked?

> [!check]- Answer & Why  
> **(a)** It is 20 characters, even length, and every character is in `[0-9a-fA-F]`, so decode it as hex first. A base64 decoder would also accept it (20 is divisible by 4 and hex digits are a subset of the base64 alphabet) but would return garbage.
>
> **(b)** Hex decoding gives `Uryyb, PGS` (10 bytes, `55 72 79 79 62 2c 20 50 47 53`). That is printable but not readable, so it is not finished. "Printable" is not the same as "meaningful". The comma and space are intact while the letters look scrambled, which is the ROT13 pattern. Apply ROT13 once to get `Hello, CTF`. Verify by meaning (readable words). Decode once per layer, re-inspect after each, and don't loop the decoder.

> [!question] **Problem 2: A URL parameter with two layers**  
> A request contains `q=SGVsbG8%3D`.  
> (a) Which layer do you remove first, and what do you get?  
> (b) What is the final plaintext?  
> (c) Another parameter is `rate=100%25`. What does it decode to, and why is it written that way?

> [!check]- Answer & Why  
> **(a)** Remove the percent-encoding first, because it is the outer transport layer. `%3D` is byte `0x3D`, which is `=`, so you get `SGVsbG8=`. If you fed `SGVsbG8%3D` straight to a base64 decoder, the `%` would be rejected.
>
> **(b)** `SGVsbG8=` is 8 symbols with one `=`, which means the input had $n \bmod 3 = 2$ leftover bytes, consistent with $n = 5$ bytes. `SGVs` gives `Hel` and `bG8=` gives `lo`, so the plaintext is `Hello`.
>
> **(c)** It decodes to `100%`. Because `%` is the escape marker, a literal percent sign has to be escaped itself, as `%25` (`0x25` is `%`). Decode once only: decoding `100%` again would try to read `%` as the start of a new escape.

> [!question] **Problem 3: Two fingerprints fit**  
> A challenge gives you `NBSWY3DP`.  
> (a) Which encodings fit the fingerprint, and why can't you stop at the first tool that succeeds?  
> (b) What is the correct decode, and how do you choose?

> [!check]- Answer & Why  
> **(a)** It is not hex (it contains `N`, `S` and others outside `0-9a-f`). It fits base64: 8 characters, a valid alphabet, no padding needed. It also fits base32: 8 characters, only `A–Z` and `2–7`, uppercase, and an input of 5 bytes needs no padding ($n \bmod 5 = 0$). Both decoders will run without error, so "no error" proves nothing. With two fingerprints fitting, stop and log both candidates.
>
> **(b)** Decode each candidate once and verify by meaning. Base32 regroups into 5-bit values (`N`=13=`01101`, `B`=1=`00001`, …), and the 40 bits split into 5 bytes `68 65 6c 6c 6f`, which is `hello`. Base64 gives 6 bytes starting `34 14 96`, which are not readable text. The base32 reading has meaning, so it is the answer.

> [!question] **Problem 4: Hex that looks like noise**  
> You have the hex string `d30a141d57504050`. A hint says it is the start of an image file that was XORed with a single byte.  
> (a) How do you recover the key quickly?  
> (b) Show that the key is right.  
> (c) Would an entropy measurement or a letters-plus-space score help here?

> [!check]- Answer & Why  
> **(a)** Use a crib. The string is 16 hex characters, even length and hex-only, so it decodes to 8 bytes. If the file is a PNG, its first byte is `0x89`, so $k = c \oplus p = \texttt{d3} \oplus \texttt{89} = \texttt{5a}$.
>
> **(b)** XOR the remaining bytes with `5a` and check them against the PNG signature `89 50 4e 47 0d 0a 1a 0a`: `0a⊕5a=50`, `14⊕5a=4e`, `1d⊕5a=47`, `57⊕5a=0d`, `50⊕5a=0a`, `40⊕5a=1a`, `50⊕5a=0a`. Every byte matches, so the output is a known header, which is verification by meaning.
>
> **(c)** No. Fixed-key XOR only relabels byte values, so entropy is unchanged, and on 8 bytes it is capped at $\log_2 8 = 3$ bits anyway. A letters-plus-space score fails too, because the plaintext is a binary header, not English text. A crib is the right tool when you can guess the file type.

### Novel Transfer Challenge

> [!question] **Challenge: The "corrupted" token**  
> A support ticket says: "The token `SGk_IQ` in our logs is corrupted. `base64 -d` complains or prints a truncated result, and the exit status is non-zero."  
> Without running a tool on it first, work out:
>
> 1. Which encodings the fingerprint allows and rules out.
> 2. Why the tool fails, and what the string actually is.
> 3. The repaired string and the decoded plaintext, by hand.
> 4. How you would verify the result, and what you would do if it came out as unreadable bytes.

> [!check]- Answer & Why  
> **1. Fingerprint.** It has lowercase letters, so not an uppercase-only base32 reading, and `_` is not in the base32 alphabet at all. It is not hex (`S`, `G`, `k`, `_`). The `_` points to the URL-safe base64 alphabet, where `- _` replace `+ /` at indices 62 and 63. Length 6 means length mod 4 = 2, which is valid for base64 once padding is restored (it can never be 1).
>
> **2. Why the tool fails.** The string is not corrupted. It has two differences from standard base64: the symbol `_` (URL-safe alphabet) and the missing `=` (padding stripped, as specs like JWS do). A strict standard decoder rejects both. Ignoring the non-zero exit status is how silent truncation happens.
>
> **3. Repair and decode.**
>
> - Translate `_` to `/` and restore padding. With length mod 4 = 2, two `=` are needed, giving `SGk/IQ==`.
> - First group `SGk/`: S=18, G=6, k=36, `/`=63, so the bits are `010010 000110 100100 111111`, which regroup as bytes `48 69 3f`, or `Hi?`.
> - Second group `IQ==`: I=8, Q=16, so the bits are `001000 010000`. The first 8 bits are `00100001` = `0x21`, which is `!`, and the leftover 4 bits are zero.
> - Plaintext: `Hi?!` (4 bytes, consistent with $4\lceil 4/3\rceil = 8$ symbols and $(3 - 4 \bmod 3) \bmod 3 = 2$ pad characters).
>
> **4. Verification and fallback.** `Hi?!` is short readable text, which is verification by meaning. Stop there, because decoding once is enough. Had the result been unreadable bytes, you would re-triage before decoding again: check whether a second encoding fits (base32 was ruled out by `_`), look for a known header, and consider that a keyed transform such as XOR might be layered on top. If zero fingerprints fit and no crib applies, escalate to a labelled free tool.


# Compression and Archives: Peeling Containers

## Compression as Redundancy Removal: RLE and LZ77 by Hand

## Compression as Redundancy Removal: RLE and LZ77 by Hand

**Timebox: 35 min for a novice.** Suggested split: 5 min organizer and prediction, 10 min RLE, 12 min LZ77, 8 min exit check. **Stop and re-triage if** your hand decode of a toy LZ77 stream does not match the tool's output. Then redo one decode with a drawn window (see the SVG below) before you continue.

**Lab provenance.** Every command here was run in an Ubuntu 24.04.5 container with `python3 3.12.3-0ubuntu2.1` and `base-files 13ubuntu10.5`. [Unverified: I did not run on Debian stable or Kali. The code uses only the Python standard library, so it should behave the same.] If your copy of `GPL-3` differs, check `sha256sum`. Mine was `3972dc97…6986` and 35,149 bytes. Your numbers may shift slightly, but the pattern will hold. Everything is free, and nothing needs hardware or licensed tools.

---

### Advance Organizer

**Where this fits.** Chapter 3 teaches you to peel containers: identify the outer layer, remove it, and look again. Before you can peel a compressed layer, you need to know what it did to the bytes. This unit makes that concrete with the two simplest compression ideas, done by hand.

**The problem it solves.** In Chapter 1 you saw that compressed data has entropy near 8 bits per byte, the same as random data. Two questions follow:

- Why is it near 8?
- Is it therefore random?

Both answers come from one idea.

**Terms, pre-trained.**

- **Redundancy:** information the data repeats. There are two kinds here. A *run* is the same byte repeated back to back, like `aaaa`. A *repeated substring* is a chunk that appeared earlier, like `abc` showing up again later.
- **Token:** one instruction in a compressed stream. It is either "write this literal byte" or "copy from earlier".
- **Compression:** rewriting data so that the redundancy is described once instead of spelled out repeatedly.

**Method rule for this unit.** CyberChef's "Magic" mode is deliberately not used. Auto-detecting what something is does not teach you why it works, and that gap is the fluency illusion. Every decode below is done by hand first and by tool second.

> [!question] Entry Prediction  
> You run a simple compressor called **RLE** (run-length encoding) on `/usr/share/common-licenses/GPL-3`, an English text file of 35,149 bytes with entropy 4.57 bits per byte. RLE replaces each run with a (count, byte) pair of two bytes. Then you run RLE again on a zlib-compressed copy of that file. Predict both output sizes: much smaller, about the same, or larger?
>
> > [!check]- Answer & Why  
> > Both come out **larger**. Observed: RLE on the text gives 67,930 bytes (1.933×). zlib alone gives 12,112 bytes (0.345×), and RLE on that gives 24,102 bytes (1.99×).
> >
> > The cause is the cost of one run. Every run costs 2 bytes, even a run of length 1. Text almost never repeats a byte back to back, so nearly every byte becomes a 2-byte pair. The longest single-byte run in the whole file is 28. RLE only helps if the average run is longer than 2.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: shorthand you already understand

A string of 67 characters (checked with `itertools.groupby`; the string appears in the Wikipedia RLE article [Unverified: that attribution is from memory, not re-fetched]):

```
WWWWWWWWWWWWBWWWWWWWWWWWWBBBWWWWWWWWWWWWWWWWWWWWWWWWBWWWWWWWWWWWWWW
```

becomes `12W1B12W3B24W1B14W`. That is seven (count, symbol) pairs, 18 characters instead of 67. This works because the data is almost all runs.

#### Representational: the same idea in bytes

Take `b"aaabbbbbbc"`, 10 bytes. Store each run as `[count][byte]`, both one byte wide. The tool produced `036106620163` as hex.

```
offset  bytes   meaning
0       03 61   3 × 0x61 ('a')
2       06 62   6 × 0x62 ('b')
4       01 63   1 × 0x63 ('c')
```

Output: 6 bytes. The decode is mechanical: read a pair, repeat the byte `count` times, move on two bytes.

#### Abstract: the invariant

> RLE removes **one** kind of redundancy: adjacent equal bytes. It costs 2 bytes per run, so it shrinks data only when the average run length exceeds 2.

#### Worked example 1: RLE in 9 lines (complete)

Here is the full encoder and decoder. Read it before running it.

```python
# Image: Ubuntu 24.04.5 (Debian stable expected equivalent, not run) | python3 3.12.3-0ubuntu2.1 | stdlib only
def rle_enc(d):
    o, i = bytearray(), 0
    while i < len(d):
        j = i
        while j < len(d) and d[j] == d[i] and j - i < 255: j += 1
        o += bytes([j - i, d[i]]); i = j
    return bytes(o)
def rle_dec(b):
    return b"".join(bytes([b[k+1]]) * b[k] for k in range(0, len(b), 2))
```

**Why each part is there:**

- `j` scans forward while the byte equals `d[i]`. That is the run.
- `j - i < 255` is the cap. A count must fit in one byte, so a longer run is split.
- `o += bytes([j - i, d[i]])` writes the count first, then the byte.
- `i = j` jumps past the run.

**Observed:**

```
b"aaabbbbbbc"  10 -> 6   round-trip True
b"\x00"*300    300 -> 4  round-trip True   (ff 00 + 2d 00: 255 + 45, the cap splitting the run)
```

#### Faded example 1: you fill in the missing steps

> [!question] Encode `b"zzzzyy"` by hand as (count, byte) pairs in hex. Use `z` = 0x7a and `y` = 0x79. Then check it with `rle_enc`.
>
> > [!check]- Answer & Why  
> > Hand-computed: `04 7a 02 79`. Four `z` bytes become the pair `04 7a`, and two `y` bytes become the pair `02 79`. That is 6 bytes in and 4 out. The runs are long enough (4 and 2) to pay off, but note that the run of 2 only breaks even (2 bytes in, 2 out).

---

### The Real Artifact: a Retired CTF Using RLE

GoogleCTF 2018's **dogestore** (crypto, now retired, with a public ctftime writeup) contains a run-length decode step. The writeup describes an array of units, each holding a byte and a repeat count. It also notes that the decoder treats the stored count as one less than the real repeat count. For example, the bytes 0x41 0x05 0x41 0x02 decode to nine copies of 'A'. [Tags: pwntools python3 hash crypto xor +2](https://ctftime.org/writeup/10375)

The point for you is that **the format is a convention you infer from evidence**. The order is (byte, count) rather than my (count, byte), and the count is stored minus one.

#### Decision: which convention?

There are four hypotheses: 2 field orders × 2 off-by-one choices. Test the bytes `41 05 41 02` against each.

| Hypothesis | Decode | Verdict |
| --- | --- | --- |
| (count, byte), count as stored | 0x41 = 65 copies of 0x05, then 2 copies of 0x41… wait: pair 2 is count 0x41, byte 0x02 | Rejected: it produces 65 control bytes (0x05) and 65 copies of 0x02, which are unprintable |
| (count, byte), count + 1 | Same problem, 66 copies of each control byte | Rejected for the same reason |
| (byte, count), count as stored | `A`×5 + `A`×2 = 7 | Printable, but it disagrees with the writeup's stated 9 |
| **(byte, count + 1)** | `A`×6 + `A`×3 = **9** | **Accepted:** printable, and it matches the writeup |

**Recognition cue.** In `41 05 41 02`, every other byte is printable (0x41 = `A`) and the others are tiny numbers (5, 2). That alternation signals (byte, small number) pairs. You test the cheap hypotheses, at most four, and pick the one that gives sane output.

#### Hand vs tool

By hand: `A`×6, then `A`×3, giving 9. Then by tool:

```python
# Image: Ubuntu 24.04.5 (Debian stable expected equivalent, not run) | python3 3.12.3-0ubuntu2.1 | stdlib only
def dec(b):   # (byte, count-1) pairs, as the dogestore writeup describes
    out = bytearray()
    for k in range(0, len(b), 2):
        out += bytes([b[k]]) * (b[k+1] + 1)
    return bytes(out)
print(dec(bytes.fromhex("41054102")), len(dec(bytes.fromhex("41054102"))))
print(dec(bytes.fromhex("41044103")))
```

**Observed:**

```
b'AAAAAAAAA' 9
b'AAAAAAAAA'
```

The second line matters. Changing the stored counts from 5 and 2 to 4 and 3 gives a **different token stream with identical output**. The writeup exploits this: flipping the lowest bit of a pair of counts can leave the decoded length unchanged. I also confirmed that the SHA3-256 digest of nine `A` bytes, base64-encoded, is `PRZqCLkb9WfZtPBvGBAbw4knLYl482IOxMiXwUWURqw=`, the value the writeup prints. So the compressed form is not unique, even though the decoded form is. [ctftime](https://ctftime.org/writeup/10375)

> [!question] Which was faster, hand or tool, and why? Answer for this 4-byte input and for a 4,000-byte input.
>
> > [!check]- Answer & Why  
> > **4 bytes:** hand was faster. It takes about 20 seconds to read two pairs, whereas typing and running the tool takes longer. Hand decoding also settles the *convention*, which no tool can decide for you.
> >
> > **4,000 bytes:** the tool wins easily, because hand-decoding scales linearly with your patience. The right workflow is to settle the convention by hand on the first 4 to 8 bytes, then let the tool do the rest.

---

### LZ77: Copying From What You Already Wrote

#### Concrete

RLE only catches a byte repeated *immediately*. Real data repeats whole chunks later: `abcabcabc`, or a phrase appearing twice in a document. **LZ77** (Ziv and Lempel, 1977) handles this by emitting a **back-reference**: "go back `distance` bytes in the output you have already produced, and copy `length` bytes from there."

A token is one of:

- a **literal**: write this byte;
- a **(length, distance) pair**: copy.

#### Representational

(svg_diagram) The stream `a b c (length 3, distance 3)` decodes to `abcabc`.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 190" role="img" aria-label="(svg_diagram) LZ77 copy: length 3, distance 3 after literals a, b, c">   
<title>(svg_diagram) LZ77 copy: (length 3, distance 3) after literals a, b, c</title>   
<g fill="none" stroke="currentColor" stroke-width="2" font-family="monospace" font-size="20">   
<rect x="40" y="80" width="60" height="40" /><rect x="110" y="80" width="60" height="40" /><rect x="180" y="80" width="60" height="40" />   
<rect x="250" y="80" width="60" height="40" stroke-dasharray="5 4" /><rect x="320" y="80" width="60" height="40" stroke-dasharray="5 4" /><rect x="390" y="80" width="60" height="40" stroke-dasharray="5 4" />   
<path d="M280 76 C 280 10, 70 10, 70 76" marker-end="url(#ah)" />   
</g>   
<g fill="currentColor" font-family="monospace" font-size="20" text-anchor="middle">   
<text x="70" y="107">a</text><text x="140" y="107">b</text><text x="210" y="107">c</text>   
<text x="280" y="107">a</text><text x="350" y="107">b</text><text x="420" y="107">c</text>   
<text x="70" y="145" font-size="13">pos 0</text><text x="140" y="145" font-size="13">pos 1</text><text x="210" y="145" font-size="13">pos 2</text>   
<text x="280" y="145" font-size="13">pos 3</text><text x="350" y="145" font-size="13">pos 4</text><text x="420" y="145" font-size="13">pos 5</text>   
<text x="175" y="35" font-size="14">distance 3 (counted back from the write cursor)</text>   
<text x="140" y="175" font-size="13">solid = literals</text><text x="350" y="175" font-size="13">dashed = copied, length 3</text>   
</g>   
</svg>

**Reading the diagram.** The write cursor is at position 3. Distance 3 means "start at the byte 3 positions behind the cursor", which is position 0. You then copy 3 bytes in order.

**Abstract invariant.** For each of the `length` steps: `out.append(out[-distance])`. Distance 1 is the last byte written.

#### Worked example 2: the decoder (complete)

```python
# Image: Ubuntu 24.04.5 (Debian stable expected equivalent, not run) | python3 3.12.3-0ubuntu2.1 | stdlib only
def lz_dec(tokens):
    out = bytearray()
    for t in tokens:
        if isinstance(t, tuple):
            length, dist = t
            for _ in range(length):
                out.append(out[-dist])
        else:
            out += t.encode()
    return bytes(out)
```

**Why it copies one byte at a time.** The copy source can include bytes the copy itself is writing. That happens when `length > distance`. Take `a, b, (5, 2)`:

| step | output before | `out[-2]` | output after |
| --- | --- | --- | --- |
| start | `ab` |  | `ab` |
| 1 | `ab` | a | `aba` |
| 2 | `aba` | b | `abab` |
| 3 | `abab` | a | `ababa` |
| 4 | `ababa` | b | `ababab` |
| 5 | `ababab` | a | `abababa` |

Observed from the tool: `b'abababa'`. All the toy streams below are hand-built by me as teaching constructs. They are not challenge artifacts.

| Tokens | Observed output |
| --- | --- |
| `a b c (3,3)` | `b'abcabc'` |
| `a b c (6,3)` | `b'abcabcabc'` |
| `a b r a c a d (4,7)` | `b'abracadabra'` |
| `x (7,1)` | `b'xxxxxxxx'` |

The last row is an insight: **RLE is the special case of LZ77 with distance 1.** A run is just "copy the previous byte, again and again".

#### Faded example 2

> [!question] Decode `h e l l o ␠ (5, 6)` by hand, where `␠` is a space. First find which position distance 6 points to when 6 bytes have been written.
>
> > [!check]- Answer & Why  
> > With 6 bytes written, distance 6 points to position 0 (`h`). Copying 5 bytes from there gives `hello`. Result: `hello hello`. Observed: `b'hello hello'`.
> >
> > The common slip is treating "distance" as an absolute position. It is always counted backward from the end of the current output.

> [!question] Fill in the distance. `a b c d (4, ?) (4, 8)` must produce `abcdabcdabcd`.
>
> > [!check]- Answer & Why  
> > The first copy needs `abcd`, which starts 4 back, so `?` = 4. After it, the output is 8 bytes long. The second copy needs the same chunk again from position 0, which is 8 back, so it is `(4, 8)`. Observed: `b'abcdabcdabcd'`. If your hand decode disagreed with the tool on this, apply the stop condition: redraw the window.

---

### First-Principles Mechanism & Misconceptions

#### Why compressed data scores about 8

Entropy $H = -\sum_{b=0}^{255} p_b \log_2 p_b$ measures how *uneven* the 256 byte frequencies are. Text is uneven (spaces and `e` dominate), so GPL-3 scores 4.573. Compression removes repeats (LZ77) and then rewrites the remaining symbols so frequent ones take fewer bits. This second step is called entropy coding. Huffman coding is the common technique; here it is *named only*, not derived. The result is a nearly flat histogram, so the score approaches 8.

**Observed:**

```
GPL-3 raw      entropy 4.573   35,149 bytes
zlib (level 9) entropy 7.981   12,112 bytes
os.urandom     entropy 7.984   (random bytes, same size as the zlib output)
```

The random value varies in the third decimal from run to run.

#### Misconception 1: "Compression always makes data smaller"

> [!question] **Predict.** Suppose compression helps everything, so running it again can only help. Predict what RLE does to (a) the GPL-3 text, (b) the zlib output, and (c) `bytes(range(256))`. Predict also what zlib does to `bytes(range(256))` and to `b"abcabcabc"`.
>
> > [!check]- Answer & Why  
> > The belief is refuted. All of these are observed:
> >
> > - RLE on the text grew it by 1.933×.
> > - RLE on the zlib output grew it by 1.99×.
> > - `bytes(range(256))`, which has no runs and no repeats, goes from 256 bytes to 512 under RLE and to 267 under zlib.
> > - Even `b"abcabcabc"`, which does repeat, grows from 9 bytes to 13 under zlib, because fixed overhead swamps tiny inputs.
> >
> > Why: each method only pays off when the input contains the redundancy it models. When it does not, the method's per-token or fixed overhead (2 bytes per run for RLE, headers for zlib) is pure cost.

- **Repair:** compression shrinks data only when it contains the specific redundancy the method models. RLE models runs. LZ77 models repeated substrings. Remove the redundancy, and a second pass has nothing left to find.

#### Misconception 2: "Compressed data is indistinguishable from random"

> [!question] **Predict.** The zlib output and random bytes of the same length both score about 7.98, so suppose they must be the same thing. Entropy cannot separate them. What simple test could, and what would you expect it to do on each?
>
> > [!check]- Answer & Why  
> > Try to decode. Observed: `zlib.decompress(z)` round-tripped to the original text, while `zlib.decompress` on random bytes of the same length raised `zlib.error`.
> >
> > Why: entropy only measures the byte-frequency histogram, and both histograms are nearly flat. Compressed data is *deterministic and reversible*, so it carries structure that the histogram cannot see, and a decoder can.

- **Repair.** Entropy is only a screening test, "this looks compressed or encrypted". It cannot tell you which one.
- **Boundary.** That decode test only works if you guess the right tool. Later units teach the signatures that tell you which tool to try.

```mermaid
flowchart LR
  A["Raw bytes (repeats and runs)"] --> B["LZ77: replace repeats with (length, distance)"]
  B --> C["Entropy coding (Huffman, named only): frequent symbols get shorter bit codes"]
  C --> D["DEFLATE stream (the engine inside gzip and zlib)"]
  D --> E["Output: flat histogram, about 8 bits per byte"]
  A -. "RLE: the simpler cousin that handles only runs" .-> D
```

**Failed path to name.** The wrong hypothesis is "this blob has high entropy, so it is dense data I can compress further". The evidence that kills it is RLE growing the zlib output to 24,102 bytes, nearly double. High entropy means the redundancy is already gone.

**Stop and re-triage if** you have spent more than 3 minutes trying RLE conventions on a blob and none of the four combinations gives printable output. The data is probably not RLE. Move on to the signature triage from Chapter 1.

---

### Contrasting Cases

Observed sizes, in bytes, for RLE (count, byte) and zlib level 9:

| Input | Redundancy it has | RLE | zlib | Lesson |
| --- | --- | --- | --- | --- |
| `b"\x00"*300` | one long run | 4 | 13 | Both win; RLE wins by more, because it has no overhead |
| `b"aaabbbbbbc"` | short runs | 6 | 14 | RLE wins; zlib's fixed overhead loses on a tiny input |
| `b"abc"*100` | repeated substring, **no runs** | 600 | 15 | RLE doubles it; LZ77 catches the repeat |
| `b"abcabcabc"` | repeated substring, tiny | 18 | 13 | Neither shrinks it; the input is too small |
| **Non-example:** `bytes(range(256))` | none | 512 | 267 | No redundancy, so nothing shrinks |

**What to notice.** `abc*100` is the case that separates the two ideas. It has no adjacent equal bytes, but it repeats a 3-byte chunk 100 times. RLE sees 300 runs of length 1, so it doubles the data. LZ77 sees one chunk copied. Entropy's blind spot is visible here too: the histogram of `abc*100` has just three symbols, so its entropy is $\log_2 3 \approx 1.585$ bits per byte. That would suggest about 59 bytes, but zlib reaches 15, because entropy cannot see the repeated chunk.

**Decision aid when you meet an unknown blob.**

| Artifact you see | Suspect | Alternative rejected, and why |
| --- | --- | --- |
| Alternating printable byte and small-number byte (`41 05 41 02`) | Pair-based RLE | Plain text: text has no regular small-number pattern |
| Long runs of one byte in `xxd`, low entropy | RLE-style or sparse data | Encryption: encrypted data would be flat |
| Entropy about 8, no runs, no readable strings | Compressed or encrypted | RLE: RLE output keeps visible structure |

---

### Exit Check (Unassisted Production)

> [!question] **Mechanism recall.** Without looking back, write an RLE encoder and decoder in Python (aim for about 12 lines) using (count, byte) pairs with a 255 cap. Then state the break-even average run length.
>
> > [!check]- Answer & Why  
> > A working version is the 9-line `rle_enc` / `rle_dec` above. Whatever you wrote, it must (1) scan a run, (2) cap at 255, (3) emit count then byte, (4) decode by repeating each byte `count` times. **Break-even is an average run length of 2**, because each run costs 2 bytes no matter how short it is. Below that it grows, which is why the text doubled.

> [!question] **Discrimination.** For each input, say whether RLE shrinks it and whether LZ77-style copying shrinks it: (i) `b"\x00"*300`, (ii) `b"abc"*100`, (iii) `bytes(range(256))`.
>
> > [!check]- Answer & Why  
> > (i) Both shrink it: RLE to 4 bytes and zlib to 13. (ii) **Only LZ77 shrinks it:** RLE doubles it to 600, while zlib reaches 15. (iii) **Neither** shrinks it: RLE gives 512 and zlib gives 267. Case (ii) is the key: it has repeats but no runs, which is exactly what separates the two ideas.

> [!question] **Novel transfer.** Decode these two toy streams by hand: (a) `["x", (7, 1)]` and (b) a dogestore-style unit list `42 00 43 02` under the (byte, count + 1) convention. State what (a) shows about RLE.
>
> > [!check]- Answer & Why  
> > (a) Seven copies of the previous byte, so `xxxxxxxx` (8 bytes). That is exactly RLE: **a run is an LZ77 copy with distance 1.** (b) Pair 1 is `B` repeated 0 + 1 = 1 time. Pair 2 is `C` repeated 2 + 1 = 3 times. Result: `BCCC`. For the first, the tool agrees: observed `b'xxxxxxxx'`. The second is hand-computed; check it with the `dec` function.

> [!question] **Spiral link (ch01.it02).** GPL-3 scores 4.573 and its zlib output scores 7.981. What does the jump tell you about the histogram, and why can entropy not tell you whether a high-scoring blob is compressed or random?
>
> > [!check]- Answer & Why  
> > The histogram went from uneven to nearly flat, which means compression removed the repeats and spread the remaining information evenly across all 256 byte values. Random bytes also have a flat histogram (observed 7.984), so entropy alone cannot separate them. What separates them is that compressed data is **reversible**: `zlib.decompress` recovered the original, and it raised `zlib.error` on random bytes.

---

### Retention Anchors

- **Primitives:**
  - Redundancy means runs plus repeated substrings.
  - RLE is a (count, byte) pair per run, costing 2 bytes.
  - An LZ77 token is a literal or (length, distance).
  - Distance is counted back from the write cursor.
- **Causal edges:**
  - Few runs means RLE grows the data.
  - Repeats without runs means LZ77 wins and RLE loses.
  - Redundancy removed means a flat histogram, so entropy is near 8.
  - `length > distance` means a byte-by-byte copy that reads its own output.
  - RLE is LZ77 with distance 1.
  - DEFLATE is LZ77 plus entropy coding. Huffman is named only here, and gzip and zlib build on DEFLATE.
- **Decisions:**
  - Infer an unknown pair format from evidence by testing at most four hypotheses (2 orders × 2 off-by-one choices).
  - Do hand first for convention, tool second for scale.
- **Refuted:**
  - "Compression always shrinks data": RLE on zlib output grew it 1.99×.
  - "Compressed data equals random": it round-trips, and random does not.
- **Next unit:** ch03.it02, gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer.

## gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer

## gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer

### Advance Organizer

**Goal.** Take a blob that starts `1F 8B`. Parse it with `struct`, print every header field, find the 8-byte trailer, and decide from evidence whether a mismatch means "damaged" or "wrong format".

**Use this procedure when** triage (`head | xxd` → `strings` → entropy → `tail`) shows `1f 8b` at offset 0, or `file` says "gzip compressed data".

**Refreshers (one sentence each).**

- *ch01.it01:* a magic number is fixed leading bytes that name a format. For gzip they are `1F 8B`.
- *ch00.it04:* a multi-byte integer can be stored least-significant byte first (little-endian). The `struct` format `<I` reads 4 bytes that way.
- *ch03.it01:* LZ77 replaces repeats with (length, distance) back-references. DEFLATE, gzip's compression method, builds on that idea. You don't need its inner workings today.

**New words, in plain terms.**

| Word | Meaning here |
| --- | --- |
| header | fixed-layout bytes at the front that describe the rest |
| body | the compressed bytes (the payload in the header + payload layering you know) |
| trailer | fixed-layout bytes at the end that let a reader check the result |
| checksum | a small number computed from data. Recompute it and compare to detect damage |
| CRC32 | one specific 32-bit checksum function. Treat it as a black box: `zlib.crc32(data)` returns it, and you never derive it |
| ISIZE | "input size": the original length modulo 2³² (it wraps for inputs of 4 GiB or more) |
| rc | return code of a command. `0` means success |

**Lab record.**

- **Observed on:** Ubuntu 24.04.5 LTS container (Debian-family). Packages: `gzip 1.12-1ubuntu3.2` (from `dpkg -s gzip`), `Python 3.12.3`, `xxd 2023-10-25`.
- **Your course image** is Debian stable or Kali. [Unverified] that output is identical there. Run `dpkg -s gzip` and record your version.
- **Real sample:** `/usr/share/doc/gzip/changelog.Debian.gz`, a file shipped in the public `gzip` package (2,486 bytes). Its sha256 here is `2e6463db…c35b4c`. If your package version differs, your bytes and hash differ. The structure rules do not.
- **Nothing here needs hardware or a licensed tool.**

**Timebox (novice): 40 minutes.** Spend 10 on triage and the decision, 15 on the parser, 10 on the failure lab, and 5 on the hand-vs-tool log.

**Stop and re-triage if** FLG has any of bits 5–7 set. Re-read the RFC 1952 field list before parsing past the 10-byte header. Also stop if your trailer numbers disagree with `gzip -t`. In that case check the tail for appended bytes and for more than one member before you conclude anything.

### Entry Prediction

> [!question] Entry Prediction  
> `sample.gz` is a healthy gzip file. You change exactly one byte: the first byte of its last 8 bytes (the trailer). Nothing else changes. Predict three things:  
> (a) Does `file` still call it gzip?  
> (b) Does `gzip -t` (test integrity; silent on success) pass?  
> (c) Which belief about "what makes a file gzip" is this test probing?

> [!check]- Answer & Why  
> (a) **Yes.** `file(1)` judged from the header bytes (`1f 8b …`), which you did not touch. Observed output: "gzip compressed data, max compression, from Unix, original si…".  
> (b) **No.** Observed: `gzip: badcrc.gz: invalid compressed data--crc error`, rc=1. `gzip -t` decompresses, computes CRC32 of what came out, and compares it with the stored value. They differ.  
> (c) The belief "wrong checksum ⇒ not gzip". The header decides the *type*. The trailer only checks the *contents*. You will reproduce this in the failure lab below.

### Conceptual Why + Worked Example

#### Why the format is shaped this way

A gzip *member* is three things in a row: a header that says how to read the body, the body itself, and a trailer that lets the reader verify the result. The checksum and length sit at the *end* because a compressor working through a stream can't know the total length or checksum until it has seen all the input [Inference].

#### Concrete: the actual bytes

```bash
# image: Ubuntu 24.04.5 LTS | gzip 1.12-1ubuntu3.2 | xxd 2023-10-25 | outputs below were observed
$ cp /usr/share/doc/gzip/changelog.Debian.gz sample.gz
$ file sample.gz
sample.gz: gzip compressed data, max compression, from Unix, original size modulo 2^32 7538
$ head -c 16 sample.gz | xxd
00000000: 1f8b 0800 0000 0000 0203 ed59 db72 dbc8  ...........Y.r..
$ tail -c 8 sample.gz | xxd
00000000: 5a18 a6ca 721d 0000                      Z...r...
$ gzip -t sample.gz; echo "rc=$?"
rc=0
```

Read the first 10 bytes as `1f 8b | 08 | 00 | 00 00 00 00 | 02 | 03`. The bytes `ed 59 db 72 …` that follow are the start of the body.

Now read the last 8 bytes as two little-endian integers:

- `5a 18 a6 ca` is `0xcaa6185a`, the CRC32.
- `72 1d 00 00` is `0x00001d72`, which is 7538 in decimal. That is ISIZE, and it matches the "original size modulo 2^32 7538" that `file` printed.

#### Representational: the map

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 300" role="img" aria-labelledby="t d">  
<title id="t">gzip member layout (svg_diagram)</title>  
<desc id="d">A gzip member is a 10-byte header, optional fields switched on by FLG, a DEFLATE body, and an 8-byte trailer.</desc>  
<rect width="720" height="300" fill="`#ffffff`" />  
<g font-family="monospace" font-size="12" fill="`#111111`" text-anchor="middle">  
<text x="360" y="22" font-size="14" font-weight="bold">One gzip member (not to scale)</text>  
<rect x="20" y="40" width="150" height="50" fill="`#cfe8ff`" stroke="`#1f4e79`" />  
<text x="95" y="62">Fixed header</text><text x="95" y="78">10 bytes</text>  
<rect x="170" y="40" width="170" height="50" fill="`#fff2c2`" stroke="`#7a5c00`" stroke-dasharray="5 3" />  
<text x="255" y="62">Optional fields</text><text x="255" y="78">only if FLG says so</text>  
<rect x="340" y="40" width="220" height="50" fill="`#d9f2d9`" stroke="`#1e6b1e`" />  
<text x="450" y="62">DEFLATE body</text><text x="450" y="78">compressed bytes</text>  
<rect x="560" y="40" width="140" height="50" fill="`#ffd9d9`" stroke="`#8a1f1f`" />  
<text x="630" y="62">Trailer</text><text x="630" y="78">last 8 bytes</text>  
<text x="95" y="108">offset 0..9</text>  
<text x="255" y="108">offset 10..</text>  
<text x="630" y="108">CRC32 + ISIZE</text>  
<line x1="20" y1="92" x2="20" y2="140" stroke="`#1f4e79`" stroke-dasharray="2 3" />  
<line x1="170" y1="92" x2="420" y2="140" stroke="`#1f4e79`" stroke-dasharray="2 3" />  
<text x="20" y="132" text-anchor="start" font-size="11">zoom into the header:</text>  
<g stroke="`#1f4e79`" fill="`#eaf4ff`">  
<rect x="20" y="144" width="40" height="34" /><rect x="60" y="144" width="40" height="34" />  
<rect x="100" y="144" width="40" height="34" /><rect x="140" y="144" width="40" height="34" fill="`#ffe08a`" />  
<rect x="180" y="144" width="160" height="34" />  
<rect x="340" y="144" width="40" height="34" /><rect x="380" y="144" width="40" height="34" />  
</g>  
<text x="40" y="166">1F</text><text x="80" y="166">8B</text><text x="120" y="166">08</text>  
<text x="160" y="166" font-weight="bold">FLG</text><text x="260" y="166">MTIME (4 bytes)</text>  
<text x="360" y="166">XFL</text><text x="400" y="166">OS</text>  
<text x="40" y="196" font-size="11">ID1</text><text x="80" y="196" font-size="11">ID2</text>  
<text x="120" y="196" font-size="11">CM</text><text x="160" y="196" font-size="11">bit flags</text>  
<path d="M160 200 C160 230 255 215 255 232" fill="none" stroke="`#7a5c00`" marker-end="url(#a)" />  
<text x="255" y="250">bit1 FHCRC, bit2 FEXTRA, bit3 FNAME, bit4 FCOMMENT</text>  
<text x="255" y="268">decide which optional fields exist, and so where the body starts</text>  
<text x="630" y="140" font-size="11">trailer integers are</text>  
<text x="630" y="156" font-size="11">little-endian</text>  
</g>  
</svg>

The yellow FLG byte is the switchboard. It decides whether the dashed block exists, and therefore where the body begins.

#### Abstract: the field tables (RFC 1952)

| Offset | Size | Field | Meaning | In `sample.gz` |
| --- | --- | --- | --- | --- |
| 0 | 1 | ID1 | always `0x1f` | `1f` |
| 1 | 1 | ID2 | always `0x8b` | `8b` |
| 2 | 1 | CM | compression method, `8` = DEFLATE | `08` |
| 3 | 1 | FLG | flag bits (next table) | `00` |
| 4–7 | 4 | MTIME | modification time, Unix seconds, little-endian. `0` means none recorded | `0` |
| 8 | 1 | XFL | `2` = max compression, `4` = fastest | `02` |
| 9 | 1 | OS | `3` = Unix, `255` = unknown (full list in the RFC) | `03` |

| FLG bit | Name | If set |
| --- | --- | --- |
| 0 | FTEXT | hint only: data is probably text. Adds no field |
| 1 | FHCRC | 2 extra bytes: a checksum of the header itself |
| 2 | FEXTRA | a 2-byte little-endian length, then that many extra bytes |
| 3 | FNAME | the original filename, zero-terminated (Latin-1) |
| 4 | FCOMMENT | a comment, zero-terminated |
| 5–7 | reserved | must be 0. If not, **stop** |

When several optional fields are present they appear in this order: EXTRA, NAME, COMMENT, HCRC. Everything after the last one is the DEFLATE body.

#### The parser, as code you can audit

```python
# image: Ubuntu 24.04.5 | python3 3.12.3 | file: gzparse.py | run output shown below
import struct, sys, zlib, gzip

data = open(sys.argv[1], 'rb').read()

# --- 10-byte fixed header: 2 magic bytes, CM, FLG, MTIME (4), XFL, OS
id1, id2, cm, flg, mtime, xfl, os_ = struct.unpack('<BBBBIBB', data[:10])
print(f"magic   = {id1:02x} {id2:02x}")
print(f"CM      = {cm}  (8 = DEFLATE)")
print(f"FLG     = {flg:#010b}")
print(f"MTIME   = {mtime}")
print(f"XFL     = {xfl}")
print(f"OS      = {os_}")

# --- FLG bits gate optional fields
FHCRC, FEXTRA, FNAME, FCOMMENT = (flg >> 1) & 1, (flg >> 2) & 1, (flg >> 3) & 1, (flg >> 4) & 1
if flg & 0b11100000:
    print("STOP: reserved FLG bits set -> re-read RFC 1952"); sys.exit(1)
pos = 10
if FEXTRA:
    (xlen,) = struct.unpack('<H', data[pos:pos+2]); pos += 2 + xlen
if FNAME:
    end = data.index(b'\x00', pos); print("FNAME   =", data[pos:end]); pos = end + 1
if FCOMMENT:
    end = data.index(b'\x00', pos); print("FCOMMENT=", data[pos:end]); pos = end + 1
if FHCRC:
    pos += 2
print(f"DEFLATE body starts at offset {pos}")

# --- 8-byte trailer: last 8 bytes, little-endian CRC32 then ISIZE
crc_stored, isize = struct.unpack('<II', data[-8:])
print(f"trailer CRC32 = {crc_stored:#010x}   ISIZE = {isize}")

out = gzip.decompress(data)
print(f"zlib.crc32(out) = {zlib.crc32(out):#010x}   len(out) mod 2^32 = {len(out) % 2**32}")
print("CRC match:", zlib.crc32(out) == crc_stored, "| ISIZE match:", len(out) % 2**32 == isize)
```

The format string `'<BBBBIBB'` is 4 single bytes, one 4-byte integer, then 2 single bytes. With `<` there is no padding, so it spans exactly 4 + 4 + 2 = 10 bytes.

```bash
$ python3 gzparse.py sample.gz
magic   = 1f 8b
CM      = 8  (8 = DEFLATE)
FLG     = 0b00000000
MTIME   = 0
XFL     = 2
OS      = 3
DEFLATE body starts at offset 10
trailer CRC32 = 0xcaa6185a   ISIZE = 7538
zlib.crc32(out) = 0xcaa6185a   len(out) mod 2^32 = 7538
CRC match: True | ISIZE match: True
```

#### The decisions, not just the actions

| Artifact you see | Conclusion | Alternatives rejected, and why |
| --- | --- | --- |
| `1f 8b 08` at offset 0 | gzip, DEFLATE method | ZIP needs `50 4B 03 04`. PNG needs `89 50 4E 47 0D 0A 1A 0A`. Neither matches. The extension is irrelevant |
| FLG = `00` | no optional fields, so the body starts at offset 10 | "There is a filename here": bit 3 is 0, so no |
| last 8 bytes decode to a plausible size | trailer found | "Look for the CRC elsewhere": the trailer is defined as the *last* 8 bytes |
| CRC and ISIZE both match | the contents are intact | "Probably fine, skip the check": the check costs one line |

**A real retired challenge: ABCTF 2016, "GZ" (Forensics).** The public writeup runs `file` on the unknown file, learns it is gzip, renames it to end in `.gz`, and runs `gunzip` to read the contents. I did not re-fetch the original blob, so its header bytes, flags, and any stored name are [Unverified]. The decision pattern is the same as the table above: signature, then identification, then extraction. The rename is not needed with `gzip -dc` (observed below). This also reinforces the lesson that type is independent of extension. [ctftime](https://ctftime.org/writeup/3573)

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | outputs observed
$ cp sample.gz blob
$ gunzip blob; echo "rc=$?"
gzip: blob: unknown suffix -- ignored
rc=2
$ gzip -dc blob | wc -c
7538
$ gzip -dc < blob | wc -c
7538
```

#### Misconception 1: "gzip stores the filename in the DEFLATE data"

Refuted by looking at bytes. This file is generated by me (not from a challenge) so that FLG has bit 3 set. `-N` tells `gzip` to store the name and timestamp.

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | python3 3.12.3 | observed; MTIME bytes will differ in your run
$ printf 'hello gzip\n' > notes.txt
$ gzip -N -9 -c notes.txt > named.gz
$ xxd named.gz
00000000: 1f8b 0808 6f55 126b 0203 6e6f 7465 732e  ....oU.k..notes.
00000010: 7478 7400 cb48 cdc9 c957 48af ca2c e002  txt..H...WH..,..
00000020: 0039 7c63 560b 0000 00                   .9|cV....
$ python3 gzparse.py named.gz
magic   = 1f 8b
CM      = 8  (8 = DEFLATE)
FLG     = 0b00001000
MTIME   = 1796363631
XFL     = 2
OS      = 3
FNAME   = b'notes.txt'
DEFLATE body starts at offset 20
trailer CRC32 = 0x56637c39   ISIZE = 11
zlib.crc32(out) = 0x56637c39   len(out) mod 2^32 = 11
CRC match: True | ISIZE match: True
```

The name `notes.txt` sits at offsets 10–18, followed by a `00` terminator at offset 19. The body starts at offset 20. You can read the name with `xxd` or `strings` without decompressing anything. Treat a stored name as a hint only, because whoever made the file chose it.

#### Hand-vs-tool log (required)

Decode `sample.gz` twice. By hand: run `gzparse.py` and read each field. By tool: run `gzip -dc sample.gz | wc -c`. Free equivalent if you want a browser tool: CyberChef's explicit *Gunzip* operation (free, open source; [Unverified], not run here). Do **not** use its Magic mode as your tool pass, because that only shows a recognizer firing and tells you nothing about the structure.

> [!question] Log your result  
> Complete this sentence: "The hand pass took __ min, the tool pass took __ min. The faster one was __ because __. The tool pass could **not** tell me __."

> [!check]- Answer & Why  
> The tool pass wins on raw speed: one command does the header walk, decompression, and checksum internally. The hand pass is the only one that shows *where the body starts*, *which FLG bits are set*, and *why a check failed*. The tool cannot tell you the cause of "unexpected end of file" versus a shifted trailer versus a multi-member file (all three appear below). If you wrote "Magic mode is faster, so I'll skip the hand pass", that is the fluency illusion. You would have a recognizer but no diagnosis when the file is damaged.

### Faded Example

You are handed `trunc8.gz`: `sample.gz` with its last 8 bytes cut off. The data you saw earlier in `sample.gz` is unknown to you. Observed:

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | observed
$ head -c -8 sample.gz > trunc8.gz
$ gzip -t trunc8.gz; echo "rc=$?"
gzip: trunc8.gz: unexpected end of file
rc=1
$ head -c 10 trunc8.gz | xxd
00000000: 1f8b 0800 0000 0000 0203                 ..........
```

Fill in the three blanks, then check.

```python
# image: Ubuntu 24.04.5 | python3 3.12.3
import struct, zlib, subprocess
d = open('trunc8.gz', 'rb').read()
out = subprocess.run(['gzip', '-dc', 'trunc8.gz'], capture_output=True).stdout  # bytes the command printed
trailer = struct.pack('<II', ____1____, ____2____)   # pack two little-endian unsigned 32-bit ints
open('fixed.gz', 'wb').write(d + trailer)
# 3: which command proves the result is accepted?
```

> [!question] Faded steps  
> (1) What goes in blank 1? (2) What goes in blank 2? (3) Which command answers blank 3, and what output do you expect? Also: what does your first line of reasoning say about "not gzip"?

> [!check]- Answer & Why  
> (1) `zlib.crc32(out)`. (2) `len(out) % 2**32`. (3) `gzip -t fixed.gz; echo "rc=$?"`, expecting `rc=0`. Observed: the packed trailer was `5a 18 a6 ca 72 1d 00 00`, `gzip -t fixed.gz` gave rc=0, and `cmp fixed.gz sample.gz && echo identical` printed `identical`.  
> *Why it works:* the header (`1f 8b 08`) is intact, so this is still gzip. The body was complete, so `gzip -dc` salvaged all 7538 bytes, and the trailer is just two numbers you can recompute. The `<` in `'<II'` matters: `'>II'` would write the bytes reversed, which is the wrong-endian trap below.  
> *Caution:* a trailer you computed from the salvaged bytes can't vouch for them. You replaced the integrity check with a tautology. Here the result is identical to the original because we have the original. In a real challenge you would have no such reference.

### Boundary Conditions & Failure Modes

**Failed path: the wrong-endian misread.** *Wrong hypothesis:* "my parsed trailer disagrees with the data, so the file is damaged (or not gzip)." *Evidence that kills it:* `gzip -t` returns rc=0 on the same bytes, so the bytes are fine and your reading is wrong.

```bash
# image: Ubuntu 24.04.5 | python3 3.12.3 | observed
$ python3 - <<'EOF'
import struct, zlib, gzip
d = open('sample.gz','rb').read()
be_crc, be_isize = struct.unpack('>II', d[-8:])
print(f"big-endian misread: CRC={be_crc:#010x} ISIZE={be_isize}")
print(f"real crc32 of data: {zlib.crc32(gzip.decompress(d)):#010x}")
EOF
big-endian misread: CRC=0x5a18a6ca ISIZE=1914503168
real crc32 of data: 0xcaa6185a
```

The misread CRC is the real one with its bytes reversed. The misread ISIZE claims about 1.9 billion bytes from a 2,486-byte file, which is roughly a 770,000-to-1 ratio. DEFLATE's best case is around a thousand to one [Inference], so the number is a red flag in itself. **Corrected misconception 2:** a failing check is not evidence of "not gzip". Check your own reading first.

**Failure lab.** Each case uses only `head`, `tail`, `printf`, and `cat`. In Debian's `dash`, `printf '\x20'` writes the four characters `\x20` literally (observed in my first attempt). Use octal escapes such as `'\040'` and `'\000'`.

| Case | Command | What you observe | What it means |
| --- | --- | --- | --- |
| Trailer missing | `head -c -8 sample.gz > trunc8.gz` | `gzip -t`: `unexpected end of file`, rc=1. `gzip -dc … | wc -c` gives `7538` | truncated, not "not gzip". All data was recoverable |
| Body cut short | `head -c -108 sample.gz > trunc108.gz` | same error, rc=1. `gzip -dc … | wc -c` gives `7262` | partial payload (7262 of 7538 bytes). In a real challenge you would not know the full size |
| Bad CRC byte | `{ head -c -8 sample.gz; printf '\000'; tail -c 7 sample.gz; } > badcrc.gz` | trailer now `00 18 a6 ca 72 1d 00 00`. `gzip -t`: `invalid compressed data--crc error`, rc=1. `file` still says gzip. `gzparse.py` ends with `gzip.BadGzipFile: CRC check failed` | still gzip, damaged contents or damaged trailer |
| Reserved FLG bit | `{ head -c 3 sample.gz; printf '\040'; tail -c +5 sample.gz; } > resflg.gz` | header `1f8b 0820 …`. `gzparse.py`: `STOP: reserved FLG bits set -> re-read RFC 1952`. `gzip -t`: `resflg.gz is encrypted -- not supported`, rc=1 | **stop and re-triage**. The RFC calls bits 5–7 reserved. `gzip`'s own wording reflects what that program means by the bit [Inference], so don't trust it |

Two more cases need a new word. A *member* is one header + body + trailer unit. gzip allows several members back to back.

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | python3 3.12.3 | observed
$ printf 'first\n' | gzip -n > m1.gz; printf 'second\n' | gzip -n > m2.gz
$ cat m1.gz m2.gz > multi.gz
$ file multi.gz
multi.gz: gzip compressed data, from Unix, original size modulo 2^32 7
$ gzip -t multi.gz; echo "rc=$?"
rc=0
$ gzip -dc multi.gz
first
second
$ python3 gzparse.py multi.gz | tail -3
trailer CRC32 = 0x060fc07e   ISIZE = 7
zlib.crc32(out) = 0x08455120   len(out) mod 2^32 = 13
CRC match: False | ISIZE match: False

$ cp sample.gz junk.gz; printf 'JUNK' >> junk.gz
$ tail -c 8 junk.gz | xxd
00000000: 721d 0000 4a55 4e4b                      r...JUNK
$ gzip -t junk.gz; echo "rc=$?"
gzip: junk.gz: decompression OK, trailing garbage ignored
rc=2
$ gzip -dc junk.gz | wc -c
7538
$ python3 gzparse.py junk.gz 2>&1 | tail -1
gzip.BadGzipFile: Not a gzipped file (b'JU')
```

- **Multi-member:** your parser reported a mismatch on a perfectly healthy file. The last 8 bytes describe only the *last* member (`ISIZE = 7`), while the output covers both (13 bytes). `file` also reports only the last member's size (`7`).
- **Appended junk:** the last 8 bytes are now shifted (`72 1d 00 00` followed by `JUNK`). `gzip` still extracted everything and warned (rc=2, a warning rather than an error). Python's `gzip.decompress` treated the junk as the start of another member and raised.

Both cases are why the triage order ends with **tail inspection**. Look at the tail before you trust "the last 8 bytes".

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A: unassisted  
> Here is `named.gz` again, with no parser output.
>
> 
>
```
00000000: 1f8b 0808 6f55 126b 0203 6e6f 7465 732e  ....oU.k..notes.
00000010: 7478 7400 cb48 cdc9 c957 48af ca2c e002  txt..H...WH..,..
00000020: 0039 7c63 560b 0000 00                   .9|cV....
```
>
> By hand, with no recipe lookup: (1) which FLG bits are set, and which optional field does that switch on? (2) What is the stored name, and at which offsets does it sit? (3) At which offset does the DEFLATE body start and end? (4) What are the CRC32 and ISIZE? (5) What do you predict for `gzip -t named.gz`?

> [!check]- Answer & Why  
> (1) FLG is the byte at offset 3, `08` = `0b00001000`: only bit 3 (FNAME). (2) `6e 6f 74 65 73 2e 74 78 74` = `notes.txt` at offsets 10–18, with the `00` terminator at offset 19. (3) The body starts at offset 20 (`0x14`), because the header is 10 bytes and the name plus terminator takes 10 more. It runs through offset 32 (13 bytes, `cb … 02 00`), since the file is 41 bytes and the trailer takes the last 8. (4) The trailer is `39 7c 63 56 | 0b 00 00 00`. Little-endian gives CRC32 `0x56637c39` and ISIZE `0x0000000b` = 11 (the length of `hello gzip\n`). (5) rc=0, since nothing is damaged. This matches the parser output you saw above.  
> *Why:* every step is "offset + width + byte order", the fixed-offset rule you already know, plus the one new rule that FLG bit 3 inserts a zero-terminated field before the body.

> [!question] Part B: transfer (two novel cases)  
> **Case 1.** An extension-less file called `blob` starts with `1f 8b 08`. `gunzip blob` prints `gzip: blob: unknown suffix -- ignored`. Is the file broken? What do you run instead, and why does it work?  
> **Case 2.** A different blob's header is `1f8b 0820 0000 0000 0203`. What does your procedure say to do next? Name two hypotheses you would hold, and what you will *not* do.

> [!check]- Answer & Why  
> **Case 1.** Not broken. `gunzip FILE` insists on a recognizable suffix, but the format doesn't care what the file is called. Run `gzip -dc blob` or `gzip -dc < blob` (observed: both print 7538 bytes for this sample). It works because the type is in the bytes (`1f 8b`), not the extension. This is also why the ABCTF rename step was not strictly required.  
> **Case 2.** FLG is `0x20`, so bit 5 is set. That is a reserved bit, so **stop** and re-read the RFC 1952 field list before parsing past the 10-byte header. Two hypotheses: a damaged header byte in an otherwise ordinary gzip, or something that is not plain RFC 1952 gzip. Do **not** keep walking optional fields as if FLG were valid, and do **not** conclude "corrupt" from the trailer. Deciding between the hypotheses is repair work covered later in this chapter.

### Retention Anchors

**Decision triggers**

- `1f 8b 08` at offset 0 → gzip. Read FLG (byte 3) **first**.
- FLG bits 1–4 set → walk the optional fields in order EXTRA, NAME, COMMENT, HCRC to find the body start.
- FLG bits 5–7 set → **stop and re-triage**.
- Trailer mismatch → check for truncation, appended bytes, and multiple members *before* any other conclusion. Then run `gzip -t`.

**Invariants**

- The header is 10 bytes. The trailer is 8 bytes (CRC32, then ISIZE), both little-endian.
- The filename lives in the header, never in the DEFLATE body.
- CRC32 covers the *uncompressed* data.

**Error traps**

- Reading the trailer big-endian (`'>II'`) gives plausible-looking but wrong numbers.
- "`gzip -t` failed, so it isn't gzip": the header decides the type, and the trailer checks the contents.
- Trusting the last 8 bytes on a multi-member or junk-appended file.
- `printf '\x20'` in `dash`: use octal escapes instead.
- Using Magic mode as your "tool pass": you must do the hand pass too.

**Spiral links.** *ch01.it01:* add the row `1F 8B 08` to your signature table. *ch00.it04:* `<` in a `struct` format is the same little-endian rule, now applied at both ends of a real file.

**Next unit (ch03.it03):** telling other compression frames apart from gzip.

## zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart

## zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart

### Advance Organizer

**Where you are.** Chapter 3 is about compression and containers. Last unit you took a gzip file apart: a 10-byte header, a DEFLATE body, and an 8-byte trailer (CRC32 and ISIZE). **A frame** here means one complete compressed stream: its own start marker, payload, and (usually) an integrity check. Gzip is one frame type. This unit adds four more.

**The problem.** You get a blob. `file` says something confusing, entropy is near 8, and there is no extension. Someone on your team says "it's encrypted." You have 3 minutes to decide whether that is true.

**What you will be able to do:**

- Pick the right decoder from the first 6 bytes.
- Recognise when there are no useful first bytes, and run decoders in a fixed order instead.
- Say why entropy cannot settle "compressed or encrypted."

**Lab record (read this first).** Every output below was observed in a session on **Ubuntu 24.04.5**, Python 3.12.3, zlib 1.3 (`1:1.3.dfsg-3.1ubuntu2.3`), `gzip 1.12`, `file 5.45`, `xxd 2:9.1.0016`. The curriculum's pinned lab is Debian stable or Kali-rolling, so I could not run it there.

- `[Inference]` The byte patterns below are properties of the formats, so they should match on Debian. Digest lengths and mtime bytes may differ.
- Record your own versions with `dpkg -s zlib1g file xxd | grep -E '^(Package|Version)'` and compare.
- **Sample artifact.** `/usr/share/common-licenses/GPL-3`, a file shipped in Debian-family base systems. Check `sha256sum` and `wc -c`. I observed `3972dc97…b36986` and `35149`. If yours differs, the *lengths* in this unit change but the *patterns* do not.
- This is a reproducible sample, not a retired CTF challenge. I did not verify a specific archived challenge for this technique, and I will not invent one.

---

> [!question] Entry Prediction  
> I took the gzip file of GPL-3, removed the 10-byte header, the stored filename, and the 8-byte trailer, and saved what was left as `mystery.bin` (12,112 bytes). It has no signature.  
> **Predict two things:** (1) what will its entropy be, compared with 12,112 bytes from `os.urandom`? (2) What will `zlib.decompress(blob)` do?

> [!check]- Answer & Why  
> **(1)** I measured **7.9859** for the blob and **7.9868** for random bytes of the same length. They are indistinguishable. Compressed data has almost no redundancy left, so every byte value looks about equally likely. That is the same signature as random or encrypted data.
>
> **(2)** It **fails** with `Error -3 while decompressing data: incorrect header check`. The zlib decoder expects a 2-byte header first. This blob starts directly with DEFLATE data.
>
> The lesson: the entropy reading cannot answer the question. The decoder error tells you which layer is missing.

---

### Concrete-to-Abstract Model

**Concrete: five frames from the same 35,149-byte file.**

| Frame | First 6 bytes (observed) | Length |
| --- | --- | --- |
| zlib, level 6 | `78 9c c5 7d 5b 73` | 12,118 |
| bz2 | `42 5a 68 39 31 41` | 10,706 |
| xz | `fd 37 7a 58 5a 00` | 11,428 |
| zstd | `28 b5 2f fd 60 4d` | 12,616 |
| raw DEFLATE | `c5 7d 5b 73 1b 47` | 12,112 |

Three things to see before any theory:

- The zlib row and the raw row share the bytes `c5 7d 5b 73`. The zlib frame is the raw stream with 2 bytes in front.
- The bz2 row begins `42 5a 68` (ASCII `BZh`), then `39` (the digit `9`) as block size.
- The raw row has **no marker at all**.

**Representational: what wraps what.**

```mermaid
flowchart TB
  subgraph Z["zlib frame, RFC 1950"]
    ZH["CMF + FLG header, 2 bytes, 78 9C etc"] --> ZB["raw DEFLATE stream"] --> ZT["Adler-32 trailer, 4 bytes, big-endian"]
  end
  subgraph G["gzip frame, RFC 1952"]
    GH["10-byte header + optional fields, FNAME etc"] --> GB["raw DEFLATE stream"] --> GT["CRC32 + ISIZE, 8 bytes, little-endian"]
  end
  subgraph R["raw DEFLATE, RFC 1951"]
    RB["raw DEFLATE stream only: no header, no trailer, no check"]
  end
```

**Abstract invariant.** zlib, gzip and a ZIP entry's compressed data all carry the same inner DEFLATE stream. They differ only in the header and trailer around it. Python's `zlib` module picks which wrapper to expect from the `wbits` argument.

| `wbits` | Expects | Observed on gzip / zlib / raw input |
| --- | --- | --- |
| `15` | zlib | gzip ERR, zlib OK, raw ERR |
| `31` (16+15) | gzip | gzip OK, zlib ERR, raw ERR |
| `47` (32+15) | zlib *or* gzip, auto | gzip OK, zlib OK, raw ERR |
| `-15` | raw DEFLATE | gzip ERR, zlib ERR, raw OK |

The raw column shows the key fact: **auto-detect (`47`) does not cover raw DEFLATE.** Raw input only works with `-15`, because there is nothing to detect.

**Other three frames map one-to-one to tools:**

| Signature | Python module | CLI |
| --- | --- | --- |
| `42 5A 68` (`BZh`) | `bz2` | `bzip2 -d` |
| `FD 37 7A 58 5A 00` | `lzma` (handles xz) | `xz -d` |
| `28 B5 2F FD` | not in stdlib on Python 3.12 | `zstd -d` |

**zstd is a labelled gap.** On this Ubuntu session the `zstd` CLI was not installable (`apt` could not locate the package). I used the free PyPI equivalent, `zstandard 0.25.0`, via `pip install zstandard --break-system-packages`, and it round-tripped the sample.

- `[Unverified]` Newer Python versions (3.14) are documented to ship a stdlib zstd module. I did not test it here.

---

### Worked -> Faded Practice + Misconception Repair

#### Worked example: decode the mystery blob, and the frame around it

**Step 1. Triage with signature first.** `file mystery.bin` answered **`OpenPGP Secret Key`**. Here is why that is wrong:

- The blob's first byte is `0xc5`.
- OpenPGP packets begin with a tag byte whose high bits look like `0xc5`.
- `file` matched one byte against a database. It did not parse anything.

You already know that `file(1)` reports guesses. This is the failed path: *"there's no compression signature, and `file` says key material, so it's encrypted."*

**Step 2. Reject the "encrypted" label with a cheap test.** Read the first byte's three DEFLATE bits with shift and mask:

- `0xc5 & 1 = 1` (BFINAL: "this is the last block").
- `(0xc5 >> 1) & 3 = 2` (BTYPE `10`, dynamic Huffman).
- BTYPE can be `0`, `1` or `2`. A value of `3` is reserved and invalid.

So `0xc5` is a *valid* way for a DEFLATE stream to start. Only about 1 in 4 random first bytes fail this test (471 of 2,000 random 64-byte blobs had BTYPE 3).

**Step 3. Run decoders in order. Zlib first:**

```python
import zlib
blob = open('mystery.bin','rb').read()
zlib.decompress(blob)        # wbits=15
```

Observed: `zlib.error: Error -3 while decompressing data: incorrect header check`. **That error is evidence.** It says "there is no valid zlib header here." It does not say "random."

**Step 4. Raw DEFLATE second:**

```python
out = zlib.decompress(blob, -15)
print(len(out), out[:30])
```

Observed: `35149` bytes, starting `b' GNU GENERA'`. The 35,149 matches the original size recorded in the gzip trailer (ISIZE), which I read separately. The blob was DEFLATE all along.

**Why the order?** Zlib has a 2-byte header with a built-in self-check, so a wrong guess fails *immediately and loudly*. Raw DEFLATE has no header, so it is the fallback. It can also produce false hits on junk (see the next block).

**Timebox:** triage plus these two trials is under 3 minutes for a novice. The whole decoding arc gets 45 minutes.

**Stop and re-triage if:** all decoders (zlib, raw, bz2, xz, zstd) fail *and* entropy is flat at 7.99+ on a large blob. Treat it as truly random or keyed, and escalate out of this arc. Note the sample-size effect: my 12,112-byte blob and random bytes both read about 7.986, but a 1 MiB random sample read 7.9998. The 7.99+ threshold only applies to large blobs.

---

> [!warning] A raw-DEFLATE "success" can be a false positive  
> I fed 20,000 random 64-byte blobs to `zlib.decompress(b, -15)`. **103 "succeeded,"** and the output lengths I saw were mostly 0, with a maximum of 281 bytes. A decoder succeeding on a short blob proves little. Always check that the output is plausible (printable ratio, a known header crib, or the flag-format regex you already use as the stop condition).

---

#### Decode by hand once, by tool once

Zlib in 14 bytes. With compression level 0 the DEFLATE data is stored uncompressed, so you can decode the whole frame with a pencil. `zlib.compress(b'abc', 0)` gave:

```
78 01 | 01 03 00 fc ff | 61 62 63 | 02 4d 01 27
```

**By hand:**

1. Header `78 01`. CMF `0x78`: low nibble `8` means "deflate." High nibble `7` means "32 KiB window." Check: $(0x78 \times 256 + 0x01) \bmod 31 = 0$. The header must be a multiple of 31.
2. Block byte `01`: BFINAL = 1, BTYPE = 0 (stored).
3. `03 00` is LEN = 3 (little-endian). `fc ff` is NLEN = `0xfffc`, the bitwise inverse of `0x0003`. This is a built-in typo check.
4. `61 62 63` is `abc`.
5. Adler-32: keep two sums, $A = 1 + 97 + 98 + 99 = 295$ ($\mathtt{0x127}$) and $B$ = the running total of $A$ after each byte = $98 + 196 + 295 = 589$ ($\mathtt{0x24D}$). The trailer is $B$ then $A$, big-endian: `02 4d 01 27`. The tool agrees: `zlib.adler32(b'abc')` is `0x024d0127`.

**By tool:** `zlib.decompress(bytes.fromhex('7801010300fcff616263024d0127'))` returns `b'abc'`.

> [!tip] Log which was faster  
> Write down your time for each, in your solve log. The expected answer: the tool is faster for *decompression*. The hand pass is faster for *identification* (the 2-byte header and the BTYPE bits), and that is what lets you choose the right call. A tool's "magic" mode does not teach this. It produces a guess and hides the reasoning, which is the fluency illusion this unit is designed to avoid.
>
> I did not run CyberChef in this lab. If you use it, call a named operation (for example its zlib or raw-inflate operation), not Magic, and check the output yourself.

---

#### Faded step: strip a ZIP entry's header

A ZIP entry holds the same raw DEFLATE. `zipfile` produced a file starting `50 4b 03 04`. At fixed offsets I read: method `8` (deflate), compressed size `12112`, file name length `10`, extra length `0`. The compressed data begins at offset $30 + 10 + 0 = 40$. Here is the stub:

```python
import struct, zlib
zb = open('sample.zip','rb').read()
nl, xl = struct.unpack_from('<HH', zb, 26)
start = 30 + nl + xl
# next: which call, and with which wbits?
```

> [!question] Your move  
> Complete the last line: what do you pass to `zlib.decompress`, and what happens if you pass `wbits=15` instead?

> [!check]- Answer & Why  
> Use `zlib.decompress(zb[start:start+csize], -15)` (with `csize` read from offset 18). I observed it returns the original 35,149 bytes, and the body was byte-for-byte identical to the gzip body.
>
> With `wbits=15` you get `incorrect header check`, because a ZIP entry body has no zlib header. The data is raw DEFLATE.

---

#### Misconception repair

**"No signature means no compression."** Wrong. Raw DEFLATE has no signature by design, and the blob above was fully compressed. Absence of a marker means *the framing was removed*, not that the content is plain.

**"zlib, gzip and raw DEFLATE are interchangeable byte-for-byte."** Wrong. They share the inner stream, but each wrapper is incompatible with the other decoders' expectations, as the `wbits` table shows.

---

### Exit Check (Production & Transfer)

> [!question] Question 1: Causal  
> A teammate shows you a blob of 40,000 bytes with entropy 7.97. They say: "No magic bytes, `file` says `data`, so it's an encrypted flag. Let's start trying keys." Explain, in three decisions, what you do first and why, and what finding would justify agreeing with them.

> [!check]- Answer & Why
>
> 1. **Check the first bytes against the five signatures.** Cost: seconds, and any hit settles the question.
> 2. **Run zlib, then raw DEFLATE (`wbits=-15`).** Zlib fails fast and loudly. Raw is the fallback.
> 3. **Validate any success** on the output (printable ratio, flag regex), because a short or garbage result can be a false positive.
>
> Key-guessing starts only if every decoder fails *and* the blob is large with entropy flat at 7.99+. Entropy of 7.97 on its own is exactly what compressed data looks like (I measured 7.9859 for a compressed blob vs 7.9868 for random).

> [!question] Question 2: Transfer  
> You have a blob starting `1f 8b 08 08 …` and you want the raw DEFLATE stream without using `gzip`. FLG is `0x08`. Where does the stream start, and what is the last thing you must remove?

> [!check]- Answer & Why  
> Bit 3 of FLG (`0x08`) means FNAME is present, so after the 10-byte header comes a **zero-terminated filename**. Find the first `00` at or after offset 10 and start the stream just after it. In my sample the name was `sample.txt` and the stream started at offset 21. Remove the final **8 bytes** (CRC32 and ISIZE), then decode with `wbits=-15`.
>
> **Why:** FLG tells you which optional fields sit between the fixed header and the stream. The header, filename and trailer all belong to the gzip wrapper, not to DEFLATE.

---

### Retention Anchors

**Core primitives**

- zlib frame: 2-byte header (`78 01`, `78 5e`, `78 9c`, `78 da` observed for levels 1, 2, 6, 9) plus a 4-byte big-endian Adler-32 trailer.
- Other signatures: `BZh`, `FD 37 7A 58 5A 00`, `28 B5 2F FD`.
- Raw DEFLATE has no frame: use `wbits=-15`.

**Causal edges**

- Header-less format, so no signature, so `file` guesses from one byte (`OpenPGP Secret Key` for `0xc5`).
- A wrong decoder fails at its own header check, so the *error text* tells you which layer is missing.
- Entropy near 8 appears for compressed and for random data alike, so it cannot discriminate.

**Boundary conditions**

- `wbits=47` auto-detects zlib and gzip only, never raw.
- A short blob can "decompress" by accident (103 of 20,000 random 64-byte blobs): validate the output.
- **Stop and re-triage:** every decoder fails and a large blob is flat at 7.99+.

**Spiral links:** gzip anatomy (ch03.it02), byte histograms and entropy (ch01.it02), magic numbers and signature tables (ch01.it01).

## Archives vs Compressors: tar, ar and Outermost-First Peeling

## Archives vs Compressors: tar, ar and Outermost-First Peeling

### Advance Organizer

**Where you are.** Chapter 3 (Compression and Archives: Peeling Containers), unit 16 of 29. You can already read a gzip header and trailer (ch03.it02), and tell zlib, bz2, xz, zstd and raw DEFLATE apart by their first bytes (ch03.it03). All of those formats *shrink one stream of bytes*.

**What is missing.** A challenge file is often not one stream. It can hold several files, and several wrappers can be stacked. This unit adds two ideas:

- An **archive** *bundles* many files into one blob and shrinks nothing.
- A **compressor** *shrinks* one blob and knows nothing about files.

You need both ideas to unwind a stack like `xz( gzip( tar( tar( ... ) ) ) )`.

**Problem solved.** Given an unknown blob, name its outermost layer from bytes alone, remove exactly that layer, then re-identify what came out. Repeat until the flag-format regex matches.

**Lab record (honest labelling).** All outputs in this unit were observed in this session on **Ubuntu 24.04.5**, not Debian or Kali:

| Tool | Version observed |
| --- | --- |
| `tar` | 1.35 (package `1.35+dfsg-3ubuntu0.4`) |
| `file` | 5.45 |
| `xxd` | 2023-10-25 |
| `gzip` | 1.12 |
| `xz` | 5.4.5 |
| `ar` (binutils) | 2.42 |
| Python | 3.12.3 |

On your pinned Debian or Kali image, record `dpkg -s tar file xxd gzip xz-utils binutils` and compare. [Unverified] `file` may word its output slightly differently on other versions. The bytes at the offsets below are fixed by the formats and will not change.

**Real artifact.** picoCTF 2019 **like1000** (Forensics, 250 points, retired). The description is "This .tar file got tarred a lot." Several independent writeups agree on the structure:

- `1000.tar` contains `999.tar` and `filler.txt`.
- `999.tar` contains `998.tar` and `filler.txt`, and so on down the chain.
- The innermost archive yields `flag.png`.

I could not download the original file here, and **I have not recorded its sha256**. You must do that yourself before the lab. Archived copies and the public hosting differ, so treat any hash you find in a writeup as [Unverified] until you hash your own copy:

```bash
# Debian/Kali, coreutils from the base image
sha256sum 1000.tar | tee -a solve_log.txt
```

**What I used for observed output.** Because I could not fetch like1000, every command output below comes from a **5-level reconstruction of its structure that I built in the lab**. It is not the challenge file. The build recipe is in the worked example, so you can regenerate it.

---

> [!question] Entry Prediction  
> You run `file mystery.bin`. It prints `POSIX tar archive (GNU)`. You run `tar -xf mystery.bin`. Two files appear: `4.tar` and `filler.txt`.
>
> Predict: **(a)** is the job done? **(b)** What single byte-level action tells you what to do next, without trusting `file` again?
>
> > [!check]- Answer & Why  
> > **(a)** No. `4.tar` is a new blob of unknown type, which means you are one layer in, not at the payload.
> >
> > **(b)** Look at the first bytes of the new file, and at offset 257 if the start looks like a tar header. You identify each layer from its own bytes. `file` is a guess from a signature database, not the truth (established in ch01), so it is evidence, not a verdict.
> >
> > The *why*: "extraction finished without error" tells you only that this layer was valid. It says nothing about whether the thing you extracted is a payload or another container.

---

### Concrete-to-Abstract Model

#### Concrete: what a tar actually looks like

I built a 5-level nest and looked at the raw bytes of the outermost archive (`blob_A`, which is `5.tar` from my recipe):

```bash
# Ubuntu 24.04, tar 1.35, xxd 2023-10-25, file 5.45
$ head -c 48 blob_A | xxd
00000000: 342e 7461 7200 0000 0000 0000 0000 0000  4.tar...........
00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000020: 0000 0000 0000 0000 0000 0000 0000 0000  ................
```

Notice what you do **not** see at offset 0: no magic number. The first bytes are the *filename* (`4.tar`) padded with `00` bytes. A tar has no fixed first-bytes signature the way gzip (`1F 8B`) does. This is why the signature table needs an offset column, which you met in ch01 as "signature offset: not always 0".

The signature is further in, at offset 257:

```bash
$ xxd -s 257 -l 8 blob_A
00000101: 7573 7461 7220 2000                      ustar  .
```

Offset `257` is `0x101`, so `xxd` prints `00000101`. The six bytes `75 73 74 61 72 20` are ASCII `ustar`  (with a trailing space). Two more bytes follow, `20 00`.

#### Structural model

A tar is a sequence of **512-byte blocks**. Each file is stored as one header block followed by its data, padded up to a multiple of 512 bytes.

```mermaid
flowchart TB
  subgraph TAR["tar archive: every part is a multiple of 512 bytes"]
    direction TB
    H1["Header block 1 (512 B): name at offset 0, size field, 'ustar' at offset 257"]
    D1["Data of file 1, zero-padded to a 512 multiple"]
    H2["Header block 2 (512 B)"]
    D2["Data of file 2, padded"]
    E["End marker: zero blocks, then padding to a larger record"]
    H1 --> D1 --> H2 --> D2 --> E
  end
```

Check this against the numbers I observed. My outer blob's size is **51200** bytes, and `51200 mod 512 = 0`. Its listing shows two members:

```bash
$ tar -tvf blob_A
-rw-r--r-- root/root     40960 2026-12-04 04:37 4.tar
-rw-r--r-- root/root         7 2026-12-04 04:37 filler.txt
```

`filler.txt` is 7 bytes of data, but it still occupies a whole 512-byte data block. The inner `4.tar` is 40960 bytes, which is exactly 80 blocks. Each wrapping layer therefore *adds* bytes: a header block, padding, and an end marker.

#### Two spellings of the same signature

`tar` has more than one on-disk dialect. Same command family, different bytes at offset 257:

```bash
$ tar --format=ustar -cf posix.tar h.txt ; xxd -s 257 -l 8 posix.tar ; file posix.tar
00000101: 7573 7461 7200 3030                      ustar.00
posix.tar: POSIX tar archive

$ tar --format=gnu -cf gnu.tar h.txt ; xxd -s 257 -l 8 gnu.tar ; file gnu.tar
00000101: 7573 7461 7220 2000                      ustar  .
gnu.tar: POSIX tar archive (GNU)
```

| Dialect | Bytes at 257 | Reading |
| --- | --- | --- |
| POSIX ustar | `75 73 74 61 72 00 30 30` | `ustar`, NUL, `00` |
| GNU tar (the default of `tar -cf` here) | `75 73 74 61 72 20 20 00` | `ustar`, two spaces, NUL |

Both share the first five bytes `75 73 74 61 72`. So the recognition rule you should memorise is **"the five bytes `ustar` at offset 257"**. The bytes after them only tell you the dialect. An older tar format that predates `ustar` has no signature at 257 at all. [Inference] `file` can still recognise such a format by other header fields, but I did not test one here, so do not rely on `ustar` being present on every tar you meet.

#### The invariant

> **An archive is a container for a *list of named files*. A compressor is a transform on *one byte stream*. The two are independent layers, and each has its own signature.**

`tar.gz` is not one format. It is a tar (the archive) that was then fed through gzip (the compressor). This matches the layered encapsulation you already know from networking: a header plus a payload, where the payload may itself start with another header.

#### Proof that tar does not compress

I created 100 KiB of zero bytes, which is the most compressible input possible, then archived it, then gzipped the archive:

```bash
$ stat -c '%n %s' z.bin z.tar z.tar.gz
z.bin 102400
z.tar 112640
z.tar.gz 214
```

The tar is *bigger* than the input: 112640 versus 102400 bytes. Only the gzip step shrank it, to 214 bytes. The extra 10240 bytes are the 512-byte header, the end-of-archive zero blocks, and padding up to GNU tar's default record size. [Inference] That padding explanation fits the numbers (112640 is a multiple of 10240, which is 20 blocks of 512), but I did not read it out of the tar source.

#### A third container: `ar`

`ar` (the archiver behind static libraries and `.deb` files) is another bundler with a different signature. This one *does* sit at offset 0:

```bash
# Ubuntu 24.04, binutils 2.42
$ xxd -l 16 t.a
00000000: 213c 6172 6368 3e0a 682e 7478 742f 2020  !<arch>.h.txt/
$ file t.a
t.a: current ar archive
```

`21 3C 61 72 63 68 3E 0A` is ASCII `!<arch>` followed by a newline. This signature is **not** in the signature table in my lab script below (I wrote that table with five entries). My script reported `no signature` for this file, which is the correct behaviour for a table that lacks the entry, and a reminder that a table you wrote yourself is only as good as its rows.

---

### Worked -> Faded Practice + Misconception Repair

#### Decision: how to identify the outer layer

You need a rule that does not depend on `file`. Here are the alternatives I considered, and why I rejected each.

| Alternative | Verdict |
| --- | --- |
| Trust `file` and extract once | **Rejected.** `file` names the layer you are holding, not the layers underneath. The failed path below shows this. |
| Run CyberChef Magic on it | **Rejected as a method.** It returns a guess without teaching you which bytes triggered it. Use it only to *check* a hand result, per the rule at the end of this section. |
| Compare entropy first | **Useful but not sufficient.** It tells you "compressed or not", not which compressor. |
| **Read the signature at the right offset for each candidate, outermost first** | **Chosen.** It is the only option that names the layer *and* the next action. |

**Entropy caveat.** Entropy bands from ch02 say compressed data sits "near 8". That holds for large inputs. My small samples do not reach it:

```bash
$ python3 sniff.py blob_B ; python3 sniff.py L1 ; python3 sniff.py L2
blob_B 308 bytes entropy=7.11 -> ['xz']
L1 283 bytes entropy=6.20 -> ['gzip']
L2 51200 bytes entropy=0.17 -> ['tar']
```

A 308-byte xz blob scored 7.11, and a 283-byte gzip scored 6.20. With few bytes, a histogram of 256 counts is too sparse to approach the maximum, so a file under a few hundred bytes cannot show an entropy near 8 at all. The tar layer (0.17) is clearly *not* compressed, and that contrast is the useful signal.

#### The helper (read it, do not write it yet)

You can *read and audit* short Python. This is the script I ran. Writing the full loop is ch06.it01.

```python
# sniff.py  (Python 3.12.3)
import sys, math, collections
SIGS = [
    (0, bytes.fromhex("1f8b"),         "gzip"),
    (0, b"BZh",                        "bzip2"),
    (0, bytes.fromhex("fd377a585a00"), "xz"),
    (0, bytes.fromhex("28b52ffd"),     "zstd"),
    (257, b"ustar",                    "tar"),
]
def entropy(b):
    n = len(b)
    return -sum(c/n*math.log2(c/n) for c in collections.Counter(b).values())
data = open(sys.argv[1], "rb").read()
hits = [name for off, sig, name in SIGS if data[off:off+len(sig)] == sig]
print(sys.argv[1], len(data), "bytes", "entropy=%.2f" % entropy(data), "->", hits or ["no signature"])
```

**Audit questions** (answer them before moving on):

- Why does the `tar` row use `data[257:262]` while the others use `data[0:...]`?
- What does `data[off:off+len(sig)] == sig` compare: `int` values, `str`, or `bytes`?
- What does this script print for a plain text file?

For the last one, I ran it on `h.txt` (the text `hello`):

```bash
$ python3 sniff.py h.txt
h.txt 6 bytes entropy=2.25 -> ['no signature']
```

#### Worked example: three layers, outermost first

**Setup.** I wrapped my 5-level tar inside gzip, then inside xz. This is the "tar inside gzip inside xz" stack from the learning goal. Recipe (inner to outer):

```bash
cp blob_A inner.tar
gzip -9 -n -c inner.tar > mid.gz
xz -6 -c mid.gz > blob_B
```

`blob_B` is what a challenge would hand you. Now peel it blind.

**Step 1: identify the outermost layer.** Do not extract yet. Read the first bytes.

```bash
$ head -c 8 blob_B | xxd
00000000: fd37 7a58 5a00 0004                      .7zXZ...
```

`FD 37 7A 58 5A 00` is the xz signature you learned in ch03.it03. Check by tool, as a second opinion only:

```bash
$ file blob_B
blob_B: XZ compressed data, checksum CRC64
```

*Rationale.* The first six bytes match one known compressor signature exactly. No archive signature is at offset 0, so the outer layer is a compressor.

**Step 2: remove exactly that layer, then re-identify.**

```bash
$ xz -dc blob_B > L1
$ file L1 ; head -c 4 L1 | xxd
L1: gzip compressed data, max compression, from Unix, original size modulo 2^32 51200
00000000: 1f8b 0800                                ....
```

`1F 8B 08`: gzip magic plus CM=08 (DEFLATE). Notice the phrase `original size modulo 2^32 51200` in the `file` output. That is the **ISIZE** field from the 8-byte gzip trailer (ch03.it02), and it already tells you the next layer is **51200** bytes long. That number is a *prediction* you can check.

**Step 3: remove the next layer and re-identify.**

```bash
$ gzip -dc L1 > L2
$ file L2 ; xxd -s 257 -l 8 L2
L2: POSIX tar archive (GNU)
00000101: 7573 7461 7220 2000                      ustar  .
$ stat -c '%n %s' blob_B L1 L2
blob_B 308
L1 283
L2 51200
```

`L2` is 51200 bytes, matching ISIZE. A prediction that comes true is how you know the peel was clean.

**Step 4: the archive layer, then keep going.** The size trail was `308 → 283 → 51200`, so the tar is much larger than the wrappers around it. That is the shape you should expect, because the compressors shrank a highly repetitive tar.

```bash
$ tar -tvf L2
-rw-r--r-- root/root     40960 2026-12-04 04:37 4.tar
-rw-r--r-- root/root         7 2026-12-04 04:37 filler.txt
```

The listing names another `.tar`. The layer order was **xz, then gzip, then tar, then tar again**.

> [!check]- Why the order matters (read after you have tried a different order)  
> If you ran `gzip -dc blob_B`, gzip would reject it, because the first two bytes are `FD 37`, not `1F 8B`. Only the *outermost* layer's signature is visible. The inner signatures are inside compressed bytes, so you cannot see them until the outer layer is removed. That is why the rule is outermost first, then re-identify.

#### The failed path

**Wrong hypothesis:** *"`file` says POSIX tar archive, so one extraction finishes it."*

**Evidence that kills it.** Extract my 5-level nest one step at a time, running `file` on each output:

```bash
$ tar -xf ../blob_A && ls && file 4.tar
4.tar
filler.txt
4.tar: POSIX tar archive (GNU)
$ tar -xf 4.tar && ls && file 3.tar
3.tar
4.tar
filler.txt
3.tar: POSIX tar archive (GNU)
```

Each extraction produces another tar. Continuing with `3.tar`, `2.tar`, `1.tar` reaches the payload:

```bash
$ ls ; file flag.txt ; cat flag.txt
1.tar
2.tar
3.tar
4.tar
filler.txt
flag.txt
flag.txt: ASCII text
PAYLOAD-PLACEHOLDER
```

(The `flag.txt` here is a placeholder I wrote. The real like1000 payload is a PNG named `flag.png`, per the writeups.)

The same dead end appears in public writeups of the real challenge: after `tar -xvf 1000.tar` you get `999.tar` and `filler.txt`, and after `tar -xvf 999.tar` you get `998.tar`. One extraction never finishes it.

> [!question] Faded step: finish the stack  
> You now hold `L2` from the worked example (a tar). You extract it and get `4.tar` and `filler.txt`.
>
> **1.** Without running `file`, which two bytes-level checks do you apply to `4.tar` before you extract it?
>
> **2.** Your manual count is at 5 layers and `4.tar` is *still* a tar. What does your timebox rule say?
>
> > [!check]- Answer & Why  
> > **1.** (a) Read the first 4 to 6 bytes with `xxd`: a compressor signature at offset 0 means a compressor is wrapping it. (b) Read 5 bytes at offset 257 (`xxd -s 257 -l 8`) and compare with `ustar`. You check both because a tar has no signature at offset 0.
> >
> > **2.** Stop and re-triage. The rule for this unit is: if the layer count exceeds 5 by hand, stop and write the loop (ch06.it01). Your *stop-and-retriage trigger* was written before you started; following it here is the point of writing it down.
> >
> > *Why:* real like1000 has about 1000 layers. A manual extract-and-look loop stops being faster than a script by roughly the third layer, and each manual repeat is another chance to mistype.

#### Misconception repair

**Misconception 1: "tar compresses data."** *Refuted by measurement:* 102400 zero bytes became a 112640-byte tar. Tar added bytes and shrank nothing. Compression came only from the gzip step (214 bytes). A `.tar.gz` is two layers that happen to travel together.

**Misconception 2: "One extraction step always reveals the final payload."** *Refuted by the failed path above:* five extractions were needed for five layers. `file` describes the layer in your hand, not the stack beneath it.

#### Tool vs hand: state which was faster and why

The topic rule for this chapter is that you decode every encoding **once by hand and once by tool**, and say which was faster.

| Method | What you do | What I observed |
| --- | --- | --- |
| By hand | `head -c 8 | xxd`, read `FD 37 7A 58 5A 00`, then `xxd -s 257 -l 8` on the tar | Two short commands per layer, and you know *why* at each step |
| By tool | `file`, or a one-shot extractor | Faster per layer, but it gives a label with no reason |

Record your own timing in `solve_log.txt` and write one sentence for each layer. If the tool was faster, say what it could not tell you. A magic-mode result names a guess. It does not teach you which bytes triggered it.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: causal explanation  
> A teammate says: "I ran `tar -czf out.tar.gz notes/`, so tar compressed my notes." In two or three sentences, explain what is wrong. Include the bytes you would look at to prove it.
>
> > [!check]- Answer & Why  
> > The `-z` flag told tar to pipe its output through gzip, so two separate layers were created: tar bundled the files, and gzip shrank the bundle. Plain `tar -cf` does no compression, as the zero-byte demo showed: the tar was larger than its input.
> >
> > To prove it, look at two places in the output file: bytes `1F 8B` at offset 0 show a gzip wrapper, and after `gzip -dc` the result has `ustar` at offset 257.
> >
> > *Why this is the right test:* each layer has its own signature at its own offset, so the file contains two different signatures at two different depths.

> [!question] Exit Check 2: novel transfer  
> You receive `unknown.bin`, size 1,310,720 bytes. `xxd -l 8` shows `28 b5 2f fd` followed by four more bytes. After removing that layer, the next file shows `00 00 00 ...` at offset 0 and ASCII `ustar` at offset 257.
>
> **(a)** Name the layers in order from outermost to innermost, and say which tool or Python module handles the outer one.  
> **(b)** The tar lists one member, `payload.bin`. Is `payload.bin` the end of the chain? What do you check next?  
> **(c)** Your hand count reaches 6 layers and the file is *still* an archive. What do you do, and why?
>
> > [!check]- Answer & Why  
> > **(a)** Outermost is **zstd** (`28 B5 2F FD`). The CLI tool is `zstd -d`; from ch03.it03 you also know the signature maps to a Python module. Inside is a **tar** (`ustar` at 257). Order: zstd, then tar.
> >
> > **(b)** Not necessarily. A single member is not a guarantee of a payload; it can be another container. Apply the same rule: read its first bytes with `xxd`, and offset 257, before trusting any label. Stop only when the output matches the flag-format regex.
> >
> > **(c)** Stop peeling by hand and write the loop (ch06.it01). Your trigger was fixed in advance at 5 layers, and the like1000 pattern (about 1000 nested tars) shows why it exists.
> >
> > *Why the stop condition is a regex:* "it looks like text" is not a stop condition. A flag-format match is.

---

### Retention Anchors

**Core primitives**

- **Archive vs compressor.** An archive bundles *files*. A compressor shrinks *one stream*. The two are separate layers, and `tar.gz` contains both.
- **tar anatomy.** It is built from **512-byte blocks**. A header block holds the filename at offset 0 and the five bytes `75 73 74 61 72` (`ustar`) at **offset 257**.
- **Dialect bytes.** After `ustar`, POSIX has `00 30 30` and GNU has `20 20 00`. Anchor on the first five bytes only.
- **Peel order.** Identify the outermost layer from its bytes, remove exactly that layer, re-identify. Never skip the re-identify step.

**Causal edges**

- No signature at offset 0 *causes* the "mislabelled or unknown" feeling, so you must try offset 257 before concluding "no format".
- Inner signatures are hidden *because* the outer layer transformed the bytes. This forces outermost-first order.
- Each tar wrapper *adds* a header, padding and end blocks, so nesting tar alone grows the file.
- gzip's ISIZE field *predicts* the size of the next layer, which gives you a free check.

**Boundary conditions**

- `file` is evidence, not truth, and it names one layer only.
- The `ustar` signature may be absent on older tar formats [Inference, untested here].
- Entropy near 8 needs a large input. My 308-byte xz scored 7.11, and my 283-byte gzip scored 6.20.
- `ar` starts with `!<arch>\n` at offset 0 and is a different container, not a tar variant.
- **Timebox for a novice:** 35 minutes. **Stop and re-triage** if your hand-peel count exceeds 5 layers: stop and write the loop (ch06.it01).

**Spiral links**

- ch01.it01 (Magic Numbers and Signature Tables): tar is your first signature row with a non-zero offset.
- ch03.it02: the ISIZE trailer predicted the next layer's size.
- ch03.it03: the xz and zstd signatures were the outermost layers in the stack.

**Next:** ch04.it01, PNG Chunk Walking. You will go from "which container is this?" to "how is *this* file's inside laid out, field by field?"

## Chapter 3 Synthesis: Compression and Archives: Peeling Containers

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    R["Redundancy: runs plus repeated substrings"]
    RLE["RLE: (count, byte) per run, 2 bytes each"]
    LZ["LZ77: literal or (length, distance)"]
    GROW["Few runs: RLE output grows"]
    DEF["DEFLATE: LZ77 plus entropy coding"]
    GZ["gzip: 10-byte header, body, 8-byte trailer CRC32 + ISIZE, little-endian"]
    ZL["zlib: 2-byte header, body, 4-byte Adler-32, big-endian"]
    RAW["raw DEFLATE: no frame, no signature, wbits=-15"]
    FLAT["Redundancy removed: flat histogram, entropy near 8"]
    NOSIG["Entropy cannot separate compressed from random"]
    HIDE["Outer layer transforms bytes: inner signatures hidden"]
    GUESS["file guesses from one byte: evidence, not truth"]
    TAR["tar archive: 512-byte blocks, ustar at offset 257"]
    ISIZE["ISIZE predicts next layer size"]
    PEEL["Peel outermost first: identify, remove one layer, re-identify"]

    R --> RLE
    R --> LZ
    RLE -->|"few runs"| GROW
    LZ -->|"distance = 1 is RLE"| RLE
    LZ -->|"plus entropy coding"| DEF
    DEF --> GZ
    DEF --> ZL
    DEF --> RAW
    DEF -->|"redundancy removed"| FLAT
    FLAT --> NOSIG
    FLAT --> HIDE
    RAW --> GUESS
    GZ --> ISIZE
    TAR -->|"no signature at offset 0, try offset 257"| PEEL
    HIDE --> PEEL
    ISIZE --> PEEL
    GUESS -->|"validate the output"| PEEL
    NOSIG -->|"try decoders, validate output"| PEEL
```

**How to read it.** The left branch explains *why* compressed data looks the way it does: removed redundancy gives a flat histogram and entropy near 8. That leads to the right branch, which is about *how to work with it*. Hidden signatures and unreliable guesses force the peel loop: identify, remove one layer, re-identify.

### Side-by-Side Discrimination Table

| Pair | Choose / recognise **A** when… | Choose / recognise **B** when… | Failure mode if confused |
| --- | --- | --- | --- |
| **RLE** vs **LZ77** | **A (RLE):** data has long *runs* of one byte. | **B (LZ77):** data has *repeated substrings* without runs (`abcabc…`). RLE is the special case with distance 1. | RLE on run-free data costs 2 bytes per byte and *grows* it. On zlib output it grew 1.99×. |
| **gzip** vs **zlib** | **A:** `1f 8b 08` at offset 0. 10-byte header, 8-byte trailer (CRC32 then ISIZE, little-endian). | **B:** `78 01` / `78 5e` / `78 9c` / `78 da`. 2-byte header, 4-byte Adler-32 trailer, big-endian. | Reading the gzip trailer with `'>II'` gives plausible but wrong numbers. Expecting a filename in zlib finds none. |
| **Framed DEFLATE** vs **raw DEFLATE** | **A:** a signature is present and `wbits=47` auto-detects zlib and gzip. | **B:** no signature, so use `wbits=-15`. `file` may guess from one byte (`0xc5` → "OpenPGP Secret Key"). | `wbits=47` never decodes raw. Trusting `file` sends you down the wrong path. |
| **Archive (tar, ar)** vs **compressor (gzip, bz2, xz, zstd)** | **A:** bundles *files*. tar has `ustar` at offset 257. `ar` has `!<arch>\n` at offset 0. | **B:** shrinks *one stream* and has a signature at offset 0 (`BZh`, `FD 37 7A 58 5A 00`, `28 B5 2F FD`). | Concluding "no format" because offset 0 is empty. Nesting tar alone only grows the file. |
| **Compressed data** vs **random data** | **A:** round-trips through a decoder. | **B:** no decoder succeeds, and a large blob is flat at 7.99+. | Entropy near 8 appears for both. Short blobs can "decompress" by accident (103 of 20,000 random 64-byte blobs), so validate the output. |
| **Header** vs **trailer** (what each tells you) | **A (header):** decides the *type*. | **B (trailer):** checks the *contents* (CRC32 of uncompressed data, ISIZE). | "`gzip -t` failed, so it isn't gzip" is wrong. Check truncation, appended bytes and multiple members first. |

### Interleaved Practice Set

> [!question] **Problem 1: Peeling a mystery file**  
> `loot.bin` begins `1f 8b 08 08 …`. Its last four bytes are `00 28 00 00`. (a) What is the first thing you read, and what does it tell you about where the DEFLATE body starts? (b) What size should the decompressed layer be? (c) What do you check at offset 257 of that layer, and why there?

> [!check]- Answer & Why  
> **(a)** `1f 8b 08` means gzip, so read FLG (byte 3) first. `08` means bit 3 is set, which is the filename field. The body starts after the 10-byte header plus the zero-terminated name. The name sits in the header, never in the DEFLATE body.
>
> **(b)** ISIZE is little-endian: `00 28 00 00` → `0x00002800` = **10,240 bytes**. That is exactly 20 blocks of 512, which fits a tar, and it gives you a free check on the next layer. Reading it big-endian would give a huge, wrong number.
>
> **(c)** Look for `75 73 74 61 72` (`ustar`) at **offset 257**. A tar has no signature at offset 0, because that is where the filename lives. Without this check you would wrongly conclude "no format". This is the outermost-first loop: identify, remove one layer, re-identify.

> [!question] **Problem 2: Pick the compressor for the data**  
> You have two 30-byte inputs: `A` is `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` and `B` is `abcabcabcabcabcabcabcabcabcabc`. (a) How many bytes does RLE use for each? (b) Write an LZ77 token sequence for `B`. Is `length > distance` in it? (c) A teammate sees a gzip of `B` with entropy near 8 and says "it's basically random". How do you refute that?

> [!check]- Answer & Why  
> **(a)** `A` is one run, so `(30, 'A')` is **2 bytes**. `B` has no runs, so every byte becomes `(1, byte)`, which is **60 bytes**, twice the original. Few runs means RLE grows the data.
>
> **(b)** Literals `a`, `b`, `c`, then one copy token `(length 27, distance 3)`. Yes, 27 > 3, so the copy proceeds byte by byte and reads its own output. LZ77 wins here because the data has repeats without runs. (`A` would be literal `A` plus `(29, 1)`, which is RLE as LZ77 with distance 1.)
>
> **(c)** A flat histogram is the *result* of removing redundancy, not a sign of randomness. Compressed data **round-trips** through a decoder and random data does not, so decompress it. Also, a ~30-byte gzip is too small for entropy to be meaningful anyway.

> [!question] **Problem 3: Which frame, and what is at the end?**  
> Two blobs arrive. Blob X starts `78 9c`. Blob Y starts `1f 8b 08 00`. (a) For each, how many trailer bytes are there, what do they hold, and in what byte order? (b) A third, 64-byte blob has no signature, and `zlib.decompress(blob, -15)` returns 11 bytes of junk. Is it raw DEFLATE? (c) A fourth, large blob has no signature, and every decoder fails at its own header check. Its histogram is flat at 7.99. What now?

> [!check]- Answer & Why  
> **(a)** X is zlib, level 6 by its observed header. Its trailer is **4 bytes of Adler-32, big-endian**. Y is gzip with no optional fields (FLG `00`). Its trailer is **8 bytes: CRC32 then ISIZE, both little-endian**, and CRC32 covers the *uncompressed* data.
>
> **(b)** Not necessarily. Short blobs can "decompress" by accident: 103 of 20,000 random 64-byte blobs did. Validate the output against something real (known signature, plausible text, a checksum) before believing it.
>
> **(c)** This is the **stop and re-triage** condition: every decoder fails and a large blob is flat at 7.99+. Entropy cannot discriminate here, so go back to the header bytes, try offset-based checks, and consider that the data may be encrypted or random, or that a layer you have not named is present. Wrong decoders fail at their own header check, so their *error text* tells you which layer is missing.

> [!question] **Problem 4: The trailer disagrees**  
> A file `report.gz` starts `1f 8b 08`. You read ISIZE as 5,000, but decompressing yields 12,000 bytes. A teammate says "`gzip -t` failed, so it's not gzip, drop it." (a) Is the teammate right? (b) List what you check before deciding the file is corrupt. (c) Which two things must you do in the tool-versus-hand decision?

> [!check]- Answer & Why  
> **(a)** No. The **header decides the type**, and the trailer only checks the contents. `1f 8b 08` at offset 0 says gzip regardless of what `gzip -t` says.
>
> **(b)** Check **truncation, appended bytes and multiple members** before any other conclusion. On a multi-member or junk-appended file, the last 8 bytes are *not* the trailer of the first member, so trusting them gives a wrong ISIZE. Then run `gzip -t`.
>
> **(c)** Do the **hand pass first** (read FLG, header length, trailer bytes little-endian) to learn the convention, and use the **tool second** for scale. Using a tool alone, such as Magic mode, skips the hand pass you are required to do.

### Novel Transfer Challenge

> [!question] **The three-layer capture**  
> You get `capture.dat` (a few KB). Its first three bytes are `42 5a 68`. After you remove that layer, the result starts `1f 8b 08 00`. After you remove *that*, bytes 0–3 are nonsense, but `75 73 74 61 72` appears at offset 257. The tar contains one file, and its header says the file is **8 bytes** long. Those 8 bytes in hex are:
>
> `41 03 42 00 43 02`
>
> wait, that is only 6 bytes, which is the point: the tar entry holds this 6-byte *encoded* payload, and the 8 bytes is the size of the decoded text. The author used an unknown pair format, a run-length scheme. Using the unit's decision rule (at most four hypotheses), (a) name the layers in peel order and what you verify after each, (b) list the four hypotheses, (c) decide which one decodes the payload to exactly 8 bytes, and give the decoded text.

> [!check]- Answer & Why  
> **(a)** Peel **outermost first**:
>
> 1. `42 5a 68` is `BZh`, so bz2. Remove it and re-identify.
> 2. `1f 8b 08` is gzip. Read FLG (`00`, no optional fields), and use ISIZE (little-endian) to predict the size of the next layer as a check.
> 3. No signature at offset 0, so try offset 257. `ustar` confirms tar, and the filename is at offset 0 of the header block.
> 4. Extract the file and treat its 6 bytes as the final, unknown layer.
>
> Never skip the re-identify step. Each outer layer hid the next signature.
>
> **(b)** Two orders × two off-by-one choices:
>
> - (byte, count), count as stored
> - (byte, count), stored as count−1
> - (count, byte), count as stored
> - (count, byte), stored as count−1
>
> **(c)** Test each against the evidence, an 8-byte decoded size.
>
> - **(count, byte)**: the pairs would be `41/03`, `42/00`, `43/02`. As stored, that is 65 + 66 + 67 = 198 bytes. As count−1, it is 66 + 67 + 68 = 201. Neither is 8, and the output would be NUL and control bytes, so both are rejected.
> - **(byte, count)**, as stored: `A×3`, `B×0`, `C×2` = 3 + 0 + 2 = 5 bytes, not 8. A zero-length run is also pointless, so it is rejected.
> - **(byte, count), count−1**: `A×4`, `B×1`, `C×3` = 4 + 1 + 3 = **8 bytes**. ✓
>
> The decoded text is **`AAAABCCC`**. Note that the printable byte came first in each pair and the second byte was never a printable character, which agrees with (byte, count). The size check is what actually decides it. Without it, a 0 count would only be suggestive.
>
> **Synthesis:** this uses three of the chapter's ideas together. Peeling order comes from hidden inner signatures. The tar offset-257 check comes from the unit on archives. The pair-format decision is the unit-1 rule of at most four hypotheses, settled by evidence.


# Reading Structure: Chunks, Directories and Markers

## PNG Chunk Walking: Length, Type, Data, CRC

## PNG Chunk Walking: Length, Type, Data, CRC

### Advance Organizer

**Goal:** hand-walk the first three chunks of a real PNG in `xxd`, then write a walker that prints offset, type, length and "CRC ok?" for every chunk up to `IEND`.

**Terms**

- **Chunk:** one self-describing record inside a file.
- **CRC32:** a 4-byte checksum, a number computed from some bytes so that a change in them can be detected. You met it in the gzip trailer.
- **Big-endian:** the most significant byte comes first, so `00 00 00 0d` is 13.
- **Decoder:** any program that turns file bytes into pixels, such as an image viewer.

**Refresher**

- `struct.unpack('>I', b)` reads a 4-byte big-endian unsigned integer.
- The PNG magic number is `89 50 4E 47 0D 0A 1A 0A`.
- gzip ends with a CRC32 and a length, both little-endian.

**Trigger:** a file claims to be PNG, by magic number or extension.

**Decision:** validate it chunk by chunk.

| Rejected alternative | Why it is not enough |
| --- | --- |
| Open it in an image viewer | It may silently tolerate damage, or fail without saying where |
| `file` | Guesses from signatures and header fields; the broken sample below still passes |
| `strings` or entropy | Gives hints, but no chunk boundaries |

**Timebox (50 min):** prediction and layout 5, hand walk 15, walker 15, broken samples 5, exit check 10.

**Stop and re-triage if** the first chunk is not `IHDR` with length 13. The header is damaged: go to ch05.it01.

### Lab Setup

> **Provenance:** every output below was captured on **Ubuntu 24.04.5, not the pinned Debian/Kali lab**, because their mirrors were unreachable from the authoring machine. Behaviour on Debian/Kali is `[Unverified]`. Run it in your pinned image and record your own versions.

| Package | Version observed (Ubuntu) |
| --- | --- |
| `xxd` | 2:9.1.0016-1ubuntu7.20 |
| `python3` | 3.12.3-0ubuntu2.1 |
| `pngcheck` | 3.0.3-3 |
| `file` | 1:5.45-3build1 |
| `python3-pil` (Pillow, an image library) | 10.2.0-1ubuntu1.5 |
| `imagemagick` | 8:6.9.12.98+dfsg1-5.2build2 |
| `coreutils` / `gzip` / `curl` | 9.4-3ubuntu6.3 / 1.12-1ubuntu3.2 / 8.5.0-2ubuntu10.16 |

The samples come from **PngSuite**, Willem van Schaik's public set of PNG test images, which includes deliberately broken files. This uses a third-party GitHub mirror pinned to one commit, so check the hashes.

```bash
# Debian stable or Kali-rolling, inside your lab container, as root
apt-get update && apt-get install -y xxd file pngcheck python3 python3-pil imagemagick curl
dpkg -s xxd file pngcheck python3 python3-pil imagemagick | grep -E '^(Package|Version)'

mkdir -p ~/pnglab && cd ~/pnglab
B=https://raw.githubusercontent.com/lunapaint/pngsuite/8cd768dd0d0063195174d0d01cacbd5a7d1e5605/png
for f in basn0g01 basn2c08 ct1n0g04 xc1n0g08 xcsn0g01 xdtn0g01 xhdn0g08 xlfn0g04; do
  curl -sSfO "$B/$f.png"
done
sha256sum *.png
```

Expected hashes:

```text
c8b1364d7771dd2f5a1b2d7d633abcf3f48dafee608558ecd2e5fc98f61894cd  basn0g01.png
c90e86090a625661b19960cafdde6e347d6e32d73837aaae533f66dd3f099506  basn2c08.png
259116f8ecf849d83d824688eb02b4575aed11980f02ab6fb123281c25a6459d  ct1n0g04.png
4059f7e6a1c5bac1801f70e09f9ec1e1297dcdce34055c13ab2703d6d9613c7e  xc1n0g08.png
71e4b2826f61556eda39f3a93c8769b14d3ac90f135177b9373061199dbef39a  xcsn0g01.png
f9d1fb2a708703518368c392c74765a6e3e5b49dbb9717df3974452291032df9  xdtn0g01.png
318864720c8fc0dbe4884035f2183cc3bd3d92ec60d447879982942600e9fe2e  xhdn0g08.png
968fd21abb8acf40fbca90676de3abcb3a6e35b01ba7a3b9190184eafb99c83d  xlfn0g04.png
```

> [!question] Entry Prediction  
> Here are the first 48 bytes of a known-good PNG. After the 8-byte signature comes a record made of: a 4-byte length, a 4-byte type, the data, and a 4-byte CRC.
>
> 
>
```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0020 0000 0020 0100 0000 005b 0147  ... ... .....[.G
00000020: 5900 0000 0467 414d 4100 0186 a031 e896  Y....gAMA....1..
```
>
> 1. At what offset does the **second** record start?
> 2. Which bytes do you think the first CRC is computed over?

> [!check]- Answer & Why
>
> 1. **0x21.** The first record starts at 0x08 and its length field says 13. The length counts **data only**, so the record occupies 4 + 4 + 13 + 4 = 25 bytes. 8 + 25 = 33 = 0x21. If you got 0x15, you forgot that the type and CRC are outside the length.
> 2. **Type plus data** (bytes 0x0c to 0x1c). The length field is excluded. "The CRC covers the whole chunk" is the natural guess, and it is wrong. You will watch it fail below.

### Conceptual Why + Worked Example

#### Concept 1: the chunk layout

A PNG is the 8-byte signature followed by a row of chunks. It is the header-plus-payload idea from network layering, repeated back to back.

```mermaid
flowchart LR
    L["Length<br/>4 bytes, big-endian<br/>counts Data only"] --> T["Type<br/>4 bytes, ASCII"]
    T --> D["Data<br/>Length bytes"]
    D --> C["CRC32<br/>4 bytes, big-endian"]
    T -. "input to CRC" .-> C
    D -. "input to CRC" .-> C
    L -. "tells the walker where Data ends" .-> D
```

- **Length first:** a reader can skip a chunk it does not understand.
- **Type:** says how to interpret the data.
- **CRC last:** lets the reader check each chunk on its own, so a failure has a location.

The one formula you need, where `pos` is where the length field starts:

$$
\text{next pos} = \text{pos} + 12 + \text{length}
$$

The specification caps length at $2^{31}-1$. Treat it as untrusted input and check that it fits inside the file.

#### Concept 2: IHDR, the 13-byte image header

`IHDR` must be the first chunk.

| Data offset | Size | Field | Meaning and legal values |
| --- | --- | --- | --- |
| 0 | 4 | width | pixels, big-endian |
| 4 | 4 | height | pixels, big-endian |
| 8 | 1 | bit depth | bits per sample (one number within a pixel): 1, 2, 4, 8, 16 |
| 9 | 1 | colour type | 0 grey, 2 RGB, 3 palette (colour lookup table), 4 grey+alpha, 6 RGB+alpha. Alpha means transparency |
| 10 | 1 | compression | 0 (DEFLATE in a zlib frame) |
| 11 | 1 | filter | 0 (the standard per-row pre-processing applied before compression) |
| 12 | 1 | interlace | 0 none, 1 progressive multi-pass order |

Not every bit depth works with every colour type. Grey allows all five, palette allows 1, 2, 4, 8, and the other three allow only 8 and 16.

#### Concept 3: what the CRC covers

CRC32 is computed over **type + data**, not the length and not itself. It is the same CRC32 that gzip uses, so Python's `zlib.crc32` computes it.

#### Worked step 1: hand-walk three chunks

Artifact: PngSuite `basn0g01.png`, 164 bytes.

```bash
xxd basn0g01.png
```

```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0020 0000 0020 0100 0000 005b 0147  ... ... .....[.G
00000020: 5900 0000 0467 414d 4100 0186 a031 e896  Y....gAMA....1..
00000030: 5f00 0000 5b49 4441 5478 9c2d ccb1 0903  _...[IDATx.-....
00000040: 300c 05d1 ebd2 04b2 4a20 0b7a 346f 9015  0.......J .z4o..
00000050: 3c82 c18d 0a61 4507 51f1 e08a 2faa ead2  <....aE.Q.../...
00000060: a484 6cce a925 5306 e753 3457 12e2 11b2  ..l..%S..S4W....
00000070: 21bf 4b26 3d1b 4273 2525 5e8b dab2 9e6f  !.K&=.Bs%%^....o
00000080: 6aca 3069 2e9d 2961 6ee9 6f30 65f0 bf1f  j.0i..)an.o0e...
00000090: 1087 492f d02f 14c9 0000 0000 4945 4e44  ..I/./......IEND
000000a0: ae42 6082                                .B`.
```

| Chunk start | Length | Type | Data | CRC | Next start, and why |
| --- | --- | --- | --- | --- | --- |
| 0x08 | `0000000d` = 13 | `IHDR` | 0x10–0x1c | `5b014759` at 0x1d | 8 + 12 + 13 = 33 = **0x21** |
| 0x21 | `00000004` = 4 | `gAMA` (display brightness) | `000186a0` | `31e8965f` at 0x2d | 33 + 12 + 4 = 49 = **0x31** |
| 0x31 | `0000005b` = 91 | `IDAT` (compressed pixels) | 0x39–0x93 | `d02f14c9` at 0x94 | 49 + 12 + 91 = 152 = **0x98** |

**Self-check:** at 0x98 you find length 0, then `IEND`, the end marker. The CRC ends at byte 164, the file size. Landing on a readable type each time shows your arithmetic is right.

In this file's single `IDAT`, the data begins `78 9c`: the zlib header you already know.

**IHDR decoded by hand:** width `00000020` = 32, height 32, bit depth 1, colour type 0 (grey), then 0, 0, 0.

**By tool:**

```bash
python3 -c "import struct; d=open('basn0g01.png','rb').read(); print(struct.unpack('>IIBBBBB', d[16:29]))"
```

```text
(32, 32, 1, 0, 0, 0, 0)
```

`I` is a 4-byte integer and `B` a 1-byte integer, so the format totals 13 bytes.

#### Worked step 2: check one CRC without writing code

gzip already computes CRC32. Feed it exactly the type and data of `IHDR`: 17 bytes starting at offset 12. `tail -c +13` counts from 1.

```bash
tail -c +13 basn0g01.png | head -c 17 | gzip -c | tail -c 8 | xxd -p
```

```text
5947015b11000000
```

The first four bytes, `59 47 01 5b`, are the CRC in gzip's **little-endian** order. Reversed, that is `5b014759`, matching the PNG's **big-endian** field. The other four are ISIZE: 0x11 = 17 bytes, confirming you sliced the right amount.

#### Worked step 3: write the walker

Save this as `pngwalk.py`.

```python
#!/usr/bin/env python3
import struct, sys, zlib

SIG = b'\x89PNG\r\n\x1a\n'
data = open(sys.argv[1], 'rb').read()

if data[:8] != SIG:
    sys.exit(f'STOP: bad signature {data[:8].hex()}')
if data[8:16] != b'\x00\x00\x00\x0dIHDR':
    sys.exit(f'STOP: first chunk is not IHDR/13: {data[8:16].hex()}')

pos = 8
while pos < len(data):
    if pos + 12 > len(data):
        sys.exit(f'0x{pos:04x} TRUNCATED: {len(data) - pos} bytes left, a chunk needs 12')
    length, ctype = struct.unpack('>I4s', data[pos:pos+8])
    end = pos + 12 + length
    name = ctype.decode('latin-1')
    if end > len(data):
        sys.exit(f'0x{pos:04x} {name!r} len={length} TRUNCATED: ends at {end}, file is {len(data)}')
    stored = struct.unpack('>I', data[end-4:end])[0]
    calc = zlib.crc32(data[pos+4:end-4])
    verdict = 'ok' if calc == stored else f'BAD stored={stored:08x} calc={calc:08x}'
    print(f'0x{pos:04x} {name!r} len={length} crc {verdict}')
    pos = end
    if ctype == b'IEND':
        print(f'bytes after IEND: {len(data) - pos}')
        break
else:
    sys.exit('STOP: ran out of file before IEND')
```

#### Why each part is there

| Code | Reason |
| --- | --- |
| `sys.argv[1]` | the filename you type after the script name |
| two `if` gates | refuse to walk when the starting point cannot be trusted |
| `'>I4s'` | big-endian length, then 4 raw type bytes |
| `end = pos + 12 + length` | your hand formula |
| both `TRUNCATED` checks | slicing past the end does not raise an error in Python; it silently returns fewer bytes |
| `data[pos+4:end-4]` | skips the length at the front and the CRC at the back |
| `'latin-1'` | can decode any byte, so a garbage type cannot crash the script |
| `{stored:08x}` | 8 hex digits, padded with zeros |
| `while ... else` | `else` runs only if the loop ended without `break`, meaning no `IEND` was seen |

```bash
python3 pngwalk.py basn0g01.png
```

```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=91 crc ok
0x0098 'IEND' len=0 crc ok
bytes after IEND: 0
```

It matches the hand walk. If bytes remain after `IEND`, treat that as a tail-inspection finding.

#### Worked step 4: cross-check with an existing tool

```bash
pngcheck -v basn0g01.png
```

```text
File: basn0g01.png (164 bytes)
  chunk IHDR at offset 0x0000c, length 13
    32 x 32 image, 1-bit grayscale, non-interlaced
  chunk gAMA at offset 0x00025, length 4: 1.0000
  chunk IDAT at offset 0x00035, length 91
    zlib: deflated, 32K window, default compression
  chunk IEND at offset 0x0009c, length 0
No errors detected in basn0g01.png (4 chunks, -28.1% compression).
```

(One machine-specific `zlib warning: different version` line is omitted from this and later `pngcheck` output.)

**Trap:** `pngcheck` reports the offset of the **type** field. Your walker reports the **length** field. They differ by 4.

**Hand or tool?** The tool is far faster. The hand walk earns its time when a tool stops with an error, and you need to read the bytes at that spot yourself. State your own timings in your solve log.

#### The failed path: "the CRC covers the whole chunk"

**Wrong hypothesis:** include the length field in the CRC. Make a copy of the walker with that one change:

```bash
sed 's/crc32(data\[pos+4:end-4\])/crc32(data[pos:end-4])/' pngwalk.py > pngwalk_wrong.py
python3 pngwalk_wrong.py basn0g01.png
```

```text
0x0008 'IHDR' len=13 crc BAD stored=5b014759 calc=2041bc84
0x0021 'gAMA' len=4 crc BAD stored=31e8965f calc=72f3de55
0x0031 'IDAT' len=91 crc BAD stored=d02f14c9 calc=058a4cad
0x0098 'IEND' len=0 crc BAD stored=ae426082 calc=ea2460f7
bytes after IEND: 0
```

**Evidence that kills it:** every chunk of a known-good file fails, while `gzip` and `pngcheck` accept it. When *every* check fails, suspect your checker before the file.

#### Second refutation: "the viewer failed, so it is not a PNG"

Artifact: PngSuite `xhdn0g08.png`.

```bash
file xhdn0g08.png
python3 -c "
from PIL import Image
try:
    im = Image.open('xhdn0g08.png'); im.load(); print('loaded', im.size, im.mode)
except Exception as e: print(type(e).__name__ + ':', e)
"
python3 pngwalk.py xhdn0g08.png
```

```text
xhdn0g08.png: PNG image data, 32 x 32, 8-bit grayscale, non-interlaced
UnidentifiedImageError: cannot identify image file 'xhdn0g08.png'
0x0008 'IHDR' len=13 crc BAD stored=4353554d calc=56112528
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=65 crc ok
0x007e 'IEND' len=0 crc ok
bytes after IEND: 0
```

Pillow stands in for a viewer here. It says it "cannot identify" the file. The walker shows a complete PNG chunk structure with **one** bad CRC, in `IHDR`. It is a damaged PNG, and you know where.

### Faded Example

Artifact: PngSuite `ct1n0g04.png`. It contains `tEXt` chunks, which hold a keyword, a `00` byte, then text.

```bash
xxd -l 144 ct1n0g04.png
```

```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0020 0000 0020 0400 0000 0093 e1c8  ... ... ........
00000020: 2900 0000 0467 414d 4100 0186 a031 e896  )....gAMA....1..
00000030: 5f00 0000 0e74 4558 7454 6974 6c65 0050  _....tEXtTitle.P
00000040: 6e67 5375 6974 654f 55cf 4c00 0000 3174  ngSuiteOU.L...1t
00000050: 4558 7441 7574 686f 7200 5769 6c6c 656d  EXtAuthor.Willem
00000060: 2041 2e4a 2e20 7661 6e20 5363 6861 696b   A.J. van Schaik
00000070: 0a28 7769 6c6c 656d 4073 6368 6169 6b2e  .(willem@schaik.
00000080: 636f 6d29 8ecc 471f 0000 0038 7445 5874  com)..G....8tEXt
```

> [!question] Fill the gaps  
> The third chunk starts at 0x31.
>
> 1. Its length, type, keyword, text and CRC are: ____
> 2. The fourth chunk starts at ____ and the fifth at ____.
> 3. The IHDR bit depth and colour type are: ____
> 4. Complete the core of the walker without looking back:
>
> 
>
```python
length, ctype = struct.unpack(____, data[pos:pos+____])
end = ____
calc = zlib.crc32(data[____:____])
pos = ____
```

> [!check]- Answer & Why
>
> 1. Length `0000000e` = 14, type `tEXt`, keyword `Title`, text `PngSuite`, CRC `4f55cf4c`. Check: 5 + 1 + 8 = 14, so the `00` separator counts as data.
> 2. 0x31 + 12 + 14 = **0x4b**. Its length is `0x31` = 49, so the fifth starts at 0x4b + 12 + 49 = **0x88**. The 12 is the length, type and CRC fields.
> 3. Bit depth **4**, colour type **0** (bytes 0x18 and 0x19).
> 4. The code:
>
> 
>
```python
length, ctype = struct.unpack('>I4s', data[pos:pos+8])
end = pos + 12 + length
calc = zlib.crc32(data[pos+4:end-4])
pos = end
```
>
> `pos+4` drops the length from the CRC input, and `end-4` drops the stored CRC.
>
> Verify with `python3 pngwalk.py ct1n0g04.png`. Observed lines 3 to 5:
>
> 
>
```text
0x0031 'tEXt' len=14 crc ok
0x004b 'tEXt' len=49 crc ok
0x0088 'tEXt' len=56 crc ok
```

### Boundary Conditions & Failure Modes

#### The header gate fires

Artifact: PngSuite `xlfn0g04.png`.

```bash
xxd -l 16 xlfn0g04.png
python3 pngwalk.py xlfn0g04.png
```

```text
00000000: 8950 4e47 0a0a 1a0a 0000 000a 4948 4452  .PNG........IHDR
STOP: bad signature 89504e470a0a1a0a
```

The signature's `0d` has become `0a`. The `IHDR` length also reads 10 instead of 13. This pattern is consistent with a text-mode conversion that rewrote carriage-return bytes. Both gates would fail, so **stop and go to ch05.it01**. Do not walk on with a length you cannot trust.

#### The file is cut short

This input is a deliberate 100-byte prefix of the real sample:

```bash
head -c 100 basn0g01.png > cut100.png
python3 pngwalk.py cut100.png
```

```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=91 TRUNCATED: ends at 152, file is 100
```

The walker locates the break. Record it and route to ch05.it01.

#### Every CRC is ok, yet the file is invalid

Artifact: `xc1n0g08.png`. The walker prints `ok` for all four chunks, but:

```bash
pngcheck -v xc1n0g08.png
```

```text
File: xc1n0g08.png (138 bytes)
  chunk IHDR at offset 0x0000c, length 13:  invalid image type (1)
ERRORS DETECTED in xc1n0g08.png
```

Colour type 1 does not exist. A matching CRC says the stored checksum agrees with the bytes. It says nothing about whether the values are legal, or who wrote them. Anyone can compute a CRC32.

#### Summary

| Observation | Meaning | Action |
| --- | --- | --- |
| Signature or first-chunk gate fails | header damaged, or not a PNG | stop; ch05.it01 or re-triage |
| `TRUNCATED` | declared length does not fit | inspect that offset; the file may be cut, or the length wrong |
| One `BAD` | stored CRC and type+data disagree | note the chunk; the mismatch alone does not say which side changed |
| All `BAD` | likely a checker bug | test on a known-good file |
| All `ok`, decoder rejects | rule broken above the checksum level | check IHDR values and required chunks |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Close this page's code. From a blank file, write a walker that prints (offset, type, length, CRC ok?) until `IEND`. Confirm it passes `basn2c08.png`, then run it on `xcsn0g01.png`.
>
> 1. Which chunk fails, at what offset, with what stored and calculated values?
> 2. Find the stored value in `xxd`. What does it look like in ASCII?
> 3. Run the Pillow snippet from above on this file. Predict the result first.
> 4. Which was faster, finding the fault by hand or by tool, and why?

> [!check]- Answer & Why  
> `basn2c08.png` should show `IHDR` 13, `gAMA` 4, `IDAT` 72, `IEND` 0 at 0x0008, 0x0021, 0x0031, 0x0085, all ok.
>
> 1. Observed for `xcsn0g01.png`:
>
> 
>
```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=91 crc BAD stored=4353554d calc=d02f14c9
0x0098 'IEND' len=0 crc ok
bytes after IEND: 0
```
>
> 2. The bytes at 0x94 are `43 53 55 4d`, which is `CSUM`: a marker placed in this test file.
> 3. Pillow prints `loaded (32, 32) 1`. **It loads without complaint.** ImageMagick (`identify -regard-warnings xcsn0g01.png`) reports an `IDAT: CRC error`. Same bytes, different tolerance, so "it opens" does not prove "it is intact".
> 4. The tool should win: it checks every chunk at once, and you cannot realistically compute CRC32 over 95 bytes in your head. The hand work is what tells you which bytes the tool's offset and values refer to.
>
> If your walker flagged *every* chunk, your CRC slice includes the length.

> [!question] Transfer: a case you have not seen  
> For `xdtn0g01.png`, the walker prints:
>
> 
>
```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IEND' len=0 crc ok
bytes after IEND: 0
```
>
> Pillow nevertheless fails with `OSError: cannot load this image`. Is this a PNG? What is wrong, and what check would you add to the walker?

> [!check]- Answer & Why  
> It has PNG structure, but it is **invalid: there is no `IDAT` chunk**, so there are no pixels. The specification requires `IHDR`, at least one `IDAT`, and `IEND`. `pngcheck` reports `no IDAT chunks`.
>
> Per-chunk checks can only judge chunks that exist. Add a whole-file check: set `seen = set()` before the loop, run `seen.add(ctype)` inside it, and warn at `IEND` if `b'IDAT' not in seen`.

**Pass criterion:** the three-chunk hand walk and an unaided walker both agree with `pngcheck` (after the 4-byte offset adjustment), within 50 minutes.

### Retention Anchors

**Decision triggers**

- Claims to be PNG → walk it, do not just view it.
- First chunk is not `IHDR`/13 → stop, ch05.it01.
- Every CRC fails → test your checker on a known-good file.

**Invariants**

- Layout: length (4, big-endian), type (4), data, CRC (4, big-endian).
- `next = pos + 12 + length`
- CRC input = type + data.
- `IHDR` data = width 4, height 4, then five 1-byte fields.

**Error traps**

- Adding only `length` to reach the next chunk.
- Including the length field in the CRC.
- Reading gzip's little-endian CRC as if it were PNG's big-endian field.
- Mixing up `pngcheck` offsets (type field) with walker offsets (length field).
- Treating "viewer opens it" or "viewer rejects it" as a verdict on structure.

**Sources:** [RFC 2083, PNG Specification 1.0](https://www.rfc-editor.org/rfc/rfc2083) · [PngSuite page](https://libpng.org/pub/png/pngsuite.html) · [PngSuite mirror used for the samples](https://github.com/lunapaint/pngsuite)

## ZIP: Reading From the End

## ZIP: Reading From the End

### Advance Organizer

**Where you are.** Chapter 4, unit 18. In ch04.it01 you walked PNG forward: fixed 8-byte signature, then repeated length, type, data and CRC. In ch03.it03 you learned that raw DEFLATE has no frame and needs `wbits=-15`. ZIP breaks the "magic at offset 0, read forward" habit, and it uses raw DEFLATE inside.

**Problem solved.** Given a blob that might be a ZIP, you will find it, list its members and extract one using only byte inspection, even when extra bytes sit in front.

**New terms (budget: three):**

- **EOCD** (end-of-central-directory record): a 22-byte-plus record, signature `50 4B 05 06`, that sits at the end of the file.
- **Central directory** (`50 4B 01 02`): a table of contents at the back. It repeats the details of each **local file header** (`50 4B 03 04`), the small header placed in front of each member's data.
- **Absolute offsets**: positions counted from the archive's first byte. Bytes added in front shift where everything really is, so readers locate the EOCD first.

> [!info] Lab and provenance (read once)
>
> - **Sample:** `six-1.16.0-py2.py3-none-any.whl` from PyPI. A wheel is an ordinary ZIP. It is a pinned public sample, not a CTF challenge. I named no retired challenge because I could not verify an archived copy. Swap one in if your unit list requires it.
> - **Derived files:** `prefixed.bin` and `streamed.zip` are built by the commands below, not downloaded.
> - **Environment:** every output below was observed on Ubuntu 24.04.5 with `unzip 6.0-28ubuntu4.1`, `file 1:5.45`, `coreutils 9.4`, Python 3.13.18 (stdlib only) and pip 26.2.1. The unit calls for Debian stable or Kali, and I did not run it there. [Unverified on Debian/Kali.] Record your own versions with `dpkg -s unzip file coreutils`.
> - **Free equivalent:** `xxd` was not installed in my environment. I used `od -A d -t x1z`, which gives the same offset, hex and ASCII columns from coreutils.

---

### Entry Prediction

> [!question] Commit before you read on  
> Take a valid ZIP and put one 23-byte line, `#!/usr/bin/env python3` plus a newline, in front of it. The ZIP's own bytes are unchanged. Predict:
>
> 1. Does `unzip -l` still list the members?
> 2. The EOCD stores `cd_size` (how long the central directory is) and `cd_off` (where it starts). Which of the two becomes wrong?
> 3. What will `file` say?

> [!check]- Answer & Why
>
> 1. **Yes.** `unzip` prints a warning and carries on (observed below).
> 2. **`cd_off` is stale and `cd_size` is still right.** `cd_off` is a position counted from the archive's start, and the start moved by 23. `cd_size` is a length, and lengths don't move.
> 3. **It reports a script**, because `file` keyed on the front (observed: `a /usr/bin/env python3 script executable (Zip archive)`).
>
> A reader survives because it never trusts the front. It finds the EOCD from the back, and then the 23 can be computed.

---

### Concrete-to-Abstract Model

#### Concrete: look at real bytes

```bash
# lab: Ubuntu 24.04.5 · pip 26.2.1 · unzip 6.0-28ubuntu4.1 · file 5.45 · coreutils 9.4
mkdir -p ~/zlab ~/zscripts && cd ~/zlab
pip download six==1.16.0 --no-deps --only-binary=:all: -d .
sha256sum six-1.16.0-py2.py3-none-any.whl
file six-1.16.0-py2.py3-none-any.whl
od -A d -t x1z -N 48 six-1.16.0-py2.py3-none-any.whl
tail -c 64 six-1.16.0-py2.py3-none-any.whl | od -A d -t x1z
```

Observed:

```text
Saved ./six-1.16.0-py2.py3-none-any.whl
8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254  six-1.16.0-py2.py3-none-any.whl
six-1.16.0-py2.py3-none-any.whl: Zip archive data, at least v2.0 to extract, compression method=deflate
0000000 50 4b 03 04 14 00 00 00 08 00 3d 72 a5 52 d2 f5  >PK........=r.R..<
...
0000032 6e 66 6f 2f 52 45 43 4f 52 44 50 4b 05 06 00 00  >nfo/RECORDPK....<
0000048 00 00 06 00 06 00 aa 01 00 00 6d 29 00 00 00 00  >..........m)....<
```

The file is 11,053 bytes. In the tail dump, `PK 05 06` starts at tail offset 42. The tail began at 11053 − 64 = 10989, so the EOCD sits at file offset $10989 + 42 = 11031$.

#### Representational: the EOCD, field by field

ZIP is **little-endian**, so use `<` in `struct`. PNG was big-endian (`>`), and mixing them up is a classic slip.

| Bytes after `PK 05 06` | Field | Value |
| --- | --- | --- |
| `00 00` | this disk number | 0 |
| `00 00` | disk holding the CD | 0 |
| `06 00` | entries on this disk | 6 |
| `06 00` | total entries | 6 |
| `aa 01 00 00` | `cd_size` | 0x1aa = 426 |
| `6d 29 00 00` | `cd_off` | 0x296d = 10605 |
| `00 00` | comment length | 0 |

The record is $4+2+2+2+2+4+4+2 = 22$ bytes, and $11031 + 22 = 11053$ is the end of the file. The central directory is also snug against the EOCD: $10605 + 426 = 11031$.

---

(svg_diagram) Layout of the prefixed copy, with arrows showing the order you read it.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 230" role="img" aria-labelledby="zt">  
<title id="zt">(svg_diagram) Prefixed ZIP layout, not to scale: the EOCD locates the central directory, which locates each local header</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5" font-family="sans-serif" font-size="12">  
<rect x="10" y="110" width="70" height="50" opacity="0.6" />  
<rect x="90" y="110" width="330" height="50" />  
<rect x="430" y="110" width="150" height="50" />  
<rect x="590" y="110" width="80" height="50" />  
<path d="M630 110 C630 62 505 62 505 108" marker-end="url(#ah)" />  
<path d="M470 110 C470 24 255 24 255 108" marker-end="url(#ah)" />  
</g>  
<g fill="currentColor" font-family="sans-serif" font-size="12" text-anchor="middle">  
<text x="45" y="139">prefix</text><text x="45" y="153">23 B</text>  
<text x="255" y="139">local header + data</text><text x="255" y="153">x6 members</text>  
<text x="505" y="139">central directory</text><text x="505" y="153">426 B</text>  
<text x="630" y="139">EOCD</text><text x="630" y="153">22 B</text>  
<text x="45" y="178">offset 0</text><text x="255" y="178">from 23</text>  
<text x="505" y="178">10628</text><text x="630" y="178">11054</text>  
<text x="570" y="82">1. found by scanning backward</text>  
<text x="360" y="40">2. entry's lho + shift</text>  
<text x="340" y="212">shift = 11054 - 426 - 10605 = 23</text>  
</g>  
</svg>

#### Abstract: the invariant

$$
\text{shift} = \text{EOCD position} - \text{cd\_size} - \text{cd\_off}
$$

Anything stored in the file as an absolute offset is correct only after adding `shift`. For an untouched ZIP, `shift` is 0.

The EOCD is the one structure whose position doesn't depend on any number stored inside the file. It is defined by its distance from the end. **Read the EOCD, then the central directory, then the local headers.**

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: walk the whole archive from the end

The decision comes first. The trigger is `file` saying "Zip archive", or `PK 05 06` showing up in the tail. The alternatives I rejected:

| Option | Why rejected |
| --- | --- |
| Scan forward from offset 0 | It misses entries and trusts local headers that may be empty (failed path, below). |
| `unzip` alone | It extracts but hides offsets and the shift. You need those when it warns or refuses. |
| CyberChef Magic mode | It would hand you plaintext without showing where the member began or why method 8 needs raw inflate. That is the fluency illusion, so it does not count as having decoded the member. I did not run CyberChef for this unit. |

Save this as `~/zscripts/zipwalk.py`. It is short enough to read line by line.

```python
import struct, sys, zlib

data = open(sys.argv[1], "rb").read()

# 1. EOCD: scan backward, at most 22 + 65535 bytes from the end
pos = data.rfind(b"PK\x05\x06", max(0, len(data) - 22 - 65535))
if pos < 0:
    sys.exit("no EOCD in last 64 KB -> truncated, re-triage (ch05.it03)")
sig, disk, cd_disk, n_disk, n_total, cd_size, cd_off, clen = struct.unpack("<4s4H2IH", data[pos:pos + 22])
shift = pos - cd_size - cd_off          # bytes sitting in front of the archive
print(f"EOCD at {pos}  entries={n_total}  cd_size={cd_size}  cd_off(stored)={cd_off}  shift={shift}")

# 2. Central directory: 46-byte fixed part + name + extra + comment, repeated
p = shift + cd_off
for i in range(n_total):
    (s, vm, vn, flags, method, t, d, crc, csize, usize,
     nlen, xlen, cmlen, dstart, iattr, eattr, lho) = struct.unpack("<4s6H3I5H2I", data[p:p + 46])
    assert s == b"PK\x01\x02", f"bad CD sig at {p}"
    name = data[p + 46:p + 46 + nlen].decode()
    p += 46 + nlen + xlen + cmlen
    # 3. Local header: 30-byte fixed part, found via the CD's offset (+ shift)
    lh = shift + lho
    (ls, lv, lflags, lmeth, lt, ld, lcrc, lcsize, lusize, lnlen, lxlen) = struct.unpack("<4s5H3I2H", data[lh:lh + 30])
    assert ls == b"PK\x03\x04", f"bad local sig at {lh}"
    start = lh + 30 + lnlen + lxlen
    raw = data[start:start + csize]
    out = zlib.decompress(raw, -15) if method == 8 else raw     # raw DEFLATE
    ok = zlib.crc32(out) == crc
    print(f"{name:34} m={method} cd_csize={csize:6} local_csize={lcsize:6} lflags={lflags:#06x} lho={lho:6} crc_ok={ok}")
```

```bash
# lab: Ubuntu 24.04.5 · Python 3.13.18 (stdlib) · run with -I so the current directory can't inject modules
python3 -I ~/zscripts/zipwalk.py six-1.16.0-py2.py3-none-any.whl
```

Observed:

```text
EOCD at 11031  entries=6  cd_size=426  cd_off(stored)=10605  shift=0
six.py                             m=8 cd_csize=  8449 local_csize=  8449 lflags=0x0000 lho=     0 crc_ok=True
six-1.16.0.dist-info/LICENSE       m=8 cd_csize=   631 local_csize=   631 lflags=0x0000 lho=  8485 crc_ok=True
six-1.16.0.dist-info/METADATA      m=8 cd_csize=   805 local_csize=   805 lflags=0x0000 lho=  9174 crc_ok=True
six-1.16.0.dist-info/WHEEL         m=8 cd_csize=    95 local_csize=    95 lflags=0x0000 lho= 10038 crc_ok=True
six-1.16.0.dist-info/top_level.txt m=8 cd_csize=     6 local_csize=     6 lflags=0x0000 lho= 10189 crc_ok=True
six-1.16.0.dist-info/RECORD        m=8 cd_csize=   289 local_csize=   289 lflags=0x0000 lho= 10259 crc_ok=True
```

Every member's CRC32 matched the one stored in the central directory.

The per-member positions come from fixed record layouts, which you can verify against the hex yourself:

| Record | Size | Fields used (offset within the record) |
| --- | --- | --- |
| Central directory entry | 46 B | method @10, crc @16, csize @20, usize @24, name length @28, extra length @30, comment length @32, local-header offset (`lho`) @42 |
| Local header | 30 B | flags @6, method @8, crc @14, csize @18, usize @22, name length @26, extra length @28 |

$$
\text{data start} = \text{shift} + \text{lho} + 30 + \text{name length} + \text{extra length}
$$

---

#### The same member, once by hand and once by tool

I use the smallest member, `top_level.txt` (`lho` = 10189, name length 34, extra length 0).

```bash
# lab: Ubuntu 24.04.5 · coreutils 9.4 (od, dd) · Python 3.13.18 · unzip 6.0-28ubuntu4.1
W=six-1.16.0-py2.py3-none-any.whl
od -A d -t x1z -j 10189 -N 70 $W          # the local header, name, and data
# BY HAND: data starts at 10189 + 30 + 34 = 10253, length 6
dd if=$W bs=1 skip=$((10189+30+34)) count=6 2>/dev/null | od -A n -t x1
dd if=$W bs=1 skip=$((10189+30+34)) count=6 2>/dev/null \
| python3 -I -c 'import sys,zlib;print(repr(zlib.decompress(sys.stdin.buffer.read(),-15)))'
# BY TOOL
unzip -p $W six-1.16.0.dist-info/top_level.txt | od -A n -c
```

Observed:

```text
0010189 50 4b 03 04 14 00 00 00 08 00 48 72 a5 52 21 3a  >PK........Hr.R!:<
0010205 fb 18 06 00 00 00 04 00 00 00 22 00 00 00 73 69  >.........."...si<
0010221 78 2d 31 2e 31 36 2e 30 2e 64 69 73 74 2d 69 6e  >x-1.16.0.dist-in<
0010237 66 6f 2f 74 6f 70 5f 6c 65 76 65 6c 2e 74 78 74  >fo/top_level.txt<
0010253 2b ce ac e0 02 00                                >+.....<
 2b ce ac e0 02 00
b'six\n'
   s   i   x  \n
```

Reading the header bytes: `08 00` is method 8 (DEFLATE), `21 3a fb 18` is the CRC (0x18fb3a21), `06 00 00 00` is the compressed size of 6, `04 00 00 00` is the uncompressed size of 4, and `22 00` is the name length of 34. The six data bytes `2b ce ac e0 02 00` are a raw DEFLATE stream with no frame, hence `-15`.

> [!todo] Solve-log line (required)  
> Time both routes yourself and write one line: `ZIP | EOCD@ | entries | shift | hand mm:ss | tool mm:ss | faster because ___`. The tool is expected to win on a clean file. The hand route earns its keep when the tool's output doesn't tell you where things are, which the prefix case below shows.

---

#### The failed path: "the first `PK 03 04` is the whole archive"

**Hypothesis:** the first local header describes the one file in this ZIP.

**What kills it:**

- The first local header names `six.py`, and the next `PK 03 04` is at offset 8485 (the `lho` of `LICENSE`).
- The EOCD says 6 entries, and the central directory lists six.
- A second kill comes from a ZIP written to a pipe. In `streamed.zip` (built below), the local headers say `local_csize=0` with flag `0x0008`, while the central directory holds the real sizes.

```bash
# lab: Ubuntu 24.04.5 · Python 3.13.18 · run in ~/zlab, which holds the wheel
python3 -I - <<'EOF' | cat > streamed.zip
import sys, zipfile
src = zipfile.ZipFile("six-1.16.0-py2.py3-none-any.whl")
out = zipfile.ZipFile(sys.stdout.buffer, "w", zipfile.ZIP_DEFLATED)
for n in ("six.py", "six-1.16.0.dist-info/WHEEL"):
    out.writestr(n, src.read(n))
out.close()
EOF
python3 -I ~/zscripts/zipwalk.py streamed.zip
```

Observed (the file is 8,873 bytes):

```text
EOCD at 8851  entries=2  cd_size=124  cd_off(stored)=8727  shift=0
six.py                             m=8 cd_csize=  8508 local_csize=     0 lflags=0x0008 lho=     0 crc_ok=True
six-1.16.0.dist-info/WHEEL         m=8 cd_csize=    95 local_csize=     0 lflags=0x0008 lho=  8560 crc_ok=True
```

Flag bit `0x0008` means "sizes come after the data". A front-to-back reader that trusts the local header would slice 0 bytes. The central directory is the reliable copy, so this unit parses from the end.

---

#### Faded step

> [!question] Fill in the blanks for the `WHEEL` member (`lho` = 10038, compressed size 95)  
> The name `six-1.16.0.dist-info/WHEEL` is 26 characters, and the extra length is 0.
>
> 1. At what offset does its data start?
> 2. Where should the next local header begin, and which member's `lho` should that match?

> [!check]- Answer & Why
>
> 1. $10038 + 30 + 26 + 0 = 10094$.
> 2. $10094 + 95 = 10189$, which equals the `lho` of `top_level.txt`.
>
> Entries are packed back to back here. Landing exactly on the next `lho` is a cheap self-check that you read the name length and size correctly.

---

#### Misconception repair: the prefix

```bash
# lab: Ubuntu 24.04.5 · unzip 6.0-28ubuntu4.1 · file 5.45 · Python 3.13.18
printf '#!/usr/bin/env python3\n' > ~/zscripts/prefix.bin
wc -c < ~/zscripts/prefix.bin
cat ~/zscripts/prefix.bin six-1.16.0-py2.py3-none-any.whl > prefixed.bin
python3 -I ~/zscripts/zipwalk.py prefixed.bin | head -1
file prefixed.bin
unzip -l prefixed.bin 2>&1 | head -4
python3 -I -c 'import zipfile;print(zipfile.is_zipfile("prefixed.bin"))'
```

Observed:

```text
23
EOCD at 11054  entries=6  cd_size=426  cd_off(stored)=10605  shift=23
prefixed.bin: a /usr/bin/env python3 script executable (Zip archive)
Archive:  prefixed.bin
warning [prefixed.bin]:  23 extra bytes at beginning or within zipfile
  (attempting to process anyway)
True
```

| Claim | Test | Result |
| --- | --- | --- |
| "A ZIP is parsed from the front." | Walk from the EOCD with a computed shift | All six CRCs matched with `shift=23`. |
| "Extra bytes before the archive make it invalid." | `unzip -l`, `zipfile.is_zipfile`, our walker | `unzip` warned, but all three succeeded. |

The stored `cd_off` of 10605 was stale. The bytes at 10605 were garbage, and `PK 01 02` sat at 10628, which is $10605 + 23$.

I tested only `unzip`, Python's `zipfile` and our script. Other readers may be stricter. [Unverified for other tools.] Note too that `file` keyed on the front and led with "script", which is a reminder that `file` reports guesses.

---

### Exit Check (Production & Transfer)

> [!question] 1. Causal explanation  
> In your own words: why does a prefixed ZIP still open, and which stored number goes stale? Why is the EOCD, and not the first `PK 03 04`, the right starting point?

> [!check]- Answer & Why  
> Readers find the EOCD by scanning backward, which doesn't depend on any stored offset. They then compute $\text{shift} = \text{EOCD pos} - \text{cd\_size} - \text{cd\_off}$. Only `cd_off` and each `lho` are absolute positions, so those are what go stale. `cd_size` and the per-member sizes are lengths and don't change. Local headers can be empty (flag `0x0008`, `local_csize=0`) and the first one doesn't reveal how many entries exist, while the central directory is the complete, authoritative list.

> [!question] 2. Transfer: predict before running  
> Someone prepends 100 bytes to the real `streamed.zip` (EOCD at 8851, `cd_size` 124, `cd_off` 8727). Give the new EOCD position, the stored `cd_off`, and the shift your script prints.

> [!check]- Answer & Why  
> The EOCD moves to $8851 + 100 = 8951$. The stored `cd_off` is still 8727, because the bytes inside the archive are unchanged. The shift is $8951 - 124 - 8727 = 100$. Whatever the size of the prefix, the shift is simply that size.

> [!question] 3. Stop condition and tool choice  
> (a) You run the backward search over the last 65,557 bytes of a blob and find no `50 4B 05 06`. What do you do, and why 65,557? (b) For a clean ZIP, which is faster, hand or tool? Name one situation where the hand route earns its keep.

> [!check]- Answer & Why  
> (a) Stop and re-triage: the file is probably truncated, so go to ch05.it03. Don't keep guessing offsets from the front. The window is $22 + 65535 = 65557$ bytes: the 22-byte EOCD plus the largest possible comment (the comment-length field is 2 bytes). (b) The tool wins on a clean file, since it is a single command. The hand route wins when the tool only warns, as `unzip` did with "23 extra bytes". It printed no per-member offsets, which you would need to slice a member out with `dd`. Your walker printed the EOCD position, the shift and each `lho`.

**Timebox.** About 45 minutes for a novice to work this unit through. In live triage, give ZIP structure 3 minutes: 1 to find the EOCD and 2 to list entries. **Stop and re-triage if** no `PK 05 06` appears in the last 65,557 bytes, or if the `PK 01 02` assertion fails at `shift + cd_off`. In that case re-run head, strings, entropy and tail instead of guessing offsets.

---

### Retention Anchors

**Core primitives**

- EOCD: signature `50 4B 05 06`, 22 bytes plus an optional comment. Fields: entries, `cd_size`, `cd_off`.
- Central directory entry: `50 4B 01 02`, 46 fixed bytes, with `lho` at offset 42.
- Local header: `50 4B 03 04`, 30 fixed bytes, then name, extra field and data.
- ZIP integers are little-endian (`<`), unlike PNG's big-endian.
- Method 8 means raw DEFLATE, so use `wbits=-15`.

**Causal edges**

- The EOCD is found from the end → it gives `cd_size` and `cd_off` → the shift follows → every `lho` is corrected → the data start comes from header, name and extra lengths.
- Prepended bytes make absolute offsets stale but leave lengths intact, so the shift recovers them.
- Local headers may carry zeros (flag `0x0008`), so the central directory wins.

**Boundary conditions**

- No EOCD in the last 65,557 bytes means a truncated file. Stop and go to ch05.it03.
- A clean ZIP has $\text{shift}=0$, and the central directory ends exactly where the EOCD begins.
- Other ZIP readers may be less forgiving than `unzip`. I did not test them.
- Next: ch04.it03 applies the same "where does the format really start and end" thinking to JPEG markers and trailing data.

## JPEG Markers and Trailing Data

## JPEG Markers and Trailing Data

### Advance Organizer

**Where you are.** Chapter 4 teaches you to read a file's own internal structure instead of trusting a tool's summary. In unit ch04.it01 you walked PNG chunks: 4-byte length, 4-byte type, data, 4-byte CRC. JPEG has no CRCs and a different grammar, but the habit is the same: read a length, jump exactly that far, read the next label.

**Prerequisites (one sentence each).**

- *PNG chunk walking (ch04.it01):* you read a big-endian length, then a type, and used the length to find the next chunk.
- *3-minute triage (ch01.it03):* you inspect a blob in a fixed order (head `xxd`, `strings`, entropy, `tail`) and write down in advance when to stop and re-triage.

**Problem this unit solves.** `file` says "JPEG image data" and the picture opens, but the file is bigger than the image should be. You need to answer two questions from bytes alone:

1. Where does the image logically end?
2. How many bytes come after that?

**Three new ideas** (everything else is review):

1. **Marker segments:** `FF xx` plus a 2-byte length. `SOI` (`FF D8`) and `EOI` (`FF D9`) bracket the image.
2. **Logical end vs physical end:** bytes after `EOI` are not part of the image.
3. **Byte stuffing:** inside compressed pixel data, a real `FF` byte is always written `FF 00`.

**Timebox for a novice:** 45 minutes for this whole unit; 10 minutes for the real-challenge triage in the worked example.

> [!question] Entry Prediction  
> A JPEG contains a small embedded thumbnail preview, which is itself a complete JPEG. So the file holds two `FF D9` byte pairs. You search the whole file for the **first** `FF D9` and cut everything after it, calling that "trailing data". Predict: will you cut off real image data, or only appended junk? Why?

> [!check]- Answer & Why  
> You will cut real image data. The first `FF D9` belongs to the *thumbnail*, which sits inside a length-delimited segment near the start of the file. The main picture's own `EOI` comes much later. A search that ignores segment lengths cannot tell "an `FF D9` inside a segment" from "the real end". The lab below shows this: the first `FF D9` is at offset `0x2c1` while the real `EOI` is at `0xec8`.

### Concrete-to-Abstract Model

**Concrete: the first bytes of a real JPEG.** Every JPEG is a stack of labelled boxes. Each box starts with `FF` plus a one-byte *marker code* naming it. Most boxes then carry a 2-byte big-endian *length*, which **includes those 2 length bytes but not the `FF xx` marker**. Take lab file `plain.jpg` (a lab-generated file; see the worked example for provenance):

| Offset | Bytes | Meaning |
| --- | --- | --- |
| `0x00` | `FF D8` | SOI: Start Of Image. No length field. |
| `0x02` | `FF E0 00 10 ...` | APP0 segment, length `0x10` = 16, so the next marker is at $2 + 2 + 16 = $ `0x14` |
| `0x14` | `FF DB 00 43 ...` | DQT (quantisation table), length 67 |
| ... | ... | SOF0 (image size), DHT (Huffman tables) |
| `0x261` | `FF DA 00 0C ...` | **SOS: Start Of Scan.** After this short header, the compressed pixels begin |
| `0xc07` | `FF D9` | EOI: End Of Image. No length field. |

**Structural diagram.**

```mermaid
flowchart TD
  A["FF D8  SOI (no length)"] --> B["marker segment: FF xx, LEN(2 bytes), LEN-2 data bytes"]
  B -->|"jump by LEN: next marker at pos+2+LEN"| B
  B -->|"marker = DA (SOS)"| C["entropy-coded scan data: FF always written FF 00"]
  C -->|"FF 00 = stuffed data byte, skip"| C
  C -->|"FF D0..D7 = restart marker, skip"| C
  C -->|"FF D9"| D["EOI: logical end of image"]
  C -->|"other FF xx, e.g. progressive JPEG's next DHT/SOS"| B
  D --> E["bytes after EOI = trailing data, not part of image"]
```

**The invariant.** Outside the pixel scan, you never *search* for markers; you *arrive* at them by jumping exactly `2 + LEN` bytes. Inside the scan, `FF` is always followed by `00` (data), `D0`-`D7` (restart), or a real marker. So an `FF D9` found while walking this way cannot be fake. The one in the thumbnail is skipped because the whole thumbnail sits inside an APP1 segment's length.

> [!note] Two vocabulary pre-trainers  
> **Entropy-coded** = the pixel data after compression: dense, near-random-looking bytes (you met this as "entropy near 8"). **Byte stuffing** = a rule that protects the markers: because `FF` means "marker coming", an actual data byte `0xFF` is written as the two bytes `FF 00` so a reader never mistakes it for a marker.

### Worked → Faded Practice + Misconception Repair

#### The real artifact

**Challenge:** picoCTF 2019, *Glory of the Garden* (Forensics, 50 points, file `garden.jpg`). The challenge is retired and publicly archived on PicoGym, and many writeups document it.

> [!warning] What I could and could not verify
>
> - **Confirmed from public writeups:** the flag is plain text *appended after the image data*, and `strings` shows it as the last line.
> - **Not available to me (no network in the sandbox, no copy of the file):** the sha256 of `garden.jpg`, the size, the trailing-byte count, and the walker output on that exact file. `sha256 of garden.jpg:` **[Unverified, record yours]**.
> - **Flag suffixes differ between published writeups.** Two writeups I checked end the flag differently after `picoCTF{more_than_m33ts_the_3y`. **[Inference]** picoCTF 2019 generated per-instance flags. So never copy a flag from a writeup; match with `picoCTF\{[^}]*\}`. This is the flag-format stop condition from earlier units.
>
> Everything *observed* below comes from lab files I generated and ran; they are labelled "lab-generated", not CTF artifacts. Your job is to repeat the same steps on the real `garden.jpg` and fill in your own numbers.

**Environment (observed).** Ubuntu 24.04.5 sandbox, Python 3.12.3, `xxd` 2:9.1.0016-1ubuntu7.20, `binutils` (`strings`) 2.42-4ubuntu2.10, `file` 1:5.45-3build1, `imagemagick-6.q16` 8:6.9.12.98+dfsg1-5.2build2, Pillow 13.0.0. **Your lab base image is Debian stable or Kali-rolling**; the commands are identical, but record your own versions with `dpkg -s <pkg>`. The walker script uses nothing newer than Python 3.8 syntax.

#### Step 1 — Triage first, with the recorded trigger

Write this *before* starting: **"Stop and re-triage if any segment length runs past end-of-file: the file is damaged, not merely appended."**

```bash
# Debian/Kali, packages: xxd, binutils, file
xxd garden.jpg | head -2          # expect FF D8 FF at offset 0
file garden.jpg                   # a guess from a signature database
strings -n 8 garden.jpg | tail -3 # -n 8 raises the minimum string length
tail -c 64 garden.jpg | xxd       # does the file end with FF D9?
```

Observed on lab file `thumb_trail.jpg` (the same four moves):

```text
$ file thumb_trail.jpg
thumb_trail.jpg: JPEG image data, baseline, precision 8, 64x64, components 3
$ strings -n 8 thumb_trail.jpg | tail -2
&'()*56789:CDEFGHIJSTUVWXYZcdefghijstuvwxyz
TRAILING-DATA-DEMO
$ tail -c 32 thumb_trail.jpg | xxd
00000000: a7ae daad 53d9 f9ee f4b6 a7ff d954 5241  ....S........TRA
00000010: 494c 494e 472d 4441 5441 2d44 454d 4f0a  ILING-DATA-DEMO.
```

**Decision point.** The file does not *end* in `FF D9`; there is text after it. `file` said nothing about that: it keys on the head only. **Alternative rejected:** "just open it in an image viewer and look." The lab file opens fine in Pillow (`PIL opened: JPEG (64, 64)`) and `identify` reports a normal 64x64 image, so viewers show no sign of the extra bytes. That kills misconception 2 (below) in advance.

#### Step 2 — The failed path: stop at the first `FF D9`

```python
d = open("thumb_trail.jpg", "rb").read()
print(hex(d.find(b"\xff\xd9")))     # naive: first FF D9
```

Observed:

```text
first FF D9 at 0x2c1 | APP1 spans 0x2 to 0x2c3 | walker EOI at 0xec8
```

The naive search lands at `0x2c1`, **inside** the APP1 segment (`xxd -s 0x2c0` shows `8f ff d9 ff e0 00 10 4a`: the thumbnail's `EOI` followed immediately by the next real marker `FF E0`). Cutting there throws away 3,000+ bytes of real picture. **Hypothesis killed by:** a parse that respects segment lengths. (The lab's APP1 is a synthetic stand-in holding a complete mini-JPEG; real EXIF thumbnails also live inside APP1.)

#### Step 3 — The marker walker (read this, then write it unaided)

This is the entire tool. Read each line's *why*:

```python
import struct, sys
data = open(sys.argv[1], "rb").read()
NAMES = {0xD8: "SOI", 0xD9: "EOI", 0xDA: "SOS", 0xDB: "DQT", 0xC4: "DHT",
         0xC0: "SOF0", 0xC2: "SOF2", 0xE0: "APP0", 0xE1: "APP1", 0xFE: "COM"}
if data[:2] != b"\xff\xd8":
    sys.exit("no SOI at offset 0")          # magic number check
print(f"{0:#08x} SOI")
pos, eoi_end = 2, None
while pos + 2 <= len(data):
    if data[pos] != 0xFF:
        sys.exit(f"lost sync at {pos:#x}")  # we arrived somewhere that is not a marker
    m = data[pos + 1]
    if m == 0xFF:                           # fill byte: skip one
        pos += 1; continue
    if m == 0xD9:                           # EOI: logical end of image
        print(f"{pos:#08x} EOI"); eoi_end = pos + 2; break
    if pos + 4 > len(data):
        break
    length = struct.unpack(">H", data[pos + 2:pos + 4])[0]   # big-endian, counts itself
    seg_end = pos + 2 + length              # +2 for the FF xx marker
    if seg_end > len(data):                 # STOP-AND-RETRIAGE trigger
        sys.exit(f"DAMAGED: {NAMES.get(m, hex(m))} at {pos:#x} runs to {seg_end:#x}, file is {len(data):#x}")
    print(f"{pos:#08x} {NAMES.get(m, f'FF{m:02X}'):<5} length={length}")
    pos = seg_end
    if m == 0xDA:                           # scan data follows: skip stuffed FF 00 and restarts
        while True:
            i = data.find(b"\xff", pos)
            if i == -1 or i + 1 >= len(data):
                pos = len(data); break
            n = data[i + 1]
            if n == 0x00 or 0xD0 <= n <= 0xD7:
                pos = i + 2
            elif n == 0xFF:
                pos = i + 1
            else:
                pos = i; break              # a real marker: hand back to the main loop
if eoi_end is None:
    sys.exit("no EOI reached: truncated")
print(f"image ends at {eoi_end:#x}; file is {len(data):#x}; trailing = {len(data) - eoi_end} bytes")
last = data.rfind(b"\xff\xd9")
print(f"last FF D9 anywhere: {last:#x}")
```

Observed on `thumb_trail.jpg` (abridged to the decisive lines):

```text
0x000000 SOI
0x000002 APP1  length=703
0x0002c3 APP0  length=16
...
0x000522 SOS   length=12
0x000ec8 EOI
image ends at 0xeca; file is 0xedd; trailing = 19 bytes
last FF D9 anywhere: 0xec8
```

**Reading the result.** APP1 has length 703, so the next marker is at $2 + 2 + 703 = $ `0x2c3`. The walker jumped *over* the thumbnail's `FF D9` at `0x2c1`. The real `EOI` is at `0xec8`, the image ends at `0xeca`, and $0xedd - 0xeca = 19$ trailing bytes: exactly `TRAILING-DATA-DEMO\n`.

> [!note] Why FF D9 cannot hide in the scan  
> After `SOS`, 5 stuffed `FF 00` pairs appeared and zero `FF D9` pairs (observed over the 2,456 scan bytes). That is the rule in action: real data `FF` bytes are always escaped, so an unescaped `FF D9` in a scan is genuinely `EOI`.

**Timebox & trigger.** Novice budget: 10 minutes for triage plus walker on the real file. **Stop and re-triage if** the walker prints `DAMAGED` or `lost sync`. Check with the lab file `cut.jpg` (the first 60 bytes only), where the walker reported `DAMAGED: DQT at 0x14 runs to 0x59, file is 0x3c`. Repairing that file is a later unit; here you only *report* it.

#### Step 4 — Hand vs tool (required for every encoding)

You have just decoded JPEG's framing **by hand** (xxd plus the walker). Now do it **by tool** and time both.

| Method | Command | What it told us on the lab file |
| --- | --- | --- |
| Hand | `python3 walk.py thumb_trail.jpg` | Every segment, the `EOI` offset, and `trailing = 19 bytes` |
| Tool | `identify thumb_trail.jpg` | `JPEG 64x64 ... 3805B`: a normal image, **no hint of trailing data** (observed) |
| Tool | `file thumb_trail.jpg` | `JPEG image data ... 64x64`, again silent on the trailer (observed) |

(The `3805B` that `identify` printed is the file size on disk; it equals the walker's total, but `identify` does not separate image from trailer.)

**Also try CyberChef** by pasting the file in and running its Magic operation. **[Not run here: CyberChef is a web app and I could not observe its output.]** Whatever it prints, ask yourself: could it have told you *where the image logically ends* and *why*?

> [!question] Hand vs Tool Reflection  
> Write one sentence stating which method was faster and what the faster one cost you in understanding.

> [!check]- Answer & Why  
> The tools (`identify`, `file`, CyberChef's Magic) were faster: one command, one line of output. The cost was understanding. On the lab file they reported a normal 64x64 JPEG and said nothing about the 19 trailing bytes, because they summarise the image rather than locate its logical end. The walker took longer to write and read, but it gave you the `EOI` offset, the trailing count, and the *reason* for both. That is what lets you defend a conclusion, and what you would still have when a tool gives up.

#### Faded step: the decoy trailer

> [!question] Faded Practice  
> Lab file `two.jpg` is a complete JPEG with a **second, complete JPEG appended** (4,419 bytes total). The walker prints `0x000ec8 EOI` and the line `last FF D9 anywhere: 0x1141`. Using $\text{file size} = $ `0x1143` and the walker's EOI offset, (a) how many trailing bytes are there? (b) Which of `0xec8` and `0x1141` is the true end of the *first* image, and why does the "last `FF D9`" shortcut mislead you here?

> [!check]- Answer & Why  
> (a) The image ends at $0xec8 + 2 = 0xeca$, so trailing $= 0x1143 - 0xeca = 633$ bytes, matching the observed output `trailing = 633 bytes`.  
> (b) `0xec8` is the first image's `EOI`. `0x1141` is the `EOI` of the *appended* JPEG, which lives entirely inside the trailing bytes. A shortcut that takes the last `FF D9` as "the" end would claim the file has 0 trailing bytes ($0x1143 - 0x1143$) and miss the second image. The walker's `EOI` is authoritative; the `rfind` value is only a cross-check, and when the two disagree, the trailing region deserves its own triage pass (it is a blob in its own right: run `head -c`/`xxd` on it).

#### Misconception repair

| Misconception | Evidence that kills it |
| --- | --- |
| **"The first `FF D9` always ends the image."** | First `FF D9` at `0x2c1` was inside APP1; real `EOI` at `0xec8` (observed). |
| **"Anything after the image end is invisible to every tool."** | Pillow and `identify` ignored it, but `strings`, `tail -c` and `xxd` printed `TRAILING-DATA-DEMO` immediately (observed). Invisible to *viewers*, not to byte-level inspection. |

**Decision rule.** Trailing data is **reported, not assumed hidden**. Report offset and length, then triage the trailer as its own blob. It may be a flag, another file, or just padding.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why can the walker treat an `FF D9` it *arrives at* as a genuine `EOI`, while a raw byte search cannot, even though both read the same bytes?

> [!check]- Answer & Why  
> The walker only reads a marker at a position it reached by jumping `2 + LEN` from a previous marker, or by skipping stuffed `FF 00` pairs in scan data. Embedded thumbnails sit inside a length-delimited segment, so they are jumped over whole. A raw search has no notion of "inside a segment", so it matches the thumbnail's `EOI` too. Position derived from *lengths* beats a pattern found by *searching*.

> [!question] Novel application  
> You get a JPEG whose walker output ends with `0x00a4f0 SOF0 length=17` then `0x00a503 DHT length=40000`, and the file is `0xb000` bytes long. What do you conclude, what do you do first, and why is "report trailing bytes" the wrong output?

> [!check]- Answer & Why  
> The `DHT` at `0xa503` claims to end at $0xa503 + 2 + 40000 = 0xa503 + 0x9c42 = 0x14145$, far past EOF `0xb000`. That trips the recorded trigger: **the file is damaged** (a corrupted length field or a truncated/garbled header), not merely appended. Stop and re-triage: inspect those bytes with `xxd`, check whether the length bytes look sane next to neighbouring segments, and note the offset. Reporting "trailing bytes" would be wrong because there is no reachable `EOI`, so "after the image" has no meaning yet. Repairing it is for later units; today you record the evidence.

### Retention Anchors

**Core primitives**

- `FF D8` = SOI, `FF D9` = EOI: neither has a length field.
- Every other marker segment: `FF xx`, 2-byte big-endian length that counts itself, so next marker $= \text{pos} + 2 + \text{LEN}$.
- After `SOS` (`FF DA`), pixels are entropy-coded; a real `FF` data byte is stored `FF 00`.

**Causal edges**

- Length-driven jumps skip nested thumbnails, so the `EOI` you arrive at is the true one.
- Byte stuffing guarantees no unescaped `FF D9` inside scan data, so `FF D9` after the scan is genuinely the end.
- Viewers decode only up to `EOI`, so trailing bytes never reach the screen but remain visible to `strings`, `tail`, `xxd`.

**Boundary conditions**

- Progressive JPEGs have multiple `SOS` scans with markers between them (observed in lab file `prog_trail.jpg`: 9 `SOS` segments, `EOI` at `0xb2d`, trailing = 19); the walker handles this because "other `FF xx`" returns control to the main loop.
- If a segment length runs past EOF, the file is damaged, not appended; stop and re-triage.
- `last FF D9` can differ from the walker's `EOI` when trailing bytes contain another JPEG.

**Spiral link.** This is ch01.it03's "tail" step made precise: tail shows the *physical* end, and the walker tells you the *logical* end. PNG's `IEND` plays the same role as JPEG's `EOI`, but PNG announces it with a length-and-CRC chunk, while JPEG relies on the walk.

**Next:** ch04.it04, where trailing and embedded data get located by signature scan rather than by this walker.

## Embedded Data and Polyglots: Carving by Signature

## Embedded Data and Polyglots: Carving by Signature

### Advance Organizer

**Goal.** Given a blob, report every offset where a known format signature appears, decide which hits are real objects, and carve each real object out with exact boundaries. You write the scanner yourself, in about 15 lines.

**Terms used here:**

- **Signature scan**: search the whole file, not just the start, for known magic bytes.
- **Carve**: copy a byte range out into its own file.
- **Polyglot**: one file that two different formats both accept as valid.

**Refreshers from earlier units:**

- **ZIP (ch04.it02):** a ZIP reader finds the end-of-central-directory record (`50 4B 05 06`) near the end of the file and follows its offsets.
- **JPEG (ch04.it03):** a JPEG is a chain of `FF xx` marker segments from `FF D8` to `FF D9`, and bytes after `FF D9` are not part of the image.
- **Triage (ch01.it03):** head `xxd`, `strings`, entropy, then tail, with a written stop trigger.

**When this applies.** Use it when `file` or triage gives one label, but the size, entropy, or `strings` output suggests more is inside.

**Timebox:** 50 minutes for a novice.

**Stop and re-triage if** more than 5 *distinct* hits survive validation. You are then looking at a container, not a blob. "Distinct" means a hit that is not part of an object you have already validated.

**Provenance.** Every command output below was observed in a sandbox running Ubuntu 24.04.5, because that was the only image I could execute in. I did not run Debian stable or Kali-rolling. Output wording may differ there. Record your own versions with `dpkg -s <pkg>`.

| Artifact | Source (public archive) | Size | SHA-256 |
| --- | --- | --- | --- |
| `pVG.jpg` | `corkami/pocs`, `poly/mp3jpg/pVG.jpg`, commit `6d277c83ef…193f` | 98,304 B | `bf7ae3238b7e…36de60` (matches the repo README) |
| `hello.zip.gz` | `corkami/pocs`, `poly/zgip/pocs/hello.zip.gz`, same commit | 201 B | `036808dc19b3…e5eed7` |

The README for `pVG.jpg` traces it to an mpv bug report (issue 3973) where a JPEG played as audio. `hello.zip.gz` is a deliberate ZIP/gzip chimera.

> [!question] Entry Prediction  
> `file` labels `pVG.jpg` as JPEG. A scan of its last 28 KB for the MP3 frame-sync pattern (`FF` followed by a byte whose top 3 bits are set) finds 282 hits. How many separate embedded MP3 files do you expect? Commit to a number first.
>
> > [!check]- Answer & Why  
> > **One** MP3 stream, made of 33 consecutive frames. The sync pattern is only 11 bits, so random compressed bytes hit it constantly. Only 36 of the 282 hits had a plausible header, and only one run of them chained frame to frame. A signature hit is a candidate, and parsing the next field decides it. Both numbers are measured in the worked example below.

### Conceptual Why + Worked Example

A signature scan is a loop over the whole file asking "do these bytes equal a known magic?" Offsets matter because formats anchor differently:

| Anchor | Reader starts at | Example |
| --- | --- | --- |
| Start-anchored | byte 0 | gzip, JPEG |
| End-anchored | the last bytes, then follows offsets | ZIP |
| Offset-anchored | a fixed position or a chained length | MP3 frames, each header giving the next frame's length |

Two readers that start from different places can both accept one file, because each ignores the bytes it was not told to read. That is a polyglot. It also explains why `file` gives one label: it reports the first guess from its signature database.

```mermaid
flowchart TD
  A[Whole-file signature scan] --> B{Header fields parse?}
  B -- no --> C[Reject: false positive]
  B -- yes --> D{Inside a validated object's header or data?}
  D -- yes --> E[Same bytes, second reading: possible polyglot]
  D -- no --> F[Carve with the format's own length]
  F --> G[Parse the carve with a real reader]
  G --> H{More than 5 distinct survivors?}
  H -- yes --> I[Stop: container, re-triage]
  H -- no --> J[Next hit]
```

#### Step 0: the 13-line scanner

*Image: Ubuntu 24.04.5 · Python 3.12.3 · `python3 scan.py <file>`*

```python
import sys
SIGS = {'JPEG SOI': b'\xff\xd8\xff', 'JPEG EOI': b'\xff\xd9', 'ZIP local': b'PK\x03\x04',
        'ZIP central': b'PK\x01\x02', 'ZIP EOCD': b'PK\x05\x06', 'gzip': b'\x1f\x8b\x08',
        'PNG': b'\x89PNG\r\n\x1a\n', 'ID3': b'ID3'}
d = open(sys.argv[1], 'rb').read()
hits = []
for name, sig in SIGS.items():
    i = d.find(sig)
    while i != -1:
        hits.append((i, name))
        i = d.find(sig, i + 1)      # +1: overlapping hits count
for off, name in sorted(hits):
    print(f'{off:>8}  0x{off:06x}  {name}')
```

Observed output:

```
== pVG.jpg
       0  0x000000  JPEG SOI
   69810  0x0110b2  JPEG EOI
== hello.zip.gz
       0  0x000000  gzip
      16  0x000010  ZIP local
      96  0x000060  gzip
     112  0x000070  ZIP central
     168  0x0000a8  ZIP EOCD
```

**Why `+1` and not `+len(sig)`:** a hit can start inside another hit, and `hello.zip.gz` is exactly that case.

#### Case A: `pVG.jpg` (the MP3 hides after the image)

**Trigger:** 98,304 bytes, but the scan shows the JPEG ending at 69,810. The JPEG ends at 69,812, the offset after the 2-byte `FF D9`. That leaves 28,492 trailing bytes.

**Decision:**

- *Trust `file` (rejected).* It says JPEG, and the first 28 KB really is one.
- *Trust the end of the file.* The trailing bytes are high-entropy, which fits compressed audio.
- *Scan the tail for audio frames.* Chosen, because the scanner has no MP3 signature.

An MP3 frame header carries its own length: bitrate and sample rate select the number, plus a padding bit. That is a length field, and it lets a chain of frames validate itself. The validator walks that chain (read it, don't write it from memory yet):

*Image: Ubuntu 24.04.5 · Python 3.12.3 · `python3 mp3walk.py pVG.jpg 69812`*

```python
import sys
d = open(sys.argv[1], 'rb').read(); start = int(sys.argv[2])
BR = [0,32,40,48,56,64,80,96,112,128,160,192,224,256,320,0]   # MPEG-1 Layer III kbps
SR = [44100,48000,32000,0]
def frame_len(i):                      # None unless a plausible MPEG-1 Layer III header
    if i + 4 > len(d) or d[i] != 0xff or (d[i+1] & 0xfe) != 0xfa: return None
    br, sr = BR[d[i+2] >> 4], SR[(d[i+2] >> 2) & 3]
    if br == 0 or sr == 0: return None
    return 144 * br * 1000 // sr + ((d[i+2] >> 1) & 1)
hits = [i for i in range(start, len(d) - 1) if d[i] == 0xff and (d[i+1] & 0xe0) == 0xe0]
ok = [i for i in hits if frame_len(i)]
print('raw sync hits:', len(hits), '| plausible headers:', len(ok))
seen = set()
for i in ok:
    if i in seen: continue
    j, n = i, 0
    while frame_len(j): seen.add(j); j += frame_len(j); n += 1
    if n >= 3: print(f'chain of {n} frames: starts {i}, next frame would start {j}, file ends {len(d)}')
```

Observed output:

```
raw sync hits: 282 | plausible headers: 36
chain of 33 frames: starts 70921, next frame would start 98506, file ends 98304
```

282 hits became 36, and 36 became one chain. By my arithmetic the frames are 836 bytes each, since `144 × 256000 // 44100 = 836`. `file` on the carve below calls it "MPEG ADTS, layer III, v1, 256 kbps, 44.1 kHz".

The 33rd frame would end 202 bytes past the end of the file, so the MP3 is cut off. Carving still gives 32 whole frames. Why files get cut, and how to repair them, is next chapter's job.

#### Carve and validate by parsing

*Image: Ubuntu 24.04.5 · coreutils/dd from the image · ffmpeg 6.1.1 · Pillow 13.0.0*

```
head -c 69812 pVG.jpg > a.jpg                       # 0 .. logical end (EOI + 2)
tail -c +70922 pVG.jpg > a.mp3                      # tail is 1-based: +70922 = offset 70921
dd if=pVG.jpg of=b.mp3 iflag=skip_bytes skip=70921  # same bytes, dd spelling
```

I compared `a.mp3` to `b.mp3` (and `a.jpg` to a `dd … count=69812` carve) with `cmp`: identical. Sizes: `a.jpg` 69,812 bytes, `a.mp3` 27,383 bytes.

Parsing the results:

- Pillow opened `a.jpg` as a 480×549 JPEG.
- `ffprobe` reported `format_name=mp3, duration=0.855719` for `a.mp3`, with no warning. Its duration is estimated from bitrate, and ffmpeg said so.

#### Case B: `hello.zip.gz` (one file, two formats)

**Trigger:** the scan shows both gzip and ZIP signatures, at offsets inside each other's territory.

**Alternatives and why one was rejected:** it might be a gzip file with a ZIP accidentally inside, or a ZIP with a gzip inside. Neither survives parsing.

*Image: Ubuntu 24.04.5 · gzip (gunzip) from the image · unzip 6.0-28ubuntu4.1 · Python 3.12.3*

```
$ gunzip -c hello.zip.gz | xxd
00000000: 4865 6c6c 6f20 576f 726c 6421 0d0a       Hello World!..
$ unzip -l hello.zip.gz
  Length      Date    Time    Name
---------  ---------- -----   ----
       14  1980-00-00 00:00   zipped.txt
```

Both readers extract the same 14 bytes, and Python's `gzip.decompress` and `zipfile` agreed. This is the structure, from the header fields I read with `xxd` and `struct`:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 230" role="img" aria-label="(svg_diagram) hello.zip.gz byte ranges as read by gzip and by ZIP" font-family="sans-serif" font-size="11">   
<title>(svg_diagram) hello.zip.gz: two readers, one byte range</title>   
<text x="10" y="18" fill="currentColor">gzip reads from byte 0 (start-anchored)</text>   
<rect x="20" y="26" width="288" height="34" fill="``#4a90d9``" fill-opacity="0.35" stroke="``#4a90d9``" />   
<text x="26" y="48" fill="currentColor">member 1: 0–95</text>   
<rect x="308" y="26" width="315" height="34" fill="``#4a90d9``" fill-opacity="0.2" stroke="``#4a90d9``" />   
<text x="314" y="48" fill="currentColor">member 2: 96–200</text>   
<text x="10" y="92" fill="currentColor">ZIP reads from the end (end-anchored)</text>   
<rect x="68" y="100" width="168" height="34" fill="``#d98a4a``" fill-opacity="0.35" stroke="``#d98a4a``" />   
<text x="72" y="122" fill="currentColor">local hdr 16–71</text>   
<rect x="236" y="100" width="48" height="34" fill="``#d98a4a``" fill-opacity="0.6" stroke="``#d98a4a``" />   
<text x="238" y="122" fill="currentColor">data</text>   
<rect x="356" y="100" width="168" height="34" fill="``#d98a4a``" fill-opacity="0.35" stroke="``#d98a4a``" />   
<text x="360" y="122" fill="currentColor">central dir 112–167</text>   
<rect x="524" y="100" width="99" height="34" fill="``#d98a4a``" fill-opacity="0.2" stroke="``#d98a4a``" />   
<text x="528" y="122" fill="currentColor">EOCD 168–200</text>   
<text x="10" y="168" fill="currentColor">Bytes 72–87 (16 B, the deflate data) are shared by both readings.</text>   
<text x="10" y="190" fill="currentColor">ZIP local header (16) and central dir (112) sit inside gzip extra fields (48 B and 83 B).</text>   
<text x="10" y="212" fill="currentColor">Scale: 3 px per byte, x = 20 + 3 × offset.</text>   
</svg>

The binwalk comparison comes after the manual scan works. This is binwalk 2.3.4+dfsg1-5 from `apt install binwalk` on Ubuntu 24.04. I did not verify what Debian stable or Kali ships.

```
== binwalk pVG.jpg
0     0x0     JPEG image data, JFIF standard 1.01
== binwalk hello.zip.gz
0     0x0     gzip compressed data, … has 48 bytes of extra data …
16    0x10    Zip archive data, … compressed size: 16, uncompressed size: 14, name: zipped.txt
96    0x60    gzip compressed data, … has 83 bytes of extra data …
```

Compared with yours:

- **On `pVG.jpg` binwalk reported only the JPEG.** It missed the MP3, which your manual scan found. A tool can only report formats on its list, and it printed no warning.
- **On `hello.zip.gz` it matched your hits at 0, 16, and 96.** It does not list the central directory or the EOCD.

> [!question] Retrieval Prompt  
> Which was faster on these two files, binwalk or your scanner, and why? Which one found the MP3? Answer in your own words before opening the key.
>
> > [!check]- Answer & Why  
> > binwalk was faster for known formats, because one command replaces writing a scanner. Your scanner took longer to write but found the MP3, because you chose the signature and the validation rule. The reason this matters: a tool's silence only means "not on my list". You must know why a hit is real, or you cannot defend the answer when the tool says nothing.

**Misconceptions corrected:**

- *Every signature hit is an embedded file* is wrong: 282 candidates became one stream. In `hello.zip.gz`, binwalk also reports `gzip` at 96, which is a valid header but carries ZIP bytes. Validated hits that overlap each other are one polyglot, not two independent files.
- *A file can only be one format* is wrong: both gzip and ZIP readers accept the same 201 bytes.

#### The failed path and the evidence that kills it

**Wrong hypothesis:** "I know where the ZIP starts (offset 16), so I carve from there to EOF and the ZIP will open."

```
$ dd if=hello.zip.gz of=zip16.bin bs=1 skip=16
$ unzip -p zip16.bin
error [zip16.bin]:  missing 16 bytes in zipfile
  (attempting to process anyway)
error: invalid zip file with overlapped components (possible zip bomb)
```

The "16 bytes" matches the carve offset, because a ZIP stores absolute offsets and carving changed where byte 0 is. I did not dig into why `unzip` then reports overlapping components. Python's `zipfile` still read the file (`['zipped.txt'] b'Hello World!\r\n'`), so tools differ in tolerance.

**What a tolerant decoder hides.** I also carved the deflate data from the ZIP header's own fields. The header gave name length 10, extra length 16, and compressed size 16, so the data starts at 16 + 30 + 10 + 16 = 72 and ends at 88:

```
$ dd if=hello.zip.gz of=deflate.bin bs=1 skip=72 count=16
$ xxd deflate.bin
00000000: f348 cdc9 c957 08cf 2fca 4951 e4e5 0200  .H...W../.IQ....
>>> zlib.decompress(open('deflate.bin','rb').read(), -15)
b'Hello World!\r\n'
```

Carving to EOF instead (129 bytes, 113 beyond the 16) also returned the right text. A success from a tolerant decoder does not prove your boundary is right. The length field does.

### Faded Example

You scan a 5,000-byte unknown blob and get these hits: `PNG` at 0, `PK\x03\x04` at 1,200, `PK\x05\x06` at 4,978, and `1f 8b 08` at 2,400. Fill in the blanks.

1. What goes into the validation step for the `1f 8b 08` hit at 2,400? ____
2. The ZIP hits are 1,200 (local header) and 4,978 (EOCD). Does that tell you the ZIP starts at 1,200? ____
3. What would make you stop and re-triage? ____

> [!question] Fill in your three answers, then open the key
>
> > [!check]- Answer & Why
> >
> > 1. Parse the next header fields: the flags byte, then the extra-field and filename lengths. If they run off the file or into the ZIP, reject it. Three magic bytes (`1f 8b 08`) occur by chance in 5,000 random bytes a few times, so a magic match alone is not evidence.
> > 2. No, not yet. An EOCD near the end is the thing a ZIP reader trusts, and its offsets tell you where the central directory is. Read those, then check the local header offset it gives. Do not assume the first `PK\x03\x04` is the file's real start.
> > 3. More than 5 distinct validated objects, because you are looking at a container. Overlapping hits count as one polyglot rather than several objects.

### Boundary Conditions & Failure Modes

- **The signature database is incomplete.** My scanner had no MP3 entry, and binwalk had no match either. Silence means "not on the list", not "absent".
- **Short signatures give many false positives.** `FF D9` is two bytes; 3-byte JPEG SOI is better, and parsing the following marker is better still.
- **JPEG data bytes are stuffed.** Inside scan data every `FF` is followed by `00`, so a real `FF D9` is rare there. That is why `pVG.jpg` has exactly one `FF D9` at 69,810.
- **Encrypted or compressed data will contain accidental matches.** A hit in a high-entropy region is probably noise until it parses.
- **Overlap is a clue, not an error.** If a validated header sits inside another object's length-delimited field (like the ZIP at offset 16 inside gzip's 48-byte extra field), suspect a polyglot.
- **Cut-off files carve short.** The MP3 in `pVG.jpg` ends mid-frame, so a decoder reports an estimate rather than a clean duration.
- **Carving at offset zero is not always carving at the format's start.** ZIP carved at its first `PK` failed in `unzip` because the offsets were absolute.

**Stop and re-triage if:** more than 5 distinct hits survive validation, or your three-minute triage times out (timebox: 50 minutes for the whole unit).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You scan an unknown 40,000-byte file and see a `JPEG SOI` at 0, an `FF D9` at 12,344, and a `PK\x03\x04` at 12,346. What is your carve command for each object, how do you validate each carve, and what do you check before concluding the ZIP is a separate embedded file?
>
> > [!check]- Answer & Why  
> > JPEG: `head -c 12346 file > a.jpg`, since the logical end is the `FF D9` offset plus 2. Validate by opening it with an image reader. ZIP: it starts right after the image, so `tail -c +12347 file > b.zip`, validated with `unzip -l`. Before calling it separate, check that the `PK` hit does not lie inside the JPEG's own data (here it follows the `FF D9`, so it does not), and that the ZIP's EOCD offsets agree with the carve. If `unzip` complains about missing bytes, the absolute offsets assumed the original start.

> [!question] Transfer  
> A blob has a valid gzip header at offset 0 and `PK\x05\x06` 30 bytes before EOF. Both `gunzip -c` and `unzip -l` succeed. Name the two anchors involved and say what you do next.
>
> > [!check]- Answer & Why  
> > gzip is start-anchored and ZIP is end-anchored, so this is a polyglot candidate. Next, run the whole-file scan to list all signature hits, check whether the ZIP's central directory and local header fall inside a gzip extra field (as in `hello.zip.gz`), and compare both extractions. The time you save is not extracting twice by hand when the outputs are identical.

### Retention Anchors

**Decision triggers:**

- One label from `file` and an oversized or high-entropy remainder: scan the whole file.
- A hit that does not parse its next header field: reject it.
- Hits that overlap validated objects: suspect a polyglot, and count them once.
- More than 5 distinct validated objects: stop and re-triage.

**Invariants:**

- A format's own length fields decide where it ends, not the end of the file.
- `FF D9` plus 2 is the JPEG's logical end.
- The absolute offsets in a ZIP refer to the original file's byte 0.

**Error traps:**

- Treating every signature hit as embedded (282 hits, one MP3).
- Believing a file is one format because `file` said so.
- Carving to EOF and trusting a tolerant decoder's success.
- Taking silence from binwalk as proof of absence.

Next unit: ch05.it01, minimal-edit header repair and the validation loop.

## Chapter 4 Synthesis: Reading Structure: Chunks, Directories and Markers

Every format in this chapter says where it ends in its own bytes. PNG announces its end with a length-and-CRC chunk, JPEG with a marker you reach by walking, and ZIP with a footer you read from the back. Carving by signature handles whatever those readers leave unexplained.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Triage: file label says one thing, size or entropy says another"] --> B["Pick the format's own structural anchor"]
  B --> P["PNG: walk chunks from byte 8"]
  B --> J["JPEG: walk markers from SOI"]
  B --> Z["ZIP: find EOCD from the end"]
  P --> P0{"First chunk IHDR with length 13?"}
  P0 -->|no| X1["Stop: ch05.it01 header repair"]
  P0 -->|yes| P1["next = pos + 12 + length"]
  P1 --> P2["CRC over type + data checks each chunk"]
  P2 --> P3["IEND is the announced logical end"]
  J --> J1["next = pos + 2 + LEN"]
  J1 --> J2["Byte stuffing makes FF D9 after the scan the true EOI"]
  J2 --> J3["EOI + 2 is the logical end"]
  Z --> Z0{"EOCD in last 65,557 bytes?"}
  Z0 -->|no| X2["Stop: ch05.it03 truncated file"]
  Z0 -->|yes| Z1["EOCD gives cd_size and cd_off"]
  Z1 --> Z2["shift = actual CD start - cd_off"]
  Z2 --> Z3["data start = lho + shift + 30 + name + extra"]
  P3 --> L["Logical end differs from physical end"]
  J3 --> L
  Z3 --> L
  L --> C["Scan whole file by signature"]
  C --> V["Validate each hit: parse its next header field, use its own lengths"]
  V --> O["Count overlapping hits once; more than 5 objects means re-triage"]
  V --> R["Carved objects go on to ch05 repair and validation loop"]
  Z2 -->|"shift is where the ZIP really starts"| V
```

### Side-by-Side Discrimination Table

| Confusable pair | Option A | Option B | Use A when | Use B when | Failure mode |
| --- | --- | --- | --- | --- | --- |
| Where a PNG ends | `IEND` chunk (length 0, CRC checked) | Physical end of file | You walked the chunks and reached `IEND` | Only to measure how many bytes sit past the logical end | Calling the file "clean" because it opens, or "broken" because a viewer rejects it |
| Where a JPEG ends | Walker's `EOI` (`FF D9`) | `last FF D9` found by search | You followed `pos + 2 + LEN` jumps | Quick check only | Trailing bytes can hold another JPEG, so the last `FF D9` is not the real `EOI` |
| Reading a 4-byte integer | PNG: big-endian, length and CRC | ZIP: little-endian, `cd_size`, `cd_off`, `lho` | The format is PNG (JPEG lengths are also big-endian, 2 bytes) | The format is ZIP | Same bytes `00 00 01 00` give 256 or 65,536 |
| Next position | PNG: `pos + 12 + length` | JPEG: `pos + 2 + LEN` | Chunk with 4-byte length, 4-byte type, 4-byte CRC | Marker segment where `LEN` counts itself | Adding only `length`, or forgetting the 2 marker bytes |
| ZIP sizes and offsets | Central directory (via EOCD) | Local header | Always first choice: it is read from the end and is complete | Only for name and extra lengths when finding data start | Local headers may hold zeros (flag `0x0008`) |
| ZIP absolute offsets vs lengths | Offsets (`cd_off`, `lho`) | Lengths (`cd_size`, name, extra) | Only after adding the shift | Trust them as they are | Prepended bytes make offsets stale but leave lengths intact |
| Tool offsets | `pngcheck`: offset of the type field | Walker: offset of the length field | Quoting `pngcheck` output | Quoting your own walker | The two differ by 4, so chunk positions get off by one field |
| Structure walk vs carve | Walk with the format's own lengths | Signature scan across the whole file | The file is one known format and you want its layout | `file` gives one label but the file is oversized or high-entropy | Carving treats every hit as embedded (282 hits, one MP3) |
| Carve to the end vs carve by length | Use the format's own length fields | Carve to EOF | Always when the format provides an end | Last resort, flagged as unverified | A tolerant decoder succeeds on an over-long carve, so you trust it wrongly |

### Interleaved Practice Set

> [!question] Problem 1: Same bytes, three readers  
> The bytes `00 00 01 00` show up in three places. (a) They start a PNG chunk at offset 33. (b) They are the `cd_off` field of a ZIP EOCD. (c) A JPEG has `FF E1 01 00` at offset 0x14, and the `01 00` is the segment length. For each, what number do you read and where does the walk go next?

> [!check]- Answer & Why
>
> - **(a)** PNG length is big-endian, so it is 256. `next = 33 + 12 + 256 = 301`. The 12 covers length, type and CRC. Adding only 256 lands inside the CRC area.
> - **(b)** ZIP is little-endian, so the same bytes read `0x00010000` = 65,536.
> - **(c)** JPEG length is 2 bytes, big-endian, and counts itself: 0x0100 = 256. `next = 20 + 2 + 256 = 278`. The 2 is the `FF E1` marker bytes, which `LEN` does not count.
>
> The bytes are identical. Only the format decides the width, the byte order and what the length counts.

> [!question] Problem 2: A JPEG with something behind it  
> `file` says JPEG. Your marker walker reaches `FF D9` at offset 8190 (0x1FFE), and the file is 10,752 bytes. The trailing bytes begin `50 4B 03 04`. Working from the end, you find an EOCD at offset 10,730 with `cd_size` = 120 and `cd_off` = 2,418. What is the logical end of the JPEG, how many trailing bytes are there, what is the ZIP's shift, and what two checks confirm it?

> [!check]- Answer & Why
>
> - **JPEG logical end** = `EOI` position + 2 = 8,192. Trailing bytes = 10,752 − 8,192 = 2,560.
> - **ZIP shift:** the actual central directory start is `10,730 − 120 = 10,610`. So `shift = 10,610 − 2,418 = 8,192`.
> - **Check 1:** the shift equals the JPEG's logical end, so the ZIP begins exactly where the image stops.
> - **Check 2:** the central directory ends exactly where the EOCD begins (10,610 + 120 = 10,730). A first `lho` of 0 corrected by the shift points at 8,192, which holds `50 4B 03 04`.
>
> The walker told us the logical end of the JPEG. The EOCD gave us the ZIP's true start from the other side. The two agree, so there are two objects. If the numbers did not agree, you would suspect a different explanation.

> [!question] Problem 3: How many objects?  
> `file` says PNG. You walk the chunks and reach `IEND` at offset 1184 (length 0), every CRC passes, and the file is 1,662 bytes. A signature scan then reports: `FF D8 FF` at offset 600 (inside an `IDAT` chunk's data), `50 4B 03 04` at 1196, and `50 4B 05 06` at 1640 with `cd_size` = 100 and `cd_off` = 344. At offset 600 the bytes after the signature are `FF D8 FF 3A 91 …`. How many validated objects are there, and what do you do with each hit?

> [!check]- Answer & Why
>
> - **PNG:** `IEND` ends at 1184 + 12 = 1196, so the PNG is bytes 0–1195.
> - **ZIP hit at 1196:** the actual central directory starts at 1640 − 100 = 1540, so `shift = 1540 − 344 = 1196`. That equals the hit position, so the ZIP is validated: bytes 1196–1661. The `50 4B 05 06` at 1640 is that same ZIP's EOCD, so it is not a third object.
> - **JPEG hit at 600:** the byte after `FF D8 FF` is `3A`, which is not a marker code with a sensible length, so the next header field does not parse. It is a chance match inside compressed data, and the passing `IDAT` CRC supports that. Reject it.
>
> That makes two validated objects, well under the limit of 5 that would trigger re-triage. Carving the ZIP from 1196 to the end gives it a shift of 0. A short signature hitting inside compressed data is exactly why unvalidated hits cannot be counted.

> [!question] Problem 4: Four triage snapshots  
> What do you do in each case?  
> (a) A `.png` has `IHDR`/13 first, but every CRC, including `IEND`'s, fails.  
> (b) A `.zip` has no `50 4B 05 06` anywhere in its last 65,557 bytes.  
> (c) A `.jpg` walk reaches a segment where `pos + 2 + LEN` is past the end of the file.  
> (d) A `.png`'s first chunk after the 8-byte signature is `00 00 00 0A 74 45 58 74`.

> [!check]- Answer & Why
>
> - **(a)** Test your checker on a known-good PNG first. When every CRC fails, a checker bug is far more likely than damage everywhere. The usual causes are including the length field in the CRC input, or comparing in the wrong byte order (for example, reading it as a little-endian value like gzip's). A viewer opening or rejecting the file tells you nothing about the structure.
> - **(b)** The file is truncated. 65,557 is 22 bytes of EOCD plus the maximum 65,535-byte comment, so an EOCD must lie within that window. Stop and go to ch05.it03.
> - **(c)** The file is damaged, not appended to. A segment running past EOF is not trailing data, so stop and re-triage rather than reporting "trailing bytes".
> - **(d)** The first chunk is a `tEXt` chunk of length 10, not `IHDR`/13. Stop and go to ch05.it01 for minimal-edit header repair.

### Novel Transfer Challenge

> [!question] An unfamiliar format: `FRM1`  
> You have never seen this format. A spec sheet says:
>
> - An `FRM1` object starts with the magic `FRM1` (4 bytes), followed by records.
> - Each record is `type` (1 byte), `length` (2 bytes, big-endian, value bytes only), then the value.
> - A record of type `FF` with length 0 ends the records.
> - The last 8 bytes of the object are a trailer: `index_size` (4 bytes, little-endian) and `index_off` (4 bytes, little-endian). `index_off` is counted from the object's own first byte, and the index sits immediately before the trailer.
>
> You get a 5,000-byte file. `file` says PNG. Walking the PNG, the `IEND` chunk starts at offset 988. The final 8 bytes read `index_size` = 1,792 and `index_off` = 2,200.  
> (a) Where does the PNG end and where does the `FRM1` object start? (b) How do the trailer and the PNG walk confirm each other? (c) A record index entry says "record at offset 300". Where is it in the file? (d) A record starts at file offset 1,004 with bytes `01 00 10 …`. Where does the next record start?

> [!check]- Answer & Why
>
> - **(a)** `IEND` has length 0, so its chunk is 12 bytes: 988 + 12 = 1,000. The PNG is bytes 0–999. The `FRM1` object runs from 1,000 to the end of the file.
> - **(b)** The trailer is at 4,992–4,999 and the index sits immediately before it, so the actual index start is 4,992 − 1,792 = 3,200. Then `shift = 3,200 − 2,200 = 1,000`. That equals the PNG's logical end, and the magic `FRM1` should sit at 1,000. This is the same pattern as ZIP: read from the end, take lengths as given, and fix the stale absolute offsets with the shift. The PNG walk gives the same boundary from the front.
> - **(c)** The recorded offset is counted from the object's own byte 0, so the actual position is 300 + 1,000 = 1,300. Using 300 directly would land inside the PNG.
> - **(d)** The length is `00 10` big-endian = 16, counting value bytes only (not the 3 header bytes). `next = 1,004 + 3 + 16 = 1,023`. This is the PNG-style "position plus overhead plus length" rule, with an overhead of 3 instead of 12, and the length semantics must be read from the spec, not assumed (JPEG's length counts itself, `FRM1`'s does not).
>
> Walk where the format gives lengths, read from the end where it gives a footer, add the shift to every absolute offset, and cross-check the two ends against each other.


# Repair: Mislabelled, Corrupt and Truncated Files

## Minimal-Edit Header Repair and Validation Loop

## Minimal-Edit Header Repair and Validation Loop

### Advance Organizer

**Goal.** When a file will not open, decide in under 3 minutes whether it is **mislabelled** (right bytes, wrong name) or **corrupt** (wrong bytes). Then, if it is corrupt, patch only the few bytes the format's rules say are wrong and check each patch with a program that reads the format.

**Refreshers you already own:**

- *PNG chunk walking (ch04.it01):* a PNG is an 8-byte signature followed by chunks laid out as length, type, data, CRC.
- *Magic numbers (ch01.it01):* the PNG signature is `89 50 4E 47 0D 0A 1A 0A`, always at offset 0.
- *Shell toolkit (ch00.it05):* `file`, `xxd`, `head`/`tail` and `dd` read and slice bytes.

**Three new ideas, in plain words:**

- **Minimal-edit principle.** Change the fewest bytes that make the reader accept the file. Every byte you do not touch is still evidence of what the file was.
- **In-place patching.** Overwrite bytes at a known position without rebuilding or shortening the file. Two ways: `dd conv=notrunc` or a Python `bytearray`.
- **Validate-by-parser loop.** A *parser* is any program that reads a file by the format's rules. After each patch, run the parser (`file` plus your chunk walker) and look at the verdict before patching again.

**Timebox for a novice:** 30 minutes total, with 3 of those for the first triage pass.

**Write this down before touching any byte (the stop trigger):**

> *"I will make at most 3 patches. A patch is one contiguous write of bytes whose correct value the spec tells me. If the walker is still not clean after 3, the damage is structural. I stop and go to ch05.it04."*

I count patches, not bytes, because the signature alone is 8 bytes. The idea is the same either way: a few spec-known writes, then stop.

> [!question] Entry Prediction  
> You hold two files. `flag.txt` makes `file` print `PNG image data`. `mystery` makes `file` print `data`, and its first 8 bytes are all `00`. You run `cp flag.txt flag.png` and `cp mystery mystery.png`. Predict what each viewer does, and what the second `cp` changed about the bytes.

> [!check]- Answer & Why  
> `flag.png` opens. `mystery.png` does not. `cp` changes the name, never the bytes. I confirmed this with `cmp`, which reported identical bytes after a rename. A rename can only fix a *mislabelled* file, one whose bytes were already right. `mystery` has wrong bytes, so renaming it only gives it a new name that is still wrong. The two files need different remedies, and telling them apart is the first skill in this unit.

---

### Conceptual Why + Worked Example

#### Why patching a few bytes works

A parser reads a PNG front to back. It checks the 8-byte signature first, then walks chunks. A zeroed signature makes it refuse the whole file at byte 0, even if the other thousands of bytes are perfect. So the repair is a single targeted write, not a reconstruction.

**Alternatives rejected:**

| Option | Verdict | Why |
| --- | --- | --- |
| Rename the file | Only for mislabelled files | The bytes are unchanged (observed with `cmp`) |
| Rebuild the whole file from scratch | Rejected | Slower and riskier. You cannot regenerate the pixel data, and you throw away intact evidence |
| GUI hex editor | Allowed | Fine for one edit, but nothing records what you did. A `dd` or Python line can be re-run |
| Auto-repair tool | Check afterwards | It hides which bytes were wrong. Do the repair once by hand so you know what the tool should have done |

#### Worked Example A: mislabelled (retired picoCTF 2019 "extensions", Forensics, 150 pts)

*Source-reported, not re-run here.* The challenge gives a file called `flag.txt`, and `file` reports it as a 1697 x 608 PNG image. The writeup's fix is to copy it to `flag.png` and open it. Another writeup confirms that its hex dump begins with `89 50 4E 47 0D 0A 1A 0A`. The decision rests on three points: [github](https://brootware.github.io/posts/extensions)[github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/extensions)

- **Trigger:** the signature at offset 0 is already correct.
- **Verdict:** mislabelled, so rename only.
- **Rejected:** patching. There is nothing wrong to patch.

`[Unverified]`: I could not fetch the archived file in this environment, so I have not recorded its sha256. Download your copy from picoGym and run `sha256sum` on it before you start.

#### Worked Example B: corrupt (local drill, every output observed)

First build a known-good PNG and the chunk walker. This is the walker from ch04.it01 with one extra branch, which prints `STOP` instead of crashing when it cannot continue. Read it before you run it.

```bash
# base: Ubuntu 24.04.5 LTS | Python 3.12.3 | file 1:5.45-3build1 | xxd 2:9.1.0016-1ubuntu7.20 | coreutils 9.4
# On your pinned Debian/Kali image, record versions with `dpkg -s file xxd` and re-run.
# Equivalent output there is expected for these commands [Inference].
mkdir -p ~/lab && cd ~/lab
cat > mk.py <<'EOF'
import struct, zlib
def chunk(t, d):
    return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
w, h = 8, 4
raw = b''.join(b'\x00' + bytes([200, 30, 30]) * w for _ in range(h))
png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) \
      + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')
open('good.png', 'wb').write(png)
EOF
python3 mk.py
cat > walk.py <<'EOF'
import struct, sys, zlib
d = open(sys.argv[1], 'rb').read()
print('sig  ', d[:8].hex(' '), 'OK' if d[:8] == b'\x89PNG\r\n\x1a\n' else 'BAD')
pos = 8
while pos + 12 <= len(d):
    n, = struct.unpack('>I', d[pos:pos+4])
    t = d[pos+4:pos+8]
    if pos + 12 + n > len(d):
        print(f'{pos:5d} len={n:<6d} type={t!r} STOP: length runs past end of file ({len(d)} bytes)')
        break
    body = d[pos+8:pos+8+n]
    crc, = struct.unpack('>I', d[pos+8+n:pos+12+n])
    ok = (zlib.crc32(t + body) & 0xffffffff) == crc
    print(f'{pos:5d} len={n:<6d} type={t!r} crc={"OK" if ok else "BAD"}')
    pos += 12 + n
    if t == b'IEND': break
EOF
file good.png && python3 walk.py good.png
```

Observed:

```text
good.png: PNG image data, 8 x 4, 8-bit/color RGB, non-interlaced
sig   89 50 4e 47 0d 0a 1a 0a OK
    8 len=13     type=b'IHDR' crc=OK
   33 len=17     type=b'IDAT' crc=OK
   62 len=0      type=b'IEND' crc=OK
```

**Step 1. Copy first.** Run `cp good.png blob.png`. Every later write goes to the copy, so a bad patch never destroys the original. This costs one command.

**Step 2. Damage the copy, then triage.** Overwrite the first 8 bytes with zeros.

```bash
# base: same as above (dd from coreutils 9.4). Run in dash or bash.
printf '\000\000\000\000\000\000\000\000' | dd of=blob.png bs=1 seek=0 conv=notrunc 2>&1 | tail -1
file blob.png; xxd -l 16 blob.png; python3 walk.py blob.png
```

```text
8 bytes copied, <timing varies>
blob.png: data
00000000: 0000 0000 0000 0000 0000 000d 4948 4452  ............IHDR
sig   00 00 00 00 00 00 00 00 BAD
    8 len=13     type=b'IHDR' crc=OK
   33 len=17     type=b'IDAT' crc=OK
   62 len=0      type=b'IEND' crc=OK
```

*Read the evidence.* `file` says `data`, so its signature database found no match. The walker says `sig BAD`, yet all three chunks after it report `crc=OK`. The damage is confined to offset 0 through 7, and the rest of the file is intact. That makes this *corrupt*, not mislabelled, and it fits in one patch.

**Step 3. Patch once, using the spec's bytes.**

```bash
printf '\211PNG\r\n\032\n' | dd of=blob.png bs=1 seek=0 conv=notrunc 2>&1 | tail -1
```

Reading the flags:

- `bs=1` means one-byte units.
- `seek=0` means skip zero bytes of the *output* file before writing.
- `conv=notrunc` means do not cut the file down to what you wrote.

**Step 4. Validate with the parser, not with your eyes.**

```bash
file blob.png; python3 walk.py blob.png; cmp good.png blob.png && echo "byte-identical to original"
```

```text
blob.png: PNG image data, 8 x 4, 8-bit/color RGB, non-interlaced
sig   89 50 4e 47 0d 0a 1a 0a OK
    8 len=13     type=b'IHDR' crc=OK
   33 len=17     type=b'IDAT' crc=OK
   62 len=0      type=b'IEND' crc=OK
byte-identical to original
```

Both verdicts are clean and `cmp` confirms the patch restored the original exactly. In a real challenge you have no `good.png` to compare against, so the clean parser verdict is your only stop condition. That is why Step 4 exists.

The Python route, equivalent and re-runnable:

```bash
cat > patch.py <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
b[0:8] = bytes.fromhex('89504e470d0a1a0a')   # slice assignment: same length, so file size is unchanged
open(sys.argv[2], 'wb').write(b)
EOF
python3 patch.py damaged.png fixed.png
```

#### The loop as a picture

```mermaid
flowchart TD
  A[Unknown blob: copy it, record sha256] --> B[head -c 16 via xxd + file on a renamed copy]
  B --> C{First 8 bytes match the PNG signature?}
  C -- yes --> D[Mislabelled: cp to .png and open it]
  C -- no --> E{Tail shows IEND trailer 49 45 4E 44 AE 42 60 82?}
  E -- no --> X[Not a PNG, or truncated: re-triage]
  E -- yes --> F[Corrupt PNG: write down the 3-patch budget]
  F --> G[Patch one field with spec-known bytes, in place]
  G --> H[Run file + chunk walker]
  H --> I{Clean?}
  I -- yes --> J[Done: extract payload]
  I -- no, patches used less than 3 --> G
  I -- no, 3 patches spent --> S[Stop: structural damage, go to ch05.it04]
```

The diagram encodes two decisions (is the signature right, is the trailer present) and the loop's exit. The loop's exit condition is the walker's verdict, never "it looks fine".

#### Worked Example C: where the budget bites (retired picoCTF 2019 "c0rrupt", Forensics, 250 pts)

*Source-reported, not re-run here.* One writeup runs `binwalk` and sees zlib data at offset 91. It also finds the PNG trailer bytes `49 45 4E 44 AE 42 60 82` at the end of the file. It then restores the first 8 bytes to the PNG signature and fixes the IHDR chunk's length to `00 00 00 0d` and its type to `49 48 44 52`. It also says the sRGB, gAMA and pHYs chunks after IHDR needed repair, and that copying them from another PNG was the fastest route. A different writeup reports only a header fix, with the flag `picoCTF{c0rrupt10n_1847995}`. [github](https://cathymouse96.github.io/picoctf/c0rrupt)[github](https://johantannh.github.io/picoctf2019-writeup/forensics)

Here is what I take from that. **Offset 91 is a check you can do by hand:** the 8-byte signature plus the 25-byte IHDR chunk end at offset 33. An sRGB chunk is 13 bytes, gAMA is 16 and pHYs is 21, which brings you to 83. The 8 bytes of IDAT's length and type bring you to 91, where the zlib stream begins. The arithmetic matches the layout the writeup describes. `[Inference]`: I did not run it on the actual file.

The two writeups disagree about how much was damaged, so you must diff your own copy. The **trailer check** is what makes "corrupt PNG" a safe verdict. The signature, IHDR length and IHDR type are exactly three patches, so any damage beyond those lands at the budget line.

**Failed path to kill:** "rename the damaged file and it will open." Evidence: in the drill, `blob2_renamed.jpg` was still reported as `data`. `file` keys on the bytes, and no extension changes them.

---

### Faded Example

Use only the facts reported for c0rrupt in Worked Example C. Fill in the blanks before opening the answer.

1. The trailer bytes are present at the end, so the verdict is: **_____**.
2. Write the three patches as `(offset, length, bytes)` triples, in the order you would apply them: signature, IHDR length, IHDR type. Take the IHDR offsets from the layout above.
3. After patch 3, the walker still shows `BAD` on the chunk after IHDR. What do you do next, and which rule says so?

> [!question] Fill in 1–3, then open the answer

> [!check]- Answer & Why
>
> 1. **Corrupt PNG**, not mislabelled and not "not a PNG". The `IEND` trailer is intact evidence that the file really is a PNG, and the signature at offset 0 is wrong.
> 2. `(0, 8, 89 50 4E 47 0D 0A 1A 0A)`, then `(8, 4, 00 00 00 0D)`, then `(12, 4, 49 48 44 52)`. The IHDR chunk starts at offset 8, with its 4-byte length first and its 4-byte type next. Each value comes from the spec, so you are never guessing.
> 3. **Stop.** The budget is spent and the walker is still not clean, so the damage is structural, and the unit's stop trigger sends you to ch05.it04. Do not squeeze in a fourth, fifth, sixth patch. Each extra guess costs time and risks burying the real fault. One writeup copied the later chunks from a reference PNG, which is a structural repair and belongs to that later unit.

---

### Boundary Conditions & Failure Modes

| Failure | Observed or source | How it shows | Fix |
| --- | --- | --- | --- |
| `dd` without `conv=notrunc` | Observed | The file shrank from 74 bytes to 8 | Re-copy from the original, add `conv=notrunc` |
| `printf '\x89...'` in `dash` | Observed | `xxd` showed `5c78 3839` (the literal text `\x89`), not byte `89` | Use octal escapes (`\211`) or a Python `bytes.fromhex` |
| `file` says PNG but the file is still broken | Observed | In a variant where I zeroed the signature and also set the IDAT length field to `0x00000fff`, `file` reported `PNG image data, 8 x 4, ...` while the walker printed `STOP: length runs past end of file (74 bytes)` | Trust the walker as the second opinion. `file` only inspects the start. Diagnosing the stop is ch05.it04 |
| Viewer error is ambiguous | Source: in picoCTF 2018 "Forensics Warmup 2", a JPEG named `.png` made the viewer say "Not a PNG file" | A *mislabelled* file also produces a viewer error | Check the first bytes before blaming corruption |
| Hex offset passed as decimal | Observed (used `seek=33` for `xxd` offset `00000021`) | A wrong offset overwrites the wrong field | Convert hex to decimal first: `0x21` is 33 |
| Patching the only copy | Process | No way back | Step 1 of the loop: copy, then record sha256 [ctftime](https://ctftime.org/writeup/13269) |

**Stop and re-triage if:** the 3-patch budget is spent and the walker is still not clean, or the first 8 bytes are correct but `file` still says `data` (the problem is elsewhere), or no `IEND` trailer is present at the end (it may not be a complete PNG at all).

> [!question] Retrieval Check  
> After your first patch, `file` prints `PNG image data, 8 x 4, ...` but your walker prints `STOP: length runs past end of file`. Which verdict do you believe, and what do you do next?

> [!check]- Answer & Why  
> Believe the walker. `file` inspects only the start of the file, so a correct signature and IHDR can make it report PNG even when a later chunk length is wrong. The walker checks every chunk, so its `STOP` is the stronger evidence that the file is still broken. Record where it stopped and count the patch you just made against the 3-patch budget. If the budget is spent, the damage is structural and you go to ch05.it04. Do not trust the friendly `file` verdict and declare the file repaired.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem 1 (unassisted)  
> You ran `dd of=fixed.png bs=1 seek=0` with the correct 8 signature bytes, and forgot `conv=notrunc`. `ls -l` now shows `fixed.png` is 8 bytes. Say what happened to the other bytes, whether `fixed.png` can be repaired by more patches, and the one habit that would have made this a 5-second fix.

> [!check]- Answer & Why  
> Without `conv=notrunc`, `dd` truncates the output file to the length it wrote, so everything after byte 8 is gone (observed: 74 bytes became 8). The remaining 8 bytes cannot be patched back to health, because the missing data is not stored anywhere. The habit is Step 1: work on a copy. Re-copy from the original and rerun with `conv=notrunc`. That is also why you record the original's sha256 first, so you can prove which version you started from.

> [!question] Problem 2 (transfer, new artifact)  
> A public writeup of a past BroncoCTF challenge ("Magic Ways") reports these triage results:
>
> - `file` says `data`.
> - `pngcheck` says it is not a PNG.
> - `binwalk` lists zlib data at offset **41**.
> - The first 8 bytes are `DE AD BE EF 00 00 00 00`.
>
> It then reports further breakage after the signature was fixed. What is your verdict, your first patch, and your decision once the signature is right but the parser is still unhappy?

> [!check]- Answer & Why  
> The writeup reports the first fix as replacing those 8 bytes with `89 50 4E 47 0D 0A 1A 0A`, and says that more repairs followed, namely a zeroed IHDR height and the IHDR's checksum. Offset 41 supports a plain layout: 8 signature + 25 IHDR + 8 for the IDAT length and type is exactly 41, so no extra chunks sit between IHDR and the data. That makes it corrupt, not mislabelled, with a signature patch as patch 1. After the loop runs again and the parser is still unhappy, the cause is inside IHDR's own fields. Hand-editing guessed values is outside this unit, and working out *what* the right values are is the next unit's work (ch05.it02, checksum as oracle). Stop here, record where you stopped, and move on. `[Unverified]`: I have not run this file myself. [dev](https://dev.to/exploitnotes/broncoctf-magic-ways-writeup-4ck6)

---

### Retention Anchors

**Decision triggers:**

- First 8 bytes already match the spec, so **rename only**.
- First 8 bytes wrong and an intact trailer (`IEND` for PNG) at the end, so **corrupt, patch the header**.
- `file` says `data` *and* the walker stops early, so **stop at 3 patches** and go to ch05.it04.

**Invariants:**

- A rename changes the name, never the bytes (`cmp` proves it).
- A patch should keep the file the same length, so use `conv=notrunc` or a same-length `bytearray` slice.
- Spec-known bytes only: if you must guess, you have left this unit's scope.

**Error traps:**

- Fixing the extension is not fixing the file.
- Repair is not rewriting. Change a handful of bytes and leave the rest alone.
- `file` can say PNG while the structure is broken. The walker gets the last word.

**Ledger line (hand vs tool):** repair once by hand with `dd`, then once with an auto-repair tool if you have one (I have not run any here). Write down which was faster, and which told you more about *what was wrong*. The tool is faster but explains less, and the unit's goal is knowing what the tool should have done.

**Next:** ch05.it02, where a CRC that no longer matches becomes a clue instead of an obstacle.

## Checksum as Oracle: Recovering a Tampered Field

## Checksum as Oracle: Recovering a Tampered Field

### Advance Organizer

**Goal.** When a PNG's header chunk fails its checksum, recover the one field that was changed by letting the checksum tell you when a guess is right. You write the loop unaided and predict its cost before running it.

**Refresher (ch05.it01).** The minimal-edit loop means changing the fewest bytes that make a parser accept the file, then re-running `file` and your chunk walker to validate.

**Vocabulary, pre-trained:**

| Term | Plain meaning |
| --- | --- |
| Checksum | A short number computed from bytes. Change a byte and the number almost always changes. |
| CRC-32 | The specific 32-bit checksum PNG stores after every chunk. In Python: `zlib.crc32(data)`. |
| Candidate | One trial value for a damaged field. |
| Oracle | Anything you can ask "is this candidate right?" and get a trustworthy yes/no. |
| Domain | The range of candidates, for example heights 1 to 4,096. |
| Brute force | Trying every candidate in a small domain. |

**Use this when** all three hold:

1. Your walker or `pngcheck` reports a bad CRC on the IHDR chunk (the header chunk holding width, height and colour format).
2. The stored CRC bytes look untouched. You test this assumption below.
3. Only one or two small numeric fields are in doubt.

**Spiral links:**

| From | What returns here |
| --- | --- |
| ch04.it01 | The chunk walker. The CRC covers type plus data, never the length field. |
| ch05.it01 | Minimal edit: you will change 4 bytes, not the 4 CRC bytes. |
| ch03.it02 | The same `zlib.crc32` guards a gzip trailer. There it covers the whole uncompressed payload, so no small domain exists and no oracle either. |

**Timebox (novice): 40 minutes.** **Stop and re-triage if** no candidate from 1 to 65,535 matches. Then the CRC field or another field is damaged, and you widen the suspicion to the CRC field itself.

**Lab header (applies to every command below):**

| Item | Value |
| --- | --- |
| Target image | Debian stable or Kali-rolling (your pinned container) |
| Packages | `python3` (standard library only: `struct`, `zlib`), `xxd`, `file`. Optional free tool: `pngcheck`. |
| Observed on | Ubuntu 24.04.5 LTS sandbox, `python3` 3.12.3-0ubuntu2.1, zlib 1.3. No Debian or Kali image was available to me. |
| Why that still counts | CRC-32 is fixed arithmetic. [Inference] Output is identical on Debian. Run `dpkg -s python3 | grep Version` and record it in your solve log. |
| Not run by me | `pngcheck` (no network to install it) and the writeup's bruteforcer. Their numbers are quoted from the writeup and labelled. |

---

> [!question] Entry Prediction  
> A retired challenge file, **TCP1P CTF 2023 "brokenimg"**, has an IHDR chunk. The writeup's `pngcheck` reports the dimensions as 500 × 502, 24-bit RGB, with `computed 097ce9d6, expected 8fe89b78`.
>
> You suspect only the height was changed, and you cap the search at 4,096. Predict:
>
> 1. How many candidates will you test?
> 2. Roughly how long will they take?
> 3. Two "obvious" first moves that would fail to restore the truth.

> [!check]- Answer & Why
>
> 1. At most **4,096 candidates**: one per height from 1 to 4,096.
> 2. **Milliseconds.** Each candidate is one CRC over 17 bytes. Measured below: 0.8 ms.
> 3. **Failing move A: guess the height from the picture's aspect ratio.** The true height differs from the stored one by a single row, which no eye can see. **Failing move B: overwrite the CRC with the "computed" value.** That turns the error off but keeps the wrong height. Both skip the checksum's only real use, which is that it remembers something about the original header.

---

### Conceptual Why + Worked Example

#### Why the steps work

**Concrete.** The challenge author wrote a header with height 501 and computed a CRC from it. Someone then changed the height bytes to 502 and left the CRC bytes alone. The file now holds two witnesses that disagree. The height field says 502. The CRC field "remembers" 501, but only as a fingerprint.

**Representational.** The diagram shows which bytes the CRC covers.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 215" role="img" font-family="monospace" font-size="12" fill="currentColor">  
<title>PNG IHDR chunk byte map: which bytes the CRC covers (svg_diagram)</title>  
<g stroke="currentColor" fill="currentColor" fill-opacity="0.08">  
<rect x="30" y="90" width="160" height="40" /><rect x="190" y="90" width="80" height="40" />  
<rect x="270" y="90" width="80" height="40" /><rect x="350" y="90" width="80" height="40" />  
<rect x="430" y="90" width="80" height="40" fill-opacity="0.3" stroke-width="3" /><rect x="510" y="90" width="100" height="40" />  
<rect x="610" y="90" width="80" height="40" /></g>  
<g text-anchor="middle"><text x="110" y="115">signature</text><text x="230" y="115">length 13</text><text x="310" y="115">IHDR</text>  
<text x="390" y="115">width</text><text x="470" y="115">height</text><text x="560" y="115">5 fields</text><text x="650" y="115">CRC32</text>  
<text x="110" y="150">0-7</text><text x="230" y="150">8-11</text><text x="310" y="150">12-15</text><text x="390" y="150">16-19</text>  
<text x="470" y="150">20-23</text><text x="560" y="150">24-28</text><text x="650" y="150">29-32</text>  
<text x="470" y="185">stored 01 f6 = 502, original 01 f5 = 501</text>  
<text x="230" y="80" font-size="11">not covered</text><text x="440" y="48">CRC input = type + data = 17 bytes (offsets 12-28)</text></g>  
<path d="M270 78V66H610V78M610 66H650V86" fill="none" stroke="currentColor" marker-end="url(#arr)" />  
<text x="655" y="58" font-size="11">must equal</text>  
</svg>

*Bytes 12 to 28 feed the CRC. Bytes 29 to 32 store the answer. The height field sits inside the covered span, so changing it breaks the match.*

**Abstract.** CRC-32 is a function from bytes to 32 bits. You know its output (the stored CRC) and you know all of its input except one field. When the unknown field has few possible values, you run the function forward on every candidate and keep the one that reproduces the stored output.

Is a false match possible? If CRC outputs behave roughly uniformly [Inference], $N$ candidates give about $N/2^{32}$ expected false matches. That is about $10^{-6}$ for 4,096 candidates, and about $1/256$ for 16.7 million.

---

#### Worked example: TCP1P CTF 2023 "brokenimg" (retired; writeup at ctftime.org/writeup/37997)

**Step 1. Read the evidence.** The writeup's `pngcheck` reports the following. My walker below uses the same naming: "stored" is the field in the file, "computed" is the CRC of the bytes now present.

| Quantity | Value |
| --- | --- |
| Stored dimensions | 500 × 502, 24-bit RGB, non-interlaced |
| Computed CRC (over stored bytes) | `097ce9d6` |
| Expected CRC (the stored field) | `8fe89b78` |

*Decision:* the target is `8fe89b78`. Rejected: the aspect-ratio guess (invisible 1-row error) and patching the CRC to `097ce9d6` (hides the lie).

**Step 2. Calibrate the oracle before trusting it.** I could not download the original file. I rebuilt its 13 header data bytes from the table:

- 500 is `00 00 01 f4`.
- 502 is `00 00 01 f6`.
- 24-bit RGB means bit depth `08` and colour type `02`.
- Compression, filter and interlace are `00`.

If this reconstruction is right, `zlib.crc32(b"IHDR" + data)` must reproduce `097ce9d6`.

```python
# image: Debian stable | python3 stdlib only | observed: Ubuntu 24.04.5, Python 3.12.3
import struct, zlib
stored = bytes.fromhex("000001f4" "000001f6" "0802000000")
orig   = bytes.fromhex("000001f4" "000001f5" "0802000000")
print(format(zlib.crc32(b"IHDR" + stored), "08x"))
print(format(zlib.crc32(b"IHDR" + orig),   "08x"))
```

Observed output:

```
097ce9d6
8fe89b78
```

The first line equals the writeup's computed value, so my reading of the other nine bytes is right. The second line shows the CRC over 500 × 501 equals the writeup's expected value. That is already the answer, found by trying one neighbour. The general loop finds it without a hunch.

---

**Step 3. Search.** Run the loop over the whole small domain.

```python
# image: Debian stable | python3 stdlib only | file: oracle.py
import struct, zlib, time
TAIL = bytes.fromhex("0802000000")   # depth 8, colour type 2 (RGB), compression 0, filter 0, interlace 0
TARGET = 0x8fe89b78                  # pngcheck "expected": the CRC field exactly as stored
def crc(w, h): return zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + TAIL)
def search(label, cands):
    t = time.perf_counter(); hits = [c for c in cands if crc(*c) == TARGET]
    print(f"{label}: {hits} in {(time.perf_counter() - t) * 1000:.1f} ms")
search("height 1..4096  (width 500)", [(500, h) for h in range(1, 4097)])
search("width  1..4096  (height 502)", [(w, 502) for w in range(1, 4097)])
search("height 1..65535 (width 500)", [(500, h) for h in range(1, 65536)])
```

Observed output:

```
height 1..4096  (width 500): [(500, 501)] in 0.8 ms
width  1..4096  (height 502): [] in 0.7 ms
height 1..65535 (width 500): [(500, 501)] in 11.1 ms
```

**Step 4. The failed path.** The first instinct, shared by the writeup's author who suspected the width because the picture looked skewed, is to blame the width. The second line of output kills that hypothesis. With the height left at 502, no width from 1 to 4,096 reproduces the stored CRC. The writeup's own bruteforcer, run over both fields, also reported width 500 and height 501. [Unverified: I did not run that tool.] So the width was never touched. Skew in a picture is not evidence about which header field was edited.

**Misconception corrected:** "A CRC mismatch means the file is unrecoverable; CRC can only detect damage." On its own a CRC only detects. Paired with a small domain, it verifies guesses.

**Step 5. Cost model.** Measured at 0.8 ms for 4,096 candidates and 11.1 ms for 65,535, the rate is about 0.17 µs per candidate. Searching both fields up to 4,096 means 16,777,216 candidates, and I measured 3.7 s for that.

**Hand vs tool ledger** (you state which was faster, and why, in the Exit Check):

| Method | What it gives you | Observed |
| --- | --- | --- |
| `pngcheck` (writeup output, not mine) | Diagnosis only: names the chunk and both CRCs | One command, no search |
| Writeup's bruteforcer (not run by me) | Searches width and height | I did not time it |
| Your 10-line loop | Search, and you know exactly what it assumed | 0.8 ms of compute |

---

**Step 6. Patch and validate on a rehearsal file.** The challenge PNG is not retrievable here, so I generated a local PNG whose IHDR matches the original to the CRC. This is a **rehearsal fixture, not a challenge artifact.**

```python
# image: Debian stable | python3 stdlib only | file: fixture.py
import struct, zlib
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
W, H = 500, 501
row = b"\x00" + bytes((x * 7) % 256 for x in range(W * 3))
raw = row * H
png = (b"\x89PNG\r\n\x1a\n"
       + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(raw))
       + chunk(b"IEND", b""))
open("clean.png", "wb").write(png)
bad = bytearray(png)
bad[20:24] = struct.pack(">I", 502)          # tamper height only (offset 20..23)
open("tampered.png", "wb").write(bad)
bad2 = bytearray(bad); bad2[29] ^= 0xFF      # ALSO damage the CRC field (offset 29)
open("double.png", "wb").write(bad2)
```

```python
# image: Debian stable | python3 stdlib only | file: walk.py  (chunk walker, ch04.it01)
import struct, sys, zlib
d = open(sys.argv[1], "rb").read()
assert d[:8] == b"\x89PNG\r\n\x1a\n", "bad signature"
pos = 8
while pos + 12 <= len(d):
    n, = struct.unpack(">I", d[pos:pos+4]); t = d[pos+4:pos+8]
    body = d[pos+8:pos+8+n]; crc, = struct.unpack(">I", d[pos+8+n:pos+12+n])
    ok = zlib.crc32(t + body) == crc
    print(f"off {pos:#06x} {t.decode():4} len {n:6} crc {'OK ' if ok else 'BAD'} stored {crc:08x} computed {zlib.crc32(t+body):08x}")
    pos += 12 + n
```

```
python3 fixture.py; python3 walk.py tampered.png; file tampered.png; xxd -s 16 -l 17 tampered.png
```

Observed output:

```
off 0x0008 IHDR len     13 crc BAD stored 8fe89b78 computed 097ce9d6
off 0x0021 IDAT len   4004 crc OK  stored 681785a4 computed 681785a4
off 0x0fd1 IEND len      0 crc OK  stored ae426082 computed ae426082
tampered.png: PNG image data, 500 x 502, 8-bit/color RGB, non-interlaced
00000010: 0000 01f4 0000 01f6 0802 0000 008f e89b  ................
00000020: 78                                       x
```

Three things to notice:

- `file` raised no alarm, because it never checks CRCs. It reports a guess, not truth.
- The walker's offset 8 is the chunk's length field. `pngcheck` quotes offset 0x0c, the type field.
- The only BAD line is IHDR.

The repair is the loop from Step 3, reading its inputs from the file itself:

```python
# image: Debian stable | python3 stdlib only | file: repair.py
import struct, sys, zlib
src, dst = sys.argv[1], sys.argv[2]
b = bytearray(open(src, "rb").read())
w, = struct.unpack(">I", b[16:20]); tail = bytes(b[24:29]); stored_crc, = struct.unpack(">I", b[29:33])
for h in range(1, 4097):                                   # 4,096 candidates
    if zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + tail) == stored_crc:
        print("match: height =", h, "-> patching offsets 20..23"); b[20:24] = struct.pack(">I", h); break
else:
    print("no height 1..4096 matches -> STOP, re-triage"); sys.exit(1)
open(dst, "wb").write(b)
```

```
python3 repair.py tampered.png fixed.png; python3 walk.py fixed.png; cmp fixed.png clean.png && echo identical
```

Observed output:

```
match: height = 501 -> patching offsets 20..23
off 0x0008 IHDR len     13 crc OK  stored 8fe89b78 computed 8fe89b78
off 0x0021 IDAT len   4004 crc OK  stored 681785a4 computed 681785a4
off 0x0fd1 IEND len      0 crc OK  stored ae426082 computed ae426082
identical
```

You changed 4 bytes, and the result is byte-identical to the original. That is the minimal-edit principle with an oracle choosing the value.

> **Shell trap (observed).** With `printf '\x00\x00\x01\xf5' | wc -c`, `sh` (dash on Debian) printed **16**, while `bash` printed **4**. A `dd` patch driven by dash's `printf` writes 16 bytes of literal text over your CRC and next chunk. Use `echo 000001f5 | xxd -r -p | dd of=FILE bs=1 seek=20 conv=notrunc`. Check that `dd` reports `4+0 records in`.

---

### Faded Example

Same artifact, remaining steps. Steps 1 to 3 are done: the walker flagged IHDR, the stored CRC is `8fe89b78`, and the search returned height 501.

> [!question] Fill in the blanks
>
> 1. The 4 bytes to write for height 501, as hex: `__ __ __ __`
> 2. The offset (decimal) where they go: `____`
> 3. After patching, which lines should the walker show as OK, and did you touch the CRC bytes? `____`
> 4. A teammate instead writes `097ce9d6` into the CRC field "to make pngcheck green." What will `file` report for the dimensions, and how many bytes differ from the original?

> [!check]- Answer & Why
>
> 1. `00 00 01 f5`. Heights are 4-byte big-endian, and 501 = 0x1f5.
> 2. **20.** The signature takes 0–7, length 8–11, type 12–15, width 16–19, height 20–23 (matches the diagram).
> 3. All three lines (IHDR, IDAT, IEND) show OK, and you did not touch the CRC bytes. They were already correct. The damage was in the field, so you repair the field.
> 4. `file` still reports **500 x 502**, since it never reads the CRC. Observed on the fixture: the walker shows IHDR OK, and `cmp -l` counts **5 differing bytes** from the original (1 height byte and 4 CRC bytes). Both repairs make the parser happy. Only one restores the truth.

---

### Boundary Conditions & Failure Modes

| Failure | Evidence | Move |
| --- | --- | --- |
| **CRC field also damaged (the re-triage trigger)** | On `double.png` the walker shows `stored 70e89b78`. `unaided.py` prints `no match: stop, re-triage`. A 1..65,535 height sweep returns `[]`. | Stop searching. The stored CRC is no longer a trustworthy target. Recompute the CRC from the fields you now believe, patch it, and treat the dimensions as unverified. Validate by parser as in ch05.it01. |
| **Reconstructed other fields wrong** | Your Step-2 check does not reproduce `computed`. | Fix the 5 trailing bytes first. Their legal values are few, so enumerate them, not the heights. |
| **Several candidates match** | Odds are about $N/2^{32}$. Rare, but possible with a 2-D sweep. | Prefer the candidate closest to the stored value or a sane aspect ratio. Use aspect ratio to confirm a match, never to search. |
| **A match is not a solved puzzle** | The writeup reports the CRC-matching 500 × 501 file was still garbled. The author then re-wrapped the pixels at width 497. I did not reproduce that part. | The CRC proves header bytes only. Keep validating the content. |
| **Domain too large** | [Inference] At the measured 0.17 µs per candidate, 2³¹ heights would take about 6 minutes in pure Python. | Do not start that sweep. Hitting the trigger means question the CRC field first. |
| **Wrong fix that goes green** | See Faded Example, item 4. | Patch the field the CRC disagrees with, not the CRC. |
| **Same function, no oracle (ch03.it02)** | A gzip CRC covers the whole uncompressed payload. | No small domain, so no brute force. |

The later layer of this same challenge (two strings, per the writeup base32 over base64) was solved there with CyberChef's Magic mode. Treat Magic as an answer-checker, not understanding. You should be able to name the alphabet and length fingerprint that justifies each decode.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A: unassisted (rehearsal fixture)  
> Run `fixture.py`. Without looking at `repair.py`, write a script that:
>
> - reads width, trailing 5 bytes and the stored CRC from the file,
> - tries heights 1 to 4,096 and patches the match,
> - states the candidate count and your predicted runtime **before** running.
>
> Run it on `tampered.png`, then on `double.png`. Say what each result tells you and what you do next. Then log which was faster for you, your loop or reading a tool's documentation, and why.

> [!check]- Answer & Why
>
> 
>
```python
import struct, sys, zlib
b = bytearray(open(sys.argv[1], "rb").read())
w, = struct.unpack(">I", b[16:20]); tail = bytes(b[24:29]); stored, = struct.unpack(">I", b[29:33])
for h in range(1, 4097):
    if zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + tail) == stored:
        b[20:24] = struct.pack(">I", h); open("out.png", "wb").write(b); print("height", h); break
else:
    print("no match: stop, re-triage")
```
>
> Prediction: 4,096 candidates, about a millisecond. Observed on `tampered.png`: `height 501`, all walker lines OK, and `cmp` reports identical to `clean.png`. Observed on `double.png`: `no match: stop, re-triage`.
>
> The same symptom (CRC BAD) has two different causes, and only the oracle tells them apart. A miss means the target itself is damaged, so stop and question the CRC field.
>
> **Hand vs tool.** Your own log is the truth. Expect the loop to win for one field, because it is ten lines and runs in milliseconds, while installing and learning a tool costs more minutes. `pngcheck` is fastest for diagnosis alone. A two-field bruteforcer saves typing, not CPU. The bottleneck is your typing and reading time, not computing time.

> [!question] Part B: transfer to a new case  
> **Killer Queen CTF 2021, "Shes a Killed queen"** (retired; writeup at ctftime.org/writeup/31187). The writeup's `pngcheck` reports invalid image dimensions (0 × 0). The stored CRC is `0x0DB3F6C0` and the trailing five IHDR bytes are `08 06 00 00 00` (8-bit RGBA).
>
> 1. Cap both width and height at 4,000. How many candidates, and what is the false-match risk?
> 2. Write the loop. Predict the full-sweep time from the rate measured above.
> 3. Why can the stored CRC be trusted here although the dimensions were zeroed? What would make you distrust it?

> [!check]- Answer & Why
>
> 1. $4000 \times 4000 =$ **16,000,000 candidates**. The false-match risk is about $1.6\times10^{7}/2^{32} \approx 0.37\%$, so confirm any hit.
> 2. 
>
   ```python
   import struct, zlib, time
   TAIL = bytes.fromhex("0806000000"); TARGET = 0x0DB3F6C0
   t = time.perf_counter()
   for w in range(1, 4001):
       for h in range(1, 4001):
           if zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + TAIL) == TARGET:
               print("match", w, h, f"after {time.perf_counter() - t:.1f} s"); raise SystemExit
   ```
>
>    Observed: `match 1200 675 after 0.9 s`. A full 16,000,000 sweep took 3.4 s in a separate run. Both match the prediction of a few seconds at about 0.2 µs per candidate.
> 3. Only the width and height bytes were zeroed. The CRC bytes were not, and the CRC over 1200 × 675 reproduces `0db3f6c0` exactly. If the stored CRC were also `00000000`, a miss across the whole domain would trigger the re-triage rule. Afterwards, 1200/675 equals 16/9 exactly, a sane video-style ratio. That is a confirmation after the match, never the search method.

---

### Retention Anchors

**Decision triggers**

- IHDR is the only BAD chunk and the CRC bytes look intact: use the stored CRC as target and search the changed field.
- `computed` ≠ `expected` tells you something changed. `expected` (the stored value) is the target you search for.
- No hit up to 65,535: stop and re-triage the CRC field.

**Invariants**

- The CRC covers chunk type plus data (17 bytes for IHDR), not the length.
- Cost is the candidate count times about 0.17 µs. 4,096 candidates take milliseconds, and 16.7 million take seconds.
- A match proves header bytes only. Validate the content separately.

**Error traps**

- Believing a CRC mismatch means unrecoverable.
- Blaming the width because the picture looks skewed.
- Patching the CRC to turn the tool green.
- `printf '\x..'` under dash. Use `xxd -r -p` and check `dd`'s byte count.
- Treating `file` output as proof that the header is sound.

## Truncation and Streaming Recovery

## Truncation and Streaming Recovery

> **Lab provenance (read first).** Every output below was observed in this session on **Ubuntu 24.04.5**, with `gzip 1.12-1ubuntu3.2`, `python3 3.12.3-0ubuntu2.1`, `unzip 6.0-28ubuntu4.1` and `zip 3.0-13ubuntu0.2`. Your pinned lab image is Debian stable or Kali-rolling. These tools behave the same there, but I did not run them there `[Inference]`. Run `dpkg -s gzip python3 unzip zip | grep -E '^(Package|Version)'` and record the versions in your solve log. The sample is Debian's `/usr/share/common-licenses/GPL-3` (35,149 bytes, SHA-256 `3972dc97…b36986`) plus `Apache-2.0`, `MPL-2.0` and `GPL-2` from the same directory. These are public lab samples, **not** retired CTF challenges. I did not verify a specific retired challenge for this technique, so I cite none rather than invent one. Replacing the lab sample with a damaged file from a retired challenge you have archived is the transfer task in the Exit Check.

### Advance Organizer

**Where you are:** Chapter 5, Repair. You have already learned to *identify* a blob (ch03.it03), *read a gzip's* 10-byte header and 8-byte trailer (ch03.it02), and *read a ZIP from the end* (ch04.it02). This unit covers files that were cut short.

**Refreshers (one sentence each):**

- **gzip:** a 10-byte header, a DEFLATE body, then an 8-byte trailer holding the CRC32 and the ISIZE of the original data.
- **ZIP:** the end-of-central-directory record (`50 4B 05 06`) is found from the *end* of the file and points at the central directory, which lists every member.
- **zlib and raw DEFLATE:** a frame wraps the DEFLATE body, and ZIP stores raw DEFLATE with no frame (`wbits=-15`).

**Problem solved:** A challenge hands you a download that stopped at 70%, or a ZIP whose tail was chopped off. The first decoder prints an error. The tempting move is to declare the file useless. This unit gives you a tool that outputs the data *before* the break, and a way to rebuild a ZIP's member list without its tail.

**Three new ideas (the whole budget):**

1. A *streaming decompressor* hands back the data decoded so far, even if the input ends early.
2. A missing gzip trailer is a missing *checksum*, not missing *data*.
3. A ZIP with no end record can be rebuilt by scanning forward for local file headers (`50 4B 03 04`).

**Timebox:** 40 minutes for a novice. **Stop and re-triage if** the first 1 KB fails to decode. That means the break is early or the frame is wrong, so return to ch03.it03 identification.

> [!question] Entry Prediction  
> A gzip file is cut off at about 70% of its length, so the 8-byte trailer is gone and so is the last 30% of the body. You run `gzip -dc cut.gz > out.txt`. Predict three things: (a) will `out.txt` be empty or contain data, (b) will the exit code be 0, and (c) roughly what fraction of the original text will you see?

> [!check]- Answer & Why  
> (a) It contains data. (b) The exit code is non-zero (observed: `exit=1`) and gzip prints `unexpected end of file`. (c) About the same fraction as you kept, near 70% (observed: 24,455 of 35,149 bytes = 69.6%).
>
> **Why:** DEFLATE decodes left to right and each output byte depends only on earlier input, so a decoder can emit everything it has fully understood before the input runs out. The error is gzip noticing, *after* writing that output, that the stream never reached its end marker. The error reports the problem, and the output was already written.

### Concrete-to-Abstract Model

**Concrete case.** `GPL-3.gz` is 12,130 bytes. I kept the first 8,491 (70%):

```bash
# Base: Ubuntu 24.04.5 (lab: Debian/Kali). gzip 1.12-1ubuntu3.2
gzip -9 -k GPL-3                       # -k keeps the input, so the name goes in the header (FNAME)
head -c 8491 GPL-3.gz > cut.gz         # 8491 = floor(12130 * 70 / 100)
file cut.gz
gzip -dc cut.gz > out_gz.txt; echo "exit=$?"
wc -c out_gz.txt
```

Observed:

```
cut.gz: gzip compressed data, was "GPL-3", last modified: Fri Dec  4 06:05:09 2026, max compression, from Unix, original size modulo 2^32 301112840
gzip: cut.gz: unexpected end of file
exit=1
24455 out_gz.txt
```

The `original size modulo 2^32 301112840` is a nonsense number. `file(1)` reads the *last 4 bytes of whatever file it was given* as ISIZE. On the intact file those bytes are `4d 89 00 00`, which is `0x0000894d` = 35,149, the true size. On the cut file they are random body bytes. This follows the earlier rule that `file` reports guesses from a signature database, not truth.

**Structural diagram.** Each box is a region of the file, and the arrows show what a decoder needs.

```mermaid
flowchart LR
  H["10-byte header
1F 8B 08 ... + FNAME"] --> B1["DEFLATE body
first 70%"]
  B1 --> B2["DEFLATE body
last 30% (CUT)"]
  B2 --> T["8-byte trailer
CRC32 + ISIZE (CUT)"]
  B1 -. "decoded, emitted" .-> OUT["24,455 bytes of text"]
  B2 -. "never arrives" .-> ERR["error: unexpected end"]
  T -. "only checks" .-> CHK["CRC32 / length check"]
```

**Invariant.** Decoding is a one-way flow from the front of the stream. *Output exists up to the last byte the decoder fully understood.* The trailer sits at the end, so it only *verifies* the output and never *produces* it. Losing it removes the proof of correctness and leaves the data intact.

> [!question] Diagram Retrieval  
> Look at the structural diagram. Which regions of the file produced the 24,455 bytes of text, and what job does the lost trailer do?

> [!check]- Answer & Why  
> The 10-byte header and the surviving first 70% of the DEFLATE body produced the text (the dotted "decoded, emitted" arrow). The trailer holds the CRC32 and ISIZE, so its only job is to check the output after the fact (the dotted "only checks" arrow).
>
> **Why:** the arrows from the body to the output and from the trailer to the check point to different places. Data flows from the front of the stream, and the trailer is a verification record at the end. Losing it costs you the proof of correctness, not the bytes already decoded.

**Now the streaming tool.** `zlib.decompressobj` (Python standard library) keeps decoder state between calls. It does not insist the stream be complete the way a one-shot `zlib.decompress` does. This script is short enough to audit line by line:

```python
# salvage_gz.py  (Python 3.12.3)
import sys, zlib
data = open(sys.argv[1], 'rb').read()
d = zlib.decompressobj(wbits=31)          # 31 = 16 + 15: expect a gzip header + trailer
out = b''
try:
    for i in range(0, len(data), 1024):   # feed 1 KB at a time
        out += d.decompress(data[i:i+1024])
except zlib.error as e:
    print("zlib.error:", e, file=sys.stderr)
print("in:", len(data), "out:", len(out), "eof:", d.eof, "unused:", len(d.unused_data), file=sys.stderr)
sys.stdout.buffer.write(out)
```

Line-by-line rationale:

- **`wbits=31`.** The value 31 is 16 + 15, which tells zlib to expect a *gzip* wrapper. Without it, zlib looks for a zlib header (`78 9C`) and fails on `1F 8B`. This is the frame distinction from ch03.it03.
- **1 KB feeding.** The decoder keeps state between calls, so each chunk continues where the previous one stopped. Chunking mimics a download that is still arriving, and it also shows exactly *where* output starts to appear.
- **`d.eof`.** This flag is `True` only if the decoder saw the end-of-stream marker. It is the machine-readable form of gzip's complaint.

```bash
python3 salvage_gz.py cut.gz > out_py.txt; echo "exit=$?"
cmp out_gz.txt out_py.txt && echo identical
head -c $(stat -c %s out_py.txt) GPL-3 | cmp - out_py.txt && echo "prefix verified"
```

Observed:

```
in: 8491 out: 24455 eof: False unused: 0
exit=0
identical
prefix verified
```

The Python route and `gzip -dc` produce byte-identical output, and that output is an exact prefix of the original. `eof: False` is the proof that the stream was cut. The `exit=0` is Python's exit code, because I caught nothing fatal.

**Hand vs tool, as the lab requires.** `gzip -dc` is one command and is the faster route when you only need the data. The Python route costs a six-line script, and what it buys you is *control*: you can see `eof`, per-chunk progress, and the exact `zlib.error` text. State in your solve log which one you used and why. For this case my answer is that the tool is faster and the script is for when the tool refuses.

### Worked → Faded Practice + Misconception Repair

#### Worked example: ZIP with no tail

**Artifact.** `three.zip`, built by `zip -q -9 three.zip Apache-2.0 MPL-2.0 GPL-2`. It is 16,499 bytes. I kept the first 14,000, which removes the central directory (it began at byte 16,245) and the end record (at 16,477) and also cuts into the third member's data.

**Step 1: observe the failure, read it, choose.**

```bash
head -c 14000 three.zip > cut.zip
file cut.zip
unzip -t cut.zip
```

```
cut.zip: Zip archive data, at least v2.0 to extract, compression method=deflate
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive. ...
```

`file` still identifies it. The *start* of the file has a valid local header (`50 4B 03 04`), so a start-anchored check passes. `unzip` fails because it looks for `50 4B 05 06` near the *end*. Same file, two parsers, two verdicts. That is the start-/end-anchored distinction from earlier.

**Step 2: choose between alternatives, with reasons.**

| Option | Verdict |
| --- | --- |
| `unzip` with flags | Rejected: it needs the central directory and exits `9`. |
| `zip -FF` (the tool route) | Tried, see Step 5. |
| Scan for `50 4B 03 04` and walk | **Chosen.** Each local header repeats the name, method, sizes and CRC, so the information survives without the tail. |

**Step 3: the walk.** A local header is 30 fixed bytes, then the name, then an "extra" field, then the compressed data. The script reads the header with `struct`, computes where the data starts, decompresses it as raw DEFLATE, then **jumps by the header's own `csize` field** to the next header. It does not rescan byte by byte, because `50 4B 03 04` could occur by chance inside compressed data. Jumping by the length field follows the earlier carve rule: take boundaries from the format's own fields.

```python
# salvage_zip.py  (Python 3.12.3)
import sys, struct, zlib
b = open(sys.argv[1], 'rb').read()
pos = 0
while True:
    pos = b.find(b'PK\x03\x04', pos)          # next local file header
    if pos < 0: break
    (sig, ver, flags, method, mtime, mdate, crc, csize, usize, nlen, elen) = \
        struct.unpack('<4sHHHHHIIIHH', b[pos:pos+30])
    name = b[pos+30:pos+30+nlen].decode('latin-1')
    start = pos + 30 + nlen + elen             # where the compressed data begins
    body = b[start:start+csize]                # may be shorter than csize if cut
    d = zlib.decompressobj(wbits=-15)          # raw DEFLATE: ZIP stores no zlib frame
    out = d.decompress(body) if method == 8 else body
    print(f"{name}: hdr@{pos} method={method} flags={flags:#x} csize={csize} "
          f"got={len(body)} out={len(out)}/{usize} eof={d.eof if method==8 else 'n/a'} "
          f"crc_ok={zlib.crc32(out)==crc}", file=sys.stderr)
    open('rec_'+name, 'wb').write(out)
    pos = start + max(csize, 1)                # jump by the header's own length field
```

**Step 4: result.**

```
Apache-2.0: hdr@0    method=8 flags=0x2 csize=3950 got=3950 out=11358/11358 eof=True  crc_ok=True
MPL-2.0:    hdr@4018 method=8 flags=0x2 csize=5293 got=5293 out=16726/16726 eof=True  crc_ok=True
GPL-2:      hdr@9376 method=8 flags=0x2 csize=6806 got=4561 out=12197/18092 eof=False crc_ok=False
```

Read it as a decision table:

- Two members are complete: `eof=True` and `crc_ok=True`.
- The third was cut. The header promised 6,806 compressed bytes and only 4,561 exist (`got`). The decoder still emitted 12,197 of 18,092 bytes (67.4%). `crc_ok=False` is *expected* and is not evidence of corruption. The CRC covers the whole member, and you do not have the whole member.
- All three outputs verified against the originals: each is equal to, or an exact prefix of, `/usr/share/common-licenses/<name>`.

> [!question] Worked Example Check  
> In the Step 4 result, the third member shows `crc_ok=False` and `eof=False`, yet 12,197 bytes came out. Does `crc_ok=False` mean those bytes are corrupted? What would you check to decide?

> [!check]- Answer & Why  
> No. The bytes are an exact prefix of the original (verified against `/usr/share/common-licenses/GPL-2`). Compare `got` with `csize` (4,561 of 6,806 compressed bytes) and read `eof=False`, which together show the member is simply incomplete.
>
> **Why:** the CRC covers the whole member, so it can only match when every byte is present. A partial member fails the check by construction, which is the expected result and not a sign of damage. Corruption would show up as a `zlib.error` or output that stops matching the original, not as a CRC miss on a member known to be short.

**Step 5: the tool route and what it lost.**

```bash
printf 'y\n' | zip -FF cut.zip --out fixed.zip     # zip 3.0-13ubuntu0.2
unzip -t fixed.zip
for f in Apache-2.0 MPL-2.0 GPL-2; do printf "$f: "; unzip -p fixed.zip $f | wc -c; done
```

```
Apache-2.0: 11358
MPL-2.0: 16726
GPL-2: 0
    testing: GPL-2        error:  invalid compressed data to inflate
```

`zip -FF` was one command and recovered the two whole members. It recovered **0 bytes** of the partial one, and its listing showed wrong dates for two entries (`2004-01-10`, `2029-07-18`, where the originals were `2026-12-04`). The hand route took roughly twenty lines but salvaged 12,197 extra bytes. State in your log which you would reach for first. My ranking is `zip -FF` first when you expect whole members only, hand walk when the *last* member is the one you need.

**Stop condition: partial output counts.** A real challenge defines success by flag format, not by CRC. Here I use a stand-in regex, because I have no real flag to test:

```
pattern                          recovered  original
Version 3, 29 June 2007              1         1
11\. Patents                         1         1
15\. Disclaimer of Warranty          0         1
```

The recovered gzip prefix matches the first two patterns and misses the third, because section 15 lies beyond the cut. If your flag sat in the first 70%, you have it. If it sat in the last 30%, no repair of the *tail* can bring it back, because those bytes are gone. Know which case you are in before spending more time.

> [!question] Faded Step  
> A friend gives you `cut2.gz`, a gzip cut at 25%. You run `python3 salvage_gz.py cut2.gz` and the output is `in: 3000 out: 0 eof: False unused: 0`, with no `zlib.error`. Output size 0, no exception. (a) Is the file useless? (b) What is the very first thing you check, and (c) what would change your answer?

> [!check]- Answer & Why  
> (a) No, not yet. **No error plus zero output** means the decoder accepted what it saw and has nothing emitted yet. I measured the same shape with a file cut to 8 bytes: `in: 8 out: 0 eof: False`. Eight bytes cover only the header and part of the stored name, so nothing could be emitted.
>
> (b) Look at the first 1 KB. Run `head -c 1024 cut2.gz | python3 salvage_gz.py /dev/stdin | head -c 300`. In my 1 KB test, 1,024 input bytes produced 2,059 output bytes, so a healthy gzip shows text almost at once.
>
> (c) If 3,000 input bytes still give 0 output, suspect a *large FNAME or FEXTRA field*, or a first block that is simply long. Then use `xxd | head` to re-read the 10-byte header and the flags. This is the "first 1 KB fails to decode" re-triage trigger: return to ch03.it03.
>
> **Why:** silent zero output and an error with zero output mean different things. Flipping the first byte `1f` to `1e` in my test produced `zlib.error: Error -3 ... incorrect header check`, zero output, and `file` degraded to `data`. An error message plus zero output points at the wrong frame. Silent zero output points at too little input.

#### Failed path (named, killed)

**Wrong hypothesis:** "`gzip: unexpected end of file` means the file is corrupt and nothing is recoverable."

**Evidence that kills it:** the same command wrote **24,455 bytes** to `out_gz.txt` *before* printing the error, and `cmp` showed those bytes are an exact prefix of the original. The exit code `1` told us the stream was incomplete. It said nothing about whether output existed.

**Misconception repaired, part 1:** *A decompression error means no output is recoverable.* False. An error marks the point where input ran out or went bad. Everything before that point may be valid.

**Misconception repaired, part 2:** *ZIP needs the central directory to extract anything.* False. The central directory is an **index**, a convenience at the end. Every member also carries its own local header, so a forward scan recovers members without it. Two of three members in my cut file came back with `crc_ok=True` and no central directory at all.

**A boundary on both repairs:** a streamed ZIP writer may set general-purpose flag bit 3 (`0x08`). In that case the local header's `csize` and `crc` are zero, and the real values sit in a data descriptor *after* the data. My `flags=0x2` shows bit 3 was not set here, so the length-field jump worked. If you see bit 3 set, you cannot jump by `csize`. Instead run `decompressobj` and let `d.unused_data` tell you where the stream ended. `[Inference]` I did not test a bit-3 archive in this session, so treat that fallback as unverified until you try it.

> [!question] Misconception Check  
> A teammate says: "`unzip` can't find the end record, so this ZIP is unrecoverable." Using the cut `three.zip` result, state what is wrong with that claim and what evidence from the lab refutes it.

> [!check]- Answer & Why  
> The claim treats the central directory as the only copy of the member list. In the lab, the forward walk recovered two members with `eof=True` and `crc_ok=True`, and 12,197 bytes of a third, with no central directory present.
>
> **Why:** the central directory is an index at the end of the file. Each member's local header repeats the name, method, sizes and CRC, so the data survives without the index. `unzip` fails because it looks for `50 4B 05 06` near the end, which makes it a limit of that parser and not of the file.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Explain in two sentences, without notes, why `gzip -dc` can print part of a file *and then* report an error, and why that same truncation does **not** destroy the first part of a ZIP member.

> [!check]- Answer & Why  
> DEFLATE is decoded strictly front to back, so output is emitted as soon as each piece is understood, and the error appears only when input ends before the end-of-stream marker, which is why partial output precedes the complaint. A ZIP member stores its own local header (name, method, sizes, CRC) in front of its data, so the early members need nothing from the tail and can be read by a forward scan.
>
> **Why:** the shared point is that the thing lost in a cut is whatever is at the *end* (a gzip trailer, a ZIP index), and both formats put only *verification or lookup* data there.

> [!question] Novel application  
> You get `mystery.bin`, 20,000 bytes. `file` says `data`. The first four bytes are `50 4B 03 04`; the last 4 KB looks like high-entropy noise with no `50 4B 05 06` anywhere. A forward scan finds local headers at offsets 0 and 6,100. Header 1 says `method=8, csize=6000, flags=0x0`. Header 2 says `method=8, csize=0, flags=0x8`. **Plan the recovery**, naming the decision at each step, one wrong alternative you reject, and a stop-and-re-triage condition.

> [!check]- Answer & Why
>
> 1. **Member 1:** `flags=0x0` and `csize=6000`, so jump or slice exactly as in the worked example and use `decompressobj(wbits=-15)`. Check the CRC to know it is whole.
> 2. **Member 2:** `csize=0` with `flags=0x8` means bit 3 is set: the sizes live in a trailing data descriptor, so you cannot slice by `csize`. Start at the end of header 2 (30 + name length + extra length bytes in), feed everything to the end of the file into `decompressobj(wbits=-15)`, and read `d.eof`. If `True`, `len(d.unused_data)` shows where the member ended. If `False`, you have a prefix, as in the cut GPL-2 member.
> 3. **Rejected alternative:** carving with `dd` at a *guessed* length. It would work only by luck, and the format gives you a better boundary.
> 4. **Success test:** your flag-format regex over the output, not CRC validity. Partial output that matches the regex is a solve.
> 5. **Stop and re-triage if** the first 1 KB of member 2's data fails to decode (`zlib.error`, or 0 bytes out). Then the header offset arithmetic is wrong or the method is not DEFLATE, so return to ch03.it03 identification. Timebox 40 minutes in total, and write the trigger in your log before starting.
>
> **Why:** each step takes its boundary from a field the format provides (`csize`, or the end-of-stream marker when bit 3 is set) and not from a guess. `[Unverified]` Step 2's bit-3 path is reasoned from the ZIP format, not run in this session.

> [!question] Hand-vs-tool log entry (required)  
> Fill in one line for each of the two repairs in this unit: tool used, hand route used, which was faster, and why. Do this before reading on.

> [!check]- Answer & Why  
> **gzip:** `gzip -dc` was faster (one command, same 24,455 bytes as my script). The hand route showed `eof=False` explicitly, which matters when the tool's message is all you would otherwise have.
>
> **ZIP:** `zip -FF` was faster for whole members, but it returned 0 bytes for the cut member and wrong dates on two entries. The hand walk was slower to write and recovered 12,197 bytes of GPL-2 that the tool lost.
>
> **Why:** the point of the ledger is to find where a tool's convenience ends. Neither tool "understood" the file better than the byte-level reading did, and the hand route is what you fall back on when the tool gives up.

### Retention Anchors

**Core primitives**

- `zlib.decompressobj(wbits=31)` for gzip frames, `wbits=-15` for ZIP's raw DEFLATE. The object keeps state, and `d.eof` says whether the end marker was seen.
- `50 4B 03 04` is a local file header (30 fixed bytes, then name, extra, data). `50 4B 05 06` is the end record. The central directory (`50 4B 01 02`) is an index of what the local headers already say.
- Success is defined by your flag-format regex, not by CRC validity.

**Causal edges**

- DEFLATE is read front to back, so a cut stream yields a prefix. (Observed: 24,455 bytes at a 70% cut, an exact prefix.)
- The gzip trailer and the ZIP central directory both sit at the end, and both only verify or index, so losing them loses checks, not data.
- `file(1)` on a truncated gzip reads random bytes as ISIZE (observed: 301112840), so never trust its size field after damage.
- A CRC mismatch on a deliberately partial member (`crc_ok=False`) is the *expected* result, not a sign of corruption.

**Boundary conditions**

- Data in the lost region is gone. A truncation tool cannot return it.
- ZIP flag bit 3 (`0x08`) zeroes the sizes in the local header, so you cannot jump by `csize`.
- Silent zero output means too little input, while an error plus zero output means a wrong frame.
- **Stop and re-triage if** the first 1 KB fails to decode. The break is early or the frame is wrong, so go back to ch03.it03.
- **Timebox:** 40 minutes. If you exceed it without partial output, record the dead hypothesis in your log and move on.

**Next:** ch05.it04 covers *damaged chunk tables*, where the break is in the middle of a structured file rather than at the end.

## Resync on Damaged Chunk Tables

## Resync on Damaged Chunk Tables

### Advance Organizer

**Goal:** Detect a PNG chunk whose length field cannot be true, resync by searching for the next known tag (`IDAT`, `IEND`), and feed the joined `IDAT` payloads into one zlib decompressor. Do this unaided.

**Refreshers (one sentence each):**

- *ch05.it01:* change the fewest bytes that make the parser accept the file, then re-run the parser.
- *ch04.it01:* a PNG chunk is 4-byte big-endian length, 4-byte type, data, then a 4-byte CRC32 over type plus data (not the length).
- *ch03.it03:* a zlib stream starts with a `78 xx` header and ends with an Adler-32 trailer; `zlib.decompressobj` gives you whatever prefix decodes.

**New terms, defined once:**

- **Chunk:** one labelled box inside a PNG. `IDAT` boxes hold the compressed pixels; `IEND` is the last box.
- **Length sanity check:** a chunk needs `8 + length + 4` bytes (header, data, CRC). If that exceeds the bytes left in the file, the length is false.
- **Tag resync:** stop trusting lengths, scan forward for the next known 4-letter type, and re-derive boundaries from there.

**Use this when:** your chunk walker prints a chunk that overruns the end of the file, or a decoder reports a data error although the signature and `IHDR` look fine.

**Timebox:** 50 minutes for a novice. **Stop and re-triage if** resync finds no `IDAT` at all. The pixel data is then missing, and a hidden payload is not in this chunk list.

> [!note] Artifact provenance (read before the commands)  
> I did not verify a retired CTF file with this exact fault, so this unit does not claim one. The base file is real and public: `matplotlib/mpl-data/sample_data/logo2.png` from matplotlib 3.11.2, SHA-256 `0d7371e055decaac47cb6e809af3442e9c1ecd02f1c1e2d063d1cfee4b4a21d7`. The damage is one 4-byte patch I made and show in full, so the fault is reproducible. All outputs below were observed in this lab.
>
> The lab pin calls for Debian stable or Kali-rolling, but I ran Ubuntu 24.04.5 LTS. Re-run `dpkg -s` on your pinned image and diff the versions. [Unverified] on that image.
>
> For retired real-world practice, the PngSuite corpus (libpng.org) has deliberately broken PNGs. I recall `xcsn0g01.png` (bad IDAT checksum) and `xdtn0g01.png` (missing IDAT). [Unverified: names recalled, not fetched.]

### Entry Prediction

> [!question] Entry Prediction  
> A PNG's first `IDAT` chunk has its 4-byte length overwritten with `B2 D0 5E 00` (3,000,000,000). The file is 22,279 bytes. Predict two things. (1) What does a reader that trusts the length do in Python? (2) Does a mature library such as Pillow report an error?
>
> > [!check]- Answer & Why  
> > (1) Python slicing never raises past the end of a `bytes` object, so the "3 GB" read silently returns the 22,180 bytes that exist. The zlib decoder then fails with `incorrect data check`, because the slice includes chunk headers and CRCs that are not compressed data. A C reader that preallocates `length` bytes would try the 3 GB allocation instead. [Inference]
> >
> > (2) I predicted an error and was wrong. Pillow opened and loaded the file without complaint, yet its pixels differed from the correct ones (shown below). A silent wrong answer is worse than a crash, which is why we validate against an independent check.

### Conceptual Why + Worked Example

**Why a length cannot be trusted but a tag can.** The length is one of four bytes that tell you where the next box starts. Corrupt it and every later boundary is wrong. The tag text (`IDAT`) is a fixed 4-byte string that you can search for anywhere. The CRC then acts as a witness: it covers type plus data but not the length, so a damaged length leaves the data's CRC valid. That gives you an independent way to confirm your re-derived boundaries.

**Layout, as a rule you can reuse:**

```mermaid
flowchart TD
  A[Read 4-byte length at chunk start] --> B{8 + len + 4 <= bytes left?}
  B -- yes --> C[Trust it; check CRC; move to next chunk]
  B -- no --> D[Resync: scan forward for IDAT / IEND tags]
  D --> E{Any IDAT found?}
  E -- no --> G[Stop and re-triage]
  E -- yes --> F[Slice data between tags; verify each CRC; join all IDAT data]
  F --> H[One zlib decompressobj over the joined bytes]
```

**Lab (all steps).** Image: Ubuntu 24.04.5 LTS container. Packages: `xxd` 2:9.1.0016-1ubuntu7.20, `file` 1:5.45-3build1, `python3` 3.12.3 (zlib runtime 1.3), matplotlib 3.11.2, Pillow 13.0.0 (pip). All are free; nothing is licensed.

**Step 1: baseline walk of the intact file.** The walker (`walk.py`) prints each chunk and flags any that overrun EOF:

```python
import struct, sys
d = open(sys.argv[1],'rb').read()
if d[:8] != b'\x89PNG\r\n\x1a\n': print('bad sig'); sys.exit(1)
p = 8
while p + 8 <= len(d):
    ln, = struct.unpack('>I', d[p:p+4]); t = d[p+4:p+8]
    end = p + 8 + ln + 4                      # header + data + CRC
    flag = '' if end <= len(d) else '  <-- OVERRUNS EOF (len %d > %d left)' % (ln, len(d)-p-8)
    print('%06x %-4s len=%d%s' % (p, t.decode('latin1'), ln, flag))
    if flag: break
    p = end
```

```text
$ python3 walk.py logo2.png
000008 IHDR len=13
000021 bKGD len=6
000033 pHYs len=9
000048 tIME len=7
00005b IDAT len=8192
002067 IDAT len=8192
004073 IDAT len=5756
0056fb IEND len=0
```

Three `IDAT` chunks. Remember them for the misconception check in Step 4.

**Step 2: damage, then detect.** The patch is one 4-byte write at offset `0x5b`:

```python
b = bytearray(open('broken.png','rb').read())
b[0x5b:0x5f] = bytes.fromhex('b2d05e00')   # 3,000,000,000 big-endian
open('broken.png','wb').write(b)
```

```text
$ file broken.png
broken.png: PNG image data, 542 x 130, 8-bit/color RGBA, non-interlaced
$ xxd -s 0x58 -l 16 broken.png
00000058: 8e68 1cb2 d05e 0049 4441 5478 daec 5d77  .h...^.IDATx..]w
$ python3 walk.py broken.png     # (last line)
00005b IDAT len=3000000000  <-- OVERRUNS EOF (len 3000000000 > 22180 left)
```

*Decision:* `file(1)` still says "PNG image data" because it only reads the header (see the signature-database rule from earlier units). The trigger is the walker's overrun flag, which is the length sanity check in code form: `22180 < 3,000,000,000`, so the length is false.

**Step 3: resync by tags.** The idea: every chunk's data runs from `tag+4` to `next_tag-8`, because the next tag is preceded by its own 4-byte length and the current chunk's 4-byte CRC.

```python
import re, struct, zlib, sys
d = open(sys.argv[1], 'rb').read()
tags = [m.start() for m in re.finditer(rb'IDAT|IEND', d)]
print('tag offsets:', [(hex(t), d[t:t+4].decode()) for t in tags])
payload = b''
for i, t in enumerate(tags):
    if d[t:t+4] != b'IDAT': continue
    nxt = tags[i+1]                      # next tag start
    data = d[t+4 : nxt-8]                # minus CRC(4) and next length field(4)
    crc, = struct.unpack('>I', d[nxt-8:nxt-4])
    ok = zlib.crc32(d[t:nxt-8]) == crc   # CRC covers type + data
    print('IDAT @%#x data=%d crc_ok=%s' % (t-4, len(data), ok))
    payload += data
o = zlib.decompressobj(); raw = o.decompress(payload)
print('concatenated IDAT bytes:', len(payload), '-> decompressed:', len(raw), 'eof:', o.eof)
print('expected 130 rows * (1 + 542*4) =', 130*(1+542*4))
```

```text
$ python3 resync.py broken.png
tag offsets: [('0x5f', 'IDAT'), ('0x206b', 'IDAT'), ('0x4077', 'IDAT'), ('0x56ff', 'IEND')]
IDAT @0x5b data=8192 crc_ok=True
IDAT @0x2067 data=8192 crc_ok=True
IDAT @0x4073 data=5756 crc_ok=True
concatenated IDAT bytes: 22140 -> decompressed: 281970 eof: True
expected 130 rows * (1 + 542*4) = 281970
```

Why each check matters: all three CRCs pass, so the boundaries are right. `eof: True` means the zlib stream ended cleanly. The decompressed size equals `130 × (1 + 542×4)`: 130 rows, each a filter byte plus 542 RGBA pixels of 4 bytes. I also compared the result against the intact file's scanlines and they were identical.

**Step 4: refute "each IDAT is its own stream."** Decompress only the first chunk's data from the intact file:

```text
first IDAT alone: got 119944 of 281970 bytes, eof = False
```

`eof = False` means the stream is unfinished; the compressed bytes continue in the next `IDAT`. The three chunks are one zlib stream cut into pieces, so you must join them before decompressing.

**Step 5: repair with the minimal edit.** Length = `(next_tag - 8) - (tag + 4)` = `(0x206b - 8) - (0x5f + 4)` = 8192. Patch it and compare:

```text
$ cmp fixed.png logo2.png && echo "fixed.png byte-identical to original"
fixed.png byte-identical to original
```

**The failed path inside the repair (observed).** My first attempt used `0x206b - 8 - 0x5f`, forgetting the `+4` for the tag itself, and got 8196. The validate loop caught it immediately: the walker's next chunk printed a garbage type and `len=1229209940 <-- OVERRUNS EOF`. The cost was one wrong byte and one re-run. That is the validate-by-parser loop doing its job.

**Alternatives rejected.** Recomputing every length from scratch is slower and risks new mistakes. Trusting the bad length is what Step 2 killed. Opening it in Pillow came next, and the next section shows why that fails too.

### Faded Example

Same lab, new file. `cut.png` is the intact file cut after the second `IDAT` with `head -c $((0x4073)) logo2.png`. It is 16,499 bytes, has two `IDAT` tags, and no `IEND`. When I ran `resync.py` on it, it crashed:

```text
    nxt = tags[i+1]                      # next tag start
          ~~~~^^^^^
IndexError: list index out of range
```

> [!question] Fill the missing steps  
> (a) Why did the script crash? (b) What should the end boundary of the *last* `IDAT` be when no tag follows? (c) What result do you expect from `decompressobj` on the joined payload, and what should you conclude about the missing data? (d) Pillow said `OSError: image file is truncated` on this file. Why is that less informative than your own result?
>
> > [!check]- Answer & Why  
> > (a) The loop looks one tag ahead, and the final `IDAT` has no next tag, so the index runs off the list. The script assumed an `IEND` always exists. (b) Use the end of the file as the boundary. If the file ends exactly at a chunk end, drop the last 4 bytes as the CRC; if it ends mid-chunk, there is no CRC, so keep everything after `tag+4`, then note that the CRC cannot be checked for that chunk. (c) Expect `eof` to be `False`, because the zlib trailer lives in the missing third chunk, but the streaming decompressor should still return the prefix that decodes. Run it and record the byte count; I did not run this variant, so I give no number. The conclusion is that a missing trailer does not mean missing data: the early rows are recoverable. (d) Pillow reports only "truncated". It does not tell you which layer broke, how much decoded, or where.

### Boundary Conditions & Failure Modes

| Situation | What you see | What to do |
| --- | --- | --- |
| A tag-like string occurs inside compressed data | A false extra `IDAT` hit | The CRC check fails for that candidate; discard it. Random 4-byte matches are rare (about 1 in 4.3 billion per position) but not impossible. |
| Length is wrong but small enough to fit in the file | Sanity check passes; next "chunk" has a garbage type | The sanity check only catches overruns. Always check CRC and the type of every chunk too. |
| The tag bytes themselves are damaged | No `IDAT` hits | Stop and re-triage: pixel data is missing. A hidden payload is not in this chunk list. |
| Trailing `IEND` missing | Script crashes (as in the faded example) | Use end-of-file as the boundary and expect `eof: False`. |
| A convenient library "just opens it" | No error, wrong pixels | Compare against an independent check. See below. |

**Hand versus tool, observed.** Pillow 13.0.0 loaded `broken.png` in three lines with no error. Its pixels differed from `fixed.png` in 63,737 of 281,840 bytes, and the first differing row was 55. That row matches the first `IDAT`'s 119,944 decompressed bytes, which is 55 whole rows plus a partial one (each row is 2,169 bytes). My reading, an [Inference]: Pillow followed the false 3 GB length and consumed the next chunk's header bytes as if they were compressed data.

The tool was faster to type and wrong. The by-hand path took longer but was the only one that named the broken field, validated every boundary, and proved the result with `cmp`. Record your own times in the Exit Check.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Starting from your own copy of `logo2.png`, patch the length field of the **second** `IDAT` (it starts at offset `0x2067`) to `00 00 00 10`. (1) Run your walker. Does the sanity check fire? (2) Using only tag positions, state the correct length and patch it back. (3) Prove success with `cmp`. (4) Also open the damaged file in Pillow and compare its pixels to the intact file. State which route was faster to run and which you would trust, and why. Do not look at the Worked Example.
>
> > [!check]- Answer & Why  
> > (1) Probably not on the first chunk: 16 bytes fits easily inside the file, so the length-sanity check does not fire there. The next "chunk" would start in the middle of compressed data, so expect a garbage type and likely an overrun a step later. [Inference] Run it and record what you see. (2) The tag for the second `IDAT` is at `0x206b` and the next `IDAT` tag is at `0x4077`. Length = `(0x4077 - 8) - (0x206b + 4)` = `0x2000` = 8192. (3) Write `00 00 20 00` at `0x2067`; `cmp` against the original should report no difference. (4) Pillow may or may not complain; the lesson is to verify pixels, not trust "OK". Trust the by-hand route, because its checks (CRC, expected size, `cmp`) are independent of the decoder you are testing.

> [!question] Transfer: a file whose resync finds zero `IDAT` hits  
> You run the resync script on an unknown PNG-signature file and the tag list is empty. Name the conclusion, the wrong hypothesis it kills, and your next action.
>
> > [!check]- Answer & Why  
> > Conclusion: the pixel data is gone or the tag bytes are damaged; there is nothing to decompress. It kills the hypothesis "the length is just wrong; resync will rescue the image". The stop condition you wrote down in advance fires: re-triage with the fixed order (head `xxd`, strings, entropy, tail). Do not keep tweaking the chunk walker; extraction of anything hidden is outside this chunk list.

### Retention Anchors

**Decision triggers:**

- A chunk's `8 + length + 4` exceeds the bytes left → the length is false; resync by tags.
- zlib says `incorrect data check` or a viewer shows wrong pixels → suspect a boundary, not the pixels.
- No `IDAT` hit after resync → stop and re-triage.

**Invariants:**

- The CRC covers type plus data, not the length, so a bad length leaves a valid CRC on the data.
- `IDAT` data runs from `tag+4` to `next_tag-8`.
- All `IDAT` payloads join into **one** zlib stream; the first alone gave 119,944 of 281,970 bytes with `eof = False`.
- Expected raw size = `height × (1 + width × bytes_per_pixel)`; here 281,970.

**Common error traps:**

- Off-by-four on the tag (8196 instead of 8192) → caught by the walker on re-run.
- Trusting `file(1)` or a library "OK" as proof → compare against an independent check.
- Assuming an `IEND` always exists → use end-of-file as the boundary.

**Spiral links:** ch05.it01 (minimal edit and validate loop) → Step 5; ch04.it01 (chunk walking) → Step 1; ch03.it03 (zlib frames, streaming decompress) → faded example.

**Related Topics:** PngSuite corrupt files (`xcsn0g01.png`, `xdtn0g01.png`; [Unverified] names), ch05.it01, ch04.it01, ch03.it03.

**Next Steps:** Time yourself on the exit problem, with and without a tool, and log both in your solve log. Then continue to ch06.it01 (The Peel Loop: Identify, Decode, Re-Identify in Chains and Timed Integration).

## Chapter 5 Synthesis: Repair: Mislabelled, Corrupt and Truncated Files

Every repair in this chapter follows the same loop: triage, make the smallest justified change, then validate with a check that is independent of the tool you used. The four units differ in what the evidence points to, not in that loop.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Suspect file"] --> B["Triage: file, xxd first 8 bytes, chunk walker"]
  B --> C{"First 8 bytes match spec?"}
  C -->|"yes"| D["Rename only. cmp proves bytes unchanged"]
  C -->|"no"| E{"Trailer intact? IEND at the end"}
  E -->|"yes"| F["Corrupt: same-length header patch, conv=notrunc"]
  E -->|"no"| G["Truncated: decode the prefix you have"]
  D --> H{"Walker result"}
  F --> H
  H -->|"IHDR only BAD, CRC bytes intact"| I["CRC oracle: search the changed field, stored CRC is the target"]
  H -->|"length false or walker stops early"| J["Resync by tags: IDAT data is tag+4 to next_tag-8"]
  H -->|"all chunks OK"| K["Validate content separately"]
  I --> K
  J --> K
  G --> K
  K --> L["Independent check: walker, expected raw size, flag regex"]
  F -. "3 patches and file says data" .-> J
  I -. "no hit up to 65,535" .-> B
  G -. "first 1 KB fails to decode" .-> M["Re-triage frame type: ch03.it03"]
```

**Reading the map:** the first 8 bytes decide whether you rename or patch. The walker then decides whether the damage is in a field (CRC oracle) or in the chunk table (resync). A missing tail sends you down the truncation path. Every path ends at an independent check, never at a tool saying "OK".

### Side-by-Side Discrimination Table

| Move | Use when | Evidence that justifies it | Must preserve | Failure mode if misapplied |
| --- | --- | --- | --- | --- |
| **Rename only** (it01) | First 8 bytes already match the spec | `xxd` shows the correct signature and the walker is clean | Every byte (`cmp` shows no difference) | Believing a fixed extension means a fixed file. A structural break remains. |
| **Header patch** (it01) | First 8 bytes wrong, trailer (`IEND`) intact | Signature mismatch, and the walker finds chunks after the header | File length (`conv=notrunc`, same-length slice) | Rewriting instead of repairing, or guessing bytes the spec does not define. |
| **CRC oracle** (it02) | IHDR is the only BAD chunk and the stored CRC looks intact | `computed` ≠ `expected` on IHDR only | The stored CRC (it is the target, never the thing you edit) | Calling the file unrecoverable. Patching the CRC to turn the tool green. Blaming width because the picture looks skewed. |
| **Tag resync** (it04) | A chunk's `8 + length + 4` exceeds the bytes left, or zlib says `incorrect data check` | A false length field. The data CRC is still valid because the CRC does not cover the length. | The IDAT payload bytes (tag+4 to next_tag-8) | Decompressing only the first IDAT, off-by-four on the tag, or assuming `IEND` exists. |
| **Truncation recovery** (it03) | The tail is missing (gzip trailer, ZIP central directory, `IEND`) | Stream ends early, `d.eof` is False, and a size field is nonsense | Nothing to patch. Read front to back and keep the prefix. | Expecting to recover lost data. Treating `crc_ok=False` on a partial member as corruption. Trusting `file(1)` sizes. |

**Confusable pairs to remember:**

- **Rename vs. patch:** the bytes are right or they are wrong. `cmp` after a rename must show no difference.
- **CRC oracle vs. resync:** the oracle is for a *field* whose CRC bytes survived. Resync is for a *length* that lies. The CRC does not cover the length, so a bad length leaves a valid CRC.
- **Corrupt vs. truncated:** corrupt files have an intact trailer. Truncated files do not, and their lost region is gone for good.
- **Tool "OK" vs. proof:** `file` and library checks are hints. The walker, the expected raw size and your flag regex have the last word.

### Interleaved Practice Set

> [!question] **Problem 1: Two files, two verdicts**  
> You have two suspects. `note.dat` starts with `89 50 4E 47 0D 0A 1A 0A`. `pic.png` starts with `88 50 4E 47 0D 0A 1A 0A` and ends with the bytes `49 45 4E 44 AE 42 60 82`.  
> For each file, decide *rename* or *patch*. Then give the command (or check) that proves you changed only what you intended. A teammate says "`file` now reports PNG for `pic.png`, so we are done." Respond.

> [!check]- Answer & Why
>
> - **`note.dat`: rename only.** The first 8 bytes already match the PNG spec. After `mv note.dat note.png`, run `cmp` against a saved copy to show the bytes did not change. A rename changes the name, never the bytes.
> - **`pic.png`: corrupt, patch the header.** The first byte is `88` instead of `89`, and the `IEND` trailer is intact, so the file is damaged but not truncated. Patch one byte in place: `echo 89 | xxd -r -p | dd of=pic.png bs=1 count=1 conv=notrunc`. Check that `dd` reports 1 byte copied. Use `xxd -r -p` instead of `printf '\x..'`, which misbehaves under dash. `conv=notrunc` keeps the file the same length.
> - **Teammate's claim:** `file` can say PNG while the structure is broken. Run the chunk walker. It gets the last word.

> [!question] **Problem 2: The skewed picture**  
> After your patch in Problem 1, the walker reports every chunk OK except IHDR: `computed` ≠ `expected`. The CRC bytes look intact. The image previews as skewed, so a colleague says "the width is wrong, and just overwrite the CRC with the computed value so the tool goes green."  
> What do you do instead, how long should it take, and when do you stop?

> [!check]- Answer & Why
>
> - **Do not patch the CRC.** `expected` is the stored value, which makes it your *target*. Overwriting it only silences the tool and hides the damage.
> - **Search the changed field.** Build the 17 bytes the CRC covers (`IHDR` plus the 13 data bytes, not the length). Try each candidate width from 1 to 65,535 and compare its CRC to the stored value. At about 0.17 µs per candidate that is roughly 11 ms. A hit gives you the original width.
> - **"Looks skewed" is not evidence.** Skew suggests width, but the CRC match is the proof.
> - **Stop condition:** no hit up to 65,535 means stop and re-triage the CRC field instead of widening the search blindly.
> - **Validate separately.** A match proves header bytes only. Decompress the IDAT data and check the length against `height × (1 + width × bytes_per_pixel)`.

> [!question] **Problem 3: Three patches in, still `data`**  
> A different file: `file` says `data`, and your walker stops early. You have already made three header patches and nothing improved. The walker's last line says one chunk needs `8 + length + 4` bytes but fewer remain. `zlib.decompressobj().decompress()` on the first IDAT's payload returns 119,944 bytes with `eof = False`. The image is expected to be 281,970 raw bytes.  
> What is your next move, and what mistakes will you avoid?

> [!check]- Answer & Why
>
> - **Stop patching.** Three patches plus `data` plus an early-stopping walker means you are out of it01 scope. Move to resync (ch05.it04).
> - **Diagnosis:** the length field is false. The data CRC is still valid because the CRC covers type plus data, not the length, so you must locate chunks by their tags instead of by length.
> - **Resync:** search for every `IDAT` tag. Each payload runs from `tag+4` to `next_tag-8`, since the 8 bytes before the next tag are the previous CRC and the next length. For the last chunk, use end-of-file if there is no `IEND`.
> - **Join all IDAT payloads into one zlib stream.** The 119,944 bytes with `eof = False` came from decoding only the first one.
> - **Validate** against the expected raw size of 281,970 bytes (`height × (1 + width × bytes_per_pixel)`). Do not accept `file(1)` or a library "OK" as proof.
> - **Traps:** an off-by-four on the tag (8196 instead of 8192) is caught when you re-run the walker. Do not assume `IEND` exists.

> [!question] **Problem 4: The half-downloaded ZIP**  
> A ZIP transfer was cut at 70%. There is no central directory (`50 4B 01 02`) and no end record (`50 4B 05 06`). The first local header (`50 4B 03 04`) has flag bit 3 (`0x08`) set, so its sizes read as zero. The flag format is known, and you decode the member's raw DEFLATE stream with `zlib.decompressobj(wbits=-15)`.  
> How do you locate the data? What results are *expected* rather than alarming? What counts as success? When do you stop?

> [!check]- Answer & Why
>
> - **Locate the data:** the local header is 30 fixed bytes, then the name, then the extra field, then the data. Compute `30 + name_len + extra_len` from that header. You cannot jump by `csize`, because bit 3 zeroed it.
> - **Decode:** feed the bytes to `decompressobj(wbits=-15)` (raw DEFLATE for ZIP, whereas gzip uses `wbits=31`). DEFLATE reads front to back, so a cut stream yields an exact prefix of the output.
> - **Expected, not alarming:** `d.eof` is False, and `crc_ok=False` on the deliberately partial member. The central directory only indexes what the local headers already say, so losing it loses checks, not data.
> - **Success** is your flag-format regex matching the recovered output, not a valid CRC.
> - **Boundary:** if the flag was in the lost 30%, no tool can return it.
> - **Stop and re-triage** if the first 1 KB fails to decode. The break is early or the frame is wrong, so go back to ch03.it03. Silent zero output means too little input, while an error plus zero output means a wrong frame.

### Novel Transfer Challenge

> [!question] **A format you have not repaired before: the WAV that stops early**  
> You get `clip.bin`, 480,044 bytes long. Its first 12 bytes are `52 49 46 46 xx xx xx xx 57 41 56 45` (`RIFF`, a 4-byte size, `WAVE`). The `RIFF` size field says 1,920,036, and the `data` chunk size field at offset 40 says 1,920,000. Audio players play the start of the clip and then stop. The file is 16-bit mono, so each sample is 2 bytes. The WAV format has **no CRC** anywhere. A teammate suggests searching for the "right" values with a checksum oracle, and another suggests re-encoding the audio with a repair tool.
>
> Using only ideas from this chapter, state your triage, what you would change (if anything), what you would not, and how you decide you are done.

> [!check]- Answer & Why
>
> - **Triage:** `RIFF…WAVE` matches the spec, so this is a **rename-only** case (`.bin` → `.wav`). Prove it with `cmp`. A wrong extension was never the real problem.
> - **Diagnosis:** the file is **truncated**, not corrupt. It is 480,044 bytes against a claimed 1,920,044 (1,920,036 + 8), so the sizes describe the original file, not the one you have. This is the same pattern as `file(1)` reading random bytes as a gzip ISIZE after truncation: after damage, never trust a size field.
> - **No oracle available:** with no CRC there is nothing to search against, so the "checksum oracle" idea does not transfer. The idea that does transfer is that you need an independent target, and here the target is arithmetic from the spec. For the canonical 44-byte header, `data` size is file length − 44 = 480,000, and `RIFF` size is file length − 8 = 480,036. Both are derived from the spec, not guessed, and 480,000 is a multiple of 2 bytes per sample.
> - **Minimal edit:** if a tool needs sane headers, patch only those two 4-byte fields, same length, with `conv=notrunc` (or a same-length `bytearray` slice). The tail audio is gone and no patch brings it back. Re-encoding rewrites the whole file, which breaks "repair is not rewriting". If you only need the samples, read 480,000 bytes from offset 44 and leave the header alone.
> - **Done when:** an independent check passes. The size fields equal the file length arithmetic, and the audio decodes through its full length without errors. A player that merely opens the file is a hint, not proof.
> - **Scope guard:** if the header is not the plain 44-byte layout, so extra chunks you cannot account for from the spec, you must guess to proceed. That means you have left this chapter's scope, so stop and re-triage.


# Chains and Timed Integration

## The Peel Loop: Identify, Decode, Re-Identify

## The Peel Loop: Identify, Decode, Re-Identify

### Advance Organizer

**Goal.** Write, from a blank file, a loop of about 30 lines that does four things to a wrapped blob. It identifies the outermost layer, removes it, identifies the result again, and stops on rules you wrote down in advance. It logs every layer.

**Refreshers (one sentence each):**

- **Triage (ch01.it03):** `xxd` the head, run `strings`, measure entropy, check the tail, and you know what a blob is before you decode anything.
- **Hex (ch02.it01):** two characters per byte.
- **Base64 (ch02.it02):** 3 bytes become 4 six-bit characters, and `=` records the input length mod 3.
- **Base32 (ch02.it03):** 5 bits per character, alphabet `A–Z2–7`, padded to a multiple of 8.
- **Frames (ch03.it03):** gzip `1F 8B`, zlib `78 xx`, bz2 `BZh`, xz `FD 37 7A 58 5A 00`.
- **Archives (ch03.it04):** tar bundles and compressors shrink, so they are separate layers, and `ustar` sits at offset 257.

**Timebox for a novice: 60 minutes.** That is 15 to type the loop, 10 to run chains A and B, 10 for hand-vs-tool, 10 for the faded example, and 15 for the exit check. **Stop and re-triage if** depth exceeds 12, or if a layer produces no recognisable fingerprint. Write that rule down before you start.

```bash
# Base image: Ubuntu 24.04.5 LTS, the only environment I could execute in.
# This is NOT your pinned Debian-stable / Kali-rolling lab. Re-run `dpkg -s <pkg>` there and re-record versions;
# compressed lengths and hashes below can differ on other versions.
# Observed: python3 3.12.3 · coreutils 9.4-3ubuntu6.3 (base64, base32, sha256sum) · xxd 2:9.1.0016-1ubuntu7.20
#           gzip 1.12-1ubuntu3.2 · bzip2 1.0.8-5.1ubuntu0.1 · xz-utils 5.6.1+really5.4.5-1ubuntu0.4
#           tar 1.35+dfsg-3ubuntu0.4 · file-5.45 (from `file --version`)
# Everything here is free software; nothing licensed or hardware-bound is needed.
```

> [!note] Provenance  
> The retired public artifacts this unit targets are picoCTF 2019 **"like1000"** and **"Matryoshka doll"**. I could not download them in this session, because the sandbox network allowlist excludes picoCTF hosts. No output below is attributed to them.
>
> My recollection of their shape is `[Unverified]`. "like1000" is a tar nested about 1000 deep. "Matryoshka doll" is an image with an archive appended, which holds another such image.
>
> Your homework is to fetch both from the picoCTF archive or a mirror, record `sha256sum` before touching them, and run your loop.
>
> Every log below comes from a lab chain built by the commands shown. The payload is a canary string I made up, `CTF{lab_canary_not_a_real_flag}`, which exercises the stop condition. It is not a flag from any competition.

> [!question] Entry Prediction  
> A teammate says: "Chains always decode in the standard order (hex, then base64, then gunzip), and you're done when the output looks readable."
>
> You have two lab blobs. `chainA.hex` is 716 characters, all lowercase hex digits. `chainB.b32` is 208 characters and starts `D6FQQAAA…`.
>
> 1. Would a fixed-order script solve both?
> 2. Where would a loop that stops at "printable ASCII" stop on `chainA.hex`?

> [!check]- Answer & Why
>
> 1. **No.** The observed order for A is hex, zlib, base32, bz2, base64, xz, tar, gzip (8 peels). For B it is base32, gzip, base64, hex, gzip (5 peels). The builder of a chain picks the order, so no fixed order can be right in general.
> 2. **At depth 0, having decoded nothing.** I checked every layer of A: depths 0, 2 and 4 are pure printable ASCII. Text encodings are printable by design, so "readable" tells you about the encoding, not about the payload.

### Conceptual Why + Worked Example

**The loop.** Every layer you remove leaves a new unknown blob. So each pass re-runs the first two triage steps (head bytes, then signature) on the new blob. This is outermost-first peeling from ch03.it04, with the blob re-identified each time.

**Decision 1: dispatch on signature first, alphabet second.**

- Compressor frames have fixed leading bytes, so a signature match is strong evidence.
- Text encodings have no signature. Only an alphabet and a length rule identify them, so those rows come after.

**Decision 2: reject "try every decoder and keep whatever doesn't raise."** Lenient decoders accept junk. The failed path below shows this on real bytes.

**Decision 3: write the stop conditions before you start.**

1. A flag-format regex matches.
2. The blob is printable text and no fingerprint row fires.
3. The blob is unknown, high-entropy residue.

The depth guard (12) is not a fourth stop. It is a re-triage trigger.

| Row | Fingerprint | Python | CLI | Base64 tell (observed) |
| --- | --- | --- | --- | --- |
| gzip | `1F 8B` at 0 | `gzip.decompress` | `gzip -dc` | `H4sI` |
| zlib | `78 01`/`78 9C`/`78 DA` | `zlib.decompress` | (use Python) | `eJ` (`eJxz`) |
| bz2 | `BZh` | `bz2.decompress` | `bzip2 -dc` | `QlpoO` (`QlpoOTFB`) |
| xz | `FD 37 7A 58 5A 00` | `lzma.decompress` | `xz -dc` | `/Td6WFoA` |
| tar | `ustar` at 257 | `tarfile` | `tar -xf` | none (inside another layer) |
| hex | `[0-9a-f]+`, even length | `binascii.unhexlify` | `xxd -r -p` | n/a |
| base32 | `[A-Z2-7]+=*`, length % 8 = 0 | `base64.b32decode` | `base32 -d` | n/a |
| base64 | `[A-Za-z0-9+/]+={0,2}`, length % 4 = 0 | `b64decode(validate=True)` | `base64 -d` | n/a |

Rows are tried top to bottom and the first match wins. That order is a design choice, and Unit 06.02 examines what it costs. The claim here is narrow: for the lab blobs below, it gives the right answer.

Raw DEFLATE has no frame and therefore no row. That is a re-triage trigger, not something to guess at.

```mermaid
flowchart TD
  A[blob b] --> G{depth over 12?}
  G -- yes --> S0[STOP: depth guard, re-triage]
  G -- no --> B{flag regex matches?}
  B -- yes --> S1[STOP: flag-match]
  B -- no --> D{signature row, then alphabet+length row}
  D -- a row fires --> E[decode one layer and log depth, len, sha256]
  E --> A
  D -- no row --> F{all bytes printable?}
  F -- yes --> S2[STOP: printable, no fingerprint]
  F -- no --> S3[STOP: unknown residue, read entropy]
```

**Build the lab chain A.** The payload is wrapped, from the inside out, in gzip, tar, xz, base64, bz2, base32, zlib and hex.

```bash
# Base image: Ubuntu 24.04.5 (versions above)
printf 'CTF{lab_canary_not_a_real_flag}\n' > flag.txt
gzip -n -c flag.txt > flag.txt.gz
tar --format=ustar --mtime='2000-01-01 00:00Z' --owner=0 --group=0 -cf a1.tar flag.txt.gz
xz -c a1.tar > a2.xz;  base64 -w0 a2.xz > a3.b64;  bzip2 -c a3.b64 > a4.bz2;  base32 -w0 a4.bz2 > a5.b32
python3 -c "import zlib,sys;sys.stdout.buffer.write(zlib.compress(open('a5.b32','rb').read()))" > a6.zlib
xxd -p a6.zlib | tr -d '\n' > chainA.hex
sha256sum chainA.hex   # observed: b44ad6dc7cab9ae370e216f71da5a5e5db3d16594e3ac3fbbb52b43764d49171  (716 bytes)
```

**The loop.** I wrote and ran this as `peel.py`, which is 32 lines. A line or two of slack over the 30-line target is fine.

```python
import base64, binascii, bz2, gzip, hashlib, io, lzma, math, re, sys, tarfile, zlib
from collections import Counter
FLAG = re.compile(rb"CTF\{[ -~]{1,64}\}")
def H(b): return -sum(c/len(b)*math.log2(c/len(b)) for c in Counter(b).values()) if b else 0.0
def tar1(b):
    t = tarfile.open(fileobj=io.BytesIO(b)); m = t.getmembers()
    if len(m) != 1 or not m[0].isfile(): raise ValueError("tar is not a single file")
    return t.extractfile(m[0]).read()
RULES = [  # signature rows first, then alphabet+length rows; first match wins
 ("gzip", lambda b: b[:2] == b"\x1f\x8b", gzip.decompress),
 ("zlib", lambda b: b[:2] in (b"\x78\x01", b"\x78\x9c", b"\x78\xda"), zlib.decompress),
 ("bz2",  lambda b: b[:3] == b"BZh", bz2.decompress),
 ("xz",   lambda b: b[:6] == b"\xfd7zXZ\x00", lzma.decompress),
 ("tar",  lambda b: b[257:262] == b"ustar", tar1),
 ("hex",  lambda b: re.fullmatch(rb"[0-9a-f]+", b.strip()) and len(b.strip()) % 2 == 0, lambda b: binascii.unhexlify(b.strip())),
 ("b32",  lambda b: re.fullmatch(rb"[A-Z2-7]+=*", b.strip()) and len(b.strip()) % 8 == 0, lambda b: base64.b32decode(b.strip())),
 ("b64",  lambda b: re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", b.strip()) and len(b.strip()) % 4 == 0, lambda b: base64.b64decode(b.strip(), validate=True)),
]
def peel(b, limit=12):
    for depth in range(limit + 1):
        print(f"{depth:2} len={len(b):4} sha256={hashlib.sha256(b).hexdigest()[:12]}", end="  ")
        if m := FLAG.search(b): print("STOP flag-match:", m.group().decode()); return b
        for name, test, dec in RULES:
            if test(b):
                try: b = dec(b)
                except Exception as e: print(f"STOP {name} decode error: {e}"); return b
                print("->", name); break
        else:
            printable = all(32 <= c < 127 or c in (9, 10, 13) for c in b)
            print("STOP", "printable, no fingerprint" if printable else f"unknown residue H={H(b):.2f}"); return b
    print("STOP depth limit"); return b
if __name__ == "__main__": peel(open(sys.argv[1], "rb").read())
```

`H` is the Shannon entropy formula you were given, $H = -\sum_i p_i \log_2 p_i$, measured in bits per byte. It is used here, not derived.

```text
$ python3 peel.py chainA.hex        # Ubuntu 24.04.5, observed
 0 len= 716 sha256=b44ad6dc7cab  -> hex
 1 len= 358 sha256=64bb465fde38  -> zlib
 2 len= 520 sha256=0899959f8d17  -> b32
 3 len= 321 sha256=7bc79f0bcc9e  -> bz2
 4 len= 296 sha256=63cb2dc4600b  -> b64
 5 len= 220 sha256=cde25d2c79bd  -> xz
 6 len=10240 sha256=475afc3ad952  -> tar
 7 len=  52 sha256=644b172c6a35  -> gzip
 8 len=  32 sha256=ea26303193ed  STOP flag-match: CTF{lab_canary_not_a_real_flag}
```

**The decision at each layer.** Each row names the artifact that triggered it and what was rejected.

| d | Artifact seen | Row fired | Alternatives rejected, and why |
| --- | --- | --- | --- |
| 0 | 716 bytes, all `[0-9a-f]`, even length. The leading bytes are ASCII digits `37 38`. | hex | The five signature rows. `37 38` is not `1F 8B`, `78 xx`, `BZh` or `FD 37…`. |
| 1 | The leading `78` plus a CMF/FLG byte accepted by the zlib row. | zlib | gzip, because the first bytes are not `1F 8B`. |
| 2 | 520 bytes, only `A–Z` and `2–7`, 520 % 8 = 0. | b32 | hex, because there are letters beyond F. |
| 3 | Leading bytes `42 5A 68` (`BZh`). | bz2 | The text rows are never reached, because signature rows come first. |
| 4 | 296 characters including `/` and lowercase, 296 % 4 = 0. | b64 | b32, because `/` and lowercase are outside its alphabet. hex, because of letters beyond F. |
| 5 | `FD 37 7A 58 5A 00`. | xz | None needed. A 6-byte signature is decisive. |
| 6 | 10,240 bytes (20 × 512). `ustar` at offset 257. | tar | None. A tar is identified by its offset-257 signature, not by its start. |
| 7 | 52 bytes starting `1F 8B`. | gzip | None. |
| 8 | The flag regex matches. | STOP | None. Rule 1 fires. |

> [!question] Hand vs tool (do this before reading on)  
> Take the layer-4 blob's first four characters, `/Td6`, and decode them by hand. Then check with `printf '/Td6' | base64 -d | xxd -p`. Time both.
>
> Then do the same for base32 (`D6FQ`) and hex (`1f8b`). Which was faster in each case, and why? Which would you rather rely on in a 3-minute budget?
>
> A note on CyberChef: its Magic operation is free and fine for generating hypotheses. But it is the fluency illusion in tool form, because it can show you a result you cannot reproduce. Any encoding you have not decoded by hand once, you have not learned.

> [!check]- Answer & Why  
> **By hand (base64):**
>
> - `/`=63, `T`=19, `d`=29, `6`=58, so `111111 010011 011101 111010`.
> - Regroup as 8 bits: `11111101 00110111 01111010`, which is `FD 37 7A`.
> - The first 3 bytes of the xz signature.
>
> **By hand (base32):**
>
> - `D`=3, `6`=30, `F`=5, `Q`=16, so `00011 11110 00101 10000`.
> - That gives `00011111 10001011` plus 4 spare bits, which is `1F 8B`.
>
> **By hand (hex):** `1f 8b` is two bytes, one per pair.
>
> **Observed tool output:**
>
> - `printf '/Td6WFoA' | base64 -d | xxd -p` gives `fd377a585a00`.
> - `printf 'D6FQQAAA' | base32 -d | xxd -p` gives `1f8b080000`.
> - `printf 'H4sI' | base64 -d | xxd -p` gives `1f8b08`.
>
> **Which was faster:** the tool, on a first attempt. A hand decode costs 30 to 60 seconds.
>
> **Why hand still wins at speed:** once you know `H4sI` means gzip, `/Td6WFoA` means xz and `D6FQ` means gzip-in-base32, you pick the next row from the first characters. That is no tool call, and it works on a blob too large to paste. Only the hand version gives you those tells.

### Faded Example

Chain D is bz2, then hex, then xz, then base64 (outermost). It is 248 bytes with sha256 prefix `624c2c57a99e72ca`.

```bash
# Base image: Ubuntu 24.04.5 (versions above)
bzip2 -c flag.txt > d1.bz2;  xxd -p d1.bz2 | tr -d '\n' > d2.hex;  xz -c d2.hex > d3.xz;  base64 -w0 d3.xz > chainD.b64
```

Depth 0 is done for you. Fill in depths 1 to 4. The heads are what you would see with `xxd` or `head -c`.

| d | len | head | row / action |
| --- | --- | --- | --- |
| 0 | 248 | `/Td6WFoAAATm` (text, has `/`, 248 % 4 = 0) | b64, with `==` padding |
| 1 | 184 | `FD 37 7A 58 5A 00 00 04` | ? |
| 2 | 142 | `425a68393141` (text) | ? |
| 3 | 71 | `BZh91AY&SYBi` | ? |
| 4 | 32 | `CTF{lab_cana…` | ? |

> [!question] Faded Example
>
> 1. Fill the last column for depths 1 to 4.
> 2. The depth-0 blob decodes to 184 bytes. How many `=` characters end it, and why?

> [!check]- Answer & Why  
> Observed log: `0 len=248 -> b64`, `1 len=184 -> xz`, `2 len=142 -> hex`, `3 len=71 -> bz2`, `4 len=32 STOP flag-match`.
>
> - **Depth 1:** the signature `FD 37 7A 58 5A 00` means xz.
> - **Depth 2:** the xz output is 142 characters of `[0-9a-f]`, which is hex of `42 5A 68 39 31 41…`. That is `BZh91A`, so the next layer is bz2.
> - **Depth 3:** `BZh` means bz2. This is the same bz2 layer that depth 2 spelled out in hex. At depth 3 it is raw bytes, and it fires the bz2 signature row.
> - **Depth 4:** 32 bytes (31 characters plus a newline) match the flag regex, so rule 1 fires.
> - **Padding:** two `=`. The encoder consumes 3 bytes per 4 characters, and 184 = 61 × 3 + 1. A remainder of 1 byte is written as 2 characters plus `==`. (248 characters give 62 groups, 186 byte slots, and 186 − 2 = 184.)

### Boundary Conditions & Failure Modes

**The failed path: "the last step succeeded, so what's left is another layer."** The test blob is 4,096 bytes derived from SHA-256 digests, base64-encoded. Its sha256 is `1d32d3a336005fef…`, and it is 5,464 characters.

```bash
# Base image: Ubuntu 24.04.5 (python3 3.12.3)
python3 - <<'EOF'
import hashlib, base64
out = b"".join(hashlib.sha256(b"lab-seed-%d" % i).digest() for i in range(128))
open("residue.b64", "wb").write(base64.b64encode(out))
EOF
python3 peel.py residue.b64
```

```text
 0 len=5464 sha256=1d32d3a33600  -> b64
 1 len=4096 sha256=75864dd47ec9  STOP unknown residue H=7.95
```

A naive loop tried gzip, zlib, bz2, xz, hex, base32, then `base64.b64decode(b)` with default settings. It kept the first decoder that did not raise, and had no stop rule. Observed:

```text
0 5464B -> 4096B
1 4096B -> 569B
2 569B -> 50B
3 no decoder accepted 50 bytes
```

Python's default `b64decode` silently drops non-alphabet bytes, so "success" on random bytes is cheap. The loop did not run forever here. It halted by luck, once the 50-byte remainder happened to fail all seven decoders. Nothing in its design bounds it, and different bytes would go further.

The evidence that kills the "another layer" hypothesis is the entropy of 7.95 bits per byte, plus no row firing. **The misconception it corrects:** a decoder not raising is not a fingerprint.

**Flag-match can fire on a container.**

- Chain T (the same as A, but the flag is stored in the tar without gzip) stops at depth 6, on the 10,240-byte tar. The flag bytes are visible inside it.
- Chain E (xz, then hex, then gzip, then base32, sha256 `82f6edd52f64…`) stops at depth 3. xz stored the 32-byte input as a literal chunk, so `xxd` shows `CTF{lab_canary_not_a_real_flag}` at offset `0x1f` of an 88-byte blob that still starts `fd37 7a58 5a00`.

Rule 1 is a substring test, so the stop-line payload may still be wrapped. Record it as `stop=flag-match, layer=xz(88B)`. Peel once more if you need the bare bytes.

**Depth guard: a trigger, not a wall.** Build a nested-tar chain, in the shape recalled for like1000 but local:

```bash
# Base image: Ubuntu 24.04.5 (tar 1.35+dfsg-3ubuntu0.4)
gzip -n -c flag.txt > core.gz
T="tar --format=ustar --mtime=2000-01-01T00:00Z --owner=0 --group=0"
$T -cf n0.tar core.gz
for i in $(seq 1 15); do cp n$((i-1)).tar next.tar; echo "filter $i" > filter.txt; $T -cf n$i.tar next.tar filter.txt; done
python3 peel.py n15.tar   # n15.tar: 163,840 bytes, sha256 prefix 691c06438677c3a4
```

```text
 0 len=163840 sha256=691c06438677  STOP tar decode error: tar is not a single file
```

Every level has two members, so the single-member rule stops the loop. This is the re-triage moment. What you see is the same fingerprint at every level (tar), and sizes shrinking by exactly 10,240 bytes per level. That evidence justifies a changed rule and a raised limit. I ran this modified `tar1` with `limit=20`:

```python
def tar1(b):
    t0 = tarfile.open(fileobj=io.BytesIO(b))
    for m0 in t0.getmembers():
        d0 = t0.extractfile(m0).read()
        if d0[257:262] == b"ustar" or d0[:2] == b"\x1f\x8b": return d0
    t = tarfile.open(fileobj=io.BytesIO(b)); m = t.getmembers()
    if len(m) != 1 or not m[0].isfile(): raise ValueError("tar is not a single file")
    return t.extractfile(m[0]).read()
```

Observed log: depths 0 to 15 are `-> tar` (163,840 down to 10,240 bytes). Depth 16 is `len=52 -> gzip`. Depth 17 is `len=32 STOP flag-match`.

**Other places it breaks:**

- **A signature that is not at offset 0.** The rows only test offset 0, apart from tar's 257. An archive appended behind an image, the shape I recall for Matryoshka doll `[Unverified]`, is invisible to this loop. I did not run that case. Stop and go back to tail inspection and signature-scan carving.
- **Raw DEFLATE.** It has no frame and no row, so the loop reports residue or printable. Re-triage.
- **A fingerprint with no row.** For example, a format outside the table. Same response.

### Exit Check (Unassisted Problem & Transfer)

**Part 1: from a blank file.** Close this page. Write your peel loop without looking above, then run it on this blob, which is 116 characters with sha256 `627b3e9e4ce29e885155669956d90e2dda4def3489fa73e3311a8d8182101c73`:

```text
QlpoOTFBWSZTWdBI2nAAAA4JAH7gPwAgAFRT9UZNqaaBFP9JqahtNQtCdKbsHi+fIyRRphl1Pgu8iugTwZEjFTh6FZ+eXVBEZQDE/F3JFOFCQ0EjacA=
```

Your loop should produce a log with depth, length and a sha256 prefix per layer. Timebox: 15 minutes to write the loop, then 3 minutes to produce the log.

> [!question] Exit Check, Part 1
>
> 1. What is the full layer order, and what stop fires?
> 2. Before running anything, state from the first characters what the outer layer is and which row you expect next.

> [!check]- Answer & Why  
> Observed (Ubuntu 24.04.5, `peel.py`):
>
> 
>
```text
 0 len= 116 sha256=627b3e9e4ce2  -> b64
 1 len=  86 sha256=ec5f64c6e98f  -> bz2
 2 len=  80 sha256=cf1534c071a9  -> hex
 3 len=  40 sha256=e12715deea7f  -> zlib
 4 len=  32 sha256=ea26303193ed  STOP flag-match: CTF{lab_canary_not_a_real_flag}
```
>
> - **From the head:** `QlpoO` is the base64 tell for `BZh9`, and the single `=` at the end fits base64. So the outer row is b64, and the next row is bz2.
> - **Order:** base64, bz2, hex, zlib. Rule 1 (flag regex) fires at depth 4.
> - **Hex layer:** the bz2 output is 80 characters of `[0-9a-f]`, which is a 40-byte zlib stream (`78 9c…`).
> - **Why it works:** every row was chosen from the artifact. Nothing was tried blindly.

**Part 2: transfer.** Build `n15.tar` with the commands above and run your unmodified loop on it. Then diagnose.

> [!question] Exit Check, Part 2
>
> 1. What does your loop print?
> 2. Which two things do you change, and what evidence justifies each?
> 3. Which part of the like1000 or Matryoshka doll task would still defeat your loop, and which earlier tool covers it?

> [!check]- Answer & Why
>
> 1. `STOP tar decode error: tar is not a single file` at depth 0. This is a rule mismatch, not a data problem.
> 2. **Change 1: the tar rule.** Each level has two members, a nested tar and a `filter.txt`. Choose the member that carries a known fingerprint. **Change 2: the depth limit.** Raise it deliberately, for example to 20, because every level showed the same fingerprint and the sizes shrank by exactly 10,240 bytes. The depth-12 trigger asks you to re-triage, and this evidence is the re-triage result. Write down the new limit. With both changes the observed run reaches the flag at depth 17 (see the log above).
> 3. A signature that is not at offset 0, such as an archive appended behind an image. The rows only test offset 0 (tar's 257 aside). For that you need the tail inspection and signature-scan carving from the earlier chapters, then the loop on the carved bytes.

### Retention Anchors

**Decision triggers:**

- New blob: look at the head. A signature row fires first. If none does, test the alphabet and length rows.
- Every pass logs depth, length and a sha256 prefix, so you can retrace.
- Write the stop conditions and the re-triage trigger before the first command.
- A blob that is printable text with no row firing: stop.
- Entropy near 8 and no row firing: stop.
- Depth over 12 or no fingerprint: stop and re-triage.

**Invariants:**

- Order is read from the artifact, never assumed. Chains A and B used different orders with the same code.
- A readable result is not a stop. Hex, base32 and base64 layers are all printable.
- Success is a fingerprint match, not a decoder that failed to raise an error.
- The flag test is a substring test and can fire on a container.
- You decoded each text encoding by hand once. A tool's guess is not understanding.

**Error traps:**

- Using `b64decode` without `validate=True` on residue.
- A loop with no depth guard and no entropy check.
- Trusting a hash or length from another version's run. Re-record on your pinned image.
- Using the table order as if it were proven in general. Unit 06.02 tests it.

## Ambiguity, Order and Backtracking

## Ambiguity, Order and Backtracking

### Advance Organizer

**Where you are.** Chapter 6 chains single decoders into a full solve. Last unit (**The Peel Loop**) gave you the loop: identify, decode, re-identify, stop at a flag-format match. That loop assumed every re-identification had one answer. This unit covers what to do when it has two or more.

**Refresher on your two prerequisites.**

- The peel loop removes the outermost layer, then re-reads the result as a fresh unknown.
- ROT13 is a keyless transform. Single-byte XOR is keyed, with 256 candidate keys you can check exhaustively against a crib (a known fragment of the expected plaintext, such as a magic number or a flag prefix).

**Problem solved.** A hex string is also a legal base64 string, because `0-9a-f` is a subset of the base64 alphabet. Decoding by the wrong rule succeeds mechanically and returns garbage. You need a way to rank candidates, a way to abandon a branch, and a limit on how long you keep trying.

**Three new ideas (nothing else is new here):**

1. **Ambiguous fingerprints.** One string can pass several alphabet-and-length tests.
2. **Backtracking with a budget.** Try the best-ranked candidate, and if it yields no fingerprint, return to the last fork and try the next, within a fixed depth and call count.
3. **A failed decode is evidence.** Its output (printable ratio, leftover length, shape) tells you what the layer was *not*, and sometimes what it was.

> [!note] Provenance and environment (read before running anything)
>
> - **Artifact.** picoCTF 2026, General Skills, "MultiCode". The event ran in March 2026. The blob below is quoted in a public writeup (`zenn.dev/juck28/articles/d206bef05496d8`). Flags are per-instance: a second public writeup shows a different flag for the same challenge. [Unverified] whether the challenge is currently listed in picoGym, so confirm retired status before assigning it as a graded exercise.
> - **Where I ran it.** Ubuntu 24.04.5 LTS container with `coreutils 9.4-3ubuntu6.3` (`base64`, `tr`), `xxd 2:9.1.0016-1ubuntu7.20` and `python3 3.12.3`. Your lab image is Debian stable. [Unverified] on Debian: I did not run it there. These tools behave the same for what we use, so check the version lines with `dpkg -s coreutils xxd` and diff your output against the blocks below.
> - **Free equivalents.** Everything here uses stock command-line tools. Nothing needs a licensed tool or hardware.

> [!question] Entry Prediction  
> The blob below is 100 characters, ends in `=`, and uses only letters, digits and `+/`. You decode it once with `base64 -d` and get a 74-character string made only of `0-9a-f`.
>
> **Predict:** What are the *two* decoders you could legitimately apply to that 74-character string next, and which one would you try first? What would you look at in the *output* to know you picked wrong?

> [!check]- Answer & Why  
> The two candidates are **hex** and **base64**. Both alphabets accept the string. Base32 is out: its standard alphabet is uppercase `A–Z` plus `2–7`, and your string has lowercase letters and the digits 0, 1, 8 and 9.
>
> Try **hex** first. Two fit signals favour it:
>
> 1. The length is even (74), which hex requires.
> 2. All 74 characters fall in a 16-character subset of base64's 64-character alphabet. If those characters were base64 of ordinary data, landing in that small subset every time would be wildly unlikely, so the subset itself points to hex.
>
> A wrong pick shows in the output: a low **printable ratio** (the share of bytes in `0x20–0x7e`), no flag-format match, and no recognisable magic number. This is evidence, not proof. You will measure it below.

### Concrete-to-Abstract Model

**Concrete: the real blob and its first layer.** Source blob (picoCTF 2026 MultiCode, as quoted in the public writeup):

```
NjM3NjcwNjI1MDQ3NTMyNTM3NDI2MTcyNjY2NzcyNzE1ZjcyNjE3MDMwNzE3NjYxNzQ1ZjczNzM2ZjM2NzA2ZTZlMzIyNTM3NDQ=
```

Run on the Ubuntu 24.04 container above. Observed output follows each command.

```bash
printf '%s' 'NjM3NjcwNj...NDQ=' > blob.txt     # paste the full blob; shown shortened here
base64 -d blob.txt > l1.bin; echo "rc=$?"; cat l1.bin
```

```
rc=0
637670625047532537426172666772715f72617030717661745f73736f36706e6e32253744
```

Fingerprint tests I ran on both layers (observed):

| Layer | Length | mod 4 | Base64 alphabet | Hex alphabet | Base32 alphabet |
| --- | --- | --- | --- | --- | --- |
| L0 (the blob) | 100 | 0 | **yes** | no | no |
| L1 (after one decode) | 74 | 2 | **yes** | **yes** (even length) | no |

L0 is unambiguous. L1 is the first fork: **two** decoders accept it.

**Representational: the fork as a tree.**

```mermaid
graph TD
  L0["L0: 100 chars, base64 alphabet only"] -->|"base64 -d (1 candidate)"| L1["L1: 74 chars, 0-9a-f"]
  L1 -->|"rank 1: hex, even length, 16-char subset"| L2["L2: 37 bytes, all printable"]
  L1 -->|"rank 2: base64"| X1["55 bytes, printable 13 of 55 = 0.24, DEAD"]
  L2 -->|"rank 1: percent-decode"| L3["cvpbPGS{arfgrq_rap0qvat_sso6pnn2}"]
  L2 -->|"rank 2: ROT13 first"| X2["picoCTF%7Onested_enc0ding_ffb6caa2%7Q, no flag match, DEAD"]
  L3 -->|"ROT13"| F["picoCTF{nested_enc0ding_ffb6caa2} flag regex match, STOP"]
```

**Abstract: the invariants.**

- **I1.** A fingerprint test is *necessary*, not sufficient. Passing the alphabet test means a decoder can run, not that it should.
- **I2.** Rank candidates by fit (length rule, alphabet, subset tightness, then the printable ratio of the output), and try the best first.
- **I3.** A branch is dead when its output has no fingerprint: no magic number, low printable ratio, or a wrong-length remainder. Backtrack to the last fork.
- **I4.** Search is bounded by a **depth cap** (say 8 layers) and a **call budget** (say 30 decoder calls). A spent budget means stop and re-triage: restart from the raw bytes with a *different* hypothesis, not a bigger search.

### Worked → Faded Practice + Misconception Repair

#### Worked example: kill the wrong branch with evidence

**Decision.** At L1 you have two candidates, hex and base64. Alternatives rejected for now: base32, because lowercase and the digits 0, 1, 8, 9 break its alphabet. Exhaustive trying of every decoder at every layer, because it has no stopping rule and grows with depth. You pursue the rank-1 candidate (hex) but first spend a few calls on rank 2, because the rank-2 output is cheap evidence about what L1 is *not*.

**Step 1: run the wrong branch on purpose.** L1 has length 74, and 74 mod 4 is 2, so strict base64 wants `==` padding. Strict GNU `base64 -d` complains but still writes output:

```bash
base64 -d l1.bin > wrong.bin; echo "rc=$?"; wc -c < wrong.bin; xxd wrong.bin | head -4
```

```
base64: invalid input
rc=1
55
00000000: eb7e faef 4eb6 e74e 3be7 7db9 dfbe 36eb  .~..N..N;.}...6.
00000010: 5ef6 ebae bbef 6ef5 e5fe f6eb 5ef4 df4e  ^.....n.....^..N
00000020: f5ef aeb5 ef8e 5fef 7ef7 e9fd faef 4e9e  ......_.~.....N.
00000030: e9ed f6db 9dfb e3                        .......
```

**Step 2: score the output as evidence.** Padding the missing `==` in Python (`base64.b64decode(b + b'==')`) gives the same 55 bytes. Measured:

```
printable ratio: 13/55 = 0.24
entropy bits/byte: 4.83
flag regex match: False
```

**Step 3: read the evidence, including the trap.**

- Printable ratio 0.24 means three of every four bytes are non-printable. That is a strong kill.
- Entropy 4.83 sits *inside* the 4–5 "English text" band you learned. Entropy alone would **not** have killed this branch.
- Why entropy misleads here: with only 55 bytes you can see at most 55 distinct values, so the measurement is bounded by $\log_2 55 \approx 5.78$ bits no matter what. The entropy bands from the triage unit assume a reasonably large sample. For short outputs, trust the printable ratio and the shape over entropy.

**Step 4: take the rank-1 branch and re-identify.** Hex decode:

```bash
xxd -r -p l1.bin > l2.bin; cat l2.bin; echo
```

```
cvpbPGS%7Barfgrq_rap0qvat_sso6pnn2%7D
```

Now every byte is printable, but the flag-format regex (`picoCTF\{...\}`) still does not match, so the stop condition is **not** met. Two things in the text are fingerprints: `%7B` and `%7D` are percent-encoding, and the letters `cvpbPGS` look like a rotated `picoCTF`. Rotating `c→p, v→i, p→c, b→o` by hand confirms the first four letters.

#### Hand decode once, tool decode once (required for every encoding)

**By hand: the first base64 group of L0, `NjM3`.**

1. Alphabet indices (A–Z is 0–25, a–z is 26–51, 0–9 is 52–61): N=13, j=35, M=12, 3=55.
2. As six-bit groups: `001101 100011 001100 110111`.
3. Regroup the 24 bits into bytes: `00110110 00110011 00110111` = `0x36 0x33 0x37` = ASCII `6 3 7`.

Verified with the tool: `base64.b64decode('NjM3')` gives `b'637'`. The tool output continues the same way as L1's first digits, `637...`.

**Recognition shortcut (verified):** ASCII digits `0x30–0x39` begin with six-bit groups `001100`, `001101` or `001110`, which are the letters **M, N, O**. A base64 string starting with `M`, `N` or `O` is plausibly the encoding of text that starts with digits, which is the hex-inside-base64 smell. This is a hint for ranking, not a proof.

> [!question] Faded step: say which was faster and why  
> You decoded `NjM3` by hand (about a minute, a lot of bit-shuffling) and the whole blob by tool (one command). Which was faster *for this blob*, and name one situation where the by-hand skill still wins.

> [!check]- Answer & Why  
> The tool wins on volume: 100 characters took one command and one line of output, while by hand you do about 25 groups of that arithmetic. By-hand wins when a **prefix is enough**: the first three characters `NjM` already told you "starts with ASCII digit characters, probably hex inside". That is a ranking decision you can make in two seconds with no tool, and it chooses which tool to run. The hand skill is what lets you *rank* candidates; the tool only executes the one you picked.

#### Faded practice: a second real artifact (picoCTF 2024 "interencdec")

A public writeup shows layer 1 decoding to a Python-style `b'...'` wrapper around a base64 string. The wrapper text is part of the data, not part of the encoding.

```bash
printf '%s' "b'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ=='" | base64 -d > /dev/null; echo "rc=$?"
printf '%s' 'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ==' | base64 -d
```

```
base64: invalid input
rc=1
wpjvJAM{jhlzhy_k3jy9wa3k_i204hkj6}
```

> [!question] Faded step  
> (a) What did the `invalid input` error from the wrapped string tell you? (b) The final string is not a flag yet. What does its *shape* tell you about the next layer, and which crib confirms it?

> [!check]- Answer & Why  
> (a) Characters outside the base64 alphabet (`b`, `'`, and the quotes) are present. The error is itself evidence: **strip the wrapper, don't switch decoders.** A failed decode with a specific complaint points at the exact bytes that broke the rule.
>
> (b) The braces, underscores and digits survive intact and only the letters look wrong, so this is a letter-for-letter transform, not another base. The crib `picoCTF` against `wpjvJAM` gives a letter difference of **7, 7, 7, 7, 7, 7, 7** (mod 26) at every position. A constant difference means a rotation by a fixed amount, the same family as ROT13 with a different shift. Applying the reverse shift gives the flag, consistent with the public writeup.

#### Misconception repair

**Refuted: "the first plausible-looking decode is the right one."** Apply ROT13 to L2 *before* percent-decoding (observed):

```
picoCTF%7Onested_enc0ding_ffb6caa2%7Q
```

This looks excellent: it starts with `picoCTF` and the rest is readable. But ROT13 also rotated the `B` in `%7B` to `O` and the `D` in `%7D` to `Q`, corrupting the percent escapes. The flag regex does not match (`False` in my run), so a plausible-looking output failed the stop condition. The correct order, percent-decode and then ROT13, produced `picoCTF{nested_enc0ding_ffb6caa2}`. A later branch yielding the flag-format match is what kills "first ASCII wins."

> [!question] Retrieval: why order matters  
> Without running anything: L2 contains both `%7B`-style escapes and rotated letters. Why does ROT13 applied *before* percent-decoding fail the stop condition, even though its output starts with `picoCTF`?

> [!check]- Answer & Why  
> ROT13 rotates **every** letter, including the hex digits that are letters inside an escape. `%7B` becomes `%7O` (B is 1, plus 13 is 14, which is O) and `%7D` becomes `%7Q` (D is 3, plus 13 is 16, which is Q). `O` and `Q` are not hex digits, so the escapes can no longer decode to `{` and `}`, and the flag regex needs literal braces. The deeper reason is layering: percent-encoding is the outer layer here, so it must be removed first, and only then does the rotation touch pure text. A readable prefix shows that *part* of the output is right, not that the layer order is.

**Refuted: "more layers always means a harder encoding, not just repetition."** Seven layers of repeated base64 are only repetition. Hardness comes from **branching and breaks in the chain**. Compare, on the same inner blob (observed):

| Chain | Decode #1 output fits base64 alphabet? | Next step |
| --- | --- | --- |
| `b64(b64(x))` | yes | just decode again |
| `b64(xor(b64(x)))` | **no** (first bytes `1b 3f 18 66`) | the fingerprint is broken, so you need a keyed search |

The XOR variant uses my chosen demo key `0x55` on the real MultiCode blob: a constructed demonstration, not a challenge value. Searching all 256 keys and keeping those whose output fits the base64 alphabet returned exactly one key, `0x55`. That search cost **256 candidate tests plus 1 decode**, which is why a break in the chain is expensive and a long repetition is cheap.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does a base64 of a base64 differ, in practice, from a base64 with a single-byte XOR in between? Answer in terms of fingerprints and search cost.

> [!check]- Answer & Why  
> Plain base64 maps bytes into a 64-character alphabet, so its *output is again in that alphabet*: the next layer's fingerprint is intact and you decode again for the cost of one call. A single-byte XOR changes each byte, so the intermediate bytes leave the alphabet (`1b 3f 18 66...`), the fingerprint is destroyed, and you must search 256 keys scored by a crib (here, "fits the base64 alphabet"). Same number of base64 layers, very different cost.

> [!question] Novel application: make the budget decision  
> You receive an unknown blob. L0 decodes as base64 to a string of 50 characters using `0-9a-f`. Hex decode gives 25 bytes with printable ratio 0.19. Base64 decode gives 37 bytes with printable ratio 0.97 and a leading `PK` signature check failing, but the text reads "wvbp..." in the first four characters. You have spent 28 of 30 decoder calls. What do you do, and what would you NOT do?

> [!check]- Answer & Why  
> Hex is dead (0.19 printable), and the base64 branch is the live one: a 0.97 printable ratio on 37 bytes is strong evidence of a letter-for-letter transform, and the lowercase prefix is a rotation candidate (compare the crib you expect). You have **2 calls left**, so do not widen the search. Spend one call applying the rotation implied by your crib and test the flag regex. If it misses, the budget rule applies: stop, write down what died (hex branch by printable ratio) and restart from the raw bytes with a fresh hypothesis. Do **not** keep trying more decoders at the same fork past the budget, and do not trust the 0.97 ratio as "this is plaintext."

> [!question] One-line ledger for each encoding in this unit  
> For base64, hex, percent-encoding and ROT13 on the MultiCode blob, you decoded each once by hand and once by tool. In one sentence each, state which was faster and why.

> [!check]- Answer & Why  
> Expected shape: base64 (hand: slow, 6-bit regrouping per 4 characters; tool: instant, so the tool wins on volume); hex (hand: fast and readable via the ASCII table, close to a tie for short prefixes); percent-encoding (hand: fast, `%7B` is `{` after one lookup, tool no faster); ROT13 (hand: fast per letter and gives the crib check, tool is `tr` in one line, so the tool wins on volume). The reason to write it down: the hand pass is what produced the ranking signals (M/N/O prefix, `%7B`, `cvpb→pico`) that told you *which* tool to run.

### Retention Anchors

**Core primitives**

- A fingerprint test tells you a decoder *can* run; the output tells you whether it *should* have.
- Rank candidates by length rule, alphabet, subset tightness, and the printable ratio of the output.
- M/N/O leading a base64 string suggests digit text, a hex-in-base64 smell (verified arithmetic).

**Causal edges**

- Hex is a subset of the base64 alphabet, so hex strings are always also valid base64 alphabet strings, hence the fork.
- Base64 output stays in its alphabet, so repetition is cheap; XOR in between leaves the alphabet, so a keyed search (256 keys) is forced.
- Order matters: ROT13 before percent-decoding rotated `B` to `O` inside `%7B` and corrupted the escape.
- A short output caps entropy (about 5.78 bits for 55 bytes), so entropy alone can pass a bad branch.

**Boundary conditions**

- **Stop and re-triage if:** 30 decoder calls are spent, or depth passes 8 layers, or 10 minutes pass without a new fingerprint. Then restart from raw bytes with a *new* hypothesis.
- **Realistic novice timebox:** about 50 minutes for this unit; about 10 minutes for the MultiCode chain once you have the ranking habit.
- A matching flag regex, printable text, or an unknown high-entropy residue ends the loop.
- The next unit, **Tools as Verifiers** (ch06.it03), runs this same chain through a tool and audits it against your hand-derived ranking.

## Tools as Verifiers: CyberChef Magic Audit

## Tools as Verifiers: CyberChef Magic Audit

### Advance Organizer

**Where you are.** Chapter 6 (Chains and Timed Integration), unit 27 of 29. You can already peel layers in a loop (ch06.it01: identify, decode, re-identify) and back out of a wrong guess (ch06.it02). Both skills were done by hand, with `xxd`, `strings` and short Python.

**The problem this unit solves.** CyberChef is a free, open-source web tool that chains decoding steps ("operations") into a "recipe". Its **Magic** operation tries many decoders on your input and suggests which ones make the output look like something. It is fast, and it is dangerous for a beginner. If you paste an unknown blob into Magic first, you get an answer without having fingerprinted anything. That is the *fluency illusion*: the answer feels understood because it appeared quickly.

**The rule for this unit: the tool verifies or speeds up decodes you already understand.** It never goes first.

**Tool label.** CyberChef is free (Apache 2.0). Run it offline from a GitHub release: download the zip from `github.com/gchq/CyberChef/releases`, unzip it, and open the HTML file in a browser. Record the release tag you used. Secondary sources report v11.5.0 from 18 Sep 2026 [Unverified: I could not confirm this against the official releases page].

**Timebox: 40 minutes** for a novice. Stop and re-triage if your prediction and Magic disagree on layer 1. Re-inspect with `xxd` *before* deciding who is wrong.

> [!question] Entry Prediction  
> Below is the first line of a real retired challenge, DawgCTF 2020 "Onion" (a 100 MB file of nested encodings; this is the prefix quoted in a public writeup). Before running anything, write down what layer 1 is and how long its output will be.
>
> `4e4755304e7a55314d7a41305a5464684e54557a4d54526b4e3245304d544d774e5745314e4459304e6a67305a5455304e`

> [!check]- Answer & Why  
> **Layer 1 is hex, and the output is 49 bytes.**
>
> - The string is 98 characters long, which is even, and every character is in `[0-9a-f]`. That is the hex fingerprint.
> - Hex uses 2 characters per byte, so 98 characters give $98/2 = 49$ bytes.
> - This string is also made only of base64 alphabet characters, so a base64 reading is possible. The real test is whether the output is meaningful, and the next sections do that test.

### Concrete-to-Abstract Model

**Concrete: the real layers.** These are measured, not estimated. They come from my peel script, run in a container (Ubuntu 24.04.5, Python 3.12.3). That is not your Debian or Kali lab image. The code is plain standard library, so I expect the same output there [Inference]. Confirm it with `dpkg -s python3` and record the version.

```bash
python3 /tmp/peel.py     # the script is reproduced in the next section
```

```text
layer 1: len= 98 printable-ratio {'hex': 1.0, 'b64': 0.14} -> hex
layer 2: len= 49 printable-ratio {'hex': None, 'b64': 1.0} -> b64
layer 3: len= 36 printable-ratio {'hex': 1.0, 'b64': 0.15} -> hex
layer 4: len= 18 printable-ratio {'hex': None, 'b64': 1.0} -> b64
layer 5: len= 12 printable-ratio {'hex': 1.0, 'b64': 0.11} -> hex
```

**Representational: the structure.**

```mermaid
flowchart LR
  P["Predict: write recipe + expected length per layer"] --> H["Hand decode (xxd / python)"]
  H --> T["Run the tool: your recipe, then Magic"]
  T --> D{"Intermediate bytes at each layer identical?"}
  D -- yes --> L["Log: prediction score, hand time, tool time"]
  D -- "no, layer 1" --> R["Stop. Re-run xxd on the blob. Decide who is wrong."]
  D -- "no, later layer" --> R2["Diff the first differing layer"]
```

**Abstract: the invariant.** A decode is *understood* when you can predict each layer's type and length before running anything. Lengths follow fixed rules:

- Hex halves the length: $n \to n/2$.
- Base64 multiplies by three quarters: $n \to 3n/4$, minus any padding.

Magic is a **heuristic search**. It tries decoders and scores the outputs, so it can confirm a prediction. It cannot tell you why the answer is right.

### Worked → Faded Practice + Misconception Repair

**Worked example, with the decision shown.** The first 3 layers of the Onion prefix:

| Layer | Artifact that triggers the choice | Rejected alternative | Why rejected |
| --- | --- | --- | --- |
| 1 | 98 chars, even, all `[0-9a-f]` | Base64 | Reading it as base64 needs `==` that was never there. The output starts `e1ee3be79df4…`, and its printable ratio is 0.14 |
| 2 | 49 chars, odd, `[A-Za-z0-9]` only | Hex | An odd length cannot be hex |
| 3 | 36 chars, even, all `[0-9a-f]`, and 36 is a multiple of 4 | Base64 | **Both readings are legal.** Hex gives printable ratio 1.0 and base64 gives 0.15. The output decides |

Layer 3 is a failed path. The wrong hypothesis is "valid alphabet and length means base64". The evidence that kills it is the 0.15 printable ratio. This is the misconception behind trusting a fingerprint without checking the output.

The peel script, so the table is reproducible:

```python
import base64, binascii, re
s = b"4e4755304e7a55314d7a41305a5464684e54557a4d54526b4e3245304d544d774e5745314e4459304e6a67305a5455304e"
def printable(b): return sum(0x20 <= c <= 0x7e for c in b) / max(len(b), 1)
def as_hex(t):
    t = t[: len(t) // 2 * 2]
    return binascii.unhexlify(t) if re.fullmatch(rb'[0-9a-fA-F]*', t) else None
def as_b64(t):
    t = t[: len(t) // 4 * 4]            # excerpt is cut mid-group: drop the partial group
    return base64.b64decode(t) if re.fullmatch(rb'[A-Za-z0-9+/]*', t) else None
for layer in range(1, 6):
    cands = {n: f(s) for n, f in (("hex", as_hex), ("b64", as_b64))}
    row = {n: (None if v is None else round(printable(v), 2)) for n, v in cands.items()}
    best = max((n for n in cands if cands[n] is not None), key=lambda n: printable(cands[n]))
    print(f"layer {layer}: len={len(s):>3} printable-ratio {row} -> {best}")
    s = cands[best]
```

The `// 4 * 4` trim exists only because the public excerpt is cut mid-group. A whole file would not need it.

**The audit step you run yourself.** I have not run Magic, so I show no Magic output. In CyberChef, do this:

1. Paste the 98-character line.
2. Build your own recipe with `From Hex`, `From Base64`, `From Hex`.
3. Compare each intermediate with the table above.
4. Only then add `Magic` as a separate recipe and note what it suggests.

Magic has a **Depth** argument. Check its help text in your release. If your chain is longer than Depth, a single run cannot finish it [Inference from the argument's description].

> [!question] Faded Step  
> Public writeup, USC CTF Fall (a finished event; the exact date is [Unverified]). The blob is `Q3liMHJne01jQ2FydGh5fSA=`. Using only the fingerprint rules, predict (a) the encoding, (b) the decoded byte count, and (c) whether you expect the last byte to be printable.

> [!check]- Answer & Why  
> **(a)** Base64. The alphabet is `[A-Za-z0-9]`, the length is 24 (a multiple of 4), and it ends in one `=`.
>
> **(b)** 17 bytes. There are 6 groups of 4 characters. Five full groups give 15 bytes. The last group has one pad character, so it gives 2 bytes. $15 + 2 = 17$. One `=` means the input length was $\equiv 2 \pmod 3$.
>
> **(c)** The last byte is `0x20`, a space, so it is printable.
>
> **Observed** (Ubuntu 24.04.5, `xxd 2:9.1.0016-1ubuntu7.20`, from `printf '%s' 'Q3li…SA=' | base64 -d | xxd`):
>
> 
>
```text
00000000: 4379 6230 7267 7b4d 6343 6172 7468 797d  Cyb0rg{McCarthy}
00000010: 20
```
>
> The flag-format regex stops the loop at `Cyb0rg{…}`. The trailing space is real. A tool that trims whitespace would hide it from you. That is one reason to look at the bytes.
>
> The writeup says the original was encoded twice, and I only have the inner layer here. The "two Base64 layers" claim is therefore unverified in this unit.

**Misconception repair.**

- **"If Magic solves it, I understand the decode."** Not so. The Onion layer 3 string accepts two decoders, and only the output separates them. A tool that picks one for you removes exactly the decision you are training. If you can't say why hex beat base64 there, you didn't understand the layer.
- **"Magic is more reliable than manual fingerprinting."** Not so. Magic can fail when:
  - the chain is longer than its depth;
  - the alphabet is ambiguous (hex is also a legal base64 alphabet, as in the Onion layers);
  - a layer is keyed, so no keyless decoder can score a result [Inference].

  The risky habit is trusting Magic's top suggestion without checking the intermediate bytes.

**Hand-vs-tool speed ledger.** Fill this in across the whole arc. Don't skip the "why" column, because it is where the learning is.

| Encoding | Hand method | Hand time | CyberChef recipe | Tool time | Faster? Why? |
| --- | --- | --- | --- | --- | --- |
| Hex (Onion L1) | `bytes.fromhex` | ___ | `From Hex` | ___ | ___ |
| Base64 (Onion L2) | `base64.b64decode` | ___ | `From Base64` | ___ | ___ |
| ROT13 (see note) | `tr 'A-Za-z' 'N-ZA-Mn-za-m'` | ___ | `ROT13` | ___ | ___ |
| Base32, XOR, gzip | your own retired sample | ___ | ___ | ___ | ___ |

ROT13 note: the ciphertext `cvpbPGS{abg_gbb_onq_bs_n_ceboyrz}` is recalled from picoCTF 2019 "13" [Unverified: not re-fetched this session]. The `tr` command above decodes it to `picoCTF{not_too_bad_of_a_problem}`. That output matches the flag format, which is the check.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Continue the peel  
> Layer 3 of the Onion prefix is `NGU0NzU1MzA0ZTdhNT` (18 characters). With no tool, write the next two layers (type and result) and say what the 18 → 12 change tells you.

> [!check]- Answer & Why
>
> - 18 characters is not a multiple of 4. The excerpt is cut, so drop the partial group and keep 16 characters. The alphabet is base64, so decode.
> - 16 base64 characters give $16 \times 3/4 = 12$ bytes, namely `4e4755304e7a`.
> - That is 12 characters of `[0-9a-f]`, so it is hex. It decodes to 6 bytes, `NGU0Nz`.
> - The shrink at each step (hex ÷2, base64 ×3/4) is your length-prediction check. A step that does not shrink this way is the signal to re-inspect with `xxd`.

> [!question] Exit Check 2: Transfer  
> A writeup of picoCTF 2026 "multicode" reports that Magic found the stack `From Base64 → From Hex → URL Decode → ROT13`. The writeup does not publish the input, so I can't reproduce it here. You get an unknown blob from a similar challenge. Name your first move, one situation where Magic fails, and what you do when your prediction and Magic disagree on layer 1.

> [!check]- Answer & Why
>
> - **First move:** fingerprint it by hand (alphabet, length, `xxd` head) and write a recipe and expected lengths *before* using Magic.
> - **A failure case:** the real chain is longer than Magic's depth, or a layer is keyed so nothing keyless scores it.
> - **On a layer-1 disagreement:** stop, re-run `xxd` on the raw bytes, and decide who is wrong from the evidence. A tool being confident is not evidence.
> - Using the tool as a verifier rather than an oracle is what the unit's decision rule requires.

### Retention Anchors

- **Primitives:** Magic is a heuristic search. A predict-then-verify log scores your prediction before the tool runs. The speed ledger records hand time against tool time for every encoding.
- **Causal edges:** an ambiguous fingerprint (hex is also a legal base64 alphabet) needs output evidence to resolve it. A prediction made before the tool gives the tool something to be checked against.
- **Boundary conditions:** Magic can fail when the chain exceeds its depth, the alphabet is ambiguous, or a layer is keyed. If your prediction and Magic disagree on layer 1, stop and re-inspect with `xxd` first.
- **Provenance:** every real artifact here comes from a public writeup of a finished event. Only the commands I actually ran have their output shown. Anything I did not run, including Magic itself, is for you to run and record.

## Timed Triage Drill, Version 2

## Timed Triage Drill, Version 2

### Advance Organizer

**Goal.** Given an unknown blob, state its true type and structure in 3 minutes using only byte-level inspection. If the blob is layered or damaged, unwind it and repair it enough to get at the payload.

**You already have these tools** (one-sentence refreshers):

- **Triage order (ch01.it03):** `xxd` the head, `strings`, entropy, then the tail.
- **Carving (ch04.it04):** scan the whole blob for signatures, then cut with `dd` using the format's own length fields.
- **Streaming recovery (ch05.it03):** a damaged stream still yields its prefix, and a CRC that no longer matches pinpoints the changed field.
- **Ambiguity and order (ch06.it02):** a fingerprint can fit more than one encoding, so peel one layer, re-identify, and backtrack under a budget.

**New in this unit** (three things):

1. One integrated decision tree.
2. Per-step time budgets that sum to 180 seconds.
3. A re-triage trigger log: what you saw, which hypothesis died.

**When it applies.** Use it whenever you meet an unlabelled or untrusted blob in a jeopardy-style (CTF) challenge and the clock is running.

> **Lab record (read once, then trust it).**
>
> - **Observed on:** Ubuntu 24.04.5 authoring sandbox, shell `dash` unless noted.
> - **Your lab image** is Debian stable or Kali-rolling. Expect the same output shapes, and record your own versions with `dpkg -s <pkg>` [Unverified: byte-identical output across the two images].
> - **Versions observed:** `xxd 2:9.1.0016-1ubuntu7.20`, `file 1:5.45-3build1`, `binutils 2.42-4ubuntu2.10` (provides `strings`), `gzip 1.12-1ubuntu3.2`, `coreutils 9.4-3ubuntu6.3` (provides `base64`, `dd`), Python 3.12.3.
> - **Artifacts.** The sandbox has no network, so I could not pull from a retired-challenge archive. The worked and faded examples use two real, publicly distributed sample files from the `git` package (`1:2.43.0-1ubuntu7.4`): `/usr/share/gitweb/static/git-favicon.png` and `git-logo.png`. I damaged and wrapped them myself to build the chains, and I say so each time. Your five-drill ladder (see Retention Anchors) uses blobs from your course's retired-challenge set.
> - **Licensed or hardware tools:** none needed. Everything below is free.

#### The integrated decision tree

Each branch is chosen by an artifact you can see, not by a guess.

```mermaid
flowchart TD
  A["Blob arrives. Start clock."] --> B["S1 Signature: xxd head + file"]
  B -->|"magic matches a container or compressor"| P["S6 Peel: remove outer layer, re-run S1"]
  B -->|"no magic, all printable"| C["S2 Alphabet + length fingerprint"]
  B -->|"no magic, not printable"| D["S3 Entropy"]
  C -->|"hex or base32 or base64 rule fits"| P
  C -->|"no rule fits"| D
  D -->|"near 8, flat"| X["Unknown residue: log it, stop"]
  D -->|"spiky or lower"| E["S4 Tail: trailing bytes after the logical end?"]
  E -->|"yes: more signatures inside"| F["S5 Carve with dd using length fields"]
  E -->|"no"| G["S7 Parse and repair"]
  F --> P
  P -->|"known magic again"| P
  P -->|"parser rejects or CRC bad"| G
  G -->|"parser accepts"| H["S8 State type + structure, log"]
  A -.->|"2 steps over budget in a row, or a hypothesis dies"| R["Re-triage: write the log line, go back to S1"]
```

### Entry Prediction

> [!question] Entry Prediction  
> You are handed a 175-byte file named `blob`. Every byte is printable and the entropy tool reports **5.49 bits/byte**. A teammate reasons: "Unreadable text with mid-high entropy means a keyed cipher, so I'll brute-force single-byte XOR and keep the key whose output scores the highest printable ratio." Predict what the 256-key search will show, and say whether that evidence can confirm or kill the teammate's hypothesis.

> [!check]- Answer & Why  
> **Observed:** key `0x00` (no change at all) scored **1.00** printable, and key `0x07` also scored **1.00**. The best key tied with "do nothing".  
> **Why:** the scoring test asks whether the output is printable, but the input already is. XOR with a small key moves printable bytes to other printable bytes, so the score cannot discriminate.  
> **Lesson:** a scoring function only works if the *input* fails it. Printable-ratio scoring on text-armoured data is meaningless. The right first move was the alphabet fingerprint, which you will see below.

### Conceptual Why + Worked Example

#### Why the procedure is shaped this way

- **Cheap, high-information checks come first.** The first 8 bytes and the tail identify most formats. Entropy bands (English text about 4–5 bits/byte, compressed or encrypted near 8) separate "text-armoured" from "packed".
- **Each layer hides the next layer's signature.** Peel one layer, re-identify, repeat. Never guess two layers ahead.
- **Parsers are checksum-gated, so a damaged file tells you where it is damaged.** Repair means the *fewest* bytes that make the parser accept the file.
- **Time budgets exist because the failure mode is sunk cost.** When a step's budget is spent, you record what you saw and move on. You do not dig deeper.

#### Per-step budgets (sum = 180 s)

| Step | Action | Budget |
| --- | --- | --- |
| S1 | `xxd | head`, `file` | 25 s |
| S2 | `strings`, alphabet + length fingerprint | 20 s |
| S3 | Entropy | 15 s |
| S4 | Tail | 15 s |
| S5 | Signature scan / carve | 15 s |
| S6 | Peel loop (about 20 s per layer) | 40 s |
| S7 | Parse and repair | 40 s |
| S8 | State type and structure, write log | 10 s |

**Novice timebox:** 10 minutes on a first drill, shrinking to 3 minutes by drill five. **Stop and re-triage if two steps in a row exceed their budget.**

#### Worked example: one blob, three layers, one damaged field

**Setup (my construction, from the real `git-favicon.png`).** I changed one IHDR field and wrapped the file as gzip, then Base64:

```sh
# dash, Ubuntu 24.04.5 sandbox; python3 3.12.3, gzip 1.12, coreutils 9.4
# Source file: 115 bytes, observed `file` output: PNG image data, 16 x 16, 2-bit colormap, non-interlaced
# Tamper: the IHDR height 16 becomes 25 (low byte only), then gzip -n -9, then base64
gzip -n -9 -c mangled.png > m.gz && base64 m.gz > blob.txt
```

Observed `ls -l`: `blob.txt` is 175 bytes across 3 lines. You never see the setup in a real drill, only the blob. Now run the drill, with the reason beside each step.

**S1: Signature.**

```sh
xxd blob.txt | head -3
```

Observed first line: `48 34 73 49 41 41 41 41 41 41 41 43 41 2b 73 4d H4sIAAAAAAACA+sM`.

- **Reasoning:** no magic number. Every byte is in the printable range 0x20–0x7e. The alphabet looks like Base64, so go to S2.
- **Alternatives rejected:** `file` on this text was not needed. A "text" verdict says nothing about *which* text.

**S2: Alphabet + length fingerprint.**

```sh
tr -d '\n' < blob.txt | grep -Eq '^[A-Za-z0-9+/]+=*$' && echo "base64 alphabet OK"
tr -d '\n' < blob.txt | wc -c
```

Observed: `base64 alphabet OK`, and `172` characters.

- 172 is a multiple of 4, and the trailing `=` (the last observed line ends `...HMAAAA=`) encodes a remainder of input length mod 3.
- **Hex rejected:** `grep -Eq '^[0-9a-fA-F]+$'` printed `not hex`. The string contains `H`, `s`, `+`.
- **Base32 rejected:** it has lowercase letters, and base32 uses A–Z and 2–7.

**S3: Entropy** (using the given formula, `ent.py`, which prints distinct byte values and bits per byte).

Observed: `175 bytes, 59 distinct values, 5.49 bits/byte`.

- A 64-character alphabet caps entropy at 6 bits/byte. 5.49 on 175 samples is consistent with Base64 text, not with packed data near 8.
- **Cipher hypothesis killed here** (see the Entry Prediction).

**S4: Tail.**

```sh
tail -c 16 blob.txt | xxd
```

Observed: `4145 4165 6264 7361 484d 4141 4141 3d0a AEAebdsaHMAAAA=.`.

- Only the `=` pad and a newline follow the data. No appended bytes. Carve not needed.

**S5: Signature scan** (done on the decoded layers below). Observed on the final PNG: `PNG [0]`, `ZIP []`, `gzip []`, `JPEG []`. One signature, at offset 0, so nothing is embedded.

**S6: Peel, hand then tool.**

*By hand (first 4 Base64 characters `H4sI`):*

| char | index | 6 bits |
| --- | --- | --- |
| H | 7 | 000111 |
| 4 | 56 | 111000 |
| s | 44 | 101100 |
| I | 8 | 001000 |

Concatenated: `000111 111000 101100 001000`. Regroup in 8s: `00011111 10001011 00001000` = `1F 8B 08`.

*By tool:*

```sh
base64 -d blob.txt > l1.bin; xxd l1.bin | head -2; file l1.bin
```

Observed bytes `1f8b 0800 0000 0000 0203`. `file` reports: `gzip compressed data, max compression, from Unix, original size modulo 2^32 115`. The hand result matches the tool.

The gzip header reads field by field: `1F 8B` magic, CM=`08` (deflate), FLG=`00` (no FNAME), MTIME=`00000000`, XFL=`02`, OS=`03`. The last 8 bytes are `79 b7 6c 68 | 73 00 00 00`: CRC32 then ISIZE, which is `0x73` = 115 bytes (little-endian).

```sh
gzip -dc l1.bin > l2.bin; file l2.bin
```

Observed: `PNG image data, 16 x 25, 2-bit colormap, non-interlaced`. The 115 bytes match ISIZE.

**S7: Parse and repair.** `file` only *reports a guess*. Run the chunk walker (`walk.py`, which checks CRC32 over type + data):

```
off=   8 len=  13 type=IHDR crc=BAD
   w,h = (16, 25)
off=  33 len=   9 type=PLTE crc=OK
off=  54 len=  37 type=IDAT crc=OK
off= 103 len=   0 type=IEND crc=OK
```

- IHDR's CRC fails while all later chunks pass, so the damage is inside the 13 IHDR bytes (a **checksum-gated field**).
- **Brute force over a small domain:** try heights 1–65,535 (65,536 candidates, cheap), recomputing `zlib.crc32(b'IHDR' + ihdr)` each time. Observed: `crc hits: [16]`.
- **Independent check:** inflate the IDAT stream. Observed: 80 bytes. Colour type 3 with bit depth 2 and width 16 is 4 data bytes per row plus 1 filter byte, so 5 bytes per row, and 80 ÷ 5 = **16 rows**.
- **Minimal patch** (note the safe byte-writer: `xxd -r -p`):

```sh
cp l2.bin fixed.png
printf '00000010' | xxd -r -p | dd of=fixed.png bs=1 seek=20 conv=notrunc
file fixed.png; python3 walk.py fixed.png
cmp -l l2.bin fixed.png
```

Observed: `4 bytes copied`; `PNG image data, 16 x 16, 2-bit colormap, non-interlaced`; all four chunks `crc=OK`; `walk ended at 115 of 115`; and `cmp -l` lists exactly **one** differing byte (offset 24, 1-based). `sha256sum` of `fixed.png` starts `1804b48a915671fb`, the same prefix as the original package file.

**S8: Statement.** "Base64 text → gzip → PNG, 16×16, colour type 3 (palette), IHDR height field damaged and repaired by CRC search, cross-checked by inflated IDAT size. No trailing data."

**Re-triage trigger log (this run):**

| Step | What I saw | Hypothesis that died | New hypothesis |
| --- | --- | --- | --- |
| S2/S3 | printable, 59 distinct values, 5.49 bits/byte, Base64 alphabet | "keyed cipher, XOR it" | Base64 text, peel it |
| S7 | `file` says PNG 16×25, but IHDR `crc=BAD` and IDAT inflates to 16 rows | "`file` verdict is trustworthy" | Height field changed, search by CRC |

The wrong first path here is the XOR hypothesis, killed by two numbers rather than by feel.

**Hand-vs-tool ledger (so far).**

| Encoding | By hand | By tool | Which was faster, and why |
| --- | --- | --- | --- |
| Base64 | `H4sI` → `1F 8B 08` | `base64 -d` | Hand is fine for 4 characters and shows *why* the fingerprint holds. For 172 characters the tool wins easily because the regrouping is mechanical. |
| gzip frame | header fields and ISIZE read off | `gzip -dc` | Hand reads the frame in seconds. Decoding the Huffman body by hand is out of scope for a 3-minute budget, so the tool does it. |
| CRC32 | not realistic | `zlib.crc32` | Tool only. |

> **Magic mode is not understanding.** CyberChef's Magic operation is a heuristic search over operations. It tells you *what it found*, not *why*, and a learner who only clicks it cannot name the trigger at a branch. I did not run it here. If you use it, do it only after you have decoded each layer by hand once, and write down which was faster.

### Faded Example

**Setup (my construction, from the real `git-logo.png`, 206 bytes, `file`: `PNG image data, 72 x 27, 8-bit colormap, non-interlaced`):**

```sh
# bash 5 on Ubuntu 24.04.5; gzip 1.12, xxd 2:9.1.0016
S2=/usr/share/gitweb/static/git-logo.png
gzip -n -9 -c $S2 > f.gz                                   # observed: 225 bytes
head -c $(( $(stat -c %s f.gz) - 8 )) f.gz > f_trunc.gz     # cut the 8-byte trailer
xxd -p f_trunc.gz | tr -d '\n' > faded.txt; echo >> faded.txt
```

Observed: `faded.txt` is 435 bytes. It starts `1f8b0800000000000203eb0cf073e7e592e2626060e0f5f4`.

**Step 1 (done for you): fingerprint.** Only `[0-9a-f]`, even length (434 characters), so hex. The observed ambiguity check is useful: `base64 -d faded.txt` exits with `rc=1` *and still* writes 325 bytes that `file` labels `data` at 6.40 bits/byte. Hex is also a valid Base64 alphabet, so a decoder that produces output is **not** evidence that it was the right decoder.

**Step 2 (done for you): peel.** `xxd -r -p faded.txt > f1.bin`, then `file f1.bin` reports: `gzip compressed data, max compression, from Unix, original size modulo 2^32 631081`.

> [!question] Faded steps: you fill in 3–5  
> **Step 3.** `gzip -dc f1.bin > f2.bin` prints `gzip: f1.bin: unexpected end of file` with `rc=1`. Is the output file empty? What does the "original size 631081" in the `file` line tell you, and should you trust it?
>
> **Step 4.** Name a second way, other than `gzip -dc`, to get the prefix, and say what the final check (stop condition) is.
>
> **Step 5.** Write your S8 statement and one re-triage log row.

> [!check]- Answer & Why  
> **Step 3.** `f2.bin` is **not** empty: observed 206 bytes, and `file` says `PNG image data, 72 x 27, 8-bit colormap`. The truncation removed only the 8-byte trailer, so the data survived. **Missing gzip trailer does not mean missing data.** The 631081 is meaningless: `file` reads the last 4 bytes of the file as ISIZE, but those bytes are now deflate data (`29 a1 09 00` little-endian = 0x0009a129 = 631081). The real trailer of the untruncated file ends `ce 00 00 00`, i.e. 206.  
> **Step 4.** Streaming decompress: `zlib.decompressobj(-15)` on `f1.bin[10:]` (skip the 10-byte header, raw DEFLATE needs `wbits=-15`). Observed: `206 bytes recovered; eof = True`. Stop condition: parser accepts. The chunk walker showed IHDR `crc=OK`, PLTE `crc=OK`, IDAT `crc=OK`, IEND `crc=OK`, `walk ended at 206 of 206`, and `sha256sum` of `f2.bin` matched the packaged `git-logo.png` (prefix `803d4dfe05979847`).  
> **Step 5.** "Hex text → gzip with the 8-byte trailer missing → PNG 72×27, palette image, intact." Log row: S2 saw printable hex-alphabet text but `base64 -d` also produced output → "Base64" hypothesis died when its output lacked any signature; new hypothesis hex.  
> **Why this works:** each answer ties an observed artifact (non-empty output, a trailer that no longer matches, a parser that accepts every chunk) to the branch it triggers, so you can reuse the reasoning on a blob you have not seen.

### Boundary Conditions & Failure Modes

- **Entropy on tiny samples is unreliable.** The 175-byte blob scored 5.49 with only 59 distinct byte values; that is a sample-size effect as much as a property of the format. Below a few hundred bytes, trust the alphabet and signature checks over the entropy number.
- **`file(1)` reads fixed positions.** On the truncated gzip it read a trailer that was not there and printed a garbage size. Treat its output as a hypothesis to verify, never as the result.
- **Wrong decoder, plausible output.** `base64 -d` on hex text returned `rc=1` yet still wrote bytes. Always check the *signature* of the output, not whether a tool printed something.
- **Shell trap when patching bytes.** In `dash`, `printf '\x00\x00\x00\x10' | dd ...` printed **16 bytes copied**, because `dash` writes the characters literally. `bash` gave 4 bytes. Observed with `wc -c`: `dash` 16, `bash` 4, `xxd -r -p` 4. Use `xxd -r -p` or a Python `bytearray`.
- **Small-domain brute force only.** Searching heights 1–65,535 is 65,536 CRC checks. If *two* IHDR fields were wrong you would face about $2^{32}$ candidates (one 32-bit field) or worse, so you need independent evidence, such as the inflated IDAT size, to pin one field first.
- **Budget traps.** If S1 and S2 both run over budget, that is your re-triage trigger. Writing it down and restarting at S1 is the plan working, not the plan failing.
- **Unknown high-entropy residue** is a valid stop condition. Log it and move on.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Rebuild the worked-example blob yourself on your lab image (use the Setup commands, writing `mangled.png` with a Python `bytearray` that sets the IHDR height field to 25). Then, **with a visible clock**, run S1–S8 on `blob.txt` without looking at this unit. Write: (a) the trigger artifact at each branch, (b) one alternative you rejected and why, (c) your re-triage log, and (d) a completed hand-vs-tool ledger row for the **hex** layer of the faded example, stating which was faster.

> [!check]- Answer & Why  
> **(a)** S1: no magic, printable. S2: Base64 alphabet + length 172 (multiple of 4) + `=`. S3: 5.49 bits/byte, capped below 6. S4: only `=` and newline after the data. S6: `1F 8B` after Base64 decode, then PNG signature. S7: IHDR `crc=BAD`, IDAT inflates to 16 rows.  
> **(b)** Any of: XOR brute force (printable-ratio scoring cannot discriminate); hex (the string contains `H`, `s`, `+`); trusting `file`'s "16 x 25" (CRC fails).  
> **(c)** Two rows as in the worked example's log.  
> **(d)** Hex by hand: `1f` → `0001 1111`, `8b` → `1000 1011`, so `1F 8B`, fast for two bytes and it names the gzip signature. For 217 bytes the tool (`xxd -r -p`) wins because the conversion is purely mechanical. Hand wins only when it is the *fingerprint* you want.  
> **Why this is the check:** it forces the trigger-to-branch mapping from memory, not from a recipe.

> [!question] Transfer  
> A different blob: its `strings` output is empty, `xxd | head` shows `50 4B 03 04`, the tail shows `50 4B 05 06` near the end, and there are two extra `1F 8B` signatures in the middle of the file. Which branch of the tree do you take first, what would you carve with, and which wrong first hypothesis would cost you the most time?

> [!check]- Answer & Why  
> **Branch:** S1 gives a ZIP at offset 0 (local file header `50 4B 03 04`) with the end-of-central-directory record (`50 4B 05 06`) near the end, so the outer layer is a ZIP. Peel it, then re-identify. The two interior `1F 8B` hits are either gzip members inside it or coincidental bytes.  
> **Carve:** only after S4/S5, using the format's own length fields (ZIP header sizes, gzip trailer), not by guessing boundaries with `dd`.  
> **Costliest wrong hypothesis:** "the interior `1F 8B` means the whole file is gzip". A signature is a leading-bytes claim, and a hit in the middle of a file proves nothing alone. The clock-and-log rule says: give it its S5 budget, then move on.  
> **Why:** the outer container's signature at offset 0 and its end record near the tail fix the structure. Interior hits are evidence about contents, not about the outer type.

### Retention Anchors

**Decision triggers.**

| You see | Branch |
| --- | --- |
| Magic at offset 0 | S6: peel, re-run S1 |
| All printable, no magic | S2: alphabet + length rule |
| `[0-9a-f]` only, even length | hex |
| `A–Z a–z 0–9 + /`, length multiple of 4, `=` pad | Base64 |
| `A–Z 2–7`, multiple of 8, `=` pad | Base32 |
| Entropy near 8, flat | Unknown residue: log and stop |
| Bytes after the logical end | S5: carve by length fields |
| Parser rejects or CRC bad | S7: minimal edit, validate by parser |
| Two steps in a row over budget, or a hypothesis dies | Re-triage: log, restart at S1 |

**Invariants.**

- The type lives in the bytes, not the name or the `file` verdict.
- Peel one layer at a time and re-identify after each.
- A CRC that fails points at the changed field.
- Minimal edit: change the fewest bytes (here, exactly one).

**Common error traps.**

- *"Speed comes from memorising recipes."* Refuted: the clock is beaten by the table above, which maps an artifact to a branch, and by cutting off sunk cost.
- *"Re-triage means I failed."* Refuted: it is the planned response to a dead hypothesis, and the log row is the product.
- Trusting a tool that printed output on the wrong guess.
- Scoring printable ratio on text-armoured data.
- Digging past a step's budget.

> [!question] Retrieval prompt  
> A blob is 434 characters of only `[0-9a-f]`. `base64 -d` exits non-zero but still writes bytes. Which branch of the table applies, and what is your evidence?

> [!check]- Answer & Why  
> **Branch:** hex, then S6: peel and re-run S1.  
> **Evidence:** the alphabet is `[0-9a-f]` and the length is even.  
> **Why:** hex digits are also valid Base64 characters, so a decoder that writes output is not evidence it was the right one. Confirm by decoding with `xxd -r -p` and checking that the result starts with a real signature such as `1F 8B`.

**Five-drill ladder.** Run five unseen blobs from your retired-challenge set, each with a visible clock and a trigger log. Novice target: 10 minutes on drill one, 3 minutes by drill five. Each drill ends with either a type-and-structure statement or a logged re-triage.

**Next:** ch06.it05, the unaided end-to-end transfer.

## Unaided End-to-End Transfer

## Unaided End-to-End Transfer

### Advance Organizer

**Where you are.** This is the last unit of Chapter 6 and of CTF 01. Earlier units taught each skill alone. This one checks whether you can produce them together, on blobs you haven't seen, with nothing to look up.

**Four prerequisites, one sentence each:**

- **Timed Triage Drill v2 (ch06.it04):** you ran the fixed order of `head | xxd`, `strings`, entropy, `tail` under a clock, with a stop-and-re-triage trigger written down first.
- **Checksum as Oracle (ch05.it02):** a CRC32 that stops matching points at the field you changed, and brute-forcing a small domain until it matches recovers that field.
- **Resync on Damaged Chunk Tables (ch05.it04):** when a length field is wrong, search forward for the next known tag (`IDAT`, `IEND`) instead of trusting it.
- **Tools as Verifiers (ch06.it03):** CyberChef's magic mode is a heuristic search, so its output has to be confirmed by a parser or the flag regex.

**Refresh rule for this unit.** If any of those felt shaky, re-derive it from a concrete artifact and pass a production check with nothing open. Re-reading the unit text does not count.

**Problem solved.** Drills with notes open measure recognition ("that matches my notes"). Competitions demand retrieval ("which action fits these bytes?"). This unit separates the two.

**Three new ideas:**

1. An *interleaved mixed blob set*: encoded, compressed and damaged blobs in shuffled order.
2. An *error taxonomy* for classifying every miss.
3. A *no-lookup production check* from a blank file and an empty terminal.

**Timebox:** 90 minutes in two sessions, one day apart. **Stop and re-triage if** two misses share a root cause. Then revisit that unit's *artifact*, not its text.

> **Provenance.** Offsets, sizes and zip names below come from public writeups of one retired challenge (picoCTF 2021, *Matryoshka doll*, cited inline). I did not run these commands against your copy, so anything not fixed by a format spec is marked **Expected** and you replace it with **Observed** in your log. Writeups quote different flag strings for this challenge (three different flags appear across three writeups). [Inference: flags are per-account], so the flag regex is your stop condition, never a remembered string. [Author | susie | +2](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

> [!question] Entry Prediction  
> You solved Timed Triage Drill v2 with your notes open and felt fast. Tomorrow you get blobs of the same kinds on a blank terminal. Name the *mechanism* by which a notes-open pass can overstate your ability. Then predict which of the four miss classes (wrong fingerprint, wrong layer order, wrong repair, budget) you will log most.

> [!check]- Answer & Why  
> With notes open, the page supplies the mapping from bytes to action, so you only judge whether the bytes look like what the note describes. That is recognition. A blank terminal forces retrieval, and retrieval fails exactly where a mapping was never memorised. The usual first casualties are **wrong fingerprint** (you can't recall that `28 B5 2F FD` is zstd) and **budget** (every lookup you used to skip now costs seconds). Your own log decides, so treat this prediction as a hypothesis to test.

### Concrete-to-Abstract Model

**Concrete case: `dolls.jpg`.** The file is named like a JPEG, but binwalk's scan reports the following.

- A PNG image (594 x 1104) at offset 0, a TIFF-like hit at 3226 (0xC9A), and a ZIP archive starting at 272492 (0x4286C) whose first member is `base_images/2_c.jpg`. [ctftime](https://ctftime.org/writeup/28926)
- A ZIP end-of-archive record at 651612 (0x9F15C) with a 22-byte footer. [ctftime](https://ctftime.org/writeup/28926)
- The recursive extraction tree shows four nested zips, named 4286C, 2DD3B, 1E2D6 and 136DA, with `flag.txt` inside the last. [Inference: binwalk names each zip by its start offset, so these are the carve points.] [github](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

**Representational model:** three overlapping views of one blob.

```mermaid
flowchart TD
  A["Unknown blob"] --> B["T1 head xxd and signature, 20 s"]
  B --> C{"Magic at offset 0 agrees with extension?"}
  C -->|"no: trust the bytes"| D["T2 strings and entropy, 30 s"]
  C -->|"yes"| D
  D --> E["T3 tail inspection, 20 s"]
  E --> F{"Trailing data or EOCD past the logical end?"}
  F -->|"yes"| G["T4 carve using the format's own length or EOCD, 70 s"]
  F -->|"no"| H["T4 peel the outer layer, 70 s"]
  G --> I{"Flag regex matches, 10 s"}
  H --> I
  I -->|"yes"| Z["Done: log time and layers"]
  I -->|"parser rejects"| R["T5 minimal repair then re-run parser, 30 s"]
  I -->|"new layer"| B
  R --> I
```

**Abstract invariant.** Every step is the same four moves: read bytes, match a fingerprint, apply the smallest action, check an oracle (a parser or the flag regex). T1 to T5 plus the oracle check sum to 180 seconds.

**Stop and re-triage if:**

- any step runs past twice its budget,
- one hypothesis dies twice,
- or more than 3 layers remain at 90 seconds. In that case switch from hand-peeling to the dispatch loop in Step 5.

### Worked → Faded Practice + Misconception Repair

#### Setup (record your versions)

```bash
# Base image: debian:stable. Free tools only; no licences needed.
docker run --rm -it -v "$PWD":/w -w /w debian:stable bash
apt-get update && apt-get install -y file xxd binutils unzip python3 binwalk
dpkg -s file xxd binutils unzip python3 binwalk | grep -E '^(Package|Version)'
```

**Observed:** paste your versions. None are quoted here, because I did not execute this in your container. If `binwalk` reports a 3.x version, run `binwalk --help` before using the flags below. [Unverified: its interface changed between major versions.]

#### Step 1: Signature (T1, budget 20 s)

```bash
xxd -l 16 dolls.jpg ; file dolls.jpg
```

**Expected:** the first 8 bytes are `89 50 4E 47 0D 0A 1A 0A`, the PNG magic fixed by the PNG spec.

**Wrong hypothesis H1:** "a JPEG with data hidden after `FF D9`." The evidence that kills it is the magic at offset 0: a JPEG would begin `FF D8`. The misconception it corrects is that the extension tells you the type.

#### Step 2: Tail (T3, budget 20 s)

```bash
tail -c 22 dolls.jpg | xxd
```

**Expected:** the first four bytes are `50 4B 05 06`, the ZIP end-of-central-directory signature, because the footer length is 22 and ZIP readers anchor on this record. A ZIP footer at the end of a PNG means the PNG's logical end is not the file's physical end. Entropy over the whole file can't separate the two layers, since both are mostly deflate data, so tail inspection is the discriminating step.

#### Step 3: Logical end by the format's own lengths (T4, budget 70 s shared)

Why not carve at the TIFF-like hit at 3226? It sits *inside* the PNG's first bytes, and the chunk walker below will show which chunk contains it. We also reject a blind `grep` for `IEND`, because chunk lengths are the authoritative boundary.

```python
import struct, sys
b = open(sys.argv[1], "rb").read()
assert b[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG at offset 0"
pos = 8
while pos + 12 <= len(b):
    (n,) = struct.unpack(">I", b[pos:pos+4])   # 4-byte big-endian length
    t = b[pos+4:pos+8]                          # 4-byte type
    print(pos, n, t.decode("latin1"))
    pos += 12 + n                               # length + type + data + CRC
    if t == b"IEND":
        print("logical end:", pos, "physical end:", len(b), "trailing:", len(b) - pos)
        break
```

**Expected:** `logical end` is at or very near 272492 and `trailing` is positive. **Observed:** record yours, and if the gap isn't 0, say what the gap bytes are.

#### Faded step: carve and sanity-check

> [!question] Faded Step  
> (a) Which exact `tail -c` argument carves the ZIP starting at 0-based offset 272492? (b) Using the offsets above, compute the ZIP region's byte length. Is it plausible next to the 378,954-byte compressed size reported for the member?

> [!check]- Answer & Why  
> (a) `tail -c +272493 dolls.jpg > layer1.zip`. The `+N` form is **1-based**, so you add 1 to the 0-based offset. Skipping the +1 is the classic off-by-one that leaves a `P` missing and a broken archive.  
> (b) The region runs from 272492 to the end of the footer: 651612 + 22 − 272492 = **379,142** bytes. [Inference: assumes the footer is the file's last structure.] Subtracting the compressed size gives 188 bytes of overhead. A one-member zip needs at least a 30-byte local header, a 46-byte central entry, the 19-byte name twice, and the 22-byte footer, which totals 136. 188 ≥ 136, so it's plausible. If the overhead had come out below 136, your offset would have been wrong.

#### Step 5: The peel loop (T4)

```python
import io, re, sys, zipfile
FLAG = re.compile(rb"picoCTF\{[^}\n]{1,80}\}")
data = open(sys.argv[1], "rb").read()
for depth in range(1, 12):
    if FLAG.search(data):
        print("FLAG at depth", depth, FLAG.search(data).group().decode()); break
    try:
        z = zipfile.ZipFile(io.BytesIO(data))   # finds the EOCD from the end
    except zipfile.BadZipFile:
        print("STOP depth", depth, "first 16 bytes:", data[:16].hex()); break
    names = z.namelist()
    print("depth", depth, "outer magic", data[:4].hex(), "->", names)
    data = z.read(names[0])
```

**Expected:** four peel lines, then the flag. The loop works on a PNG-prefixed file because ZIP readers locate the EOCD from the *end* and tolerate prepended bytes. That is the absolute-offsets idea from earlier.

#### Hand vs tool (required ledger)

Run `time binwalk -e -M dolls.jpg`, then log your hand total from Steps 1 to 5.

> [!question] Ledger Prompt  
> Which was faster for your first pass, which was faster once you knew the structure, and why?

> [!check]- Answer & Why  
> **Expected:** the tool wins the first pass for four nested layers, since one command replaces four carve-and-check cycles. By hand, the script wins once written. Neither run tells you *why* a boundary is where it is, and only the chunk walk and the EOCD check do. If binwalk is missing or mis-detects a layer, only your hand path still works. Record your actual times, because your numbers outrank this prediction.

#### Misconception repair

**Wrong hypothesis for the unit:** "I passed the drills, so I'm ready." The refutation is empirical.

- **Day 1:** blobs 1–3 with notes open. Log time per blob.
- **Day 2:** the *same* blobs 1–3 on a blank terminal, then new blobs 4–6.

Day 2 times and misses are the only numbers that count. A large gap between day 1 and day 2 on the *same* blobs proves the notes were doing the retrieving, because the answers are no longer new.

#### The interleaved set (fetch yourself; retired challenges only)

Candidates from picoGym's retired archive: *extensions*, *File types* (2022), *c0rrupt* (2019), *tunn3l v1s10n* (2021) and *Bases* (2019). Pick the sixth by shuffling picoGym's retired Forensics list and taking one you haven't solved. [Unverified: titles and categories are from memory, so confirm each page before starting the clock.] Copy each into `blind/` under shuffled numeric names with no extension, and keep the mapping in a file you don't open until the end.

#### Error taxonomy (classify from the log, not from memory)

| Class | Log evidence | Revisit |
| --- | --- | --- |
| **F** wrong fingerprint | decoded as X; output stayed unrecognisable | fingerprint table, via an artifact |
| **O** wrong layer order | inner decoder run on an outer header | peel-order rule |
| **R** wrong repair | patched more than one field; CRC or parser still rejects | ch05.it02 / ch05.it04 artifact |
| **B** budget | hypothesis was right; clock ran out; trigger never fired | ch06.it04 artifact |

**Solve-log row:** `blob | start | hypothesis | killing evidence | layers | status | class`

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (causal)  
> Why can `zipfile` open `dolls.jpg` even though `file` calls it a PNG, and what does that imply about choosing between "carve first" and "parse directly"?

> [!check]- Answer & Why  
> Parsers differ in where they anchor. PNG readers start at byte 0 and stop at `IEND`. ZIP readers start at the *end* and find the EOCD, then follow offsets, adjusting for prepended bytes. One blob satisfies both, which is a polyglot. So direct parsing is the faster first try, and carving is the fallback when a parser rejects the file or you must inspect the layer as its own file. Choose by whether your oracle (the parser) already accepts the blob.

> [!question] Exit Check 2 (transfer)  
> The Step 5 loop has no entry for zstd. What does it print if a layer begins `28 B5 2F FD`? Which taxonomy class is that miss, and what is the minimal fix?

> [!check]- Answer & Why  
> `zipfile.ZipFile` raises `BadZipFile`, so the loop prints `STOP depth N first 16 bytes:` followed by the hex, which starts `28b52ffd`. That line is the evidence. The class is **F**, a missing fingerprint-dispatch entry, not O or R. The minimal fix is to map that magic to a zstd decoder (CLI `zstd -d`, or a Python module if installed) and re-run. Rewriting the loop would exceed the repair's scope.

### Retention Anchors

**Core primitives.** Magic at offset 0 beats the extension. The tail reveals the physical end. Chunk lengths and the EOCD give the logical end. Peel is identify, decode, re-identify. The flag regex or the parser is the oracle.

**Causal edges.**

- Notes open → recognition, not retrieval → inflated drill results → exposed only by the blank rerun.
- A wrong or missing fingerprint produces unrecognisable output. A wrong layer order produces a decoder error on the outer header.
- A repair beyond one field leaves a CRC or parser mismatch.

**Boundary conditions.**

- Two misses in the same class mean you revisit that unit's artifact, not its text.
- Magic mode and `binwalk` are fast verifiers but never evidence of understanding.
- Hex strings are also valid base32 and base64 alphabets, so order your dispatch and keep a depth and time budget.
- Anything marked **Expected** isn't a result until you log **Observed**.

**Export to CTF 02/03/04/08:** identify by bytes, peel layers, repair minimal bytes, stop by the oracle.

## Chapter 6 Synthesis: Chains and Timed Integration

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Raw bytes: read the head"] --> B{"Signature row fires?"}
  B -->|yes| O["Read layer order from the artifact"]
  B -->|no| C["Test alphabet and length rows"]
  C --> F["Fork: hex also fits the base64 alphabet"]
  F --> R["Rank candidates: length rule, alphabet, subset tightness, output printable ratio"]
  R --> V["Predict first, then run Magic and compare"]
  V -->|layer 1 disagrees| A
  R --> O
  O --> D["Decode one layer"]
  D --> I["Re-identify: new head or alphabet"]
  I -->|printable, no row, alphabet left| X["Keyed layer suspected: 256-key search"]
  X --> D
  I -->|bytes after logical end| E["Carve by length fields: chunk lengths, EOCD"]
  E --> O
  I -->|parser rejects or CRC bad| M["Minimal edit: one field, validate by parser"]
  M --> G["Oracle: flag regex or parser"]
  I --> L["Log depth, length, sha256 prefix"]
  L --> S{"Stop test"}
  S -->|new fingerprint| O
  S -->|oracle agrees| G
  S -->|budget spent or no fingerprint| T["Re-triage: restart from raw bytes, new hypothesis"]
  T --> A
```

### Side-by-Side Discrimination Table

| Pair (A vs B) | Use A when | Use B when | Failure mode if confused | Tell |
| --- | --- | --- | --- | --- |
| Signature row vs alphabet/length row | Magic bytes sit at offset 0 | All printable, no magic | Trusting the extension or the `file` verdict over the bytes | Head bytes decide; the name never does |
| Hex vs Base64 vs Base32 | Hex: only `[0-9a-f]` and even length. Base64: `A–Z a–z 0–9 + /`, length a multiple of 4. Base32: `A–Z 2–7`, length a multiple of 8, `=` pad | Base64 when the alphabet is wider than hex | `base64 -d` runs on hex because hex is always inside the base64 alphabet. Hex fits base32 only in a narrow case: uppercase, digits 2–7 only | A decoder that runs says it can run. The output says whether it should have |
| Decoder success vs fingerprint match | Fingerprint match on the output | Never accept "no error raised" | Stopping or continuing on a decoder that merely did not raise | Rank by length rule, alphabet, subset tightness, printable ratio of output |
| Readable result vs stop | Stop on a flag regex or parser agreement | Keep peeling on printable text that no row fires on, since hex, base32 and base64 layers are all printable | Quitting at the first readable layer | A readable layer still gets re-identified |
| Printable text, no row vs high-entropy residue | Printable and no row fires: stop and log | Entropy near 8 and no row fires: stop and log as unknown residue | Looping with no depth guard or entropy check | Both are stop conditions, not invitations to try more |
| Entropy near 8 vs short output | Long blob: entropy is informative | Short blob: entropy is capped (55 bytes cannot exceed about 5.78 bits) | A short bad branch passes the entropy check | Use printable ratio and signature rows on short outputs |
| Carve (S5) vs repair (S7) | Bytes follow the logical end given by chunk lengths or EOCD | Parser rejects or CRC is bad inside the logical file | Editing when you should copy out, or carving when a field is wrong | A failing CRC points at the changed field. Repair changes exactly one byte |
| Re-triage vs dig deeper | Two steps over budget, or a hypothesis dies: log and restart at S1 | Within budget and a new fingerprint appeared | Sunk-cost digging; treating re-triage as failure | The log row is the product of a dead branch |
| Hand decode vs tool verifier | You need understanding and a prediction on record | You want speed after predicting, using Magic or `binwalk` | Tool output taken as evidence of understanding; Magic printing output on a wrong guess | Disagreement on layer 1: stop and re-inspect with `xxd` |
| Flag regex hit vs parser agreement | Parser or fingerprint confirms the layer | A regex substring hit alone | The substring test fires on a container (a name or stored member) | Treat a bare hit as a candidate, not a pass |
| Table order vs proven order | Order read from this artifact | Never carry the table order as general law | Chains A and B used different orders with the same code | Order is read from the artifact, never assumed |

Depth limits differ by unit. [Inference] 12 is the generic peel-loop ceiling and 8 is the tighter re-triage trigger for ambiguous chains, so use the tighter limit when the chain has a fork.

### Interleaved Practice Set

> [!question] Problem 1: Which branch?  
> A blob is 434 characters of only `[0-9a-f]`. `base64 -d` exits non-zero but still writes bytes. A teammate says "it wrote bytes, so it's base64 with a damaged tail. Strip the last 2 characters and retry." Which branch applies, what is your evidence, and do you follow the teammate?

> [!check]- Answer & Why
>
> - **Branch:** hex. Do not follow the teammate.
> - **Evidence:**
>   - The alphabet is `[0-9a-f]` only, which is the tightest subset.
>   - The length is even (434 characters gives 217 bytes).
>   - 434 mod 4 = 2, so the base64 length rule fails.
>   - 434 mod 8 = 2, so base32 fails as well.
> - **Why bytes were written:** `base64 -d` printed partial output because hex sits inside the base64 alphabet. That shows the decoder can run. It does not show it should have.
> - **Next step:** decode as hex and re-identify the head. The fingerprint is the oracle, not the exit status of the first tool. Expected: 217 bytes. Log Observed before relying on it.
> - **Units blended:** alphabet/length rows, hex-in-base64 fork, success equals fingerprint.

> [!question] Problem 2: Order from the artifact  
> Two solvers get `synt%7Bcrry%7D`. Solver A applies ROT13, then percent-decodes. Solver B percent-decodes, then applies ROT13. Predict both outputs. Which order is right, what in the artifact tells you, and what do you do before running Magic?

> [!check]- Answer & Why
>
> - **Solver A:** ROT13 turns the `B` in `%7B` into `O` and `D` into `Q`, giving `flag%7Opeel%7Q`. The escape is corrupted, so percent-decoding fails or leaves `%7O` literal.
> - **Solver B:** percent-decoding gives `synt{crry}`. ROT13 then gives `flag{peel}`. B is right.
> - **Evidence from the artifact:** the `%7B` and `%7D` escapes are intact, so the percent layer is outermost. `synt` is ROT13 of the known prefix `flag`.
> - **Before Magic:** write your predicted order and layer 1 in the predict-then-verify log. If Magic disagrees on layer 1, stop and re-inspect with `xxd`.
> - **Status:** hand-derived. Run it and record Observed.
> - **Units blended:** ordering and backtracking, tools as verifiers, peel loop logging.

> [!question] Problem 3: Entropy and budget  
> At depth 6 you have a 55-byte output. Shannon entropy reads 5.7 bits per byte and no table row fires. A teammate says "not near 8, so it's structured, keep peeling." You are at 31 decoder calls and 12 minutes without a new fingerprint. What do you do?

> [!check]- Answer & Why
>
> - **Stop and re-triage.** The budget trigger (30 decoder calls, or 10 minutes without a new fingerprint) has already fired, whatever the depth.
> - **The entropy claim is wrong.** 55 bytes cap entropy at log2(55), about 5.78 bits. A reading of 5.7 is almost the maximum, so nearly every byte is distinct. That fits an unknown residue and is not evidence of structure. The "near 8" stop rule cannot fire on a short blob, so entropy alone can pass a bad branch.
> - **Action:**
>   - Compute the printable ratio and check for a signature row.
>   - Log depth, length and a sha256 prefix.
>   - Restart from raw bytes with a new hypothesis. For example, if an earlier layer left its alphabet, consider a keyed layer with a 256-key search.
> - **Units blended:** stop conditions, short-output entropy cap, timed re-triage.

> [!question] Problem 4: Wrong extension, bad CRC, extra tail  
> `notes.txt` starts with `89 50 4E 47 0D 0A 1A 08`. Your parser rejects a chunk with a CRC mismatch, and bytes follow the logical end of the file. Name the branches in order, what each one changes, and when you stop.

> [!check]- Answer & Why
>
> - **S6:** magic at offset 0 beats the extension and the `file` verdict, so treat the file as its real type (a PNG-style container). Peel and re-run S1 on anything inside it.
> - **S5:** use the chunk lengths to find the logical end, then carve the bytes after it into their own blob and re-identify them as a fresh peel with its own depth log. Carving copies bytes out and changes nothing.
> - **S7:** the failed CRC points at the changed field. Edit the fewest bytes, here exactly one, and validate with the parser. "Looks fine" is not validation.
> - **Order:** [Inference] do the non-destructive carve before the edit, so the original bytes stay intact for a retrace.
> - **Stop:** when the parser accepts the repaired file, or when the budget trigger forces re-triage.
> - **Units blended:** type lives in bytes, logical vs physical end, minimal repair.

### Novel Transfer Challenge

> [!question] Unfamiliar artifact: `relay.dat`  
> `relay.dat` is 1,360 characters of only `[0-9a-f]`.
>
> - A teammate runs `base64 -d`. It exits 0 and writes 1,020 bytes, none of them printable.
> - You hex-decode instead and get 680 printable bytes from `A–Z a–z 0–9 + /`, with no `=`, beginning `UEsD`.
> - Base64-decoding that gives 510 bytes beginning `50 4B 03 04`.
> - The parser's logical end (the EOCD) falls 40 bytes short of the physical end. Those 40 trailing characters are `A–Z 2–7` with `=` padding.
> - `grep -a` finds a flag-shaped string in a stored member name at that layer.
>
> Give your dispatch order and predictions before any command, the stop conditions you write down first, what you do with the 40 bytes, and whether the grep hit ends the run.

> [!check]- Answer & Why
>
> - **Layer 1 (predict before running):** hex.
>   - 1,360 is even and the alphabet is the tight subset `[0-9a-f]`.
>   - `base64 -d` runs because 1,360 is a multiple of 4, but its output is unrecognisable (no fingerprint, nothing printable). That shows the decoder could run and should not have.
> - **Layers 2 and 3:**
>   - `UEsD` is how base64 renders `PK\x03\x04`, so layer 2 is base64 (680 is a multiple of 4, and 680 characters give 510 bytes).
>   - Layer 3 has magic at offset 0, so S6 applies: the type comes from the bytes. Re-identify and log depth, length and a sha256 prefix at each layer. Expected values are not results until Observed is logged.
> - **Stop conditions, written before the first command:**
>   - Stop at 30 decoder calls, at depth beyond the tighter limit (8 here, because the chain forked), or after 10 minutes with no new fingerprint. Then restart from raw bytes with a new hypothesis.
>   - Stop on printable text with no row firing, or on entropy near 8 with no row firing.
>   - A novice timebox for a chain like this is about 10 minutes once you rank candidates by habit.
> - **The 40 trailing bytes (S5):**
>   - Carve them out by the EOCD's logical end.
>   - Re-identify them as a separate blob. `A–Z 2–7`, length 40 (a multiple of 8) and `=` padding match base32, so peel one layer and re-identify.
> - **The grep hit:** it does not end the run.
>   - The flag test is a substring test and can fire on a container (here, a stored member name).
>   - Success is a parser or fingerprint agreement on the content. Log the hit as a candidate.
>   - The carved tail is still unexplained, so keep going until the oracle agrees.
> - **Tool use:** log your hand prediction first, then run Magic or `binwalk` as a verifier. If layer 1 disagrees, re-inspect with `xxd`. Tool output is not evidence of understanding.
> - **Export to CTF 02/03/04/08:** identify by bytes, peel layers, repair minimal bytes, stop by the oracle.

