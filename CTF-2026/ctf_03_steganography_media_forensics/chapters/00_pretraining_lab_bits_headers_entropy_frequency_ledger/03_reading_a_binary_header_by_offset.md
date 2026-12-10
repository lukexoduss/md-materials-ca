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
