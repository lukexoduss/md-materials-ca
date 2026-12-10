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
