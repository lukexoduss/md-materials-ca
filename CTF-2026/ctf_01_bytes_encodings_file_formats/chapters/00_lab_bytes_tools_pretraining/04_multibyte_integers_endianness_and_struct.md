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
