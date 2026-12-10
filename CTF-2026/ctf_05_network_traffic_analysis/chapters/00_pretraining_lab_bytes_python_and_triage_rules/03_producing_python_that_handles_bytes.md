## Producing Python that handles bytes

### Advance Organizer

**Goal:** Write, with a blank editor, a script of about 10 lines that reads a binary file, slices out a header, and decodes a field. You will do this on the PNG header you inspected by eye in ch00.it02.

**Refresher (ch00.it02):** a file is a run of bytes, each shown as two hex digits. Some files start with magic bytes, such as `89 50 4e 47` for PNG, and base64 is a way to write bytes using only printable characters.

**Prerequisite check:** you can open a terminal in the capture lab, run `sha256sum` on evidence before touching it, and run `file` on a sample.

**This procedure applies when** you hold a blob of bytes (a file, a stream you saved, or a base64 string pulled from a log) and need one field out of it, and you may need to do it again on the next sample.

**New tools (budget: four):**

| Tool | What it does |
| --- | --- |
| Indexing and slicing a `bytes` object | `b[16]` gives one byte as a number; `b[16:24]` gives a smaller `bytes` object |
| `bytes.fromhex("89 50")` | Hex text in, bytes out |
| `base64.b64decode(text)` | Base64 text in, bytes out |
| `struct.unpack(fmt, buf)` | Turns raw bytes into numbers, using a format string that says how to read them |

Binary file I/O means opening with mode `'rb'`, which stands for read, binary.

**Timebox (novice, blank editor):** 40 minutes.

**Stop and re-triage if:** you hit the same `TypeError` (bytes mixed with str) three times. Stop patching and redraw the type model: which variables are `bytes`, which are `str`, and which are `int`.

**Environment for every output below:**

- I ran the commands on **Ubuntu 24.04.5 LTS, Python 3.12.3, `file` 5.45**. I did not run them on your pinned Debian/Kali image.
- The bytes behaviour shown is core Python 3 and should be the same on your lab image. Compare your output with mine and treat any difference as a finding.
- **Sample:** `back_large.png`, a PNG shipped inside the matplotlib package data (`pip install matplotlib`, which is free). Any PNG works, but your dimensions will differ.
- **SHA-256:** `f40ea151241eb3385838d13866e1f792f388b4cd097c356eead91fae89826ec4`

> [!question] Entry Prediction  
> Before running anything, commit to answers on paper:
>
> 1. For `b'A'[0]`, what type does Python return: a one-byte string, or something else?
> 2. If you run `open('sample.png').read()` on a PNG, with no `'rb'`, does it work, return garbage, or fail?
>
> What would each answer mean for how you read a header?

> [!check]- Answer & Why
>
> 1. It returns an **`int`** (`<class 'int'>`, value `65`). A `bytes` object is a sequence of numbers from 0 to 255, so indexing gives one number. Slicing `b'A'[0:1]` gives a `bytes` object of length 1, which is a different thing. This kills the wrong hypothesis "indexing a bytes object returns a one-byte string".
> 2. It **fails** with `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x89 in position 0: invalid start byte`. Text mode asks Python to turn bytes into characters, and the first byte of every PNG, `0x89`, is not valid UTF-8. The failure is loud here, but some other binary files decode cleanly and come out silently wrong, so you cannot rely on it.
>
> **Consequence:** header parsing means keeping everything as `bytes` until you deliberately convert one field into a number.

### Conceptual Why + Worked Example

#### Why bytes and not str

A `str` holds *characters*. Turning bytes into characters (decoding) assumes the bytes spell text in some encoding. A PNG is mostly not text, so decoding early either crashes or damages the data.

Here is the smallest demonstration, observed on the environment above:

```text
>>> b'\xff'.decode()
UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte
```

**The decision:** keep data as `bytes` from the moment you read it. Convert to a number or text only for the one field you need, and only after you have sliced it out.

**Alternatives rejected:**

| Alternative | Why rejected |
| --- | --- |
| `open(path)` in text mode | Crashes on `0x89`, or silently alters data |
| `.decode('latin-1')` to "make it stop crashing" | It maps every byte to *some* character, so the crash disappears, but you are now comparing strings against binary fields and wrongly expecting text semantics |
| Eyeballing `xxd` output | Fine for one file, not repeatable on the next sample |
| Trusting `file` alone | `file` reports dimensions only. A script can pull any field |

#### The structure you are slicing

```mermaid
flowchart LR
  A["sample.png on disk"] -->|"open(path, 'rb')"| B["bytes object"]
  A -.->|"open(path) text mode"| X["UnicodeDecodeError on 0x89"]
  B -->|"data[:8]"| C["signature"]
  B -->|"data[12:16]"| D["chunk type"]
  B -->|"data[16:24]"| E["8 raw bytes"]
  E -->|"struct.unpack('>II', ...)"| F["width, height as ints"]
  F -->|"compare"| G["file output: 48 x 48"]
```

The PNG layout for this unit, by byte offset (from the PNG specification, W3C/ISO 15948; offsets confirmed against the hexdump below):

| Offset | Length | Content | Observed |
| --- | --- | --- | --- |
| 0–7 | 8 | Signature | `89 50 4e 47 0d 0a 1a 0a` |
| 8–11 | 4 | Chunk data length | `00 00 00 0d` (13) |
| 12–15 | 4 | Chunk type | `49 48 44 52` (`IHDR`) |
| 16–19 | 4 | Width | `00 00 00 30` |
| 20–23 | 4 | Height | `00 00 00 30` |

#### Worked example, step by step

**Step 1: hash the evidence, then get the ground truth from a tool.** You already hash before you analyse. `file` gives the answer you will check your script against.

```text
$ sha256sum sample.png
f40ea151241eb3385838d13866e1f792f388b4cd097c356eead91fae89826ec4  sample.png
$ file sample.png
sample.png: PNG image data, 48 x 48, 8-bit/color RGBA, non-interlaced
```

*Why first:* once your script prints numbers, you need something independent to compare them with.

**Step 2: look at the raw bytes.**

```text
$ xxd sample.png | head -3
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0030 0000 0030 0806 0000 0057 02f9  ...0...0.....W..
00000020: 8700 0000 0473 4249 5408 0808 087c 0864  .....sBIT....|.d
```

The left column is the offset in hex, so `00000010` is byte 16. The width and height are the two groups `0000 0030` starting there. `0x30` is 48 in decimal, which already matches `file`.

*Why this triggers the technique:* you can see the field's position, so you know which slice to take.

**Step 3: read in binary mode, then slice.**

```text
>>> f = open('sample.png', 'rb'); data = f.read(); f.close()
>>> type(data), len(data)
(<class 'bytes'>, 620)
>>> data[:8]
b'\x89PNG\r\n\x1a\n'
>>> data[16:24]
b'\x00\x00\x000\x00\x00\x000'
```

Python prints printable bytes as characters. The byte `0x30` is the ASCII digit `'0'`, which is why the slice reads `\x000`: that is `\x00` followed by the character `'0'`. It is still bytes, not a string.

**Step 4: decode the field with `struct.unpack`.** The format string `'>II'` has two parts. `>` means "big-endian": the most significant byte comes first, the way you write numbers. Each `I` means "one unsigned 4-byte integer". So `'>II'` reads two 4-byte numbers.

```text
>>> import struct
>>> struct.unpack('>II', data[16:24])
(48, 48)
```

*Why it works:* 8 bytes in, two 4-byte numbers out. The result is a tuple of `int`s, and `48 == 48` agrees with `file`.

**Step 5: freeze it as a repeatable script (7 lines).**

```python
# ihdr.py
import struct, sys
with open(sys.argv[1], 'rb') as f:
    data = f.read()
sig, ihdr = data[:8], data[12:16]
assert sig == b'\x89PNG\r\n\x1a\n' and ihdr == b'IHDR'
w, h = struct.unpack('>II', data[16:24])
print(w, h)
```

```text
$ python3 ihdr.py sample.png
48 48
```

The `assert` line is the decision made executable. If the file is not a PNG, the script stops instead of printing nonsense.

### Faded Example

**Situation:** a log line contains the first 24 bytes of an image, base64-encoded. You were told it is a PNG. Fill the three gaps. (This string was generated from the sample file with `base64.b64encode(data[:24])`.)

```python
import base64, struct

blob = 'iVBORw0KGgoAAAANSUhEUgAAADAAAAAw'
raw = base64.______(blob)          # GAP 1: turn text into bytes
assert raw[____] == b'\x89PNG\r\n\x1a\n'   # GAP 2: slice for the signature
w, h = struct.______('>II', raw[16:24])    # GAP 3: bytes into ints
print(w, h)
```

> [!question] Fill the gaps, then predict the printed output  
> What goes in each gap, and what does the script print?

> [!check]- Answer & Why
>
> 1. `b64decode`: base64 is a transport encoding, and decoding it yields `bytes`.
> 2. `:8`: the signature is bytes 0 through 7, and comparing a `bytes` slice with a `bytes` literal is valid.
> 3. `unpack`.
>
> Output: `48 48`. I ran this with the gaps filled and `raw` decoded to exactly the 24 header bytes `b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x000\x00\x00\x000'`.
>
> **Why this still works:** the blob is only 24 bytes, but the width and height live at offsets 16–23, so a 24-byte prefix is enough. Knowing where the field sits tells you how much data you need.

### Boundary Conditions & Failure Modes

Every row below was run on the environment above.

| What you do | What happens | Lesson |
| --- | --- | --- |
| `struct.unpack('>II', b'\x00\x00\x00')` | `struct.error: unpack requires a buffer of 8 bytes` | The buffer must be exactly the size the format needs. Check your slice bounds |
| `struct.unpack('<II', data[16:24])` (wrong byte order) | `(805306368, 805306368)` with no error | A wrong byte order gives plausible-looking numbers. Always compare with an independent oracle |
| `data[620]` on a 620-byte file | `IndexError: index out of range` | Indexing past the end fails loudly |
| `data[615:630]` on the same file | Returns 5 bytes, no error | Slicing past the end fails *silently*. Check `len()` |
| `base64.b64decode('iVBORw0KGgo')` | `binascii.Error: Incorrect padding` | Log-extracted base64 often loses its trailing `=`. Restore it |
| `bytes.fromhex('0x89')` | `ValueError: non-hexadecimal number found in fromhex() arg at position 1` | `fromhex` wants bare hex digits, no `0x` prefix. Spaces between bytes are accepted |
| `b'abc' + 'def'` | `TypeError: can't concat str to bytes` | This is the error to count toward your three-strikes rule |
| `b'IHDR' == 'IHDR'` | `False`, silently. Run with `python3 -b` and it adds `BytesWarning: Comparison between bytes and string` | A bytes-versus-str comparison never matches, and there is no crash to warn you |

> **Text mode on other platforms** [Inference for your lab]**:** the PNG signature deliberately contains `\r\n` so that text-mode newline translation, which some platforms apply, corrupts it and the damage is detectable. On Linux text mode does not translate newlines, but it still decodes, as the `UnicodeDecodeError` showed.

**Stop and re-triage if:** the same bytes-versus-str `TypeError` appears for the third time. Print `type(x)` for every variable on the failing line and rebuild the type map before changing code again.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timebox: 40 minutes, blank editor, no notes)
>
> 1. Hash `sample.png` (or your own PNG) and run `file` on it.
> 2. Write a script of about 10 lines that takes the filename as an argument, opens it in binary mode, checks the signature and `IHDR` with an assert, and prints the width and height.
> 3. Compare your output with `file`'s.
>
> Stop and re-triage if the same `TypeError` appears 3 times.

> [!check]- Answer & Why  
> Your script should look like `ihdr.py` above. It is correct if it satisfies all of these:
>
> - It opens the file with `'rb'`.
> - Nothing is `.decode()`d before `struct.unpack`.
> - It slices `data[16:24]` and unpacks with `'>II'`.
> - The printed numbers equal `file`'s numbers (`48 48` for my sample).
> - Its assert fails on a non-PNG file.
>
> If your numbers are enormous, such as `805306368`, you used `<` instead of `>`. If you crashed on the first line, you forgot the `'b'` in the mode.

> [!question] Transfer problem  
> From the hexdump in Step 2, the bytes at offsets 24 and 25 are `08 06`. According to the PNG specification, these are the bit depth and the colour type (colour type 6 means truecolour with alpha, which is what `file` reports as RGBA). Write two lines that read them from `data` and print them as integers. Then say why `data[24] == 8` is `True` but `data[24] == b'\x08'` is `False`.

> [!check]- Answer & Why
>
> 
>
```python
depth, ctype = data[24], data[25]
print(depth, ctype)
```
>
> It prints `8 6`, matching `file`'s "8-bit/color RGBA". You need no `struct`, because single-byte indexing already returns `int`.
>
> `data[24] == 8` is `True` because indexing gives an `int`. `data[24] == b'\x08'` compares an `int` with a `bytes` object, which never matches. This is the same fact as `type(b'A'[0])` giving `int` in the Entry Prediction. Use a slice, `data[24:25] == b'\x08'`, when you want a bytes comparison.

### Retention Anchors

**Decision triggers**

- A blob of non-text data, or a file whose first byte is above `0x7f`: read with `'rb'`, never text mode.
- A field at a known offset: slice with `data[a:b]`, then `struct.unpack` for numbers.
- Base64 or hex text from a log: `b64decode` or `bytes.fromhex` first, then treat the result as any other bytes.
- Always get an oracle (`file`, `xxd`, a known value) before you trust your own script's numbers.

**Invariants**

- `bytes[i]` is an `int`; `bytes[i:j]` is `bytes`.
- Decoding to text destroys non-text data. Decode last, if at all.
- `struct.unpack` needs a buffer of exactly the size the format describes.
- Your script reads the evidence and never writes to it.

**Error traps**

- `b'IHDR' == 'IHDR'` is silently `False`.
- A wrong byte order gives believable numbers.
- Slicing past the end gives a shorter result without any error.
- Same `TypeError` three times means stop patching and rebuild the type model.

**Timed memory drill (end of chapter, no notes):** write the 7-line `ihdr.py` from memory in under 10 minutes once the 40-minute exercise has gone smoothly.
