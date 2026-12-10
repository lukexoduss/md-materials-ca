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
