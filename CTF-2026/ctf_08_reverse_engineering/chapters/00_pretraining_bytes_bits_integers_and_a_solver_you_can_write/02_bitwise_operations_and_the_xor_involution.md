## Bitwise Operations and the XOR Involution

### Advance Organizer

**Goal.** By the end you can do three things on paper and then confirm them in Python:

1. Compute `0x41 ^ 0x20`, `0xF0 >> 4` and an 8-bit rotate.
2. State how to recover a plaintext byte from a ciphertext byte and a key.
3. Write a one-line Python function that XOR-decodes a byte string with a repeating key.

**Refresher (ch00.it01).** A byte is 8 bits written as two hex digits. `xxd`, `printf` and a Python `bytes` literal are three views of the same value. Here you also look at the 8 bits underneath those two hex digits.

**When this applies.** You use it whenever a challenge hands you a short hex blob next to a short key. You also use it whenever disassembly shows `xor`, `rol`, `ror`, `shl` or `shr` working on a byte that came from the flag.

**Timebox (novice): 45 minutes.** Budget roughly 10 for reading, 10 for the worked example, 10 for the faded example and 15 for the exit check.

**Stop and re-triage if** the production check fails twice. Go back to the bit-column table below, XOR three bytes by hand, and retry once. If it still fails, skip ahead to ch00.it03 and return later.

**Environment for every command in this unit.** All outputs were captured on Ubuntu 24.04.5 with `python3` 3.12.3, GNU binutils 2.42 (`as`, `objdump`) and `xxd` 2023-10-25. No licensed tools are involved. On Debian 12 or Kali you install them with `apt-get install -y python3 binutils xxd`. [Inference] The Python integer results are plain arithmetic and should match on bookworm and Kali. Re-run each block in your own container and compare. Also compare the `objdump` bytes, since an assembler is the one place a version difference could show up.

> [!question] Entry Prediction  
> A binary stores the string `A` as the byte `0x41` and combines every byte of it with `0x20` using XOR (`^`). You see only the result.
>
> 1. What byte does `0x41 ^ 0x20` produce?
> 2. To get `0x41` back, do you need a separate "decode" routine, or can you do something simpler? Commit to a guess before opening the answer.

> [!check]- Answer & Why  
> `0x41 ^ 0x20 = 0x61`, which is ASCII `a`. XOR with `0x20` flipped the one bit that separates upper case from lower case.
>
> No separate decode routine is needed. Applying `^ 0x20` to `0x61` gives `0x41` again. The same operation is its own undo, and the rest of this unit explains why.
>
> The common wrong guess is that something called "encryption" must be hard to reverse. That depends on the operation and the key. For XOR with a known key it is one more XOR.

### Conceptual Why + Worked Example

#### Concrete: one bit at a time

A **bitwise** operation acts on each bit position independently. Position 0 of one input only meets position 0 of the other, and so on. The three operations you need differ only in their rule per position:

| a | b | `a & b` (AND: both are 1) | `a | b` (OR: at least one is 1) | `a ^ b` (XOR: they differ) |
| --- | --- | --- | --- | --- |
| 0 | 0 | 0 | 0 | 0 |
| 0 | 1 | 0 | 1 | 1 |
| 1 | 0 | 0 | 1 | 1 |
| 1 | 1 | 1 | 1 | 0 |

A byte is eight such positions. Write each hex digit as four bits (`0x4` = `0100`, `0x1` = `0001`) and run the table down each column. Here is `0x41 ^ 0x20`:

|  | bit 7 | 6 | 5 | 4 | 3 | 2 | 1 | 0 | hex |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `0x41` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 41 |
| `0x20` (the key) | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 20 |
| XOR | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 61 |

Read XOR as **"flip the bit wherever the key has a 1"**. The key has a 1 only in bit 5, so only bit 5 flipped.

```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "print(hex(0x41 ^ 0x20), hex(0xF0 >> 4), hex(0x81 << 1), hex((0x81 << 1) & 0xFF))"
0x61 0xf 0x102 0x2
```

#### Abstract: why XOR undoes itself

Flipping a bit twice puts it back. So for any byte `a` and any key `k`:

$$
a \oplus k \oplus k = a \oplus (k \oplus k) = a \oplus 0 = a
$$

Two facts carry the whole argument. `k ^ k` is always `0`, because every column is either 0,0 or 1,1. `a ^ 0` is always `a`, because a key of all zeros flips nothing. Such an operation, which is its own inverse, is called an **involution**.

```mermaid
flowchart LR
    A["byte a = 0x41"] -->|"XOR key k = 0x20"| C["byte c = 0x61"]
    C -->|"XOR the SAME key k = 0x20"| B["byte a = 0x41"]
```

The diagram has two arrows and one key. There is no separate inverse step. That is why a binary that hides a string with XOR often ships the same few instructions for hiding and for revealing.

#### Shifts and rotates: multiply, divide, and wrap

A **shift** slides every bit left or right by *n* places:

- Shifting left by *n* multiplies by $2^n$. For example `0x05 << 3` is 40.
- Shifting right by *n* divides by $2^n$ and drops the remainder. For example `0xF0 >> 4` is `0x0F`, and `0x35 >> 1` is 26 (53 divided by 2 is 26 remainder 1).
- Bits pushed past the end are lost, and zeros fill the gap.

Python does not cut a number off at one byte on its own. `0x81 << 1` is `0x102`, which needs nine bits. To keep only the low eight bits you AND with the mask `0xFF` (`11111111`), which passes every bit of the low byte and clears the rest.

A **rotate** is a shift where the bits that fall off one end re-enter at the other end, so nothing is lost:

| operation on `0x81` = `10000001` | result bits | hex |
| --- | --- | --- |
| shift left 1, keep low byte | `00000010` | `0x02` (the leading 1 is gone) |
| rotate left 1 | `00000011` | `0x03` (the leading 1 came round to the right) |

> **Worked example, part 1: a real artifact (Cryptopals Set 1, Challenge 3, "Single-byte XOR cipher").** This is a publicly archived exercise set, not an active competition. Its 34-byte input is:
>
> `1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736`
>
> **Decision 1: why XOR is the hypothesis.** The challenge statement says the data was XOR'd against a single byte, so the key here is one byte, not a repeating word. Even without that statement, the bytes tell you something. Turn the hex into raw bytes and look at them:
>
> 
>
```console
# Ubuntu 24.04.5 | xxd 2023-10-25
$ echo 1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736 | xxd -r -p | head -c 8 | xxd
00000000: 1b37 3733 3136 3f78                      .77316?x
```
>
> **Alternatives rejected.** Plain hex-decoding is rejected because the text column is `.77316?x`, not words, so the data is still scrambled. A shift-by-a-fixed-amount (Caesar-style) cipher is rejected because it adds to letters and leaves non-letters alone. Here the bytes are scattered across `0x15`–`0x7f` with no such pattern. XOR with one byte is the simplest transform left that fits.
>
> **Decision 2: the key.** The key is `0x58` (ASCII `X`). How you would find it without being told is a later unit. Take it as given here.
>
> **Step by step, first byte by hand.** `0x1b` is `0001 1011` and `0x58` is `0101 1000`. XOR column by column gives `0100 0011`, which is `0x43`, ASCII `C`.
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c 'ct = b"\x1b\x37\x37\x33"; print(bytes(c ^ 0x58 for c in ct))'
b'Cook'
```
>
> In `bytes(c ^ 0x58 for c in ct)`, looping over a `bytes` object hands you each byte as a plain number, so you can XOR it. `bytes(...)` packs the numbers back into bytes. The paper result `C` matches the program's `Cook`.

> **Worked example, part 2: reading the same operations as assembly.** This is a four-line teaching snippet written for this unit. It is not from a challenge. A **register** is a tiny named slot inside the CPU that holds a number, and `al` is the one-byte register used here. I assembled it with `as` and listed it with `objdump`.
>
> 
>
```console
# Ubuntu 24.04.5 | binutils 2.42
$ as --64 t.s -o t.o && objdump -d -M intel t.o
   0:	b0 81                	mov    al,0x81
   2:	d0 c0                	rol    al,1
   4:	34 20                	xor    al,0x20
   6:	c0 e8 04             	shr    al,0x4
```
>
> Read it line by line, tracking `al`. The first byte or two on each line choose the instruction, and the trailing bytes carry the constant (`81`, `20`, `04`).
>
| line | instruction | `al` before | `al` after (bits) | hex |
| --- | --- | --- | --- | --- |
| 0 | `mov al,0x81` | (unset) | `10000001` | `0x81` |
| 2 | `rol al,1` | `10000001` | `00000011` (the leading 1 re-entered at the right) | `0x03` |
| 4 | `xor al,0x20` | `00000011` | `00100011` (bit 5 flipped) | `0x23` |
| 6 | `shr al,0x4` | `00100011` | `00000010` (low four bits `0011` fell off) | `0x02` |
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "a=0x81; print(hex(a)); a=((a<<1)|(a>>7))&0xFF; print(hex(a)); a^=0x20; print(hex(a)); a>>=4; print(hex(a))"
```
>
> The hand trace predicts `0x81`, `0x3`, `0x23`, `0x2`, one per line. When you reach decompiler output later in the course, it will compress these four lines into one line of arithmetic. You will already know what that line means.

### Faded Example

Same artifact, next byte and then the repeating-key form.

> [!question]  
> **Part A.** The ninth byte of the Challenge 3 input is `0x15`. Fill the blanks:
>
|  | high nibble | low nibble |
| --- | --- | --- |
| `0x15` | `____` | `____` |
| `0x58` | `0101` | `1000` |
| XOR | `____` | `____` |
>
> Convert the XOR row to hex, then look the byte up in the ASCII table. Which character is it?
>
> **Part B.** A key that is one byte long is a special case. When the key is a word like `ICE`, key byte 0 meets data byte 0, key byte 1 meets data byte 1, and the key then starts again from the front. Python has a tool that repeats a sequence endlessly, and `zip` pairs items from two sequences until the shorter one runs out. Fill in the blank:
>
> `xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, ____(key)))`
>
> Put `from itertools import cycle` on the line above it.

> [!check]- Answer & Why  
> **Part A.** `0x15` is `0001 0101`. XOR with `0101 1000` gives `0100 1101`, which is `0x4D`, ASCII `M`. The method is identical to the first byte, and that is the point. The decode is the same per-byte routine with no new idea.
>
> **Part B.** The blank is `cycle`. `cycle(key)` repeats `b"ICE"` as `I`, `C`, `E`, `I`, `C`, `E`, and so on, so `zip` always has a key byte ready. With a one-byte key, `cycle(b"X")` is just `X` forever, and you recover Part 1's behaviour.
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c 'from itertools import cycle; xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, cycle(key))); print(xdec(b"\x1b\x37\x37\x33", b"X"))'
b'Cook'
```

### Boundary Conditions & Failure Modes

**Failed path 1: "XOR encrypts, so reversing it must be hard."** The evidence that kills this is the entry prediction. `0x41 ^ 0x20` gave `0x61`, and `0x61 ^ 0x20` gave `0x41`. If you know the key, decoding is one pass of the same operation. The hard part of a challenge is finding the key, not running XOR backwards.

**Failed path 2: "A rotate is just a shift."** Run the round-trip test on `0x81`:

```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "
rol8 = lambda x, n: ((x << n) | (x >> (8 - n))) & 0xFF
ror8 = lambda x, n: ((x >> n) | (x << (8 - n))) & 0xFF
print(hex(rol8(0x81, 1)), hex(ror8(rol8(0x81, 1), 1)))
sh = (0x81 << 1) & 0xFF
print(hex(sh), hex(sh >> 1))
"
0x3 0x81
0x2 0x1
```

The rotate came back to `0x81`. The shift went `0x81`, then `0x02`, then `0x01`, so the high bit was destroyed. If you replace a rotate with a shift while reimplementing a flag check, your decoder will be wrong on every byte whose edge bits were set.

| Situation | What you see | Why it breaks | Action |
| --- | --- | --- | --- |
| Output isn't printable after your key | Garbage bytes | Wrong key, or the transform isn't plain XOR | Re-triage after 10 minutes on this hypothesis |
| `& 0x0F`, `| 0xB0`, or a shift appears in the check | Different inputs give the same output | These lose bits and cannot be undone by repeating them | Don't try to "run it again". Note it for later units |
| Key shorter than the data | First bytes decode, then garbage | You restarted the key at the wrong offset | Align key byte 0 with data byte 0 |
| Key byte is `0x00` | Data already readable | XOR with zero flips nothing | Check for it, then move on |

Here is the information loss in AND:

```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "print(hex(0xB7 & 0x0F), hex(0x37 & 0x0F), hex(0x07 & 0x0F))"
0x7 0x7 0x7
```

Three different inputs give one output. Nothing can tell you which one you started with.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> Close this page's worked examples and answer from scratch.
>
> **1. On paper.**
>
> - A ciphertext byte is `0x2F` and the key byte is `0x49`. What is the plaintext byte, as hex and as an ASCII character?
> - Rotate `0xC5` left by 3 bits, then rotate the result right by 3. What do you get? Then do `(0xC5 << 3) & 0xFF` followed by `>> 3`. What do you get, and what does the difference tell you?
>
> **2. Production check (no scrolling up).** Write a one-line Python function `xdec(ct, key)` that XOR-decodes the bytes `ct` with a repeating `key`. Verify it in your container before you look at the answer.
>
> **3. Transfer.** The ciphertext below is a harmless demonstration string made for this unit, not a challenge flag. You are told only that it was XOR'd with a repeating key of length 3, and that the plaintext starts with `fla`. Recover the key, then decode the whole string.
>
> `ct = b"\x2f\x2f\x24\x2e\x33\x2a\x25\x26"`

> [!check]- Answer & Why  
> **1.** `0x2F ^ 0x49 = 0x66`, which is ASCII `f`. For the rotate, `0xC5` (`11000101`) rotated left by 3 is `00101110` = `0x2E`, and rotated right by 3 it returns to `0xC5`. The shift version gives `(0xC5 << 3) & 0xFF = 0x28`, then `>> 3` gives `0x05`. The `110` that left the top is gone, so a shift lost information that the rotate kept.
>
> **2.**
>
> 
>
```python
from itertools import cycle
xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, cycle(key)))
```
>
> `zip` pairs each data byte with the next key byte, `cycle` makes the key repeat, and `c ^ k` is the involution.
>
> **3.** XOR is its own inverse, so it also gives you the key. If $c = a \oplus k$ then $k = c \oplus a$. XOR the first three ciphertext bytes with the known prefix:
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c 'print(bytes(a ^ b for a, b in zip(b"\x2f\x2f\x24", b"fla")))'
b'ICE'
$ python3 -c 'from itertools import cycle; xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, cycle(key))); print(xdec(b"\x2f\x2f\x24\x2e\x33\x2a\x25\x26", b"ICE"))'
b'flagpole'
```
>
> The key is `ICE`, which is the same key word the Cryptopals Challenge 5 statement uses. Notice what happened. The flag-format habit from CTF 01 (flags start with a known prefix) turned a "secret key" into a one-line calculation. A check that merely XORs against a constant gives away that constant to anyone who knows the start of the output.

### Retention Anchors

**Decision triggers**

- A short hex blob plus a short key, or `^`, `xor`, `rol`, `ror`, `shl` or `shr` next to flag bytes: test the XOR hypothesis first.
- XOR is the one in this unit that undoes itself. For XOR, "decode" is the same operation again with the same key.
- If the check uses AND, OR or a plain shift, you cannot simply repeat it to undo it.

**Invariants**

- `a ^ k ^ k == a`, because `k ^ k == 0` and `a ^ 0 == a`.
- `c ^ a == k`: ciphertext XOR known plaintext gives the key.
- Shift left by n multiplies by $2^n$, and shift right by n divides by $2^n$ and drops the remainder. A rotate keeps every bit, and a shift does not.

**Error traps**

- Replacing a rotate with a shift. The round-trip test on `0x81` catches it.
- Letting the key start at the wrong offset.
- Printing `bin(x)`, which drops leading zeros. `0b111` is the byte `00000111`.
- Believing a long key is automatically safe. Known plaintext breaks the repeating-key case in one line.

Next unit: Fixed-Width Integers and Little-Endian Layout (ch00.it03).
