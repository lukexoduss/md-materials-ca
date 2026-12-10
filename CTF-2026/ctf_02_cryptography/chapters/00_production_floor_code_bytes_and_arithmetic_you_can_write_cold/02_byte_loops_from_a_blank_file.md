## Byte Loops From a Blank File

### Advance Organizer

**Goal.** From an empty file, write three functions without help: `hex_decode` (hex text to bytes), `hex_encode` (bytes to hex text), and `xor_fixed` (combine two equal-length byte strings position by position). Before you run anything, you predict the type and length of every intermediate value.

**Refreshers.**

- *ch00.it01:* you write down a predicted output before each run, and you run inside the pinned lab.
- *CTF01 byte-level manipulation:* a byte is a whole number from 0 to 255, and hex shows it as two characters.

**This unit adds three ideas.**

1. Looping over bytes by position (`range(len(...))`) and in pairs (`zip`).
2. An **accumulator**: a variable created before the loop, updated on every pass, and handed back after the loop ends.
3. A **function with an explicit `return`**, checked by `assert` lines. An `assert` stops the program with an error if its condition is false.

**Recognition trigger (the artifact that says "use this procedure").** A challenge statement shows two hex strings of the same length, or a hex blob you must turn into bytes before doing anything else. Our artifact is [Cryptopals](https://cryptopals.com) Set 1, Challenge 2 ("Fixed XOR"). It is a permanent public exercise set with no live scoring, and the expected output is published in the statement.

| Alternative | Why rejected *in this chapter* |
| --- | --- |
| `xxd -r -p` or a CyberChef recipe | Fast, but you learn nothing about types. Use only as a cross-check afterwards. |
| `bytes.fromhex(a)` plus a one-liner | Hides the loop you must be able to write cold. Allowed later as a cross-check, never as the solution. |

**Lab note.** I ran every block below in an Ubuntu 24.04.5 LTS container with `python3` 3.12.3, standard library only and no packages installed. Your pinned Debian image is the reference, not my sandbox. The code uses only built-in features, so you should see identical output. If you don't, record your Python version from the image's package list and diff the outputs.

**Timebox (novice): 25 minutes** for all three functions plus tests.  
**Stop and re-triage if:** one function takes more than 10 minutes, or the same assertion fails twice. Then print `type()` and `len()` of every intermediate value *before* editing any code.

> [!question] Entry Prediction  
> Let `a = bytes.fromhex("1c0111001f010100061a024b53535009181c")`. The hex text has 36 characters. Predict, before reading on:
>
> 1. `len(a)`
> 2. `type(a[0])` and the value of `a[0]`
> 3. `type(a[0:1])`
> 4. `type(x)` for `x` in a loop `for x in a:`
>
> A tempting guess is that `a[0]` is a one-character string. Write down your guess first.
>
> > [!check]- Answer & Why
> >
> > 1. **18.** Two hex characters make one byte, so 36 characters become 18 bytes.
> > 2. `int`, value **28**. Indexing one position gives that byte as a plain whole number (`0x1c` is 28).
> > 3. `bytes`. A *slice* (`a[0:1]`) keeps the container type, so it is a bytes object of length 1. Indexing and slicing return different types.
> > 4. `int`. Looping over bytes hands you integers.
> >
> > Observed on Python 3.12.3:
> >
> > 
> >
> > ```
> > <class 'bytes'> 18
> > 28 <class 'int'>
> > b'\x1c' <class 'bytes'>
> > 28 <class 'int'>
> > ```
> >
> > The string guess fails because a string cannot be combined with `^`, and every byte loop in this unit depends on `^` working on single bytes.

### Conceptual Why + Worked Example

**Why this shape works.** XOR (established) takes two numbers and gives one number. A byte string is a row of numbers. So "XOR two byte strings" means pairing position 0 with position 0, position 1 with position 1, and so on, producing one new number per pair. The new numbers are collected into a new byte string. That is the whole algorithm, and you need two loop shapes to express it:

- **Indexed:** `for i in range(len(p))` gives you a position `i`, and you fetch `p[i]` and `q[i]` yourself.
- **Paired:** `for x, y in zip(p, q)` hands you the two numbers at each position directly.

Both are the same procedure, and you will verify that below.

```mermaid
flowchart LR
  A["hex text A<br/>str, length 36"] -->|hex_decode| B["bytes A<br/>bytes, length 18"]
  C["hex text B<br/>str, length 36"] -->|hex_decode| D["bytes B<br/>bytes, length 18"]
  B --> E["pair up by position<br/>zip gives 18 pairs of int"]
  D --> E
  E -->|"x ^ y per pair, append to accumulator"| F["result<br/>bytes, length 18"]
  F -->|hex_encode| G["hex text<br/>str, length 36"]
```

*Reading the diagram:* every arrow that changes representation also changes the type, but the length never changes by accident. Text is always twice the byte count.

**Worked Example: Cryptopals 1.2.** The statement gives two inputs, each 36 hex characters:

```python
A_HEX = "1c0111001f010100061a024b53535009181c"
B_HEX = "686974207468652062756c6c277320657965"
```

**Step 1: decide the decoder's shape.** Hex text is read two characters at a time, and each pair is one byte. A pair like `1c` means 1 sixteen plus 12 ones (`c` is 12), which is 28. So we walk the text with `range(0, len(h), 2)`, jumping by 2. The *accumulator* is a `bytearray`, a bytes-like container we can append to. We create it empty before the loop and return it after.

```python
DIGITS = "0123456789abcdef"

def hex_decode(h):
    assert len(h) % 2 == 0, "hex text must have an even number of characters"
    out = bytearray()                      # accumulator: starts empty
    for i in range(0, len(h), 2):          # i = 0, 2, 4, ...
        hi = DIGITS.index(h[i])            # position of the character = its value
        lo = DIGITS.index(h[i + 1])
        out.append(hi * 16 + lo)           # grow the accumulator by one byte
    return bytes(out)                      # explicit return, converted to bytes
```

The `assert len(h) % 2 == 0` line uses remainder (established): an odd character count would leave one character with no partner.

**Step 2: the XOR function (paired).**

```python
def xor_fixed(p, q):
    assert len(p) == len(q), "lengths differ: %d vs %d" % (len(p), len(q))
    out = bytearray()
    for x, y in zip(p, q):                 # x and y are ints (observed above)
        out.append(x ^ y)
    return bytes(out)
```

**Step 3: trace three positions by hand before running** (predict-then-run). Position 0 is `0x1c ^ 0x68`. In binary, `00011100` and `01101000` differ in the first, second, fourth and fifth bit positions that are set in one but not both, giving `01110100`, which is `0x74`, the letter `t`. Positions 1 and 2 give `0x68` (`h`) and `0x65` (`e`).

**Step 4: run it.**

```python
ha, hb = hex_decode(A_HEX), hex_decode(B_HEX)
print(type(ha), len(ha), type(hb), len(hb))
r = xor_fixed(ha, hb)
print(type(r), len(r))
print(r)
```

Observed (Ubuntu 24.04.5, Python 3.12.3):

```
<class 'bytes'> 18 <class 'bytes'> 18
<class 'bytes'> 18
b"the kid don't play"
```

The first three letters match the hand trace, and the lengths match the diagram.

**Step 5: confirm the indexed loop is the same procedure.**

```python
def xor_fixed_indexed(p, q):
    assert len(p) == len(q)
    out = bytearray()
    for i in range(len(p)):
        out.append(p[i] ^ q[i])
    return bytes(out)

print(xor_fixed_indexed(ha, hb) == r)
```

Observed: `True`.

**The failed path (one wrong hypothesis, killed by evidence).**  
*Hypothesis:* "`a[0]` is a one-character string, like `'\x1c'`."  
*Prediction if true:* combining two such values with `^` should raise an error, since you cannot XOR text. *Evidence:*

```python
print(a[0] ^ b[0])            # a, b from bytes.fromhex
print("\x1c" ^ "h")           # what the hypothesis says a[0] ^ b[0] is
print(a[0:1] ^ b[0:1])        # a slice, which really is a bytes object
```

Observed:

```
116
TypeError: unsupported operand type(s) for ^: 'str' and 'str'
TypeError: unsupported operand type(s) for ^: 'bytes' and 'bytes'
```

`a[0] ^ b[0]` works and gives 116 (`0x74`), so single positions are integers. Strings and one-byte slices both fail. **Correction:** use an *index* or a *loop variable* to get a number, and use a *slice* only when you want a smaller bytes object.

### Faded Example

Now you write `hex_encode`, the reverse direction. Each byte `x` becomes two characters. Dividing by 16 gives the high digit, and the remainder after dividing by 16 gives the low digit. For `x = 28`: 28 divided by 16 is 1 remainder 12, so the characters are `DIGITS[1]` and `DIGITS[12]`, which are `1` and `c`.

> [!question] Faded Example: fill in the three blanks
>
> 
>
```python
def hex_encode(data):
    out = ____1____                      # accumulator: what type, and what starting value?
    for x in data:                        # what type is x?
        out += DIGITS[x // 16] + DIGITS[____2____]
    return ____3____

r = xor_fixed(hex_decode(A_HEX), hex_decode(B_HEX))
assert hex_encode(r) == "746865206b696420646f6e277420706c6179"
print(len(hex_encode(r)))
```
>
> Before running: what is the type of `out`, and what does `print` show?
>
> > [!check]- Answer & Why
> >
> > 1. `""`, an empty string. We are building *text*, and `+=` on a string appends characters.
> > 2. `x % 16`, the remainder after dividing by 16, which is the low digit. Together with `x // 16` it covers every byte value from 0 to 255 with exactly two characters.
> > 3. `out`. Without an explicit `return`, Python silently returns `None`, and the caller sees no error.
> >
> > Observed: the assertion passes and `print` shows `36`. The string `746865206b696420646f6e277420706c6179` is the expected output published with Cryptopals 1.2, and 36 characters equals 2 × 18 bytes.
> >
> > To see failure 3 for real, I removed the `return` from a copy of the XOR function and printed what it handed back:
> >
> > 
> >
> > ```
> > None
> > ```
> >
> > The function ran fine and produced nothing, which is why "returns explicitly" is a rule rather than a style.

### Boundary Conditions & Failure Modes

| Situation | What you observe | Why / what to do |
| --- | --- | --- |
| Two byte strings of different length | `zip` silently stops at the shorter one: `list(zip(b"abc", b"xy"))` gives `[(97, 120), (98, 121)]`. | The third byte vanishes with no error. This is why `xor_fixed` begins with a length `assert`. Observed message: `AssertionError: lengths differ: 18 vs 16`. |
| Odd number of hex characters | `AssertionError: hex text must have an even number of characters` | The assertion catches it before a half-pair is read. |
| Uppercase hex (`"1C"`) | `ValueError: substring not found` | `DIGITS` only contains lowercase letters. Fix: `h = h.lower()` as the first line of `hex_decode`. |
| Function without `return` | Result is `None` | Every function in this unit ends in an explicit `return`. |

**Where the procedure itself stops applying.** `xor_fixed` demands *equal lengths*. If a challenge gives you strings of different lengths, you are not looking at a fixed-length combination. Stop, and re-triage: measure both lengths first and note them in your transcript before choosing any attack.

**Stop and re-triage if** an assertion you wrote yourself fires and you cannot explain it in one sentence. Print types and lengths at each stage of the diagram.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Open a blank file. With no notes, write `hex_decode`, `hex_encode`, and `xor_fixed`. Then write a loop with a **number accumulator** that counts how many positions differ between `hex_decode(A_HEX)` and `hex_decode(B_HEX)`. Before running, predict that count and the type and length of `hex_decode(A_HEX)`. Timebox: 15 minutes.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> > diff = 0                         # accumulator: a number, starts at zero
> > for x, y in zip(ha, hb):
> >     if x != y:
> >         diff += 1
> > print(diff)
> > ```
> >
> > Observed: `18`. Type is `bytes`, length 18.
> >
> > Why 18: every position of the two inputs holds a different number (for instance `0x1c` against `0x68`), so the accumulator increases on all 18 passes. The count can never exceed the length, and the length is the first thing to check if your answer looks wrong. The starting value matters too. A number accumulator starts at `0`, a text accumulator at `""`, and a bytes accumulator at `bytearray()`.

> [!question] Transfer: a new artifact, a new encoding chain  
> Cryptopals 1.1 gives this hex string and its base64 form:
>
> 
>
```
H11 = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d"
B11 = "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t"
```
>
> Using `import base64` and `base64.b64decode(B11)` for the second string, and your own `hex_decode` for the first, predict:
>
> 1. `len(H11)` and `len(hex_decode(H11))`
> 2. the type of `base64.b64decode(B11)`
> 3. whether `hex_decode(H11) == base64.b64decode(B11)`
> 4. whether `hex_encode(hex_decode(H11)) == H11`
>
> > [!check]- Answer & Why
> >
> > 1. **96** characters and **48** bytes (96 divided by 2).
> > 2. `bytes`, also of length 48.
> > 3. `True`. Hex and base64 are two spellings of the same 48 bytes, which decode to `b"I'm killing your brain like a poisonous mushroom"`.
> > 4. `True`. A decoder and an encoder that are written correctly return the original text.
> >
> > Observed: `96 48 <class 'bytes'> 48 True` and then `True`. Notice that `len(B11)` is 64: the *same* 48 bytes take different amounts of text in different encodings. That is why you compare the decoded bytes and never the text.

### Retention Anchors

**Decision triggers**

- Two same-length hex strings in a challenge statement: decode both to bytes, then combine position by position.
- Any loop that *builds* something: name the accumulator first, give it a starting value of the right type, and `return` it.

**Invariants (check these every time)**

- Indexing or looping over `bytes` gives `int`. Slicing gives `bytes`.
- Hex text length is exactly 2 × the byte count.
- `xor_fixed` output length equals input length.

**Error traps**

- Forgetting `return` gives a silent `None`.
- `zip` truncates silently, so assert lengths before looping.
- Uppercase hex raises `ValueError` unless you lowercase first.
- Comparing encoded text instead of decoded bytes.

**Next:** ch00.it03, *Count, Score, Rank*, builds on the accumulator loops you wrote here.
