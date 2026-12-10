## Writing a Byte-Level Solver in Python, Unaided

> **Provenance, stated plainly.** This unit's target is a toy program written for this course, not a retired CTF challenge. I used it to isolate one skill, writing the inverse of a per-byte transform. The flags (`flag{...}`) are synthetic and belong to no competition. Every output below was produced by running the code. The sandbox was **Ubuntu 24.04.5, Python 3.12.3, gcc 13.3.0**, not Debian 12. On Debian 12 you should get the same bytes, because this arithmetic is deterministic, but I did not observe that [Inference]. The oracle programs ship prebuilt in your challenge directory. How binaries get built is ch01.it01's job, so here they are just given. There is **no assembly** in this unit: the tools that produce it come later. The trace you annotate line by line here is a Python traceback.

### Advance Organizer

**Goal.** You are given a short program that transforms each input byte, and a list of output bytes. You write, from a blank file, a Python program that recovers the input. Then you write the brute-force fallback and compare the two.

**Refreshers (one line each).**

- *ch00.it02:* XOR is its own inverse, so `a ^ k ^ k == a`.
- *ch00.it03:* a byte lives mod 2⁸, so arithmetic that overflows wraps around.
- *ch00.it04:* in C, `*p` is the byte at address `p`, and a string ends at the NUL byte (value 0).

**Introduced here (three).**

1. Iterating bytes with `ord`, `chr` and `bytes.fromhex`.
2. Inverting a per-byte transform by writing the inverse function.
3. Brute force over a 1-byte keyspace with a validity predicate (a yes/no test on a candidate answer).

**Use this procedure when** the artifact shows a short loop that changes each byte independently (no byte depends on its neighbour), and the result is compared with a constant list of bytes.

**Timebox: 60 minutes total.**

| Phase | Minutes | Stop and re-triage if... |
| --- | --- | --- |
| Blank-file attempt at the inverse | 0–25 | no running solver at minute 25 |
| Brute-force version and comparison | 25–40 | still no match at minute 40 |
| Faded example | 40–50 |  |
| Exit check | 50–60 |  |

If you are stuck at minute 25, re-triage by reading only the signature `def inv(t):`, not the body. Then restart the clock for 10 minutes. This is a production unit, so close this page and try the blank file before reading Step 3.

Run it in a throwaway container (the mounting workflow is from CTF 01):

```bash
# Host. Base image: debian:12 (bookworm). Package: python3.
# Expected 3.11.x [Unverified: I observed 3.12.3 on Ubuntu 24.04.5]
docker run --rm -it -v "$PWD/ch00-it05:/work" -w /work debian:12 bash
# Inside the container:
apt-get update && apt-get install -y python3
```

> [!question] Entry Prediction  
> The transform is $f(b) = ((b \oplus \texttt{0x5A}) + \texttt{0xC7}) \bmod 256$. The first target byte is `0x03`. A first-attempt inverse is `chr((t - 0xC7) ^ 0x5A)`. Before reading on, predict what Python does for `t = 0x03`: does it return a character, return the wrong character, or fail? Why?

> [!check]- Answer & Why  
> It fails. `0x03 - 0xC7` is `-196` in Python, because Python integers never wrap. The XOR leaves the negative sign in place, so `chr()` receives a negative number and raises `ValueError`. By hand, the low byte of the result is `0x66`, which is `'f'` and is correct. Only the stray high bits are wrong. In C the same subtraction would have wrapped at 8 bits for free. In Python you must ask for that wrap yourself with `& 0xFF`. The misconception behind this attempt is "Python's `+` and `-` behave like a byte register's".

### Conceptual Why + Worked Example

#### Step 1. Read the source and note the three decisions

This is the artifact (`oracle.c`, given). Reading C is already established.

```c
#include <stdio.h>
#define K 0x5A
#define C 0xC7
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    for (unsigned char *p = (unsigned char *)argv[1]; *p; p++) {
        unsigned char out = (unsigned char)((*p ^ K) + C);
        printf("%02x", out);
    }
    printf("\n");
    return 0;
}
```

Three decisions fall out of it:

- **Order.** XOR happens first, then add. The inverse must undo them in the reverse order.
- **Width.** `unsigned char out` keeps only 8 bits, so the add wraps mod 256.
- **Locality.** Each output byte depends on exactly one input byte. That is what makes a per-byte inverse possible at all.

Observed with the prebuilt `./oracle`:

```text
$ ./oracle flag
03fd0204
$ ./oracle 'flag{xor_add_ok}'
03fd0204e8e9fcefcc020505ccfcf8ee
```

The second line is your target.

#### Step 2. The failed path: assume Python ints behave like bytes

The tempting hypothesis is that `(b ^ K) + C` in Python gives the same answer as in C. The evidence kills it. Run on `b"flag"`:

```text
['0x103', '0xfd', '0x102', '0x104']   <- naive: (b ^ K) + C
03fd0204                              <- same with & 0xFF, and what ./oracle printed
```

Three of the four values carry a `0x100` that does not exist in one byte. This applies to the output side, so it also applies to the inverse. The inverse must also be wrapped, or you get this traceback (the variant that builds a `bytes` object):

```text
Traceback (most recent call last):
  File "/home/claude/ctf/bad2.py", line 3, in <module>
    print(bytes((t - C) ^ K for t in raw))
          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
ValueError: bytes must be in range(0, 256)
```

Read it bottom-up, one line at a time:

1. `ValueError: bytes must be in range(0, 256)` names the exception type and message. Some value fed to `bytes()` was outside 0–255. It does not say which value.
2. The caret line marks the failing expression. It is the whole `bytes(...)` call consuming the generator, not the arithmetic inside.
3. The `print(...)` line is your source text on line 3, so the bug is in your code, not in Python's.
4. The `File ... line 3, in <module>` line is the location. `<module>` means top level, with no function involved.
5. `Traceback (most recent call last):` is a header saying the newest call is last.

Because the message cannot name the bad value, print one value first. Here `print(raw[0], raw[0] - C)` gave `3 -196`.

The `chr()` variant also fails (`ValueError: chr() arg not in range(0x110000)`). But `chr` accepts anything up to `0x10FFFF`, so an overflow such as `0x104` would pass silently as a wrong character. `bytes()` is the stricter check, so prefer it when you build output.

#### Step 3. Peel the transform in reverse and write the solver

The forward chain and the inverse are mirror images:

```mermaid
flowchart LR
  subgraph FWD["Forward f (what the program does)"]
    direction LR
    b["input byte b"] -->|"XOR K"| x["x"] -->|"+ C"| y["y (may exceed 255)"] -->|"& 0xFF"| t["target byte t"]
  end
  subgraph INV["Inverse (what you write)"]
    direction LR
    t2["target byte t"] -->|"- C"| u["u (may be negative)"] -->|"& 0xFF"| x2["x"] -->|"XOR K"| b2["input byte b"]
  end
```

Why each step is valid:

- XOR is its own inverse, so `^ K` undoes `^ K`.
- Subtraction undoes addition only mod 256. In Python, `& 0xFF` on a negative number behaves as if the number were written in infinite two's complement, so `(-196) & 0xFF` is `0x3C`, the correct wrapped value.
- The 256 possible inputs produced 256 distinct outputs, which I checked by running it. So the transform is one-to-one and a unique inverse exists.

Now the solver (`solve.py`):

```python
K, C = 0x5A, 0xC7
TARGET = "03fd0204e8e9fcefcc020505ccfcf8ee"

def inv(t):
    return ((t - C) & 0xFF) ^ K

raw = bytes.fromhex(TARGET)        # hex text -> bytes; iterating gives ints 0..255
print(bytes(inv(t) for t in raw))
print("".join(chr(inv(t)) for t in raw))
```

```text
$ python3 solve.py
b'flag{xor_add_ok}'
flag{xor_add_ok}
```

**Verify with the forward function before you trust it.** The check `bytes(f(b) for b in recovered) == raw` printed `True`. A solver that only looks plausible has proven nothing.

Alternatives rejected, with the reason:

- **XOR the target with `0x5A` only.** This gave `b'Y\xa7X^\xb2\xb3'` for the first six bytes, which is garbage. The add step matters.
- **Build a dictionary mapping each of the 256 forward outputs back to its input.** This works because the transform is one-to-one. Keep it as a fallback when you cannot work out the order of the steps. It only needs a forward function you have already tested against the oracle.

#### Step 4. The brute-force fallback and the comparison

Suppose you could read `C` but `K` is hidden. There are only 256 candidate keys. The validity predicate is what makes each candidate testable. Here it is "starts with `flag{`, ends with `}`, every byte printable".

```python
C = 0xC7
raw = bytes.fromhex("03fd0204e8e9fcefcc020505ccfcf8ee")

def decode(k):
    return bytes(((t - C) & 0xFF) ^ k for t in raw)

def valid(pt):
    return pt.startswith(b"flag{") and pt.endswith(b"}") and all(0x20 <= b < 0x7F for b in pt)

hits = [(k, decode(k)) for k in range(256) if valid(decode(k))]
for k, pt in hits:
    print(hex(k), pt)
print(len(hits), "hit(s) out of 256 keys")
```

```text
0x5a b'flag{xor_add_ok}'
1 hit(s) out of 256 keys
```

The predicate carries the weight. With "printable only" and nothing else, **52 of 256 keys** pass, and you could not tell the answer from the noise.

|  | Inverse function | Brute force |
| --- | --- | --- |
| Needs `K` | yes, read from source | no, it searches for it |
| Needs a predicate | no (verify with forward) | yes, and it must be strong |
| Cost | 1 pass over the bytes | 256 passes (2⁸ keys), still instant |
| Dies when | you get the step order or the mask wrong | the predicate is too weak or too strict |

### Faded Example

Second instance, same shape, different constants. Source (`oracle_b.c`, given): `K = 0x3C`, `C = 0x91`, same loop and same cast as before. Target:

`ebe1eeecd8ebeee9eae9f4e0d9eaddd2`

> [!question]  
> **(a)** Fill the blanks in the inverse using the constants from the source:
>
> 
>
```python
C = 0x91
raw = bytes.fromhex("ebe1eeecd8ebeee9eae9f4e0d9eaddd2")
def inv(t, k):
    return ((t - ____) & ____) ^ ____
```
>
> **(b)** Now treat `K` as unknown. Complete the predicate for the brute-force loop over `k in range(256)`, and predict how many keys pass.

> [!check]- Answer & Why  
> **(a)** `((t - C) & 0xFF) ^ k`, called with `k = 0x3C`. This is the same chain as before with new constants. The `& 0xFF` goes right after the subtraction, before the XOR, because the wrap belongs to the subtraction. The recovered text is `flag{faded_step}`.
>
> **(b)** The predicate is `pt.startswith(b"flag{") and pt.endswith(b"}") and all(0x20 <= b < 0x7F for b in pt)`. Observed: exactly one hit, `0x3c`, giving `flag{faded_step}`. A prefix-plus-suffix-plus-printable predicate is strong enough here. The prefix test alone would already have narrowed it. The "printable only" test alone would not have, as the earlier run showed (52 survivors).

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Evidence to look for |
| --- | --- | --- |
| `ValueError: bytes must be in range(0, 256)` | missing `& 0xFF` after a subtraction | print one raw intermediate value; a negative or ≥256 number confirms it |
| Output is the right length but garbage | wrong step order in the inverse | forward-check `f(inv(t)) == t` fails |
| Many brute-force hits | predicate too weak | tighten it with a known prefix or suffix |
| Zero brute-force hits | predicate too strict, or the key space is bigger than you assumed | loosen the predicate; re-read the source |
| Works on your forward model, not the program | your model disagrees with the oracle | compare byte by byte with the provided program |

Brute force also breaks when the transform is not per-byte. If byte *i* depends on byte *i−1*, a 256-key loop is no longer the right search. You would have to carry state through the loop. That is out of scope here, but spot it early by checking whether each output byte changes when you change only a different input byte.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (blank file, no template, 10 minutes).** Source (`oracle_c.c`, given):
>
> 
>
```c
#define K 0xD2
#define C 0x2B
/* ... same loop ... */
unsigned char out = (unsigned char)((unsigned char)(*p + C) ^ K);
```
>
> Target: `43455e4074484f5d424f584a5e4d4d424f4c7a`. Recover the input.
>
> **Transfer.** Go back to the first target (`03fd0204...`) and assume *both* `K` and `C` are hidden. That is 256 × 256 = 65,536 pairs. Using the same predicate, predict: 0 hits, 1 hit, or several? If several, is that a problem?

> [!check]- Answer & Why  
> **Problem.** Here the order is reversed: add first, then XOR. So the inverse undoes XOR first, then subtracts: `((t ^ K) - C) & 0xFF`. This recovers `flag{order_matters}`. Applying the earlier inverse instead (subtract, then XOR) gave bytes starting `\xca\xc8\xe1...`, not text. That is the signature of the right operations in the wrong order. Always read the order from the source, and always run the forward check.
>
> **Transfer.** Observed: **4 hits**, all decoding to `flag{xor_add_ok}`. The pairs were `(0x1a, 0x87)`, `(0x5a, 0xc7)`, `(0x9a, 0x07)` and `(0xda, 0x47)`. [Inference] They differ only in the top two bits of `K`, with compensating offsets in `C`, and for this particular plaintext they decode identically. I did not derive a general rule. The practical lesson is that the predicate tests the plaintext, not the key. Inspect every hit rather than taking the first one, and do not assume the key you found is the key the program uses.

### Retention Anchors

**Decision triggers**

- A per-byte loop plus a constant target list: write the inverse, then verify it with the forward function.
- Hidden constant of one byte: brute-force it, and write the predicate first.
- Mismatch between your Python and the program: print one value before touching the code.

**Invariants**

- Python integers never wrap. Every wrap you need is an explicit `& 0xFF`.
- Undo steps in the reverse order of the program, and wrap after each subtraction.
- `f(inv(t)) == t` must hold for every target byte before you trust the answer.

**Error traps**

- Reading a solver and feeling sure you could write it. Recognition is not recall, so write it blank.
- Letting `chr()` hide an overflow. It accepts anything up to `0x10FFFF`.
- Trusting a weak predicate: "printable only" passed 52 of 256 keys.

**Stop and re-triage if:** no running solver at minute 25 (show yourself only `def inv(t):`), or no match at minute 40.
