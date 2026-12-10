## Wraparound Arithmetic on Bytes

### Advance Organizer

**Where you are.** Chapter 0 is the production floor: code you can write from a blank file. This is the first unit that touches cryptography. The job is to look at a challenge's artifacts and say what was done to the plaintext before you try to undo it.

**What you already have.** From ch00.it02, you can loop over bytes with an index and build an output with an accumulator. The remainder operator `%` gives what is left after dividing out whole copies of a number: `7 % 3` is `1`.

**The problem this unit solves.** A byte holds a whole number from 0 to 255, and a letter has 26 positions. Adding past the end of either one has to land somewhere. Many beginner ciphers are only "add a number, wrap around." If you can write that and its undo from scratch, you can solve them without a wrapper script.

**Anchor artifact.** The retired picoCTF 2021 challenge *Mod 26*, a Cryptography challenge archived on picoGym. Its ciphertext is a flag-shaped string, `cvpbPGS{arkg_gvzr_V'yy_gel_2_ebhaqf_bs_ebg13_hyLicInt}`. `[Unverified]` I transcribed this string from memory. Copy the exact text from the picoGym page before relying on the last eight characters.

**Timebox (novice).** 20 minutes for the whole unit, including running the code.

**Stop and re-triage if:**

- the differences you compute in the detection step are not all equal, or
- no shift from 0 to 25 turns the ciphertext into something starting `picoCTF{`.

> [!question] Entry Prediction  
> A byte can only hold 0 to 255. Predict what a byte holds after you add 10 to a byte containing 250. Then name the operation from ch00.it02 that produces your answer, and the number you divide by. Commit before opening the answer.

> [!check]- Answer & Why  
> The byte holds **4**. The true sum is 260, which does not fit. Dividing 260 by 256 leaves 4 after one whole copy of 256 is removed, so the operation is `%` and the divisor is 256. The byte "wraps" because only the remainder is kept. Nothing special happens at 255. The remainder operation does the work.

### Concrete-to-Abstract Model

#### Concrete: bytes wrap at 256

Run this in your pinned lab image. The code uses only the standard library, so the Debian package is `python3` from Debian 12 (bookworm), version 3.11.x. `[Inference]` I did not run it on bookworm. I ran the identical file on Ubuntu 24.04.5 with Python 3.12.3, and the code has no version-specific behaviour. Your recorded transcript in your own image is the authority.

```python
# wrap.py — stdlib only
data = [250, 251, 252]
print("bytes +10 :", [(b + 10) % 256 for b in data])
```

Observed output:

```text
bytes +10 : [4, 5, 6]
```

Each value moved forward by 10 and fell off the end, so the sums 260, 261 and 262 landed on 4, 5 and 6. The neighbours kept their spacing. The wrap shifts the whole group together.

#### Representational: letters wrap at 26

Letters work the same way once you number them. Number each letter by its position, `a` = 0 through `z` = 25, and the capitals the same way. The only change is the divisor, 26. Here is the first seven characters of the anchor ciphertext, `cvpbPGS`, with 13 added to each position.

| Cipher letter | Position | Position + 13 | After `% 26` | Plain letter |
| --- | --- | --- | --- | --- |
| c | 2 | 15 | 15 | p |
| v | 21 | 34 | 8 | i |
| p | 15 | 28 | 2 | c |
| b | 1 | 14 | 14 | o |
| P | 15 | 28 | 2 | C |
| G | 6 | 19 | 19 | T |
| S | 18 | 31 | 5 | F |

The plain letters spell `picoCTF`, the standard picoCTF flag prefix. Two rows show the wrap. For `v`, the sum 34 is past 25, so removing one 26 leaves 8. For `S`, 31 minus 26 leaves 5.

#### Abstract: the invariant

> **Invariant.** After `% 26`, every result is between 0 and 25, however large the sum was. "Wrapping" means "keep only the remainder after removing whole 26s."

### Worked -> Faded Practice + Misconception Repair

#### Worked example: from artifact to plaintext

This is the decision, not just the action. Start from the artifact and rule hypotheses out.

```mermaid
flowchart TD
    A["Artifact: cvpbPGS{...} vs known prefix picoCTF{"] --> B["Do braces, underscore, apostrophe, digits survive unchanged?"]
    B -- "yes: only letters changed" --> C["Per-letter substitution. Compute plain minus cipher mod 26 for each prefix letter"]
    B -- "no" --> X["Not a letter shift. Re-triage: encoding chain or XOR"]
    C --> D{"All 7 differences equal?"}
    D -- "yes, all 13" --> E["Single constant shift. Apply it to the whole string"]
    D -- "no" --> Y["Shift changes per position. Stop, re-triage"]
```

Each hypothesis below is rejected by evidence in the artifact itself.

| Hypothesis | Evidence in the artifact | Verdict |
| --- | --- | --- |
| Base64 encoding | The string contains `{`, `'` and `_`, which are not in the base64 alphabet (A–Z, a–z, 0–9, `+`, `/`, `=`) | Rejected |
| Single-byte XOR | `c` (0x63) to `p` (0x70) is XOR 0x13, but `v` (0x76) to `i` (0x69) is XOR 0x1F. One XOR constant would give one value | Rejected |
| A different shift per position | All seven prefix letters differ by exactly 13 positions (mod 26) | Rejected |
| **One constant shift of 13** | The trace table above | **Accepted** |

The shift direction needs care. Plain is cipher + 13 in our table. To go the other way, from plaintext to ciphertext, you need a number to add that wraps back. That is the undo.

**Undo first, name later.** Take a small shift, $k = 3$. Encrypt `x` (position 23): $23 + 3 = 26$, and removing one 26 leaves 0, which is `a`. To undo it, add $26 - 3 = 23$: $0 + 23 = 23$, which is `x`. The total movement is $3 + 23 = 26$, which wraps to a net movement of 0.

This is the **additive inverse** of 3 (mod 26). It is the number you add to 3 so the total wraps to 0. For $k = 13$ the inverse is $26 - 13 = 13$. Treat that as a numerical fact about 13, not a rule. ch00.it05 explains when that happens and when it does not.

Here is the full function, with its own assertion test:

```python
def shift_letters(text, k):
    out = []
    for ch in text:
        if 'a' <= ch <= 'z':
            out.append(chr((ord(ch) - ord('a') + k) % 26 + ord('a')))
        elif 'A' <= ch <= 'Z':
            out.append(chr((ord(ch) - ord('A') + k) % 26 + ord('A')))
        else:
            out.append(ch)
    return ''.join(out)

assert shift_letters("xyz", 3) == "abc"
assert shift_letters(shift_letters("xyz", 3), 26 - 3) == "xyz"
```

Predict before reading the output: what does the loop below print for `k` from 0 to 25?

```python
ct = "cvpbPGS{arkg_gvzr_V'yy_gel_2_ebhaqf_bs_ebg13_hyLicInt}"
for k in range(26):
    cand = shift_letters(ct, k)
    if cand.startswith("picoCTF{"):
        print("k =", k, "->", cand)
```

Observed output:

```text
k = 13 -> picoCTF{next_time_I'll_try_2_rounds_of_rot13_ulYvpVag}
```

`[Unverified]` The last eight characters, `ulYvpVag`, depend on my transcription of the ciphertext, as noted above. The prefix and the words `next_time_I'll_try_2_rounds_of_rot13` depend only on the arithmetic, which you can check by hand.

Digits and punctuation pass through unchanged. That is why `2` and `13` stayed in the output.

#### Naming it (only now)

You have been doing **modular addition**. Two numbers are **congruent** modulo 26 when they differ by a multiple of 26, written with the symbol $\equiv$:

$$
34 \equiv 8 \pmod{26}
$$

Read it as "34 and 8 land on the same spot on a 26-position loop." Be careful with two different symbols. `34 % 26` is an operation that gives the answer 8. The $\equiv$ symbol is a statement that two numbers match after wrapping.

> [!question] Faded step  
> Finish the decode of the word `ebhaqf` from the ciphertext. The first two letters are done for you. Positions: a = 0, b = 1, ... z = 25.
>
| Cipher | Position | + 13 | After `% 26` | Plain |
| --- | --- | --- | --- | --- |
| e | 4 | 17 | 17 | r |
| b | 1 | 14 | 14 | o |
| h | 7 | ? | ? | ? |
| a | 0 | ? | ? | ? |
| q | 16 | ? | ? | ? |
| f | 5 | ? | ? | ? |
>
> Which of these rows needs a wrap, and what word do you get?

> [!check]- Answer & Why  
> `h` gives 20, `u`. `a` gives 13, `n`. `q` gives $16 + 13 = 29$, which wraps to 3, `d`. `f` gives 18, `s`. The word is **rounds**. Only `q` needs the wrap. The others stay below 26 after adding 13, so `% 26` leaves them unchanged. The wrap only changes values that pass 25.

#### Misconception repair

**Wrong hypothesis.** "Every modular operation can be undone, so once I know the operation I can always recover the input."

**Why it is tempting.** Adding with wraparound was undone cleanly above, so the pattern seems to generalise.

**Evidence that kills it.** Multiply every byte by 2 and wrap at 256:

```python
print("x2 mod256 :", [(x, (x * 2) % 256) for x in (0, 128, 1, 129, 5, 133)])
print("distinct outputs of x*2 over 0..255:", len({(x * 2) % 256 for x in range(256)}))
print("distinct outputs of x+13 over 0..255:", len({(x + 13) % 256 for x in range(256)}))
```

Observed output:

```text
x2 mod256 : [(0, 0), (128, 0), (1, 2), (129, 2), (5, 10), (133, 10)]
distinct outputs of x*2 over 0..255: 128
distinct outputs of x+13 over 0..255: 256
```

Inputs 0 and 128 both become 0. Inputs 1 and 129 both become 2. If you receive a 0 you cannot know which input produced it, so there is no undo. Only 128 distinct outputs appear across 256 inputs. Adding 13 reaches all 256 outputs, one per input, which is why it can be undone.

This unit claims only this much: adding can be undone, and multiplying by 2 at 256 cannot. A general test for when an operation can be undone belongs to a later unit.

**A second failed path: the wrong modulus.** Wrapping letters at 256 instead of 26 is a common slip:

```python
print("mod256    :", [hex((ord(c) + 13) % 256) for c in "cvpbPGS"])
```

```text
mod256    : ['0x70', '0x83', '0x7d', '0x6f', '0x5d', '0x54', '0x60']
```

Only the first, fourth, and sixth bytes (0x70 `p`, 0x6f `o`, and 0x54 `T`) match the expected letters. The second is 0x83, which is not a printable character. The wrap must match the size of the thing being wrapped. Letters wrap at 26, bytes at 256.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Part 1 (explain).** A teammate says "to undo a shift of 5, subtract 5 and use `% 26` again." Explain why this gives the right answer even when the subtraction goes below 0. Then give the shift you would add instead to undo a shift of 5.
>
> **Part 2 (transfer, byte level).** Bytes `[3, 200, 255]` had 40 added to each with wraparound at 256. You receive the result. Write the expression that recovers the originals and state what the recovered values are.

> [!check]- Answer & Why  
> **Part 1.** Subtracting 5 and taking `% 26` works because the remainder operation puts any number onto 0 through 25, including negative ones. Python's `%` returns a non-negative result for a positive divisor, so $2 - 5 = -3$ wraps to 23. Adding $26 - 5 = 21$ is the same move: $2 + 21 = 23$. The additive inverse of 5 is 21 because $5 + 21 = 26 \equiv 0$.
>
> **Part 2.** The encoded values are `(3+40)=43`, `(200+40)=240`, `(255+40)=295 % 256 = 39`, so the received bytes are `[43, 240, 39]`. To undo, add the additive inverse, $256 - 40 = 216$, and wrap: $(43 + 216) \% 256 = 3$, $(240 + 216) \% 256 = 456 - 256 = 200$, $(39 + 216) \% 256 = 255$. The expression is `[(b + 216) % 256 for b in received]` and the originals are `[3, 200, 255]`. Subtracting 40 and wrapping at 256 gives the same result.

### Retention Anchors

**Core primitives**

- Wraparound is the remainder operation: `(value + shift) % N`, where $N$ is 256 for bytes and 26 for letters.
- The additive inverse of $k$ is $N - k$, the number that brings the total back to 0.
- Congruence, $a \equiv b \pmod{N}$, states that $a$ and $b$ differ by a multiple of $N$.

**Causal edges**

- The wrap happens because only the remainder is kept, so every result lands between 0 and $N-1$.
- Adding $k$ can be undone because every output has exactly one input. Multiplying by 2 mod 256 cannot be undone because two inputs share each output.
- A single constant shift is detectable because every known-plaintext pair gives the same difference mod 26.

**Boundary conditions**

- Letters wrap at 26 and bytes at 256. Using the wrong $N$ gives non-printable bytes, as the `0x83` above showed.
- Non-letters (digits, braces, underscores, apostrophes) pass through a letter shift unchanged, which is the detection clue.
- Stop and re-triage if the seven prefix differences are not all equal, or no shift from 0 to 25 yields `picoCTF{`.
- Next: ch00.it05 treats XOR as an equation you can solve, and picks up where "adding the inverse" leaves off.
