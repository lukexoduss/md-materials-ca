## CBC by Hand

### Advance Organizer

**Where you are.** In Chapter 4 you met ECB, where every 16-byte block is encrypted on its own. That made two things possible: spotting ECB by finding repeated blocks, and cutting and pasting ciphertext blocks. This chapter is about the mode that was designed to stop both: **CBC** (Cipher Block Chaining).

**What you already have:**

- Blocks and PKCS#7 padding (ch04.it01): the message is cut into 16-byte pieces and the last piece is filled up with a known pad byte.
- The repeated-block test (ch04.it02): count identical ciphertext blocks. A nonzero count means ECB.
- XOR as a solvable equation (ch00.it05): if $a \oplus b = c$, then $a = c \oplus b$.

**The problem this unit solves.** You will be handed AES blocks and a recipe in words ("CBC, key X, IV zero"). You must turn that into code using only a *one-block* AES call. No library "CBC mode" is allowed in the build, because the next units attack CBC and you cannot attack something you cannot rebuild.

**Three new terms**, each defined in the model below:

- *previous-block chaining*
- *initialisation vector (IV)*
- *intermediate state*

**Target artifact.** This is Cryptopals Set 2, Challenge 10, "Implement CBC mode" (retired, public). The task gives you the key `YELLOW SUBMARINE`, an all-zero IV, and a base64 file.

> [!question] Entry Prediction  
> A 4-block message is encrypted with CBC. An attacker flips **one bit** inside ciphertext block 2, and you decrypt the result. Your hypothesis from ECB-world might be "the whole message turns to garbage." Before reading on, commit to a number: how many of the 4 plaintext blocks come out different from the original, and which ones?
>
> > [!check]- Answer & Why  
> > **Two blocks differ: block 2 and block 3.** Blocks 1 and 4 come back perfect. The decryption of each block uses only that block's own ciphertext (through AES) and the *previous* ciphertext block (through one XOR). Block 2's ciphertext feeds block 2's AES call and block 3's XOR. Nothing else reads it. The rest of this unit builds the equations that make this visible.

---

### Concrete-to-Abstract Model

**Concrete case.** Take the first two blocks of a message I wrote for this unit, with the Challenge 10 key and all-zero IV. This is a teaching input, not a challenge artifact.

- $P_1$ = `ATTACK AT DAWN!!`
- $P_2$ = `ATTACK AT DAWN!!` (the same 16 bytes again)

In ECB these two blocks would encrypt to the same ciphertext, which is exactly the tell you learned to look for. CBC avoids that by mixing a "pass-forward" value into each block *before* AES sees it.

**Representational diagram** (structure only, no values):

```mermaid
flowchart LR
  IV["IV (16 bytes, public)"] --> X1{{"XOR"}}
  P1["P1"] --> X1
  X1 -->|"X1 = P1 xor IV"| E1["AES encrypt, key k"]
  E1 --> C1["C1"]
  C1 --> X2{{"XOR"}}
  P2["P2"] --> X2
  X2 -->|"X2 = P2 xor C1"| E2["AES encrypt, key k"]
  E2 --> C2["C2"]
  C1 -. "also the XOR input for block 2" .-> X2
```

**Abstract rule.** Set $C_0 = \text{IV}$. Then for every block $i$:

$$
C_i = E_k(P_i \oplus C_{i-1})
$$

Here $E_k$ is AES encryption with key $k$ on one 16-byte block. Decryption undoes the steps in reverse order:

$$
P_i = D_k(C_i) \oplus C_{i-1}
$$

**Vocabulary, pre-trained:**

- **Previous-block chaining:** each block's XOR partner is the *ciphertext* of the block before it, so every ciphertext block depends on all earlier plaintext blocks.
- **Initialisation vector (IV):** block 1 has no earlier ciphertext, so a 16-byte stand-in $C_0$ is supplied. It travels in the open. What makes a good IV is not today's question.
- **Intermediate state** $X_i = P_i \oplus C_{i-1}$: the value sitting *between* the XOR and AES. It is what AES encrypts going forward and what $D_k(C_i)$ returns going backward, so $D_k(C_i) = X_i$.

**Invariant:** decrypting block $i$ needs exactly two inputs, $C_i$ and $C_{i-1}$. No other block takes part.

---

### Worked → Faded Practice + Misconception Repair

#### Recognition: why CBC, and what was rejected

| Artifact you see | Hypothesis | Cheapest falsifying test | Verdict |
| --- | --- | --- | --- |
| Task text names "CBC" and gives a key and IV | CBC | Round-trip *and* compare with a known-good implementation | Primary |
| Ciphertext length is a multiple of 16 | A block mode with padding (ECB or CBC), not a stream-like mode | `len(ct) % 16` | Stream-like modes are length-preserving, so a padded length points elsewhere |
| Repeated plaintext block, no repeated ciphertext block | Rejects ECB | Repeated-block count | Observed below: ECB gives 1, CBC gives 0 |

**Honest limit:** zero repeated blocks only rejects ECB when the plaintext *has* repeats. Absence of repeats on random-looking data proves nothing. Here the task text names the mode, so the test only corroborates it.

#### Worked example: build it from one-block calls

**Environment.**

- Observed on: Ubuntu 24.04.5, Python 3.12.3, `cryptography` 50.0.2 (this authoring sandbox).
- Your lab should be the pinned Debian image. Install with `apt install python3-cryptography` and record `python3 -c "import cryptography; print(cryptography.__version__)"`. [Inference] The hex below must match on Debian even with a different library version, because AES on a fixed key and block is deterministic. If your hex differs, your code differs.
- No licensed tools are needed.

```python
# cbc_by_hand.py  (helpers; the ONLY cipher primitive is one ECB call on 16 bytes)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
KEY = b"YELLOW SUBMARINE"; IV = bytes(16)

def E(block):
    assert len(block) == 16
    c = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    return c.update(block) + c.finalize()

def D(block):
    assert len(block) == 16
    d = Cipher(algorithms.AES(KEY), modes.ECB()).decryptor()
    return d.update(block) + d.finalize()

def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))

def blocks(data):
    assert len(data) % 16 == 0
    return [data[i:i+16] for i in range(0, len(data), 16)]

def cbc_encrypt(pt, iv):
    prev, out = iv, []
    for p in blocks(pt):
        c = E(xor(p, prev))      # XOR first, then AES
        out.append(c); prev = c  # chain on the CIPHERTEXT
    return b"".join(out)

def cbc_decrypt(ct, iv):
    prev, out = iv, []
    for c in blocks(ct):
        out.append(xor(D(c), prev))   # AES first, then XOR
        prev = c
    return b"".join(out)
```

**Why each line is shaped this way:**

- Encrypt does *XOR then AES*, and decrypt does *AES then XOR*, because decryption must undo steps in reverse order.
- `prev = c` in both loops. Both sides must agree on what "previous" means, and the receiver only ever has ciphertext.

**Run on the 64-byte teaching message and read the trace.** Observed output:

```
C1 = 0a32dabb9c333bb17e8f883f2cad1431
C2 = d15de18c6c8cfc9316e23b68b1f31e94
round trip ok: True
matches library CBC: True
ECB repeated blocks: 1
CBC repeated blocks: 0
P1 xor IV = X1 = 41545441434b204154204441574e2121
C1 = E(X1)     = 0a32dabb9c333bb17e8f883f2cad1431
P2 xor C1 = X2 = 4b668efadf781bf02aafcc7e7be33510
C2 = E(X2)     = d15de18c6c8cfc9316e23b68b1f31e94
D(C1)==X1: True  D(C2)==X2: True
D(C2) xor C1 == P2: True
```

**Reading it:**

- With an all-zero IV, XOR changes nothing, so $X_1$ equals $P_1$. That is why it reads `41 54 54 41 43 4b` = "ATTAC".
- $X_2$ looks unrelated to $P_2$. That is the effect of chaining: block 2's AES input includes $C_1$.
- `D(C2) xor C1 == P2` is your XOR-solving equation from ch00.it05, solved for the unknown operand.
- "Matches library CBC" is the **cross-check**. The library was used only to check the answer, never to build it.

#### Faded step

> [!question] Fill the blank  
> In a decrypt loop, `c` is the current ciphertext block and `prev` is the previous one. Write the missing expression: `out.append(______)`. Then say what goes wrong if you write `xor(D(prev), c)`.
>
> > [!check]- Answer & Why  
> > **`xor(D(c), prev)`.** The equation is $P_i = D_k(C_i) \oplus C_{i-1}$. AES decryption is applied to the *current* block and the XOR partner is the *previous* one. Swapping them runs AES on the wrong block and XORs with the wrong partner, so you get unrelated bytes with no readable text.

#### Misconception repair

**Wrong hypothesis:** "One flipped ciphertext bit corrupts the entire message."

**Evidence that kills it.** I flipped one bit (`0x01` in the first byte of $C_2$) and decrypted. Observed:

| Block | Bits changed | Bytes changed |
| --- | --- | --- |
| P1 | 0 | 0 |
| P2 | 61 | 16 |
| P3 | 1 | 1 |
| P4 | 0 | 0 |

**Why exactly two blocks.** $C_2$ appears in two decrypt equations only:

- $P_2 = D_k(C_2) \oplus C_1$. A changed input to AES gives a wholly scrambled output. About half of the 128 bits change, and 61 is one such draw.
- $P_3 = D_k(C_3) \oplus C_2$. Here $C_2$ is only XORed, so one flipped bit means one flipped bit, observed at byte position 0 with XOR difference `0x01`.

Blocks 1 and 4 never read $C_2$. The next unit asks what that one-bit effect is good for. Here you only need to count affected blocks.

**Another bug, observed.** I built a buggy version that chains on *plaintext* (`prev = p`) in both encrypt and decrypt. Result: its own round trip returned `True`, but it did **not** match real CBC (`False`), and its first block did match (`True`). A self-round-trip cannot catch a symmetric mistake. Always cross-check against an independent known answer.

#### Your run: Challenge 10

1. Download `10.txt` from the Challenge 10 page on cryptopals.com. [Unverified in this sandbox: I had no network, so I claim no output for this file.]
2. Join the lines, base64-decode, run `cbc_decrypt(ct, IV)` with the key above, then strip padding strictly: the last byte $n$ must satisfy $1 \le n \le 16$ and the last $n$ bytes must all equal $n$.
3. **Pass criteria (structural, you observe them):**
   - Length is a multiple of 16.
   - Padding validates.
   - The output is printable English text.

**Timebox for a novice:** 45–60 minutes in total.

**Stop and re-triage if:**

- your round trip passes but the result is not readable text after 20 minutes. Suspect the chaining variable (`prev = c`) before suspecting the key or the base64 step.
- the padding check fails. Print the last 16 plaintext bytes in hex before touching anything else.

---

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Using only the decrypt equation, explain why flipping one bit in $C_2$ cannot change $P_4$, however many times you repeat the experiment.
>
> > [!check]- Answer & Why  
> > $P_4 = D_k(C_4) \oplus C_3$ uses only $C_4$ and $C_3$. $C_2$ is not an input, so changing it cannot reach $P_4$. The trace shows 0 bits changed for P4. Damage spreads only through the two equations that *read* the changed block.

> [!question] Novel application  
> A 5-block ciphertext has one bit flipped in $C_4$, and the IV and every other block are untouched. (a) Which plaintext blocks change, and how? (b) What changes if the flipped bit is in $C_5$ instead?
>
> > [!check]- Answer & Why  
> > (a) $P_4$ is scrambled (it runs through AES) and $P_5$ has exactly one bit flipped (it only XORs with $C_4$). $P_1$ to $P_3$ are unchanged. (b) $P_5$ is scrambled, and no block follows it, so only one block is affected. Each block's damage comes from its own AES call plus the next block's XOR, and the last block has no "next".

> [!question] Production  
> Your own encrypt-then-decrypt returns the original message, but the output does not match a known-good CBC answer. What is the most likely cause, and what check would have caught it before you trusted the code?
>
> > [!check]- Answer & Why  
> > Most likely the chain variable: you pass something other than the previous **ciphertext** block into the XOR. This is the bug demonstrated above, where the buggy round trip was `True` but the match with true CBC was `False`. Both directions share the mistake, so they cancel in a self-test. Comparing against an independent implementation or a published test vector would catch it.

---

### Retention Anchors

**Core primitives**

- $C_i = E_k(P_i \oplus C_{i-1})$ with $C_0 = \text{IV}$.
- $P_i = D_k(C_i) \oplus C_{i-1}$.
- Intermediate state $X_i = P_i \oplus C_{i-1} = D_k(C_i)$.

**Causal edges**

- Chaining on the previous *ciphertext* is why identical plaintext blocks no longer give identical ciphertext blocks (ECB repeated-block count 1, CBC count 0 on the same input).
- Each decrypted block reads exactly two ciphertext blocks, so a one-bit change reaches exactly two plaintext blocks: one scrambled, one with a single flipped bit.
- XOR being solvable for any operand is what lets decryption undo the mixing with $C_{i-1}$.

**Boundary conditions**

- Zero repeated blocks rejects ECB only when the plaintext repeats.
- A self round trip proves consistency, not correctness. Cross-check against an independent answer.
- With an all-zero IV, block 1's XOR does nothing. That is a property of this challenge, not of CBC in general.
