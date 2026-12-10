## XOR as a Solvable Equation

### Advance Organizer

**Where you are.** This is unit 5 of the opening chapter, where you build the byte-level skills the crypto attacks later depend on. The previous unit covered wraparound arithmetic on bytes. This one treats XOR as an equation you can rearrange.

**What you already have.**

- *Byte loops (ch00.it02):* walking two byte strings together with `zip` and doing something to each pair.
- *XOR as an operation:* the bitwise "different → 1" operation.
- *Rearranging a single equation:* moving a term across the `=` by undoing it.

**The problem this unit solves.** In a crypto challenge you are often handed some of three things: a plaintext $P$ (the readable message), a key $K$ (the bytes mixed in), and a ciphertext $C$ (the result). The challenge hides one of them. This unit shows how to compute the hidden one from the other two, and how to remove a key you never learn.

**Timebox for a novice:** about 25 minutes, including running the three scripts. **Stop and re-triage if** you pass 10 minutes on any one script without matching the observed output shown. Re-check byte lengths and hex decoding first (CTF01 skills).

> [!question] Entry Prediction  
> Take `0x1c` and XOR it with `0x68`. You get some byte `r`. Now XOR `r` with `0x68` again.  
> **Predict:** do you land on a new byte, on `0x68`, or on `0x1c`? Commit to an answer and a reason before opening the check.
>
> > [!check]- Answer & Why  
> > You land back on `0x1c`. XOR compares bit by bit: same bits give 0, different bits give 1. XORing with `0x68` flips exactly the bit positions where `0x68` has a 1. A second XOR with `0x68` flips the same positions again, and flipping twice restores the original. That "flip twice restores" fact is the whole unit.

### Concrete-to-Abstract Model

**Concrete: one byte.** The first bytes of the two buffers in Cryptopals Set 1, Challenge 2 (Fixed XOR) are `0x1c` and `0x68`. This is a standard public exercise, not a live competition. The challenge asks you to XOR two equal-length buffers.

|  | binary | hex |
| --- | --- | --- |
| `A[0]` | `0001 1100` | `0x1c` |
| `B[0]` | `0110 1000` | `0x68` |
| `A[0] XOR B[0]` | `0111 0100` | `0x74` (the letter `t`) |

Bit rule, column by column: same → 0, different → 1.

**Representational: three values, any two give the third.** Write the relationship as $P \oplus K = C$. The symbol $\oplus$ means XOR.

```mermaid
graph TD
    P["P (plaintext)"]
    K["K (key)"]
    C["C (ciphertext)"]
    P -- "P XOR K" --> C
    C -- "C XOR K" --> P
    C -- "C XOR P" --> K
    K -- "K XOR P" --> C
```

Each arrow says "XOR the two things at its ends and you get the third."

**Abstract: three properties.** These are the concepts this unit introduces.

1. **Self-inverse property.** Any byte XORed with itself gives zero: $x \oplus x = 0$. XOR with zero changes nothing: $x \oplus 0 = x$. So XORing by the same value twice undoes itself.
2. **Order and grouping independence.** $a \oplus b = b \oplus a$, and $(a \oplus b) \oplus c = a \oplus (b \oplus c)$. You can reorder and regroup freely, so you can cancel a repeated value wherever it appears.
3. **Solving for any operand.** Start from $P \oplus K = C$ and XOR both sides with $K$:

$$
P \oplus K \oplus K = C \oplus K \;\Rightarrow\; P \oplus 0 = C \oplus K \;\Rightarrow\; P = C \oplus K
$$

The same move solves for $K$: $K = C \oplus P$.

**Spiral link to wraparound arithmetic (ch00.it04).** With addition mod 256, $C = (P + K) \bmod 256$ is undone by a *different* operation: subtract $K$, wrapping around. XOR is its own undo, so there is no separate "decrypt" operation. That is why one function serves both directions.

### Worked → Faded Practice + Misconception Repair

#### Worked example 1: derive the hidden operand (Cryptopals Set 1, Ch. 2)

**Artifact that triggers this technique.** You are holding two hex strings of equal length, or a hex string plus a readable guess about what it hides. Equal length matters because XOR pairs up bytes one for one.

**Alternatives rejected.**

- *Frequency counting* needs a long ciphertext and is wasted when you already hold a second operand.
- *Trying all 256 values for a key byte* works for a single-byte key but is unnecessary when one known plaintext byte gives the key in one XOR.

Per the challenge statement, the inputs are `1c0111001f010100061a024b53535009181c` and `686974207468652062756c6c277320657965`, and the expected output is `746865206b696420646f6e277420706c6179`. Three solver sources list these same inputs and output. One solution's comment decodes the output as the phrase "the kid don't play". [github](https://gist.github.com/operator-DD3/6998dc110a42fd8fa124)[github](https://www.github.com/Bearlock/crypto-pals/blob/master/challenge-2.exs)

```text
# Base image: Ubuntu 24.04.5 LTS container (this is what the output below was observed on).
#   Debian / Kali: not run here. The script uses only bytes.fromhex and zip, so I expect
#   identical behavior, but that is [Unverified] on those images.
# Package: python3 3.12.3, standard library only (no pip install, no licensed tool)
# File: xor_algebra.py
def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))

A = bytes.fromhex("1c0111001f010100061a024b53535009181c")
B = bytes.fromhex("686974207468652062756c6c277320657965")

R = xor(A, B)
print("A ^ B       =", R.hex(), R)
print("R ^ B == A  :", xor(R, B) == A)
print("R ^ A       =", xor(R, A))
print("one byte    : 0x%02x ^ 0x%02x = 0x%02x" % (A[0], B[0], R[0]))
```

Observed output:

```text
A ^ B       = 746865206b696420646f6e277420706c6179 b"the kid don't play"
R ^ B == A  : True
R ^ A       = b"hit the bull's eye"
one byte    : 0x1c ^ 0x68 = 0x74
```

**Why each line works.**

- Line 1: this is the plain forward XOR, and the result matches the published output.
- Line 2: XORing the result with `B` returns `A`, which is the self-inverse property.
- Line 3: XORing the result with `A` returns `B`. The expression is $R \oplus A = A \oplus B \oplus A = B$, which uses order independence to bring the two `A`s together. You solved for the *other* input without ever being told it.
- Line 4: the single-byte check matches the table above.

**Stop and re-triage if:** the assertion fails (your buffers have different lengths, so recheck the hex decoding), or `R ^ A` is not readable (one operand was mistyped).

#### Faded step

> [!question] Faded Step: one byte, one equation  
> The Cryptopals Set 1, Ch. 3 ciphertext begins with the byte `0x1b`. Suppose you guess the plaintext starts with the letter `C` (`0x43`). Which byte value $K$ would the key have to be? Work it in binary: `0x1b` = `0001 1011`, `0x43` = `0100 0011`.
>
> > [!check]- Answer & Why  
> > $K = C \oplus P = \texttt{0001 1011} \oplus \texttt{0100 0011} = \texttt{0101 1000} = \texttt{0x58}$.  
> > You used the "solve for $K$" form of the equation. Nothing about the key had to be known in advance, only one guessed plaintext byte.

#### Worked example 2: killing the wrong hypothesis (Cryptopals Set 1, Ch. 3)

**Wrong hypothesis to test:** *"XOR output looks like garbage, so it is secure."*

**Artifact that triggers the test.** The Ch. 3 hex string `1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736` is described as XORed against a single character. The Set 1 write-up shows this string decrypting to a readable sentence about cooking. A single-character key means one unknown byte repeated, so one correct plaintext guess exposes it. [github](https://gjanee.github.io/cryptopals/set-1.html)

```text
# Base image: Ubuntu 24.04.5 LTS container (observed here; Debian/Kali not run, [Unverified])
# Package: python3 3.12.3, standard library only
# File: known_byte.py
C3 = bytes.fromhex("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")

for guess in "CT":
    k = C3[0] ^ ord(guess)
    print("guess %r -> key byte 0x%02x ->" % (guess, k), bytes(c ^ k for c in C3))
```

Observed output:

```text
guess 'C' -> key byte 0x58 -> b"Cooking MC's like a pound of bacon"
guess 'T' -> key byte 0x4f -> b'Txx|~yp7ZT0d7{~|r7v7gxbys7xq7uvtxy'
```

**Reading the evidence.**

- The right guess (`C`) yields a full readable sentence. An independent test script reports the same key (58) and the same sentence for this string. The hypothesis "unreadable means secure" is dead for this ciphertext. [github](https://github.com/ctz/cryptopals/blob/master/run-tests-1.sh)
- The wrong guess (`T`) is also informative. The output is junk, so you reject that guess and try the next one. Junk output is how a failed guess announces itself, and it costs you seconds, not minutes.

**Boundary on the claim.** This works so cleanly because the key here is *one* byte. A longer key needs correspondingly more known bytes, as the next example shows.

**Timebox:** 10 minutes. **Stop and re-triage if** you have tried more than about five first-letter guesses with no readable result. The key may be longer than one byte, so switch to the next example's method.

#### Worked example 3: removing a key you never learn (Cryptopals Set 1, Ch. 5)

**Artifact that triggers this technique.** Challenge 5 encrypts a two-line verse under the key `ICE` repeated end to end (byte 0 uses `I`, byte 1 uses `C`, byte 2 uses `E`, byte 3 uses `I` again, and so on). One write-up describes this repeating pattern and gives the expected output starting `0b3637272a2b...`. The artifact tells you the technique applies when two ciphertext bytes sit a whole number of key lengths apart. They then share a key byte. [dev](https://dev.to/stefanalfbo/implementing-repeating-key-xor-feh)

**The cancellation.** For positions $i$ and $i+3$ the key byte is the same $K_j$:

$$
C_i \oplus C_{i+3} = (P_i \oplus K_j) \oplus (P_{i+3} \oplus K_j) = P_i \oplus P_{i+3}
$$

The key vanished. Rearranged, $P_{i+3} = P_i \oplus C_i \oplus C_{i+3}$. Know three plaintext bytes and you can march the whole message forward.

> [!question] Predict Before You Run  
> You guess the verse opens with `Bur`. The first ciphertext byte is `0x0b` and the fourth is `0x27`. Using $P_3 = P_0 \oplus C_0 \oplus C_3$, with $P_0 = $ `B` $=$ `0x42`, what is $P_3$ in hex?
>
> > [!check]- Answer & Why  
> > $C_0 \oplus C_3 = \texttt{0x0b} \oplus \texttt{0x27} = \texttt{0x2c}$. Then $\texttt{0x42} \oplus \texttt{0x2c} = \texttt{0x6e}$, which is `n`. This agrees with the next script's first step, which prints `2c` as the first byte of `D`. The key never appeared in your arithmetic.

```text
# Base image: Ubuntu 24.04.5 LTS container (observed here; Debian/Kali not run, [Unverified])
# Package: python3 3.12.3, standard library only
# File: shared_key.py
CT = bytes.fromhex("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
n = len(CT)

D = bytes(CT[i] ^ CT[i + 3] for i in range(n - 3))
print("D[0:4] =", D[:4].hex())

P = bytearray(n)
P[0:3] = b"Bur"
for i in range(n - 3):
    P[i + 3] = P[i] ^ D[i]
print(bytes(P))
print("key bytes:", bytes(CT[i] ^ P[i] for i in range(3)))
```

Observed output:

```text
D[0:4] = 2c1c1c09
b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
key bytes: b'ICE'
```

**Reading the evidence.** The plaintext opening `Bur` is a stand-in for a guess. In a real challenge you would guess a likely opening, and a readable result confirms it. Here the challenge statement publishes the verse, so the guess is known to be right. The method itself is what transfers. The recovered key bytes `ICE` appear only at the end, as a *consequence*, not as an input.

**Alternatives rejected.** Guessing the key `ICE` directly would be guessing three unknown bytes at once. Cancelling the key first turns the problem into guessing plaintext, which you can judge by whether it reads as English.

**Timebox:** 10 minutes. **Stop and re-triage if** the propagated text turns to junk after a few characters. Either your opening guess is wrong, or the key length is not 3.

#### Misconception repair

**Misconception:** *"If XOR output is unreadable, it is secure."* Worked example 2 refutes it directly. The ciphertext looked random, yet one guessed plaintext byte gave the key and then the entire message. Unreadable is a property of how the bytes look. Whether anyone can solve for the key is a different matter, and the equation $K = C \oplus P$ answers it.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In your own words, explain why XORing two ciphertexts that were made with the same key byte removes the key. Then say what would go wrong if the two key bytes were different.
>
> > [!check]- Answer & Why  
> > Each ciphertext byte is plaintext XOR key. XOR is reorderable and regroupable, so the two copies of the same key byte meet and cancel: $K \oplus K = 0$, and XOR with $0$ changes nothing. What remains is $P_i \oplus P_{i+3}$. If the key bytes differed (say $K_a$ and $K_b$), nothing cancels, and you are left with $P_i \oplus P_{i+3} \oplus K_a \oplus K_b$. That is still tangled with unknown key material, so the trick fails. In the Ch. 5 example, positions $i$ and $i+1$ use different key bytes, so XORing neighbors would not work. That is why the script uses a step of 3.

> [!question] Exit Check 2: Transfer  
> Back to Challenge 2. You are given only `A = 1c0111001f010100061a024b53535009181c` and the *result* `746865206b696420646f6e277420706c6179`. Without being shown the second input, describe in one sentence how you would recover it, and say what your script printed for it earlier in this unit.
>
> > [!check]- Answer & Why  
> > XOR the result with `A`, byte by byte. That is $R \oplus A = B$, the "solve for any operand" form. Your earlier output for `R ^ A` was `b"hit the bull's eye"`, and its hex matches the second published input `686974207468652062756c6c277320657965`. This is the same operation as encryption, which is the self-inverse property at work. You never needed a separate "undo" step.

### Retention Anchors

**Core primitives.**

- XOR compares bits: same gives 0, different gives 1.
- $x \oplus x = 0$ and $x \oplus 0 = x$ (self-inverse).
- $a \oplus b = b \oplus a$ and XOR groups freely (order and grouping independence).

**Causal edges.**

- Self-inverse plus free regrouping lets you XOR both sides of $P \oplus K = C$ by one operand, so any one of $P$, $K$, $C$ is computable from the other two.
- A key byte reused at two positions cancels when you XOR those two ciphertext bytes: $C_i \oplus C_{i+3} = P_i \oplus P_{i+3}$.
- Unreadable-looking output does not protect a key from $K = C \oplus P$.

**Boundary conditions.**

- Buffers must be equal length before XORing. If not, stop and fix lengths first.
- One known plaintext byte recovers a *single-byte* key. A key of length $m$ needs a guess covering $m$ aligned bytes.
- The cancellation trick only works between positions that share a key byte (here, 3 apart). Neighbors do not cancel.
- A wrong guess shows up as junk output. That is useful evidence, not a failure of the method.

**Detection step (recognition before recall).** Reach for this technique when you see two equal-length byte strings, or one ciphertext plus any partial guess about its plaintext, together with a key that repeats.

**Spiral summary.** From ch00.it02 you reused the paired-byte loop (`zip`). From ch00.it04 you contrasted addition mod 256, which needs a subtract to undo, with XOR, which undoes itself.

**Next:** ch00.it06 looks at treating a whole run of bytes as one number.
