## The Triage Card: Primitive, Misuse, Kill Test, Timebox

### Advance Organizer

**Where you are.** Chapter 1 of CTF 02 covers the first twenty minutes of a crypto challenge. Before you write any attack code, you turn what you were handed into a hypothesis you can test.

**Prerequisites, one line each.**

- *Measuring Ciphertext (ch01.it02):* you read length, byte distribution and repeated-chunk counts off raw bytes.
- *Reading Challenge Source as an Attacker (ch01.it03):* you listed which values are secret, which are public, what input you control, and what leaks.

**The problem this unit solves.** The usual failure is coding the first idea, getting garbage, and not knowing whether the idea or the code was wrong. A written card makes you state what you expect, so a surprise carries information.

| New term | Plain meaning |
| --- | --- |
| **Primitive** | The building block you can name from the artifacts: XOR, AES, RSA. |
| **Misuse class** | The specific way the author set that block up so it can be broken: key is one byte, key is handed to you, and so on. |
| **Cheapest falsifying test** | The smallest computation whose result differs depending on which hypothesis is true. |
| **Re-triage trigger and timebox** | An observation or clock time you commit to *in advance* that forces you to rewrite the card. |
| **Flag-format check** | Comparing a candidate plaintext against the flag shape the event publishes. |

**Artifacts used.** Everything here comes from Cryptopals Set 1 (challenges 1, 2, 3, 5, 7, 8). It is a permanent public practice archive, not a live competition.

> [!question] Entry Prediction  
> Cryptopals Set 1 Challenge 7 and Challenge 8 both involve **AES-128 in ECB mode**. Treat "AES-128" and "ECB" as labels for now; what a mode is comes in a later chapter. Predict whether the *first thing you would do* is the same in both. Commit to yes or no, and say what in the artifacts would decide it.

> [!check]- Answer & Why  
> **No.** The first move is decided by the inventory, not by the label. Challenge 7 states the key in its text, so nothing is secret and you simply decrypt. Challenge 8 gives no key, so the first move is a measurement (the repeated-chunk count from it02). A primitive name narrows the list of attacks. The artifacts pick one.

### Concrete-to-Abstract Model

#### Concrete: one real artifact, measured

Artifact **A** is the 34-byte hex string from Cryptopals Set 1 Challenge 3. Cryptopals' own statement names the setup. We ignore that here so you practise reading the artifact alone, and use the statement afterwards as an answer key.

**Run on:** Ubuntu 24.04.5 LTS container (Debian family), Python 3.12.3, standard library only, no packages installed. [Inference] Your pinned Debian lab image should print the same thing, since only built-in modules are used. Confirm in your own predict-then-run transcript.

```python
# measure.py - stdlib only
from collections import Counter
from math import comb

def profile(label, ct_hex):
    ct = bytes.fromhex(ct_hex)
    counts = Counter(ct)
    n = len(ct)
    top_b, top_n = counts.most_common(1)[0]
    chunks = [ct[i:i+16] for i in range(0, n - 15, 16)]
    # union bound: P(some byte value appears >= top_n times in n uniform random bytes)
    p = sum(comb(n, k) * (1/256)**k * (255/256)**(n-k) for k in range(top_n, n+1))
    print(f"[{label}] length={n} length%16={n % 16} distinct_values={len(counts)}")
    print(f"[{label}] top byte={top_b:#04x} count={top_n}  repeated_16B_chunks={len(chunks) - len(set(chunks))}")
    print(f"[{label}] chance of any value appearing >= {top_n} times in {n} random bytes <= {min(1, 256*p):.2e}")
    return ct, top_b

C3 = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
C5 = ("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20"
      "430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
profile("A: cryptopals s1c3", C3)
profile("B: cryptopals s1c5", C5)
```

Observed output:

```text
[A: cryptopals s1c3] length=34 length%16=2 distinct_values=19
[A: cryptopals s1c3] top byte=0x78 count=6  repeated_16B_chunks=0
[A: cryptopals s1c3] chance of any value appearing >= 6 times in 34 random bytes <= 1.11e-06
[B: cryptopals s1c5] length=74 length%16=10 distinct_values=31
[B: cryptopals s1c5] top byte=0x27 count=6  repeated_16B_chunks=0
[B: cryptopals s1c5] chance of any value appearing >= 6 times in 74 random bytes <= 1.34e-04
```

Artifact B is the published output of Challenge 5. We treat it as if it were handed to us as a ciphertext. We will use it in a moment.

#### Reading the A lines against two hypotheses

Both hypotheses assume XOR, because XOR is the primitive you have been working with. They differ in the misuse class.

- **H1:** one key byte is applied to every position.
- **H2:** the key is as long as the message, so every position is masked differently.

| Observation on A | H1 predicts | H2 predicts | Verdict |
| --- | --- | --- | --- |
| 34 % 16 = 2 | no constraint | no constraint | Argues against anything that must arrive in whole 16-byte chunks. It does not separate H1 from H2. |
| 19 distinct values in 34 bytes | few values, because text reuses letters | about 32 distinct values (arithmetic: $256\,(1-(255/256)^{34})\approx 32$) | Favors H1 |
| top byte `0x78` appears 6 times | one value repeats about once in six, so about 5.7 expected | repeats only by chance, bound $1.11\times10^{-6}$ | Strongly favors H1 |
| repeated 16-byte chunks = 0 | uninformative | uninformative | With 34 bytes there are only 2 chunks. Do not over-read a zero. |

The chance bound is the same counting you did in it02, turned into a probability:

$$
P \;\le\; 256\sum_{k=6}^{34}\binom{34}{k}\left(\tfrac{1}{256}\right)^{k}\left(\tfrac{255}{256}\right)^{34-k}
$$

You sum over every way a *specific* byte value could appear at least 6 times, then multiply by 256 because any of the 256 values might be the one that repeats.

#### Representational: the card

```text
TRIAGE CARD   challenge: ________   start: __:__
Inventory   secret: ...   public: ...   I control: ...   leaks: ...
Measures    length=..  top byte=.. x..  repeated chunks=..  distinct=..
H1 (primary)   primitive: ...   misuse: ...
H2 (rejected)  primitive: ...   misuse: ...   rejected because: ...
Kill test   run: ...   H1 predicts: ...   H2 predicts: ...
Stop        re-triage if: ...   or at __:__
Format      pattern the answer must match: ...
```

```mermaid
flowchart TD
  A[Artifacts: statement, files, source] --> B[Inventory: secret vs public, control, leaks]
  A --> C[Measure: length, byte profile, repeated chunks]
  B --> D[Write card: primitive plus misuse class]
  C --> D
  D --> E[H1 primary and H2 rejected]
  E --> F[Cheapest test: result differs under H1 vs H2]
  F -->|matches H1| G[Build the attack, then flag-format check]
  F -->|contradicts H1| H[Re-triage: rewrite the card]
  F -->|timebox expires| H
  H --> D
```

| Step | Novice timebox | Stop and re-triage if |
| --- | --- | --- |
| Inventory and measure | 5 min | you cannot say whether the key is secret or public. Re-read the statement once, then proceed with "unknown" written down. |
| Write the card | 5 min | H1 and H2 predict the *same* test result. Sharpen them until one measurable thing differs. |
| Run one kill test | 5 min | the result contradicts H1, or you need a third attempt just to get the code to run. |
| Whole triage | 20 min | no hypothesis survives. Log both rejections and the evidence, then re-inventory from the artifact you read least carefully. |

[Inference] These are starting values for a novice. Replace them with your own averages after about five logged transcripts.

#### Abstract: the invariant

> A hypothesis is a **pair**: (primitive, misuse class). The card is finished only when one cheap measurement would come out *differently* if the pair were wrong, and when you have written down, before running it, what result and what clock time make you stop.

### Worked -> Faded Practice + Misconception Repair

#### Worked: the card for A, with the kill test run

**Filled card for A**

```text
Inventory   secret: the key (unknown)   public: the 34 bytes   I control: nothing   leaks: byte repetition
Measures    length=34  top byte 0x78 x6  repeated chunks=0  distinct=19
H1 (primary)   XOR, single key byte for the whole message
H2 (rejected)  XOR, key as long as the message
               rejected because: 6 repeats has chance <= 1.11e-06 under H2
Kill test   guess "the most common byte is a space", derive the key, apply it
            H1 predicts: readable text.   H2 predicts: readable text with chance about (95/256)^34, roughly 2e-15
Stop        re-triage if output is not fully printable, or at 20 min
Format      no flag format for this archive; "readable English" is the pass criterion
```

The `95` is the count of printable ASCII codes from 32 to 126. The kill test is **one guess**, not a search. Trying every possible key is next unit's job.

**Run on:** the same Ubuntu 24.04.5 container, Python 3.12.3, standard library only.

```python
# killtest.py - stdlib only. ONE guess, not a search.
import re
from collections import Counter
C3 = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
C5 = ("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20"
      "430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
FLAG_FORMAT = re.compile(rb"picoCTF\{[^}]+\}")   # a format, not a flag

def one_guess(label, ct_hex):
    ct = bytes.fromhex(ct_hex)
    top = Counter(ct).most_common(1)[0][0]
    key = top ^ 0x20                      # claim: the most common byte is a space
    out = bytes(b ^ key for b in ct)
    printable = all(32 <= c < 127 for c in out)
    print(f"[{label}] key={key:#04x} printable={printable} flag_shaped={bool(FLAG_FORMAT.search(out))}")
    print(f"[{label}] output={out!r}")

one_guess("A", C3)
one_guess("B", C5)
```

Observed output:

```text
[A] key=0x58 printable=True flag_shaped=False
[A] output=b"Cooking MC's like a pound of bacon"
[B] key=0x07 printable=False flag_shaped=False
[B] output=b"\x0c10 -,)de+)nn-$n=-;d#'*e:d3;-!%d#  b -/,('D\rb)+b-6#4=b9,' d\x0bn,'/6b/d!7) /("
```

**Why the code works, step by step.** XOR is self-inverse, so applying the same key byte again undoes the masking. If a space (`0x20`) became the top byte, then `top ^ 0x20` is the key (*solving for any operand*). One key byte applied to all 34 positions yields all-printable English, which is the A line.

**Flag-format check.** `FLAG_FORMAT` encodes the shape `picoCTF{...}`, which is picoCTF's documented flag shape. You compile the event's published shape and run every candidate through it. A match means stop and verify. A non-match is *not* proof of error, because a readable intermediate step also fails the check. Here it is correctly `False` for both lines: this archive has no flag format, and the A output is plainly readable English.

#### The failed path: artifact B

The same one-guess test, run on B, gave `printable=False` and garbage. Two independent pieces of evidence agree:

1. **The guess output is unreadable.**
2. **The profile is too flat.** English prose is roughly one space in six characters [Inference: the usual rule of thumb]. Under H1 with an English plaintext, the top byte should appear about $74/6\approx 12$ times. It appears 6 times. A matched the same arithmetic ($34/6\approx 5.7$ expected, 6 observed), which shows the reasoning is not rigged.

**Honest limit.** This kills the *guess*, and it shows the profile does not fit H1 for English-like text. It does not rule out every possible single byte. Ruling that out airtight is the subject of ch02.it01. The card's stop condition fired anyway, and you should obey it.

**Re-triage.** Primitive stays XOR. The misuse class changes to *a key longer than one byte*. Why: several key bytes mask the same plaintext letter into several different ciphertext values, which flattens the profile. The answer key agrees: Cryptopals' text for Challenge 5 uses the three-byte key `ICE`. That is why the primitive survived and the misuse class did not.

To confirm the artifact itself, here is the published plaintext and key re-run:

**Run on:** the same container, Python 3.12.3, stdlib only.

```python
pt = b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
k = b"ICE"
print(bytes(c ^ k[i % 3] for i, c in enumerate(pt)).hex())
```

Observed output (matches `C5` above exactly):

```text
0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f
```

#### Faded practice

> [!question] Fill in the blanks on a third real artifact  
> Cryptopals Set 1 Challenge 2 gives two buffers of equal length and asks you to combine them with XOR:  
> `1c0111001f010100061a024b53535009181c` and `686974207468652062756c6c277320657965`.
>
> 
>
```text
Inventory   secret: ____   public: ____
H1 (primary)   primitive: XOR   misuse: ____
H2 (rejected)  XOR with a secret key   rejected because: ____
Kill test   run: ____   H1 predicts: ____
Stop        re-triage if: ____
```

> [!check]- Answer & Why
>
> - **Secret:** nothing. Both buffers are public, so there is no secret key to recover.
> - **Misuse:** the "key" is handed to you in the clear.
> - **H2 rejected because:** the inventory is empty, so there is nothing to be secret about. The statement's wording ("combine these two") also never mentions a hidden value.
> - **Kill test:** XOR the two buffers byte by byte. H1 predicts readable text.
> - **Stop:** if the output is not readable, or the two lengths differ.
>
> **Run on:** the same Ubuntu 24.04.5 container, Python 3.12.3, stdlib only.
>
> 
>
```python
a = bytes.fromhex("1c0111001f010100061a024b53535009181c")
b = bytes.fromhex("686974207468652062756c6c277320657965")
r = bytes(x ^ y for x, y in zip(a, b))
print(len(a), len(b), r.hex(), r)
```
>
> Observed output:
>
> 
>
```text
18 18 746865206b696420646f6e277420706c6179 b"the kid don't play"
```
>
> Why this matters: this is a **third** XOR challenge with a **third** first move. It needs no attack because the inventory is empty. The same primitive demanded zero work here, a one-guess test on A, and a re-triage on B.

#### Misconception repair

**Wrong hypothesis:** *"If I identify the primitive, I have identified the attack."*

**Evidence that kills it**, from this unit's own artifacts:

| Challenge pair | Primitive | What the inventory says | First move |
| --- | --- | --- | --- |
| A vs B | both XOR | A: one-byte key suspected. B: profile too flat for that. | A: one guess. B: re-triage to a longer key. |
| S1C7 vs S1C8 | both AES-128, ECB mode | S1C7: key public. S1C8: no key given. | S1C7: decrypt. S1C8: measure repeated chunks. |

Challenge 7 tells you the AES-128 key outright and instructs you to decrypt with it, so there is nothing to attack. Challenge 8 supplies a file of hex-encoded ciphertexts, says one of them was produced with ECB, and asks you to detect it. Same label, different job, different first command. The label shortens the list of candidate attacks. The artifacts choose from the list, and that choice is what the card records. [# Level 7: AES in ECB mode +2](https://patricio-burattini.gitbook.io/burattini-machines/cryptopals/set-1-basics/level-7-aes-in-ecb-mode)

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> On artifact B the one-guess test failed, yet the card still says the primitive is XOR. State **which line of the card changed, which did not, and why** writing H2 and the stop condition *before* running the test made the failure usable.

> [!check]- Answer & Why  
> The **misuse class** line changed (single byte -> key longer than one byte). The **primitive** line did not, because the evidence only contradicted the one-byte-key claim, not the XOR claim. Writing the stop condition first matters because it turns "garbage output" from a mystery into a scheduled event: you already agreed that unreadable output means re-triage, so you did not spend 40 minutes debugging code that was correct. Writing H2 first keeps you from treating H1's success as evidence for H1 when it might fit both.

> [!question] Novel application  
> Cryptopals Set 1 Challenge 1 gives this hex string:  
> `49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d`
>
> Write the card. Name the primitive (or say there is none), the rejected hypothesis, the cheapest test, and what the flag-format check should report if you run `picoCTF\{[^}]+\}` on the result.

> [!check]- Answer & Why  
> **Primitive:** none. This is an *encoding*, not encryption. **Misuse:** not applicable, because there is no secret.  
> **H1:** hex encoding only. **H2 (rejected):** XOR with a hidden key.  
> **Kill test:** hex-decode and check whether the bytes are printable. H1 predicts readable text. H2 predicts readable text with probability near $(95/256)^{48}$, which is effectively zero.  
> **Stop:** if the decoded bytes are not printable, re-triage toward XOR or another keyed primitive.
>
> **Run on:** the same Ubuntu 24.04.5 container, Python 3.12.3, stdlib only (script `exit1.py`).  
> Observed output:
>
> 
>
```text
length: 48 printable: True
raw: b"I'm killing your brain like a poisonous mushroom"
top byte, count: (32, 7)
flag_shaped: False
base64: SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t
```
>
> The flag-format check reports **False**, correctly, because this archive has no flag shape. The top byte is `0x20`, and `0x20 ^ 0x20 = 0x00`, so the one-guess test from A would return key `0x00`: no key at all. That is *reversibility without a key*.

### Retention Anchors

**Core primitives**

- **Primitive** is the nameable building block. **Misuse class** is how this challenge breaks it.
- A **hypothesis** is the pair (primitive, misuse class).
- The **card** records inventory, measures, H1, H2, kill test, stop condition and format.

**Causal edges**

- Inventory and measures produce the hypothesis pair, and the pair produces a test whose outcome differs by hypothesis.
- A contradicted test, or an expired timebox, sends you back to rewrite the card. It does not send you to debug code first.
- The same primitive can produce different first moves: XOR gave three (S1C2, A, B) and AES gave two (S1C7, S1C8).

**Boundary conditions**

- A one-guess test kills the *guess*, not every variant of the hypothesis. Airtight elimination needs a systematic check (next unit).
- A non-match on the flag-format check is not an error signal. It may be an intermediate result, or the archive may have no format.
- Statistics from short ciphertexts are noisy. 34 bytes gave a strong signal and 74 bytes gave a weaker one, so quote the chance bound and not just "looks skewed".
- All timeboxes here are [Inference] starting values, to be replaced by your own logged averages.
