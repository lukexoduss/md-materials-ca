## Ambiguity, Order and Backtracking

### Advance Organizer

**Where you are.** Chapter 6 chains single decoders into a full solve. Last unit (**The Peel Loop**) gave you the loop: identify, decode, re-identify, stop at a flag-format match. That loop assumed every re-identification had one answer. This unit covers what to do when it has two or more.

**Refresher on your two prerequisites.**

- The peel loop removes the outermost layer, then re-reads the result as a fresh unknown.
- ROT13 is a keyless transform. Single-byte XOR is keyed, with 256 candidate keys you can check exhaustively against a crib (a known fragment of the expected plaintext, such as a magic number or a flag prefix).

**Problem solved.** A hex string is also a legal base64 string, because `0-9a-f` is a subset of the base64 alphabet. Decoding by the wrong rule succeeds mechanically and returns garbage. You need a way to rank candidates, a way to abandon a branch, and a limit on how long you keep trying.

**Three new ideas (nothing else is new here):**

1. **Ambiguous fingerprints.** One string can pass several alphabet-and-length tests.
2. **Backtracking with a budget.** Try the best-ranked candidate, and if it yields no fingerprint, return to the last fork and try the next, within a fixed depth and call count.
3. **A failed decode is evidence.** Its output (printable ratio, leftover length, shape) tells you what the layer was *not*, and sometimes what it was.

> [!note] Provenance and environment (read before running anything)
>
> - **Artifact.** picoCTF 2026, General Skills, "MultiCode". The event ran in March 2026. The blob below is quoted in a public writeup (`zenn.dev/juck28/articles/d206bef05496d8`). Flags are per-instance: a second public writeup shows a different flag for the same challenge. [Unverified] whether the challenge is currently listed in picoGym, so confirm retired status before assigning it as a graded exercise.
> - **Where I ran it.** Ubuntu 24.04.5 LTS container with `coreutils 9.4-3ubuntu6.3` (`base64`, `tr`), `xxd 2:9.1.0016-1ubuntu7.20` and `python3 3.12.3`. Your lab image is Debian stable. [Unverified] on Debian: I did not run it there. These tools behave the same for what we use, so check the version lines with `dpkg -s coreutils xxd` and diff your output against the blocks below.
> - **Free equivalents.** Everything here uses stock command-line tools. Nothing needs a licensed tool or hardware.

> [!question] Entry Prediction  
> The blob below is 100 characters, ends in `=`, and uses only letters, digits and `+/`. You decode it once with `base64 -d` and get a 74-character string made only of `0-9a-f`.
>
> **Predict:** What are the *two* decoders you could legitimately apply to that 74-character string next, and which one would you try first? What would you look at in the *output* to know you picked wrong?

> [!check]- Answer & Why  
> The two candidates are **hex** and **base64**. Both alphabets accept the string. Base32 is out: its standard alphabet is uppercase `A–Z` plus `2–7`, and your string has lowercase letters and the digits 0, 1, 8 and 9.
>
> Try **hex** first. Two fit signals favour it:
>
> 1. The length is even (74), which hex requires.
> 2. All 74 characters fall in a 16-character subset of base64's 64-character alphabet. If those characters were base64 of ordinary data, landing in that small subset every time would be wildly unlikely, so the subset itself points to hex.
>
> A wrong pick shows in the output: a low **printable ratio** (the share of bytes in `0x20–0x7e`), no flag-format match, and no recognisable magic number. This is evidence, not proof. You will measure it below.

### Concrete-to-Abstract Model

**Concrete: the real blob and its first layer.** Source blob (picoCTF 2026 MultiCode, as quoted in the public writeup):

```
NjM3NjcwNjI1MDQ3NTMyNTM3NDI2MTcyNjY2NzcyNzE1ZjcyNjE3MDMwNzE3NjYxNzQ1ZjczNzM2ZjM2NzA2ZTZlMzIyNTM3NDQ=
```

Run on the Ubuntu 24.04 container above. Observed output follows each command.

```bash
printf '%s' 'NjM3NjcwNj...NDQ=' > blob.txt     # paste the full blob; shown shortened here
base64 -d blob.txt > l1.bin; echo "rc=$?"; cat l1.bin
```

```
rc=0
637670625047532537426172666772715f72617030717661745f73736f36706e6e32253744
```

Fingerprint tests I ran on both layers (observed):

| Layer | Length | mod 4 | Base64 alphabet | Hex alphabet | Base32 alphabet |
| --- | --- | --- | --- | --- | --- |
| L0 (the blob) | 100 | 0 | **yes** | no | no |
| L1 (after one decode) | 74 | 2 | **yes** | **yes** (even length) | no |

L0 is unambiguous. L1 is the first fork: **two** decoders accept it.

**Representational: the fork as a tree.**

```mermaid
graph TD
  L0["L0: 100 chars, base64 alphabet only"] -->|"base64 -d (1 candidate)"| L1["L1: 74 chars, 0-9a-f"]
  L1 -->|"rank 1: hex, even length, 16-char subset"| L2["L2: 37 bytes, all printable"]
  L1 -->|"rank 2: base64"| X1["55 bytes, printable 13 of 55 = 0.24, DEAD"]
  L2 -->|"rank 1: percent-decode"| L3["cvpbPGS{arfgrq_rap0qvat_sso6pnn2}"]
  L2 -->|"rank 2: ROT13 first"| X2["picoCTF%7Onested_enc0ding_ffb6caa2%7Q, no flag match, DEAD"]
  L3 -->|"ROT13"| F["picoCTF{nested_enc0ding_ffb6caa2} flag regex match, STOP"]
```

**Abstract: the invariants.**

- **I1.** A fingerprint test is *necessary*, not sufficient. Passing the alphabet test means a decoder can run, not that it should.
- **I2.** Rank candidates by fit (length rule, alphabet, subset tightness, then the printable ratio of the output), and try the best first.
- **I3.** A branch is dead when its output has no fingerprint: no magic number, low printable ratio, or a wrong-length remainder. Backtrack to the last fork.
- **I4.** Search is bounded by a **depth cap** (say 8 layers) and a **call budget** (say 30 decoder calls). A spent budget means stop and re-triage: restart from the raw bytes with a *different* hypothesis, not a bigger search.

### Worked → Faded Practice + Misconception Repair

#### Worked example: kill the wrong branch with evidence

**Decision.** At L1 you have two candidates, hex and base64. Alternatives rejected for now: base32, because lowercase and the digits 0, 1, 8, 9 break its alphabet. Exhaustive trying of every decoder at every layer, because it has no stopping rule and grows with depth. You pursue the rank-1 candidate (hex) but first spend a few calls on rank 2, because the rank-2 output is cheap evidence about what L1 is *not*.

**Step 1: run the wrong branch on purpose.** L1 has length 74, and 74 mod 4 is 2, so strict base64 wants `==` padding. Strict GNU `base64 -d` complains but still writes output:

```bash
base64 -d l1.bin > wrong.bin; echo "rc=$?"; wc -c < wrong.bin; xxd wrong.bin | head -4
```

```
base64: invalid input
rc=1
55
00000000: eb7e faef 4eb6 e74e 3be7 7db9 dfbe 36eb  .~..N..N;.}...6.
00000010: 5ef6 ebae bbef 6ef5 e5fe f6eb 5ef4 df4e  ^.....n.....^..N
00000020: f5ef aeb5 ef8e 5fef 7ef7 e9fd faef 4e9e  ......_.~.....N.
00000030: e9ed f6db 9dfb e3                        .......
```

**Step 2: score the output as evidence.** Padding the missing `==` in Python (`base64.b64decode(b + b'==')`) gives the same 55 bytes. Measured:

```
printable ratio: 13/55 = 0.24
entropy bits/byte: 4.83
flag regex match: False
```

**Step 3: read the evidence, including the trap.**

- Printable ratio 0.24 means three of every four bytes are non-printable. That is a strong kill.
- Entropy 4.83 sits *inside* the 4–5 "English text" band you learned. Entropy alone would **not** have killed this branch.
- Why entropy misleads here: with only 55 bytes you can see at most 55 distinct values, so the measurement is bounded by $\log_2 55 \approx 5.78$ bits no matter what. The entropy bands from the triage unit assume a reasonably large sample. For short outputs, trust the printable ratio and the shape over entropy.

**Step 4: take the rank-1 branch and re-identify.** Hex decode:

```bash
xxd -r -p l1.bin > l2.bin; cat l2.bin; echo
```

```
cvpbPGS%7Barfgrq_rap0qvat_sso6pnn2%7D
```

Now every byte is printable, but the flag-format regex (`picoCTF\{...\}`) still does not match, so the stop condition is **not** met. Two things in the text are fingerprints: `%7B` and `%7D` are percent-encoding, and the letters `cvpbPGS` look like a rotated `picoCTF`. Rotating `c→p, v→i, p→c, b→o` by hand confirms the first four letters.

#### Hand decode once, tool decode once (required for every encoding)

**By hand: the first base64 group of L0, `NjM3`.**

1. Alphabet indices (A–Z is 0–25, a–z is 26–51, 0–9 is 52–61): N=13, j=35, M=12, 3=55.
2. As six-bit groups: `001101 100011 001100 110111`.
3. Regroup the 24 bits into bytes: `00110110 00110011 00110111` = `0x36 0x33 0x37` = ASCII `6 3 7`.

Verified with the tool: `base64.b64decode('NjM3')` gives `b'637'`. The tool output continues the same way as L1's first digits, `637...`.

**Recognition shortcut (verified):** ASCII digits `0x30–0x39` begin with six-bit groups `001100`, `001101` or `001110`, which are the letters **M, N, O**. A base64 string starting with `M`, `N` or `O` is plausibly the encoding of text that starts with digits, which is the hex-inside-base64 smell. This is a hint for ranking, not a proof.

> [!question] Faded step: say which was faster and why  
> You decoded `NjM3` by hand (about a minute, a lot of bit-shuffling) and the whole blob by tool (one command). Which was faster *for this blob*, and name one situation where the by-hand skill still wins.

> [!check]- Answer & Why  
> The tool wins on volume: 100 characters took one command and one line of output, while by hand you do about 25 groups of that arithmetic. By-hand wins when a **prefix is enough**: the first three characters `NjM` already told you "starts with ASCII digit characters, probably hex inside". That is a ranking decision you can make in two seconds with no tool, and it chooses which tool to run. The hand skill is what lets you *rank* candidates; the tool only executes the one you picked.

#### Faded practice: a second real artifact (picoCTF 2024 "interencdec")

A public writeup shows layer 1 decoding to a Python-style `b'...'` wrapper around a base64 string. The wrapper text is part of the data, not part of the encoding.

```bash
printf '%s' "b'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ=='" | base64 -d > /dev/null; echo "rc=$?"
printf '%s' 'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ==' | base64 -d
```

```
base64: invalid input
rc=1
wpjvJAM{jhlzhy_k3jy9wa3k_i204hkj6}
```

> [!question] Faded step  
> (a) What did the `invalid input` error from the wrapped string tell you? (b) The final string is not a flag yet. What does its *shape* tell you about the next layer, and which crib confirms it?

> [!check]- Answer & Why  
> (a) Characters outside the base64 alphabet (`b`, `'`, and the quotes) are present. The error is itself evidence: **strip the wrapper, don't switch decoders.** A failed decode with a specific complaint points at the exact bytes that broke the rule.
>
> (b) The braces, underscores and digits survive intact and only the letters look wrong, so this is a letter-for-letter transform, not another base. The crib `picoCTF` against `wpjvJAM` gives a letter difference of **7, 7, 7, 7, 7, 7, 7** (mod 26) at every position. A constant difference means a rotation by a fixed amount, the same family as ROT13 with a different shift. Applying the reverse shift gives the flag, consistent with the public writeup.

#### Misconception repair

**Refuted: "the first plausible-looking decode is the right one."** Apply ROT13 to L2 *before* percent-decoding (observed):

```
picoCTF%7Onested_enc0ding_ffb6caa2%7Q
```

This looks excellent: it starts with `picoCTF` and the rest is readable. But ROT13 also rotated the `B` in `%7B` to `O` and the `D` in `%7D` to `Q`, corrupting the percent escapes. The flag regex does not match (`False` in my run), so a plausible-looking output failed the stop condition. The correct order, percent-decode and then ROT13, produced `picoCTF{nested_enc0ding_ffb6caa2}`. A later branch yielding the flag-format match is what kills "first ASCII wins."

> [!question] Retrieval: why order matters  
> Without running anything: L2 contains both `%7B`-style escapes and rotated letters. Why does ROT13 applied *before* percent-decoding fail the stop condition, even though its output starts with `picoCTF`?

> [!check]- Answer & Why  
> ROT13 rotates **every** letter, including the hex digits that are letters inside an escape. `%7B` becomes `%7O` (B is 1, plus 13 is 14, which is O) and `%7D` becomes `%7Q` (D is 3, plus 13 is 16, which is Q). `O` and `Q` are not hex digits, so the escapes can no longer decode to `{` and `}`, and the flag regex needs literal braces. The deeper reason is layering: percent-encoding is the outer layer here, so it must be removed first, and only then does the rotation touch pure text. A readable prefix shows that *part* of the output is right, not that the layer order is.

**Refuted: "more layers always means a harder encoding, not just repetition."** Seven layers of repeated base64 are only repetition. Hardness comes from **branching and breaks in the chain**. Compare, on the same inner blob (observed):

| Chain | Decode #1 output fits base64 alphabet? | Next step |
| --- | --- | --- |
| `b64(b64(x))` | yes | just decode again |
| `b64(xor(b64(x)))` | **no** (first bytes `1b 3f 18 66`) | the fingerprint is broken, so you need a keyed search |

The XOR variant uses my chosen demo key `0x55` on the real MultiCode blob: a constructed demonstration, not a challenge value. Searching all 256 keys and keeping those whose output fits the base64 alphabet returned exactly one key, `0x55`. That search cost **256 candidate tests plus 1 decode**, which is why a break in the chain is expensive and a long repetition is cheap.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does a base64 of a base64 differ, in practice, from a base64 with a single-byte XOR in between? Answer in terms of fingerprints and search cost.

> [!check]- Answer & Why  
> Plain base64 maps bytes into a 64-character alphabet, so its *output is again in that alphabet*: the next layer's fingerprint is intact and you decode again for the cost of one call. A single-byte XOR changes each byte, so the intermediate bytes leave the alphabet (`1b 3f 18 66...`), the fingerprint is destroyed, and you must search 256 keys scored by a crib (here, "fits the base64 alphabet"). Same number of base64 layers, very different cost.

> [!question] Novel application: make the budget decision  
> You receive an unknown blob. L0 decodes as base64 to a string of 50 characters using `0-9a-f`. Hex decode gives 25 bytes with printable ratio 0.19. Base64 decode gives 37 bytes with printable ratio 0.97 and a leading `PK` signature check failing, but the text reads "wvbp..." in the first four characters. You have spent 28 of 30 decoder calls. What do you do, and what would you NOT do?

> [!check]- Answer & Why  
> Hex is dead (0.19 printable), and the base64 branch is the live one: a 0.97 printable ratio on 37 bytes is strong evidence of a letter-for-letter transform, and the lowercase prefix is a rotation candidate (compare the crib you expect). You have **2 calls left**, so do not widen the search. Spend one call applying the rotation implied by your crib and test the flag regex. If it misses, the budget rule applies: stop, write down what died (hex branch by printable ratio) and restart from the raw bytes with a fresh hypothesis. Do **not** keep trying more decoders at the same fork past the budget, and do not trust the 0.97 ratio as "this is plaintext."

> [!question] One-line ledger for each encoding in this unit  
> For base64, hex, percent-encoding and ROT13 on the MultiCode blob, you decoded each once by hand and once by tool. In one sentence each, state which was faster and why.

> [!check]- Answer & Why  
> Expected shape: base64 (hand: slow, 6-bit regrouping per 4 characters; tool: instant, so the tool wins on volume); hex (hand: fast and readable via the ASCII table, close to a tie for short prefixes); percent-encoding (hand: fast, `%7B` is `{` after one lookup, tool no faster); ROT13 (hand: fast per letter and gives the crib check, tool is `tr` in one line, so the tool wins on volume). The reason to write it down: the hand pass is what produced the ranking signals (M/N/O prefix, `%7B`, `cvpb→pico`) that told you *which* tool to run.

### Retention Anchors

**Core primitives**

- A fingerprint test tells you a decoder *can* run; the output tells you whether it *should* have.
- Rank candidates by length rule, alphabet, subset tightness, and the printable ratio of the output.
- M/N/O leading a base64 string suggests digit text, a hex-in-base64 smell (verified arithmetic).

**Causal edges**

- Hex is a subset of the base64 alphabet, so hex strings are always also valid base64 alphabet strings, hence the fork.
- Base64 output stays in its alphabet, so repetition is cheap; XOR in between leaves the alphabet, so a keyed search (256 keys) is forced.
- Order matters: ROT13 before percent-decoding rotated `B` to `O` inside `%7B` and corrupted the escape.
- A short output caps entropy (about 5.78 bits for 55 bytes), so entropy alone can pass a bad branch.

**Boundary conditions**

- **Stop and re-triage if:** 30 decoder calls are spent, or depth passes 8 layers, or 10 minutes pass without a new fingerprint. Then restart from raw bytes with a *new* hypothesis.
- **Realistic novice timebox:** about 50 minutes for this unit; about 10 minutes for the MultiCode chain once you have the ranking habit.
- A matching flag regex, printable text, or an unknown high-entropy residue ends the loop.
- The next unit, **Tools as Verifiers** (ch06.it03), runs this same chain through a tool and audits it against your hand-derived ranking.
