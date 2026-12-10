## Fixed Nonce: Statistical Column Attack

### Advance Organizer

**Goal.** You are given many ciphertexts and nothing else. You decide whether they were all encrypted with the same keystream, then recover every plaintext byte without ever learning the AES key.

**Prerequisites, one line each.**

- *ch03.it01, Building CTR From One Block Call:* CTR encrypts a block made of a nonce and a counter with AES, and the output is the keystream you XOR onto the message.
- *ch02.it04, Assembling the Full Break:* a repeating-key XOR break is a pipeline of key-size candidates, column splitting, per-column scoring, and key repair, with a check after each stage.

**Three new ideas this unit adds.**

1. **Keystream reuse across messages.** Two messages encrypted with the same key and same nonce are XORed with the same keystream bytes.
2. **Cross-message columns.** Column $j$ is byte $j$ of every message. All bytes in one column were XORed with one keystream byte, so each column is a single-byte-XOR puzzle.
3. **Common-length truncation.** You cut every message to the length of the shortest one, so that every row has every column.

**When this procedure applies.** Use it when the artifacts show many independent short messages, a CTR-style stream mode, and a nonce that is the same in every message. The detection step is below.

**Timebox for a novice.** Allow 60 to 90 minutes for the first run. The attack script itself ran in about 0.1 s here, so nearly all of that time goes to reading artifacts and debugging your scorer.

**Artifact used.** Cryptopals Set 3, Challenge 20, "Break fixed-nonce CTR statistically". It is a retired, publicly archived exercise. The data file is `https://cryptopals.com/static/challenge-data/20.txt`: 60 base64 lines, `sha256 = bcc59f61191b04ef…` (first 16 hex digits).

> [!note] What is real and what is generated  
> The challenge file contains *plaintexts*. The challenge tells you to encrypt them yourself under a fixed nonce. I did that with a random AES key, which is the lab setup. So the plaintext is the archived data, and the ciphertexts and every number below come from my run. They will not match yours byte for byte, because your key differs. The *pattern* (which column fails, how many tail bytes fail) is determined by the plaintexts and will match closely.

**Lab environment (all command output in this unit).** Ubuntu 24.04.5 LTS container, which is the Debian family, so apt names and behaviour are the same as on Debian 12 or Kali. Python 3.12.3 with the `cryptography` package, version 50.0.2. The `cryptography` package is used *only* in the victim script and the grader. The attack script imports nothing. Free equivalent if you lack the package: `openssl enc -aes-128-ecb -nopad -K <hex>` produces the same 16-byte blocks.

---

### Entry Prediction

You hold 60 ciphertexts of different lengths, 53 to 118 bytes. Each one was made by a correct, textbook AES-CTR implementation with a random 128-bit key.

> [!question] Entry Prediction  
> Your teammate says: "AES-128 is unbroken, so without the key we get nothing. The attack has to be brute-forcing the key." Before reading further, answer in one or two sentences:
>
> 1. Is the teammate's hypothesis right?
> 2. What would you try first with the 60 ciphertexts in hand?
>
> Then predict: if you glue all 60 ciphertexts end to end and run your repeating-key XOR solver from ch02 with key size 53, will you get readable text? Roughly what fraction of the output bytes will be printable?
>
> > [!check]- Answer & Why
> >
> > 1. **The teammate's hypothesis is wrong, and this is the misconception the unit kills.** AES is never attacked. In CTR mode the key is used only to make keystream, and the keystream is XORed onto the message. If two messages get the *same* keystream bytes, the key no longer matters for those bytes. You attack the XOR structure around AES, not AES itself.
> > 2. Try the cheapest falsifying test: take byte 0 of every ciphertext and check whether *one* single-byte key turns all 60 bytes into English-looking characters. If keystream is reused, one key byte will do it. If not, it will not.
> >
> > **The gluing prediction:** untruncated, it fails. The messages have different lengths, so message 2 does not start at a multiple of 53 in the glued stream. The columns misalign, and each "column" mixes bytes from different positions with different keystream bytes. In my run the naive glue with key size 53 gave **46.5 % printable bytes out of 5090**. Random bytes are about 37 % printable, so that is barely better than noise. Truncation first is not optional.

---

### Conceptual Why + Worked Example

#### Why the attack works

Write $K_j$ for keystream byte $j$, $P_{i,j}$ for plaintext byte $j$ of message $i$, and $C_{i,j}$ for the matching ciphertext byte. CTR computes

$$
C_{i,j} = P_{i,j} \oplus K_j
$$

Look at what is missing from $K_j$: there is **no $i$**. The keystream is built from `AES(key, nonce || counter)`. The counter restarts at 0 for each message, and the nonce is the same, so message 7 gets exactly the same $K_0, K_1, K_2, \dots$ as message 40. Because XOR is self-inverse (ch02), you can solve for any operand:

$$
P_{i,j} = C_{i,j} \oplus K_j
$$

So column $j$ of the ciphertext table is the column of plaintext bytes $\oplus$ **one** unknown byte $K_j$. That is exactly the single-byte XOR problem you already solve with a 256-key search and a score.

(svg_diagram) Layout of the attack: rows are messages, columns are byte positions.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 300" role="img" aria-labelledby="t1 d1">  
<title id="t1">(svg_diagram) Ciphertext table: rows are messages, shaded block is the common-length region, one column is highlighted</title>  
<desc id="d1">Five horizontal bars of different lengths stand for ciphertexts. A vertical dashed line marks the shortest length L. Left of it every row is present, so a column has all rows. Right of it the rows thin out.</desc>  
\<style\>  
text{font-family:monospace;font-size:12px;fill:#222}  
.row{fill:`#dbe8f7`;stroke:`#4a78b0`}  
.tail{fill:`#f3e3c7`;stroke:`#b0813f`}  
.col{fill:`#ffd9d9`;stroke:`#c0392b`}  
\</style\>  
<text x="10" y="18">message 0 (86 B)</text><text x="10" y="58">message 1 (91 B)</text>  
<text x="10" y="98">message 2 (97 B)</text><text x="10" y="138">...</text>  
<text x="10" y="178">message 59 (53 B = L)</text>  
<rect class="row" x="150" y="6" width="212" height="20" /><rect class="tail" x="362" y="6" width="120" height="20" />  
<rect class="row" x="150" y="46" width="212" height="20" /><rect class="tail" x="362" y="46" width="140" height="20" />  
<rect class="row" x="150" y="86" width="212" height="20" /><rect class="tail" x="362" y="86" width="164" height="20" />  
<rect class="row" x="150" y="166" width="212" height="20" />  
<rect class="col" x="230" y="0" width="8" height="196" />  
<line x1="362" y1="0" x2="362" y2="200" stroke="#222" stroke-dasharray="5,4" />  
<text x="150" y="222">columns 0 .. L-1: every message has them (the usable table)</text>  
<text x="372" y="222">tail: fewer rows per column</text>  
<text x="228" y="246" style="fill:`#c0392b`">red column j = one keystream byte K_j, 60 ciphertext bytes</text>  
<text x="150" y="272">truncate each row at the dashed line, then solve each red column on its own</text>  
</svg>

#### Detection: what artifact tells you this applies

Do this *before* writing any attack code. Use the secret and public value inventory from CTF01-era triage.

| Value | Secret or public | What to look for in the artifacts |
| --- | --- | --- |
| AES key | secret | One key for all messages. You never need it. |
| Nonce | public, supplied by the sender | A literal constant in the source (`nonce = 0`), or a field in the packets that is identical in every message. |
| Counter | public, derived | Restarts at 0 for each message. |
| Messages | attacker-visible | Many independent ciphertexts, not one long stream. |

**Triggering artifact.** The challenge statement says "fixed nonce". In a real file you would see `nonce=0` or an identical nonce field in every record.

**Alternatives rejected, and why.**

- *Repeating-key XOR.* Ruled out because there is no repeating key. The "period" would be the keystream length, so the key-size search from ch02 is not needed.
- *Single ECB-style block lookup.* Ruled out because the stream mode produces no block-wise structure to exploit at this stage.
- *Brute-forcing the AES key.* The search space is $2^{128}$, which is about $3.4\times10^{38}$ trials. It cannot finish, and it is unnecessary.

**Cheapest falsifying test (about 5 minutes).** Score the 256 candidate bytes against column 0 and column 5 only. In my run, column 5 gave a top score of **508** (key byte `0x12`) against a runner-up of **243** (`0x13`). One key byte is clearly the winner. If the nonces differed, the scores for a column would be flat and no key would stand out. Flat scores mean *stop*, because the premise is false.

#### Worked example, from primitives

**Step 1. Victim side (stand-in for the challenge author).** This script generates the ciphertexts. The attacker never reads `key.hex`.

```python
# victim.py   Ubuntu 24.04 / Debian family, python3 3.12.3, cryptography 50.0.2
import base64, os, struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

key = os.urandom(16)
open("key.hex", "w").write(key.hex())          # grader-only file

def aes_block(key, block16):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block16) + e.finalize()

def ctr_keystream(key, nonce, n):
    out = b""; ctr = 0
    while len(out) < n:
        out += aes_block(key, struct.pack("<QQ", nonce, ctr))  # nonce, counter: 8 B each, little-endian
        ctr += 1
    return out[:n]

def ctr_encrypt(key, nonce, pt):
    ks = ctr_keystream(key, nonce, len(pt))
    return bytes(a ^ b for a, b in zip(pt, ks))

pts = [base64.b64decode(l) for l in open("20.txt").read().split()]
with open("ciphertexts.hex", "w") as f:
    for p in pts:
        f.write(ctr_encrypt(key, 0, p).hex() + "\n")   # nonce 0 for every message
```

Observed: no output; `ciphertexts.hex` has 60 lines.

**Step 2. Attacker side.** *Every line has a stated reason.*

```python
# attack.py   python3 3.12.3, standard library only. No AES, no key.
cts = [bytes.fromhex(l) for l in open("ciphertexts.hex").read().split()]
L = min(len(c) for c in cts)        # WHY: common-length truncation; every row must have every column
print("messages:", len(cts), " common length L:", L)

FREQ = {}                           # WHY: scoring function; space and common letters are likeliest
for ch, w in zip(" etaoinshrdlu", [20,12,9,8,8,7,7,6,6,6,4,4,3]):
    FREQ[ord(ch)] = w

def score(bs):
    s = 0
    for b in bs:
        if b in FREQ: s += FREQ[b]
        elif 65 <= b <= 90 and (b + 32) in FREQ: s += FREQ[b + 32] // 2  # capitals count half
        elif b in b".,'-!?/;:\"": s += 1
        elif b < 32 or b > 126: s -= 25      # unprintable is nearly impossible in this text
    return s

keystream = bytearray()
margins = []
for col in range(L):
    column = bytes(c[col] for c in cts)      # WHY: byte `col` of every message shares one key byte
    ranked = sorted(((score(bytes(x ^ k for x in column)), k) for k in range(256)), reverse=True)
    keystream.append(ranked[0][1])           # WHY: best-scoring key byte is our estimate of K_col
    margins.append(ranked[0][0] - ranked[1][0])
print("keystream[0:16]:", keystream[:16].hex())
print("smallest score margins (column, margin):", sorted(enumerate(margins), key=lambda t: t[1])[:5])

open("recovered_ks.hex", "w").write(keystream.hex())
pts = [bytes(a ^ b for a, b in zip(c[:L], keystream)) for c in cts]
printable = sum(all(32 <= b < 127 for b in p) for p in pts)
print("rows fully printable after decrypt:", printable, "of", len(pts))
```

**Observed output (my run):**

```
messages: 60  common length L: 53
keystream[0:16]: c8b48c7ddf125c7256cac155bfb25b3e
smallest score margins (column, margin): [(0, 44), (20, 148), (13, 168), (1, 170), (21, 174)]
rows fully printable after decrypt: 58 of 60
```

**Step 3. Read the intermediate checks before celebrating.** This is the pipeline-with-checks habit from ch02.

- 58 of 60 rows are fully printable, so the premise holds.
- Column 0 has a margin of **44**. The next-smallest margin is 148. Column 0 is the odd one out, so inspect it.

**Step 4. The failed path, and what kills it.** The hypothesis "the top-scoring key byte is always right" is wrong for column 0. In my run, the top-3 for column 0 under the English scorer were `(235, 0xc8)`, `(191, 0xcf)`, `(186, 0x9c)`. Fully 58 of the 60 first characters are capital letters (the other two are apostrophes), and my scorer is built for lowercase text, so it rewards the wrong byte. The evidence is two rows (indices 52 and 55) that decrypted to a NUL byte at position 0. A NUL cannot start a text line.

**Step 5. Repair with a crib-style score (ch02, partial-key repair).** Lines mostly start with a capital letter, so score column 0 by how many outputs land in `A`–`Z`:

```
column 0, top 3 by capital-letter count: [(58, 0xef), (55, 0xec), (54, 0xee)]
rows fully printable after repair: 60 of 60
```

**Step 6. Grader check (only the grader holds the key).** The grader rebuilds the true keystream and compares:

```
wrong key-stream bytes: 1 of 53 at columns [0]       # before repair
  col 0 got 0xc8 true 0xef xor 0x27
first-block keystream equals AES(key, nonce0||ctr0): True   # after repair, first 16 bytes
```

**Why this kills the misconception.** The recovered bytes equal `AES(key, nonce‖counter)` for the first block, and the attack script has no import and no key. AES was never touched.

```mermaid
flowchart LR
  A["ciphertexts.hex<br/>60 lines"] --> B["detect: nonce constant?<br/>cheapest test: col 0 and 5"]
  B -->|"one key byte stands out"| C["truncate to L = min length"]
  B -->|"flat scores"| X["STOP: re-triage"]
  C --> D["split into L columns"]
  D --> E["256-key search per column<br/>score each candidate"]
  E --> F{"check margins and<br/>printable rows"}
  F -->|"small margin column"| G["repair with crib score"]
  F -->|"all clear"| H["XOR keystream onto every row"]
  G --> H
```

---

### Faded Example

Now you drive. The setup is the same file, but a smaller question.

You have the recovered keystream bytes `K_0 … K_52`. A new ciphertext arrives, **message 61**, 40 bytes long, encrypted under the same key and nonce. It is not in the original 60.

> [!question] Faded Example  
> Fill in the blanks.
>
> 1. Message 61 is 40 bytes. Which keystream bytes did it use? `K_0` through `K__`.
> 2. Write the one-line recovery rule for plaintext byte $j$: $P_{61,j} = $ `____`.
> 3. Suppose message 61 were 70 bytes long instead. Which bytes of it can you decrypt with your current keystream, and which can you *not* yet?
> 4. You now have a plaintext for message 61 and its ciphertext. State, in one sentence, what that pair would let you do even if you had thrown the other 60 messages away.
>
> > [!check]- Answer & Why
> >
> > 1. `K_0` through `K_39`. The counter restarts at 0 for every message, so message 61 starts at keystream byte 0 like the others.
> > 2. $P_{61,j} = C_{61,j} \oplus K_j$. XOR is self-inverse, so the same operation that encrypted decrypts.
> > 3. You can decrypt bytes 0 to 52, because you recovered $K_0\dots K_{52}$. You cannot yet decrypt bytes 53 to 69 from this keystream alone. You must either recover those keystream bytes from the tail columns of other messages, or from message 61 plus a guessed plaintext, because the tail columns are thinner (see Boundary Conditions).
> > 4. It gives you $K_j = P_{61,j} \oplus C_{61,j}$ for those 40 positions directly. A known plaintext and its ciphertext leak the keystream bytes, with no scoring needed. This links to ch02's crib-based key recovery.

---

### Boundary Conditions & Failure Modes

**1. The tail is thinner than the head.** Truncation to $L=53$ throws away data. The columns beyond 53 still have ciphertexts, but fewer of them. I ran the attack on every column up to the longest message (118 bytes) and compared against the true keystream:

| Column | Messages reaching it | Result |
| --- | --- | --- |
| 53 | 59 | correct |
| 70 | 51 | correct |
| 80 | 40 | correct |
| 90 | 23 | correct |
| 100 | 5 | first errors at column 101 |
| 117 | 1 | wrong |

Observed: **13 wrong bytes out of 118** overall (1 in the head, 12 in the tail beyond column 100). The reason is the sample size, not the method. With a column of 1 or 2 bytes, many different keys give plausible-looking text, so the score cannot separate them. This is the Chance coincidence rate from CTF01: the fewer bytes you score, the more often a wrong key looks fine.

**2. The first column is special.** Anything that biases the *first* character, such as capitals, apostrophes, or a fixed header, can fool a lowercase scorer. Here it cost one keystream byte.

**3. Not enough messages.** The method needs many rows per column. [Inference] Below roughly 15 to 20 messages the scores get flat and mistakes multiply; I did not measure that threshold in this lab, so treat it as a rule of thumb, not a fact.

**4. Messages that are not natural-language text.** If the plaintext is binary, JSON with random IDs, or compressed, the English scorer stops separating keys. You need a different scorer (for example, the allowed character set of the protocol) or a crib.

**5. Different nonces.** If each message has its own nonce, columns no longer share a keystream byte, and column scores come out flat. That is your signal to stop.

> [!warning] Stop and re-triage if…
>
> - after 20 minutes, the top margin in **most** columns is small, or the best key byte changes when you drop a few rows (the shared-keystream premise is likely false);
> - fewer than about 20 messages are available;
> - the printable-row count after decrypt is below about half;
> - you have spent 90 minutes and still have not run the cheapest falsifying test on one or two columns.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check, part A (unassisted)  
> You are given `ciphertexts.hex`: 40 hex lines, shortest line 30 bytes, longest 95 bytes, no key, no source code, only a note that says "all messages encrypted by the same service with AES-128-CTR, nonce 0".
>
> Write, in order, the steps you would take, with one *check* after each step, to recover every plaintext byte you reasonably can. Include: what $L$ is, how many columns you solve, what you do about column 0, and what you do about bytes 30 to 94.
>
> > [!check]- Answer & Why
> >
> > 1. **Detect.** The note gives a constant nonce. Run the cheapest falsifying test on one or two columns: score 256 keys against column 0 and column 5 and check for a clear winner.
> > 2. **Truncate.** $L = 30$, the shortest message. Check: every row has at least 30 bytes.
> > 3. **Columns.** Build 30 columns of 40 bytes each, so 30 single-byte problems.
> > 4. **Solve.** 256-key search per column. Check: print margins, printable-row count, and the smallest-margin columns.
> > 5. **Column 0.** Do not trust it. Re-score with a capital-letter score if the lines look like sentences, or use a crib (a known first token) if the protocol has a fixed header.
> > 6. **Decrypt rows** up to byte 29. Check that all rows are printable.
> > 7. **Tail, bytes 30 to 94.** Solve each column using only the messages that reach it. Expect fewer rows to give weaker evidence; verify each tail column against decrypted plaintext in context (do the words make sense?). Treat columns with 1 or 2 contributing rows as unreliable, and plan to use cribs or word context.
> >
> > *Why:* the plan applies exactly the three ideas of the unit (keystream reuse, columns, truncation), and it keeps the intermediate checks that caught the column-0 error in the worked example.

> [!question] Exit Check, part B (transfer)  
> A different service encrypts each message with AES-CTR as follows: nonce = a random 8-byte value, sent in clear in the first 8 bytes of every message; the counter starts at 0. A colleague says: "Same attack, just drop the first 8 bytes." You see 60 messages from the service, all with different nonces, except that you notice 12 of them begin with the **same** 8 nonce bytes.
>
> Does the attack apply to all 60, to none, or to some? What would you do, and what is the new risk?
>
> > [!check]- Answer & Why  
> > **It applies to some.** Keystream depends on (key, nonce, counter). Messages with different nonces use different keystreams, so their columns do not share a key byte, and mixing them in one column gives flat scores. The **12 messages with the same nonce** share a keystream, so group them and run the same column attack on just those 12.  
> > **New risk:** a group of 12 is a small sample. Expect weaker columns, a higher chance of coincidental high scores, and more reliance on cribs. Also, 12 equal nonces out of 60 is itself a finding: a sender that repeats a random 8-byte nonce this often has a broken or low-entropy nonce generator. (A random 64-bit nonce should almost never collide at this volume.) That observation is the detection artifact here.  
> > **Rejected alternative:** "drop the first 8 bytes and attack all 60" fails, because it ignores which messages actually share a keystream.

---

### Retention Anchors

**Decision triggers**

- Many independent messages **and** a CTR-style stream mode **and** a nonce that is the same each time → try the column attack.
- Scores in column 0 and column 5 give one clear winner → keystream reuse is confirmed; proceed.
- Scores flat → stop and re-triage. Do not keep scoring.

**Invariants**

- $C_{i,j} = P_{i,j} \oplus K_j$: the keystream byte depends on the column $j$ only, not the message $i$.
- A column is one single-byte-XOR problem; the key size equals the common length $L$ and is **chosen**, not searched for.
- You recover keystream bytes, never the AES key. The recovered bytes equal `AES(key, nonce‖counter)`.

**Common error traps**

| Trap | Evidence | Fix |
| --- | --- | --- |
| Gluing ciphertexts without truncating | 46.5 % printable in my run, near noise | Truncate to $L$ first |
| Trusting the top score in column 0 | margin 44, NUL bytes in two rows | Re-score with a capital-letter or crib score |
| Trusting tail columns with 1 or 2 rows | 12 wrong bytes in columns 101 to 117 | Cross-check by reading the plaintext in context |
| "AES is strong, so we are safe" | keystream recovered with no key | The weakness is nonce reuse, not the cipher |

**Next unit (ch03.it03).** Crib dragging in stream modes: when the tail columns are too thin for statistics, known text takes over.
