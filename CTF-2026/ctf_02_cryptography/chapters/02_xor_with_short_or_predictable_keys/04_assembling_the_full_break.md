## Assembling the Full Break

### Advance Organizer

**Goal.** Take one unknown file and run four stages (inventory, key length, column split, per-column key search) with a numeric check after each. If the plaintext is garbled, the shape of the garble tells you which stage failed, and you repair that stage instead of restarting.

**Prerequisites (one sentence each).**

- *ch02.it01, Single-Byte XOR by Exhaustion:* try all 256 one-byte keys, score every candidate plaintext, and keep the best.
- *ch02.it03, Finding the Key Length:* if the key repeats every $K$ bytes, blocks of $K$ bytes line up with the same key, so the normalised Hamming distance (bit differences divided by $K$) dips at the true $K$.

**Artifact.** Cryptopals Set 1, Challenge 6 data file. It is a public practice exercise, not a live competition. Its plaintext is a copyrighted song lyric, so this unit prints no plaintext. Every check below is a number.

**Two new ideas.**

- **Attack pipeline with intermediate checks:** each stage ends with one number whose expected shape you know before you feed the next stage.
- **Partial-key repair:** fix one or two wrong key bytes in place, without rerunning the whole attack.

**Recognition: when this applies** (observed on this file):

| Artifact | Observation | Alternative rejected |
| --- | --- | --- |
| Byte inventory | 116 distinct byte values in 2,876 bytes. Uniformly random bytes would give about 256 (computed: $256(1-e^{-2876/256}) \approx 256.0$). | "Output of a strong cipher": too much structure survives. |
| Single-byte exhaustion | Best one-byte key gives a letter/space fraction of 0.598. The correct key gives 0.925 (S4 below). | "One-byte key": its best fit is poor. |
| Key-length table | Size 29 scores 2.747. The median over sizes 2–40 is 3.250, so the dip is 0.503 below the median. | Other sizes: none dips like 29. |

**Timebox** [Inference]: about 2 hours for a first from-scratch build, 15 minutes for a rerun, 10 minutes for one repair.

**Stop and re-triage if:**

- 45 minutes pass with no dip in the S1 table.
- S4 overall letter/space fraction is below about 0.8 with every column low and flat. Both numbers are [Inference]; the observed cases below are 0.925 for a correct key and 0.62 for a wrong key size.

> [!question] Entry Prediction  
> Your pipeline recovers a 29-byte key. 28 bytes are right and 1 is wrong. The ciphertext is 2,876 bytes. Which describes the plaintext?  
> **A)** Almost all of it is garbled.  
> **B)** The first 29 bytes are garbled and the rest is fine.  
> **C)** A small fraction of bytes are wrong, spaced exactly 29 apart, and the whole-file quality number barely moves.
>
> > [!check]- Answer & Why  
> > **C.** Observed with a controlled fault: key byte 9 was set to the scorer's runner-up (0x75 instead of 0x72).
> >
> > - Exactly 99 of 2,876 bytes changed (3.4%), at positions 9, 38, 67, 96, …
> > - Every changed byte differed by the same XOR value, 0x07.
> > - The overall letter/space fraction moved only from 0.9245 to 0.9162.
> >
> > *Why:* key byte $j$ touches only column $j$ (positions $j, j+29, \dots$), and XOR is self-inverse, so the wrong output is $p' = p \oplus (k \oplus k')$, where $k$ is the right key byte and $k'$ the wrong one. That is one constant difference at a fixed stride. Also, $2876 = 29 \times 99 + 5$, so columns 0–4 hold 100 bytes and the rest hold 99.

### Conceptual Why + Worked Example

**Why a pipeline with checks.** Each stage feeds the next, so an early error is hidden until the end. A cheap number after each stage tells you *which* stage to blame. Stage 3 is also just ch02.it01 repeated per column, which turns one hard problem into 29 easy ones.

```mermaid
flowchart TD
  A["S0 decode and inventory"] --> B["S1 key-size table"]
  B -->|"clear dip"| C["S2 transpose into columns"]
  B -->|"no clear dip"| X["Re-triage: all-block mean, common divisor of top sizes"]
  C --> D["S3 best byte per column"]
  D --> E["S4 decrypt and per-column check"]
  E -->|"all columns near 0.9"| F["Done: key and plaintext"]
  E -->|"all columns low and flat"| B
  E -->|"one column dips or key looks off"| G["Partial-key repair on that column"]
  G --> E
```

**Checkpoints on the real file** (observed):

| Stage | Output | Check and observed value |
| --- | --- | --- |
| S0 | Base64 decodes to 2,876 bytes | 116 distinct byte values; best one-byte key gives 0.598 |
| S1 | Key-size table | 29 at 2.747, then 5 at 2.900, then 2 at 3.000 |
| S2 | 29 columns | Sizes 99 or 100 |
| S3 | One byte per column | Best-to-runner-up score ratio: col 0 is 652.4/238.2 = 2.74, col 1 is 2.53, col 2 is 2.34 |
| S4 | Plaintext | Letter/space fraction 0.925; per-column range 0.88–0.98 |

**Decision at S1.** The 4-block table has only a 0.153 gap between 29 and 5, because it reads just the first $4 \times 29 = 116$ bytes. Averaging over *all* consecutive blocks gives 29 at 2.759, then 38 at 3.153, 13 at 3.164 and 9 at 3.165. That is a gap of about 0.39, so 29 stands and 5 drops out.

**Environment and commands.**

```bash
# Base image: Ubuntu 24.04.5 LTS (the image I ran on). Debian: [Unverified], but stdlib-only code.
# Package: python3 3.12.3 (stdlib: base64, hashlib, sys). No pip installs.
# cryptopals.com was unreachable from my sandbox. 6.txt came from a GitHub mirror.
curl -s -o 6.txt https://raw.githubusercontent.com/MarkBiesheuvel/cryptopals/main/data/6.txt
# observed: HTTP 200, 3900 bytes
# observed sha256: 9cce7ff2a0ade90b54c0e20ee8283c0cd8caa7663f995eff2d7b9ace3bd53d8d
```

Provenance. The canonical location is `cryptopals.com/static/challenge-data/6.txt`, and byte-identity with it is [Unverified]. Two outside facts are consistent with the mirror: an independent report lists the file as 3,900 bytes that decode to 2,876 bytes, with a winning key length of 29, and a public repository's solution uses the same key phrase that I recovered. [k-dense](https://www.k-dense.ai/examples/session_20260712_110259_5b9f988c5a18/writing_outputs/final/cryptanalysis.pdf)[github](https://github.com/paran0ic/cryptctf)

Write your own version first, then compare checkpoints. My reference, `break6.py`:

```python
import base64, hashlib, sys

def hamming(a, b):                       # bit differences between two equal-length byte strings
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
assert hamming(b"this is a test", b"wokka wokka!!!") == 37

FREQ = dict(zip(" etaoinshrdlucmwfgypbvkjxqz",
    [13, 12, 9.1, 8.2, 7.5, 7, 6.7, 6.3, 6.1, 6, 4.3, 4, 2.8, 2.8, 2.4, 2.4, 2.2, 2, 2, 1.9, 1.5, 1, .8, .15, .15, .1, .07]))
def score(bs):                           # higher = more English-like
    s = 0.0
    for b in bs:
        c = chr(b)
        s += (FREQ.get(c) or FREQ.get(c.lower(), 0) * 0.3 or
              (0.5 if c in "\n',.-!?\"()" else -20 if b < 32 or b > 126 else -2))
    return s
def ranked(col):                         # all 256 one-byte keys, best first
    return sorted(((score(bytes(b ^ k for b in col)), k) for k in range(256)), reverse=True)
def rxor(ct, key): return bytes(b ^ key[i % len(key)] for i, b in enumerate(ct))
LET = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ ")
def let(p): return sum(b in LET for b in p) / len(p)

def keysize_table(ct, lo=2, hi=40):      # stage 1: mean normalised distance over first 4 blocks (6 pairs)
    rows = []
    for ks in range(lo, hi + 1):
        bl = [ct[i*ks:(i+1)*ks] for i in range(4)]
        d = [hamming(bl[i], bl[j]) / ks for i in range(4) for j in range(i + 1, 4)]
        rows.append((sum(d) / len(d), ks))
    return sorted(rows)

raw = open("6.txt", "rb").read()
print("sha256", hashlib.sha256(raw).hexdigest()[:16], "| file", len(raw), "B")
ct = base64.b64decode(raw)[: int(sys.argv[1]) if len(sys.argv) > 1 else None]
print("S0 ciphertext bytes", len(ct))
tab = keysize_table(ct); ks = tab[0][1]
print("S1 top3 (size, distance)", [(k, round(d, 3)) for d, k in tab[:3]])
cols = [ct[j::ks] for j in range(ks)]                       # stage 2: transpose
print("S2 columns", ks, "sizes", sorted({len(c) for c in cols}))
key = bytes(ranked(c)[0][1] for c in cols)                  # stage 3: one-byte search per column
print("S3 key", key)
pt = rxor(ct, key)                                          # stage 4: decrypt + per-column check
cl = [let(pt[j::ks]) for j in range(ks)]
print("S4 letter/space overall", round(let(pt), 3), "| per-column min/max", round(min(cl), 2), round(max(cl), 2))

if len(sys.argv) > 2:                                       # repair mode: python3 break6.py N COL
    j = int(sys.argv[2])
    ref = open("/usr/share/common-licenses/GPL-3", "rb").read().lower()
    seen = set(zip(ref, ref[1:]))                           # letter pairs that occur in real English text
    print("REPAIR column", j, "of", ks, "| reference text", len(ref), "B")
    for s, k in ranked(cols[j])[:3]:
        p = rxor(ct, key[:j] + bytes([k]) + key[j+1:]).lower()
        unseen = sum((p[a], p[a+1]) not in seen
                     for i in range(j, len(p), ks) for a in (i - 1, i) if a >= 0 and a + 1 < len(p))
        print(f"  cand {k:#04x} score {s:6.1f} unseen-pairs {unseen:2d} column letter/space {let(bytes(b ^ k for b in cols[j])):.2f}")
```

```bash
# Same image and package as above. Run in the directory that holds 6.txt.
python3 break6.py
# observed:
# sha256 9cce7ff2a0ade90b | file 3900 B
# S0 ciphertext bytes 2876
# S1 top3 (size, distance) [(29, 2.747), (5, 2.9), (2, 3.0)]
# S2 columns 29 sizes [99, 100]
# S3 key b'Terminator X: Bring the noise'
# S4 letter/space overall 0.925 | per-column min/max 0.88 0.98
```

The `assert` on the first lines reproduces the Hamming test vector (37) that public Cryptopals solutions use. [github](https://gist.github.com/Ljzn/b1bfb4063fb616660351b942b98b9edf)

**Wrong hypothesis to hold, then kill.** *"If the output looks garbled, the method is wrong, so restart."* Three observed runs show it is false, and the *shape* of the garble tells you which stage is at fault:

| Run (observed) | Overall | Per-column | Shape | Verdict |
| --- | --- | --- | --- | --- |
| Key size 28 | 0.617 | 0.515–0.686 | Flat, low everywhere | S1 wrong; go back |
| Key size 30 | 0.621 | 0.521–0.740 | Flat, low everywhere | S1 wrong; go back |
| Key size 58 | 0.925 | 0.840–0.980 | Fine; the key is the true key twice | Harmless multiple; take the smallest period |
| Key size 29, byte 9 faulted | 0.916 | Column 9 is 0.70, the rest 0.88–0.98 | One dip, fixed stride | S3 wrong in one column; repair |

For the faulted run, column 9 holds 30 non-letter/space bytes, against at most 12 in any other column.

### Faded Example

You have only the first 435 bytes of the same file, which is 15 bytes per column. This is a natural failure, not an injected one.

```bash
# Same image and package as above.
python3 break6.py 435 26
# observed:
# S0 ciphertext bytes 435
# S1 top3 (size, distance) [(29, 2.747), (5, 2.9), (2, 3.0)]
# S2 columns 29 sizes [15]
# S3 key b'Terminator X: Bring the nodse'
# S4 letter/space overall 0.92 | per-column min/max 0.73 1.0
# REPAIR column 26 of 29 | reference text 35149 B
#   cand 0x64 score   89.0 unseen-pairs  9 column letter/space 0.93
#   cand 0x69 score   76.0 unseen-pairs  4 column letter/space 1.00
#   cand 0x60 score   65.8 unseen-pairs  8 column letter/space 0.73
```

The reference text is `/usr/share/common-licenses/GPL-3`, present on the Ubuntu 24.04.5 image. "Unseen pairs" counts adjacent letter pairs, around the column's positions, that never occur in that reference. Lower is more English-like.

> [!question]  
> Fill in the missing steps:
>
> 1. S4 overall is 0.92, versus 0.925 for a healthy key, and the lowest column is 0.73. Can S4 alone tell you a byte is wrong? ______
> 2. The columns with the smallest best/runner-up score ratios at 435 bytes are col 1 at 1.04, then col 26 at 1.17, col 27 at 1.19 and col 6 at 1.19. What does a ratio near 1 mean, and does it prove the byte is wrong? ______
> 3. From the table, which candidate do you keep for column 26, and which two numbers justify it? ______
> 4. Write the XOR difference between the old and new key byte, and say how many plaintext positions change and at what stride. ______
>
> > [!check]- Answer & Why
> >
> > 1. **No.** 0.92 is indistinguishable from a healthy 0.925, and the lowest column (0.73) is a different column that was already correct. Whole-text and lowest-column numbers cannot find a wrong byte whose wrong output still looks like letters.
> > 2. A ratio near 1 means a **fragile column**: the best and second-best candidates are nearly tied, so the scorer is guessing from 15 samples. It is a reason to inspect, not proof. Col 1 has the smallest ratio (1.04) and is correct, while col 26 (1.17) is wrong.
> > 3. Keep **0x69**. It has the fewest unseen pairs (4, against 9 and 8) and a column letter/space fraction of 1.00. The scorer's first choice, 0x64, loses on both. The repaired key reads "noise" instead of "nodse", but a readable key is a bonus clue, not something to rely on.
> > 4. $0x64 \oplus 0x69 = 0x0d$. The wrong key changed $435/29 = 15$ positions (26, 55, 84, …), every 29th byte, each by the same difference 0x0d.
> >
> > *Why this is safe:* the check ranks candidates *within one column* using neighbours, which are mostly correct columns. A healthy column stays put: on the full data, column 26's correct 0x69 has 19 unseen pairs against 77 and 95 for the runners-up. On 290 bytes, healthy column 14's correct byte 0x42 has 6 against 8 and 8.

### Boundary Conditions & Failure Modes

- **Too little ciphertext.** Observed on prefixes of the file with the full pipeline run each time:
  - 160 bytes: 8 key bytes wrong.
  - 290 bytes: 0 wrong.
  - 435 bytes: 1 wrong.
  - 580 bytes and up: 0 wrong.

  Errors are not monotonic in length, so check every run. The S1 table needs about $4 \times 40 = 160$ bytes to be meaningful.
- **A low column score is not a wrong byte.** At 290 bytes the lowest column (col 14, letter/space 0.60) is correct. Repair compares *candidates within a column*, never columns against each other.
- **Automatic repair can break a good byte.** In an exploratory run (code not listed here), I scored whole-text letter-pair log-probabilities over each column's top 5 candidates. It fixed the 435-byte case but introduced a new error in column 14 at 290 bytes. Keep repair as a single-column step you can see and recheck with S4.
- **Domain mismatch.** The unseen-pair check assumes English prose. For code, hex dumps or other languages it is meaningless [Inference].
- **Multiples of the key length.** Size 58 still works. Reduce the key to its smallest repeating period.
- **Not repeating-key XOR at all.** If no key size dips below the table's median and the S1 winner gives flat low columns, go back to S0 and redo the inventory (distinct byte values, one-byte fit) instead of tuning S3.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem A (unassisted).** Without looking at `break6.py`, implement all four stages from primitives (no cipher or crypto libraries) for `6.txt`. Write down your five checkpoint numbers *before* you run the code.
>
> > [!check]- Answer & Why  
> > Your numbers should match these (the scoring function may differ slightly):
> >
> > - S0: 2,876 bytes.
> > - S1: key size 29 with distance near 2.75.
> > - S2: column sizes 99 and 100.
> > - S3: a 29-byte printable key.
> > - S4: letter/space fraction near 0.925, with all columns in roughly 0.85–0.98.
> >
> > If S4 shows one dipping column, apply the faded-example repair on it. If every column is low and flat, S1 is wrong, so return there. Predicting the numbers first is what turns "garbled" into a diagnosis.

> [!question]  
> **Problem B (transfer).** You receive this 74-byte ciphertext (Cryptopals Challenge 5's published output, hex):  
> `0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f`
>
> Your S1 table (sizes 2–18) gives these tops. The 4-block mean has 4 and 12 tied at 2.542, then 11 at 2.606. The all-block mean has 9 at 2.571, 3 at 2.580, 6 at 2.606, 18 at 2.611 and 12 at 2.633. Which key size do you try first, and why?
>
> > [!check]- Answer & Why  
> > **Try 3.** All five all-block leaders (9, 3, 6, 18, 12) are multiples of 3, which is the common-divisor test from ch02.it03. The 4-block winner, 4, comes from comparing only 16 bytes, so it is small-sample noise. At key size 3, stages 2–3 give the key `b'ICE'` (observed). The key length itself was never in the table's top spot, so reading the *set* of leaders was the whole decision.

### Retention Anchors

**Decision triggers**

- A clear dip in the key-length table plus a poor one-byte fit means run the four-stage pipeline.
- A one-byte fit that matches the full-key fit means the key is one byte. Stop here.
- All columns low and flat means S1 is wrong. Return to the key-length table.
- One dipping column with errors at stride $K$ means a wrong key byte. Repair that column.
- Several top sizes that share a divisor mean the true size is that divisor.

**Invariants**

- Column $j$ of the plaintext depends only on key byte $j$.
- A wrong key byte $k'$ shifts every byte in its column by $k \oplus k'$, so $p' = p \oplus (k \oplus k')$.
- A whole-file quality number can stay near its healthy value while one column is wrong.

**Common error traps**

- Reading "garbled" as "method wrong."
- Trusting the S1 winner from a 4-block table on short ciphertext.
- Treating the lowest-scoring column as the broken one.
- Letting an automatic repair loop run without rechecking S4.
- Reproducing the plaintext when it is copyrighted text. Report numbers instead.
