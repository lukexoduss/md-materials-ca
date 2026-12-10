## Single-Byte XOR by Exhaustion

### Advance Organizer

**Goal.** Given a hex string that was encrypted by XOR-ing every byte with the same one-byte key, recover the key and the plaintext. Then do it again when the string is hidden among 326 decoys. You write every step yourself.

**Prerequisites (one-line refreshers).**

- *Count, Score, Rank (ch00.it03):* tally things in a dictionary, turn a tally into one number per candidate, sort the numbers.
- *XOR as a Solvable Equation (ch00.it05):* if `c = p ^ k`, then `p = c ^ k` and `k = c ^ p`. XOR undoes itself, so the same operation encrypts and decrypts.
- *The Triage Card (ch01.it04):* name the primitive, name the misuse, pick a cheapest falsifying test, set a timebox.

**Triage Card for this unit.**

| Field | Entry |
| --- | --- |
| Primitive | XOR with a key |
| Misuse class | The key is one byte, reused for every byte of the message |
| Artifact that triggers this | Challenge text says "XOR'd against a single character", or the byte profile below looks like text with a constant added |
| Cheapest falsifying test | Try all 256 keys and see whether any plaintext reads as English |
| Realistic novice timebox | 45 min for both challenges from a blank file |
| Stop and re-triage if | 20 min pass and no top-3 candidate reads as English; the ciphertext is under about 10 bytes; or the top two scores are close |

**Why 256?** One byte has 8 bits, so it holds 256 values (0 to 255). That makes the *search space size* 256, which is small enough to try every key.

**Environment for every command block below.**

- Run on your pinned Debian lab image with `python3` from the image's package list (standard library only). Record `python3 --version` in your transcript.
- Outputs below were recorded on **Ubuntu 24.04.5 with Python 3.12.3** (this is not Debian). The code is pure standard library, so the byte-level results should be identical. Compare yours; any difference is worth a note in your transcript.
- Challenge data comes from Cryptopals Set 1 (retired, publicly archived): challenge 3's hex string, and `4.txt` from `https://cryptopals.com/static/challenge-data/4.txt`. I could only reach a third-party copy of `4.txt` (`github.com/qua3k/cryptopals`, `testdata/4.txt`, sha256 `c87c921c561bf2a69cf4847dd6649f6d05430fcabae80fe5e78b56d78978a436`). Download the canonical file, compare hashes, and if they differ, say so in your transcript before comparing line numbers.

---

> [!question] Entry Prediction  
> `4.txt` has 327 hex lines. Exactly one was encrypted with a single-byte XOR key. The other 326 are random-looking filler (decoys). A teammate says: *"Just pick the line with the most unusual bytes: count the bytes outside printable ASCII (below 0x20 or above 0x7e) in each raw line, and the encrypted line will have the most."*
>
> Predict where the true line lands if you rank all 327 lines by that count, most unusual first: near the top, in the middle, or near the bottom?
>
> > [!check]- Answer & Why  
> > It ranks **last (327th of 327)**. The true line has 5 non-printable bytes. Every other line has more; the average is about 13 and the maximum is 21.
> >
> > Plaintext is mostly printable ASCII, and XOR with one constant maps printable bytes to a *narrow* band. For this line the raw bytes span 0x15 to 0x7b. The decoys are spread over all 256 values, so they look more "unusual". The hypothesis has the evidence backwards: the target is the *least* unusual-looking line in raw form. The worked example below gives the full kill.

---

### Conceptual Why + Worked Example

#### Why trying every key works

If `c = p ^ k`, then `c ^ k = p`. The key is unknown, but there are only 256 candidates. For each candidate `k`, compute `c ^ k` and ask: *does this look like English?* A wrong key XORs every byte with a different constant, which scrambles letter patterns into noise. The right key is the only one that gives text.

That "does this look like English?" question needs a number. This is the *scoring function over candidate plaintexts* you already know. We give each byte a weight (common letters are worth more, rare letters less) and penalize bytes that cannot appear in ordinary text. The best-scoring key wins. That is *score-based key selection*.

#### Worked example 1: Cryptopals challenge 3

**Artifact.** This hex string (34 bytes once decoded):

`1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736`

**Step 1: Detection.** Is single-byte XOR plausible? Decode to bytes and build a *byte distribution profile* with `Counter`.

```python
# Run on: Debian lab image, python3 (stdlib only). Recorded on: Ubuntu 24.04.5, Python 3.12.3
from collections import Counter
C3 = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
ct = bytes.fromhex(C3)
print(len(ct), Counter(ct).most_common(5), len(set(ct)))
```

Observed output:

```
34 [(120, 6), (55, 5), (54, 3), (27, 2), (51, 2)] 19
```

*Reading it.* Of 34 bytes, only 19 distinct values appear, and byte 120 (0x78) appears 6 times. English text has many spaces. One fixed key sends every space to the same ciphertext byte, so a frequent byte is a signal that a constant was XOR-ed in. This is a hint, not proof. It tells you the cheap test (try all 256 keys) is worth running.

**Step 2: Write the pieces from primitives.** No library does the cryptography here.

```python
# Run on: Debian lab image, python3 (stdlib only). Recorded on: Ubuntu 24.04.5, Python 3.12.3
# Approximate English letter frequencies per 1000 letters (rounded teaching weights);
# space is given a weight near the top. Any similar table works for this unit.
WEIGHT = {' ':130,'e':127,'t':91,'a':82,'o':75,'i':70,'n':67,'s':63,'h':61,'r':60,
          'd':43,'l':40,'c':28,'u':28,'m':24,'w':24,'f':22,'g':20,'y':20,'p':19,
          'b':15,'v':10,'k':8,'j':2,'x':2,'q':1,'z':1}

def xor_key(data, k):
    return bytes(b ^ k for b in data)

def score(data):
    total = 0
    for b in data:
        ch = chr(b).lower()          # 'K' and 'k' count the same
        if ch in WEIGHT:
            total += WEIGHT[ch]
        elif b == 10 or 32 <= b <= 126:
            total += 0               # digits, punctuation, newline: neutral
        else:
            total -= 100             # control bytes and high bytes: not plain text
    return total

def ranked(ct):
    return sorted(((score(xor_key(ct, k)), k) for k in range(256)), reverse=True)
```

**Why each design choice.**

- `.lower()`: capital C and lowercase c are the same letter for frequency purposes.
- Neutral for punctuation and digits: real text contains them, but they carry no ranking signal.
- A penalty for non-printable bytes: this makes garbage candidates fall below zero.
- Return `(score, key)` pairs and sort descending: this is the *ranked candidate search*.

**Step 3: Run it and read the top candidates.**

```python
for s, k in ranked(ct)[:5]:
    print(s, hex(k), repr(chr(k)), xor_key(ct, k))
```

Observed output:

```
2161 0x58 'X' b"Cooking MC's like a pound of bacon"
1469 0x5f '_' b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
1440 0x72 'r' b'iEEACDM\ngi\rY\nFCAO\nK\nZE_DN\nEL\nHKIED'
1440 0x52 'R' b'Ieeacdm*GI-y*fcao*k*ze\x7fdn*el*hkied'
1431 0x5e '^' b'Eiimoha&KE!u&jomc&g&vishb&i`&dgeih'
```

**Step 4: Decide.** Key `0x58` (the character `X`) scores 2161. The runner-up scores 1469. The winner's plaintext is readable English; the runner-up's is not.

**Alternatives rejected, and why.**

| Alternative | Why rejected |
| --- | --- |
| Assume the most common ciphertext byte is a space, so `key = 0x78 ^ 0x20 = 0x58` | Works here, but it is one guess with no ranking. On a short or oddly worded message the most common byte may not be a space. It also gives no way to tell a right guess from a wrong one. |
| Keep only keys whose output is all printable ASCII | Too weak: 17 of the 256 keys survive this filter on this 34-byte string (keys 0x47, 0x4a, 0x4d, 0x4f, 0x50, 0x51, 0x53, 0x55, 0x56, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f). A filter says "possible"; the score says "best". |
| Score every key and rank | Chosen. It is the only option that gives an order you can inspect. |

**Verify.** `0x58 ^ 0x78 = 0x20`, a space. The 6 occurrences of byte 0x78 in the profile are spaces. That is the *self-inverse property* at work: the same key encrypts and decrypts.

> [!info] Flag-format check  
> The plaintext here is a sentence, not a flag. In a real CTF you also run your *flag-format check* (for example, does it contain `flag{`?) on the winning plaintext before trusting it.

---

#### Worked example 2: Cryptopals challenge 4, finding the encrypted line

Now the search space is bigger. 327 lines times 256 keys gives **83,712** candidate decryptions. A computer does that in well under a second, so you can still try everything.

**The wrong hypothesis, tested.** The teammate's claim from the Entry Prediction was: *"the line with the most unusual bytes is the target."*

- **Test.** For each line, count bytes outside printable ASCII in the raw ciphertext.
- **Evidence.** The true line (line 171) has 5 such bytes. That is the *lowest* count in the file. The average is about 13, and the maximum is 21. Ranked "most unusual first", the true line comes last.
- **Why it fails.** Decoys are spread across all byte values, so they look wild. The real encrypted line is XOR-ed plaintext, which stays in a narrow band. The hypothesis has the signal pointing the wrong way.
- **Misconception corrected.** "Encrypted data looks more random than decoys" does not hold when the decoys *are* random. Judge by what each line *becomes* under every key, not by how it looks as given.

**The procedure that works.** Score every line under every key, keep each line's best score, then rank the lines.

```mermaid
flowchart TD
    A["Read file: 327 hex lines"] --> B["hex line -> bytes"]
    B --> C["for key in 0..255: candidate = bytes XOR key"]
    C --> D["score(candidate)"]
    D --> E["keep best (score, key) for this line"]
    E --> F{"more lines?"}
    F -- yes --> B
    F -- no --> G["rank lines by best score"]
    G --> H["read top candidate; check margin over 2nd"]
    H --> I{"readable, clear margin?"}
    I -- yes --> J["accept: line, key, plaintext"]
    I -- no --> K["re-triage: wrong scorer, data, or key length"]
```

```python
# Run on: Debian lab image, python3 (stdlib only). Recorded on: Ubuntu 24.04.5, Python 3.12.3
# Assumes xor_key, score, and ranked from the previous block are defined, and 4.txt is in the current directory.
lines = open("4.txt").read().split("\n")
print(len(lines))
best = []
for n, line in enumerate(lines, 1):
    d = bytes.fromhex(line)
    s, k = ranked(d)[0]
    best.append((s, n, k))
best.sort(reverse=True)
for s, n, k in best[:3]:
    print(s, "line", n, hex(k), xor_key(bytes.fromhex(lines[n-1]), k))
```

Observed output:

```
327
2055 line 171 0x35 b'Now that the party is jumping\n'
1214 line 290 0x7a b'Th!UVguemtv+Iev|SljN&|y\x03eI_Etv'
1200 line 179 0x6c b'U+)Ex\x8cNSqhe/]PuSE7Nr;Rw;OUqeas'
```

**Reading the result.**

- Line 171, key `0x35` (the character `5`), plaintext `Now that the party is jumping\n`.
- The margin is **841 points** (2055 vs 1214). The runner-up decodes to noise.
- Noting the trailing `\n`: the plaintext ends in a newline byte, which matters in the filter trap below.

**Data quirks I observed in my copy.**

- `wc -l 4.txt` prints **326**, because the last line has no trailing newline. Python's `split("\n")` gives 327. Count lines the same way you will loop over them.
- One line (line 94) has 58 hex characters (29 bytes); the rest have 60 (30 bytes). My scorer sums per byte, so scores are only fairly comparable at equal length. Here that line scores lower anyway. Check your own download for the same thing.

**Cheap pre-filter, not a replacement.** In the same file, the true line has the *fewest distinct byte values* of any line (19; the file average is about 27). Counting distinct bytes costs almost nothing and can order your checking. It is a hint like the byte-profile in challenge 3; the scorer is still what you trust, because a margin you can read beats a heuristic you can't.

---

### Faded Example

Same task, partly filled in. The target line is the winner from the previous section. You fill the blanks.

> [!question] Fill the blanks
>
> 
>
```python
ct = bytes.fromhex("7b5a4215415d544115415d5015455447414c155c46155f4058455c5b523f")

def best_key(ct):
    best = (-10**9, None)
    for k in range(____):                 # (1) which values?
        s = score(xor_key(ct, ____))      # (2) which variable?
        if s ____ best[0]:                # (3) which comparison?
            best = (s, k)
    return best

s, k = best_key(ct)
print(s, hex(k), xor_key(ct, ____))       # (4) which key?
```
>
> Fill (1) to (4). Then, without running it, say which key you expect, given that byte `0x15` appears 5 times in `ct`.
>
> > [!check]- Answer & Why
> >
> > 1. `256`. `range(256)` gives 0 to 255, covering every one-byte key.
> > 2. `k`. Each pass scores the candidate made with the key currently being tried.
> > 3. `>`. Keep a key only when it beats the best so far, so the highest score is retained.
> > 4. `k`. The winning key from the unpacked tuple.
> >
> > Observed output:
> >
> > 
> >
> > ```
> > 2055 0x35 b'Now that the party is jumping\n'
> > ```
> >
> > **Predicting the key.** The most frequent byte, `0x15`, is most likely a space (`0x20`). So the key is probably `0x15 ^ 0x20 = 0x35`, which matches. Prediction is a sanity check on the answer, not a substitute for the search.
> >
> > **Why `-10**9`?** The starting best must be lower than any real score. Scores can go negative because of the non-printable penalty, so starting at 0 could wrongly keep `None` as the key.

---

### Boundary Conditions & Failure Modes

#### 1. Short inputs break the scorer

Take the first *n* bytes of the challenge 3 ciphertext and rank all 256 keys. The true key is `0x58`.

| Bytes used | Keys giving all-printable output | Keys tied for top score | Keys scoring strictly better than the true key |
| --- | --- | --- | --- |
| 1 | 96 | 1 | 23 |
| 2 | 64 | 4 | 12 |
| 3 | 64 | 2 | 8 |
| 4 | 62 | 2 | 12 |
| 6 | 60 | 2 | 8 |
| 10 | 28 | 1 | 5 |
| 34 | 17 | 1 | **0** |

*Observed on this ciphertext's prefixes.* With 6 bytes, the top two candidates are `0x72` → `iEEACD` and `0x52` → `Ieeacd`, scoring 477. The true plaintext `Cookin` scores 323, below at least 8 wrong keys. The scorer has too little evidence: many wrong keys produce a few high-frequency letters by *chance coincidence*, and a handful of bytes cannot separate them from the right answer.

**Rule of thumb from this data.** Below about 10 bytes, do not trust the top score. Get more ciphertext, or use a known piece of plaintext to check candidates.

#### 2. The printable-only filter is a trap

- **Forgetting `\n`.** The true plaintext on line 171 ends with a newline (byte 10). A filter that allows only 0x20 to 0x7e rejects it. In my copy, strict filtering leaves 4 lines with a passing key, and the true line is *not* one of them.
- **Allowing `\n`.** Now 5 lines pass: 171, 196, 226, 231, and 296. Line 171 is in the list with 3 passing keys; each of the other four lines has between 19 and 24.
- **Why decoys pass.** I checked lines 196 and 226. Neither contains any byte at or above 0x80, and their values sit in a low band (line 196 spans 0x02 to 0x5f). A key in the 0x60–0x7f range maps a low-band byte to a printable one, so many keys survive. This is a property of those particular lines in this file, not a general rule.
- **The scorer disambiguates.** The best scores for those decoys are 1143, 961, 1117, and 1074, all far below 2055.

#### 3. When the key is not one byte

If every key's output is noise and the top scores cluster together, the key may be longer than one byte. The next unit (ch02.it02) starts from exactly that situation. For now, treat "no readable candidate" as a re-triage trigger, not a scorer bug.

#### 4. Scorer and length mismatch

Raw sums are comparable only between texts of equal length. Here every line but one is 30 bytes, and line 94 scores lower regardless. If you ever compare lines of very different length, you need a different comparison. Do not assume the sum transfers.

#### Stop and re-triage if

- 20 minutes pass without a readable top-3 candidate.
- Your top two scores are within a few hundred points.
- Your answer's plaintext ends in odd bytes that your flag-format check does not accept.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> From a blank file, with this unit closed, write the code that solves **both** challenges. Report:
>
> 1. For challenge 3: the key (hex) and the plaintext.
> 2. For challenge 4: the 1-based line number, the key (hex), and the plaintext.
> 3. The score margin between the best and second-best line in challenge 4.
>
> Timebox: 30 minutes.
>
> > [!check]- Answer & Why
> >
> > 1. Key `0x58` (`X`); plaintext `Cooking MC's like a pound of bacon`.
> > 2. Line **171**, key `0x35` (`5`), plaintext `Now that the party is jumping\n`.
> > 3. With my scorer, 2055 vs 1214, a margin of **841**. Your numbers may differ if your weights differ; what must match is the line, key, and plaintext, and that the winner is separated from the pack by a wide gap.
> >
> > **Why this is the correct procedure.** Exhaustion over 256 keys is guaranteed to include the right one. The score ranks the candidates. The margin tells you whether the result is a discovery or a coin toss. If your line number is off by one, check how you count lines from the file (`wc -l` reports 326).

> [!question] Transfer: a short ciphertext  
> A teammate hands you only the first 6 bytes of challenge 3's ciphertext (`1b3737333136`) and says "single-byte XOR, same trick." You run your scorer.
>
> a) What do you expect your top candidate to be, and do you trust it?  
> b) Name two concrete things you could do next.
>
> > [!check]- Answer & Why  
> > a) The top two candidates are `0x72` → `iEEACD` and `0x52` → `Ieeacd`, tied at 477. The real plaintext, `Cookin`, scores only 323 and sits below at least 8 wrong keys. Do **not** trust the top candidate: neither tied winner is English, and the true key is not first.
> >
> > b) Examples: (1) ask for more ciphertext; at 34 bytes the true key wins with no ties and a margin of 692 (2161 vs 1469). (2) Use outside knowledge to test candidates, for example a guess at the first word or the expected flag prefix. Note what *not* to do: do not just pick the highest score and move on, because the data above shows that is wrong at this length.
> >
> > **Why it generalizes.** More bytes mean more independent evidence per key, so wrong keys fall behind. The same reasoning explains why the 30-byte decoy lines in challenge 4 do not fool the scorer.

---

### Retention Anchors

**Decision triggers**

- Challenge text or byte profile says "one fixed byte" → try all 256 keys and rank by score.
- A hex file with many lines and one target → score every line under every key; compare best scores; do not judge by how a raw line looks.
- A top score with a thin margin or under about 10 bytes of input → re-triage; do not trust it.

**Invariants**

- `c ^ k = p` and `p ^ k = c`: the same operation encrypts and decrypts.
- 256 keys × 327 lines = 83,712 candidates: small enough to try all.
- The most frequent ciphertext byte is often the key XOR a space. Use it as a sanity check on the answer, never as the method.

**Common error traps**

- Filtering on "all printable" without allowing `\n`, which rejects the right answer on line 171.
- Comparing raw score sums across lines of different length.
- Initializing the best score at 0 when scores can be negative.
- Trusting `wc -l` for a file with no trailing newline (326 vs 327).
- Believing the wrong hypothesis: the true line is the *least* unusual in raw form (rank 327 of 327), not the most.

**Spiral links.** *Count, Score, Rank* is the engine of this unit: tally, score, rank, now over keys instead of letters. *XOR as a Solvable Equation* is why trying keys is even possible: any one of `c`, `p`, `k` is recoverable from the other two.
