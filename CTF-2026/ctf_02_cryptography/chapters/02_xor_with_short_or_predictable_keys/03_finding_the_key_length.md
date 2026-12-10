## Finding the Key Length

### Advance Organizer

**Goal.** Given ciphertext that was XORed with a repeating key of unknown length, produce a short list of candidate key sizes and cross-check each one, without decrypting anything yet.

**Prerequisites (one-line refreshers).**

- *Repeating-Key XOR and Column Splitting (ch02.it02):* the key byte at position $i$ is `key[i % len(key)]`, so every position with the same remainder shares one key byte and forms a single-byte problem. That split needs the key length first.
- *Counting Before Computing (ch00.it07):* estimate how big a search is before running it.

**New terms.** Each is defined where it first appears: *Hamming distance*, *length-normalised comparison*, *candidate key sizes*.

**When this procedure applies.** You hold raw ciphertext bytes, you know or strongly suspect repeating-key XOR (here the challenge text says so), and the key is much shorter than the message. This unit assumes the primitive is already identified. Identifying it from artifacts alone is trained later in the chapter.

**Timebox for a novice.** About 45 minutes to write and debug the code. The run itself took 0.15 s wall time. The stop conditions are listed under *Boundary Conditions*.

> [!question] Entry Prediction  
> A common textbook recipe says: for each guess $k$ from 2 to 40, cut out the **first two chunks** of $k$ bytes, count the bits that differ between them, divide by $k$, and take the lowest score as the key size.
>
> You run this on the 2,876-byte ciphertext of Cryptopals Set 1, Challenge 6. Before reading on, write down (a) whether the lowest score will be the true key size, and (b) one specific way the rule could fail.

> [!check]- Answer & Why  
> No. The two-chunk rule picked **k = 5** with a score of 1.2000, while the true size ranked **19th** with 3.2069 (observed below). A two-chunk score rests on one pair of chunks, which is a tiny sample, so a lucky pair wins. At k = 5 the first pair differed in only 6 of 40 bits, and it turned out to be the luckiest of 574 pairs. The fix is to average over every adjacent pair.

### Conceptual Why + Worked Example

#### Hamming distance: counting differing bits

The **Hamming distance** between two equal-length byte strings is the number of bit positions where they differ. XOR already marks those positions with a 1, so per byte you XOR the two bytes and count the 1-bits (the *popcount*).

The Cryptopals page supplies a test vector with answer 37. These are the first five of its 14 byte pairs:

| Byte pair | Hex | XOR | Differing bits |
| --- | --- | --- | --- |
| `t` / `w` | 74 / 77 | 03 | 2 |
| `h` / `o` | 68 / 6f | 07 | 3 |
| `i` / `k` | 69 / 6b | 02 | 1 |
| `s` / `k` | 73 / 6b | 18 | 2 |
| space / `a` | 20 / 61 | 41 | 2 |
| 9 more pairs |  |  | 27 |
| **Total** |  |  | **37** |

That is $37/14 \approx 2.64$ bits per byte. It is one small sample, not a law.

#### Why the right key size lowers the distance

Write the ciphertext as $c_i = p_i \oplus K_{i \bmod m}$, where $m$ is the true key length. For any two positions $i$ and $j$, order and grouping independence gives:

$$
c_i \oplus c_j = p_i \oplus p_j \oplus K_{i \bmod m} \oplus K_{j \bmod m}
$$

If $i \equiv j \pmod m$, both key bytes are the same byte. By the self-inverse property, $K \oplus K = 0$, and the key cancels completely. What remains, $p_i \oplus p_j$, is English compared with English.

Compare chunk 1 (positions $t$) with chunk 2 (positions $t+k$). Every position cancels exactly when $m$ divides $k$. This is the same "solve for any operand" move as in ch00.it05, with the shared operand removed.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 170" role="img" font-family="sans-serif" font-size="13" fill="currentColor">  
<title>(svg_diagram) Key bytes under two stacked chunks: aligned when the guess is a multiple of the key length, shifted otherwise</title>  
<text x="20" y="22" font-weight="bold">Guess = true key length (3)</text>  
<text x="330" y="22" font-weight="bold">Guess = 4 (true length is 3)</text>  
<text x="20" y="60" font-size="12">chunk 1</text><text x="20" y="96" font-size="12">chunk 2</text>  
<text x="330" y="60" font-size="12">chunk 1</text><text x="330" y="96" font-size="12">chunk 2</text>  
<g stroke-width="1.5" fill-opacity="0.35">  
<rect x="100" y="40" width="44" height="30" fill="`#3b82f6`" stroke="`#3b82f6`" /><rect x="144" y="40" width="44" height="30" fill="`#f59e0b`" stroke="`#f59e0b`" /><rect x="188" y="40" width="44" height="30" fill="`#22c55e`" stroke="`#22c55e`" />  
<rect x="100" y="76" width="44" height="30" fill="`#3b82f6`" stroke="`#3b82f6`" /><rect x="144" y="76" width="44" height="30" fill="`#f59e0b`" stroke="`#f59e0b`" /><rect x="188" y="76" width="44" height="30" fill="`#22c55e`" stroke="`#22c55e`" />  
<rect x="400" y="40" width="44" height="30" fill="`#3b82f6`" stroke="`#3b82f6`" /><rect x="444" y="40" width="44" height="30" fill="`#f59e0b`" stroke="`#f59e0b`" /><rect x="488" y="40" width="44" height="30" fill="`#22c55e`" stroke="`#22c55e`" /><rect x="532" y="40" width="44" height="30" fill="`#3b82f6`" stroke="`#3b82f6`" />  
<rect x="400" y="76" width="44" height="30" fill="`#f59e0b`" stroke="`#f59e0b`" /><rect x="444" y="76" width="44" height="30" fill="`#22c55e`" stroke="`#22c55e`" /><rect x="488" y="76" width="44" height="30" fill="`#3b82f6`" stroke="`#3b82f6`" /><rect x="532" y="76" width="44" height="30" fill="`#f59e0b`" stroke="`#f59e0b`" />  
</g>  
<g text-anchor="middle">  
<text x="122" y="60">K0</text><text x="166" y="60">K1</text><text x="210" y="60">K2</text>  
<text x="122" y="96">K0</text><text x="166" y="96">K1</text><text x="210" y="96">K2</text>  
<text x="422" y="60">K0</text><text x="466" y="60">K1</text><text x="510" y="60">K2</text><text x="554" y="60">K0</text>  
<text x="422" y="96">K1</text><text x="466" y="96">K2</text><text x="510" y="96">K0</text><text x="554" y="96">K1</text>  
</g>  
<text x="20" y="135" font-size="12">same key byte above and below → cancels</text>  
<text x="20" y="153" font-size="12">distance = English vs English</text>  
<text x="330" y="135" font-size="12">different key byte above and below</text>  
<text x="330" y="153" font-size="12">no cancel → extra noise bits</text>  
</svg>

#### Length-normalised comparison

A larger $k$ compares more bytes, so its raw bit count is larger. On the real file the first pair at $k=5$ differed in 6 bits, while at $k=29$ it differed in 93. Raw counts cannot be compared across sizes. **Length-normalised comparison** divides by $k$ to give bits per byte, which makes sizes comparable.

#### Worked example: Cryptopals Set 1, Challenge 6 (retired)

**Step 0. Get raw bytes.** The file is base64 text. Decode it first, because the key was applied to the bytes, not to the text.

```bash
# image: Ubuntu 24.04.5 LTS (Debian-family). The pinned Debian lab image was NOT available to me.
# tools: coreutils + python3 3.12.3, stdlib only, nothing to install
# data: retired Cryptopals Set 1 / Challenge 6, saved as 6.txt
wc -c 6.txt
sha256sum 6.txt
python3 -c "import base64; print(len(base64.b64decode(open('6.txt').read())))"
```

```text
3900 6.txt
9cce7ff2a0ade90b54c0e20ee8283c0cd8caa7663f995eff2d7b9ace3bd53d8d  6.txt
2876
```

My sandbox was offline, so I got the file through a web fetch from `https://cryptopals.com/static/challenge-data/6.txt`. A `curl -O` of that URL is untested here [Unverified]. If your `wc -c` differs, check line endings first.

**Step 1. The scoring code (save as `keylen.py`).**

```python
# image: Ubuntu 24.04.5 LTS (Debian-family) | python3 3.12.3, stdlib only
import base64

def hamming(a, b):
    assert len(a) == len(b)
    total = 0
    for x, y in zip(a, b):
        d = x ^ y              # 1-bits mark positions where the bytes differ
        while d:
            total += d & 1
            d >>= 1
    return total

assert hamming(b"this is a test", b"wokka wokka!!!") == 37

def two_chunk(data, k):
    return hamming(data[0:k], data[k:2*k]) / k

def chunks(data, k):
    return [data[i:i+k] for i in range(0, len(data) - k + 1, k)]

def avg_pairs(data, k):
    cs = chunks(data, k)
    ds = [hamming(cs[i], cs[i+1]) / k for i in range(len(cs) - 1)]
    return sum(ds) / len(ds), len(ds), min(ds), max(ds)

def ranked(data, lo, hi, scorer):
    return sorted(range(lo, hi + 1), key=lambda k: scorer(data, k))

raw_text = open("6.txt").read()
ct = base64.b64decode(raw_text)

print("== A. two-chunk rule, k=2..40 ==")
r = ranked(ct, 2, 40, two_chunk)
for k in r[:5]:
    print(f"k={k:2d} score={two_chunk(ct, k):.4f}")
winner_a = r[0]

print("== B. average over all adjacent pairs, k=2..40 ==")
f = lambda d, k: avg_pairs(d, k)[0]
rb = ranked(ct, 2, 40, f)
for k in rb[:5]:
    s, n, lo, hi = avg_pairs(ct, k)
    print(f"k={k:2d} score={s:.4f} pairs={n}")
best = rb[0]
print("two-chunk rank of the winner of B:", r.index(best) + 1, "; two-chunk score of it: %.4f" % two_chunk(ct, best))
s, n, lo, hi = avg_pairs(ct, winner_a)
print(f"k={winner_a}: per-pair min={lo:.3f} max={hi:.3f} mean={s:.3f}; raw bits of first pair={hamming(ct[:winner_a], ct[winner_a:2*winner_a])}")
s, n, lo, hi = avg_pairs(ct, best)
print(f"k={best}: per-pair min={lo:.3f} max={hi:.3f} mean={s:.3f}; raw bits of first pair={hamming(ct[:best], ct[best:2*best])}")

print("== C. multiples test, k..3k up to 120 ==")
for k in rb[:5]:
    row = []
    for m in (1, 2, 3):
        if k * m <= 120:
            row.append(f"{k*m}:{avg_pairs(ct, k*m)[0]:.4f}")
    print(f"candidate {k:2d} -> " + "  ".join(row))

print("== D. shorter ciphertexts (same file, truncated), k=2..40 ==")
for n in (2876, 1200, 580, 300):
    d = ct[:n]
    rr = ranked(d, 2, 40, f)
    print(f"first {n:4d} bytes: top3={[(k, round(f(d,k),4)) for k in rr[:3]]} rank_of_{best}={rr.index(best)+1} pairs_at_{best}={avg_pairs(d,best)[1]}")

print("== E. offset shift: ct[10:] ==")
d = ct[10:]
rr = ranked(d, 2, 40, f)
print([(k, round(f(d,k),4)) for k in rr[:3]])

print("== F. mistake: hamming on the base64 text instead of decoded bytes ==")
t = raw_text.replace("\n", "").encode()
rr = ranked(t, 2, 40, f)
print([(k, round(f(t,k),4)) for k in rr[:4]], "rank_of_%d=%d" % (best, rr.index(best)+1))
```

It runs as one script with `python3 keylen.py`. Sections A and B follow, as observed.

**Step 2. The failed path.**

```text
== A. two-chunk rule, k=2..40 ==
k= 5 score=1.2000
k= 3 score=2.0000
k= 2 score=2.5000
k=13 score=2.5385
k=11 score=2.6364
```

**Wrong hypothesis: "the single lowest score is the key size."** It is killed by this evidence. $k=5$ scores 1.2000, yet its per-pair scores range from 1.200 to 5.400 with a mean of 3.258. The "winning" first pair was simply its luckiest pair (output in Step 3). Small $k$ also has the fewest bytes per comparison, so it has the noisiest scores.

**Step 3. Average over every adjacent pair.**

```text
== B. average over all adjacent pairs, k=2..40 ==
k=29 score=2.7593 pairs=98
k=38 score=3.1526 pairs=74
k=13 score=3.1643 pairs=220
k= 9 score=3.1653 pairs=178
k=16 score=3.1654 pairs=178
two-chunk rank of the winner of B: 19 ; two-chunk score of it: 3.2069
k=5: per-pair min=1.200 max=5.400 mean=3.258; raw bits of first pair=6
k=29: per-pair min=2.103 max=3.345 mean=2.759; raw bits of first pair=93
```

Now one size stands apart. $k=29$ scores 2.7593, close to the 2.64 bits per byte seen in the test vector. The rest sit in a pack at 3.15 to 3.17. Random bytes would differ in 4 bits per byte on average, and the pack sits lower than that, probably because ASCII text is not uniform [Inference].

The same $k=29$ scored 3.2069 on its first pair alone, a swing of about 0.45 from its mean. A single pair is too noisy to rank by.

**Step 4. Cheapest falsifying test: multiples.** If 29 is the true size, then 58 and 87 must also score low. If the runner-up 38 were true, then 76 would. Each candidate makes a prediction you can check.

```text
== C. multiples test, k..3k up to 120 ==
candidate 29 -> 29:2.7593  58:2.7830  87:2.7852
candidate 38 -> 38:3.1526  76:3.2456  114:3.2456
candidate 13 -> 13:3.1643  26:3.2050  39:3.2336
candidate  9 -> 9:3.1653  18:3.2127  27:3.2660
candidate 16 -> 16:3.1654  32:3.1964  48:3.2184
```

The prediction holds for 29 only. 38, 13, 9 and 16 are falsified because their multiples sit in the pack. The **candidate key sizes** are therefore {29, 58, 87}. A repeat of a 29-byte key is still a 29-byte key, so take the smallest member of the cluster, which is 29. This remains an inference until the columns decrypt to English, which happens in ch02.it04.

#### Decision record

| Question | Choice | Rejected alternatives and why |
| --- | --- | --- |
| What triggered it? | Challenge text names repeating-key XOR; the key is shorter than the 2,876 bytes |  |
| How to find $m$? | Rank 39 normalised averages (0.15 s) | **Brute-force the key:** $256^{29} = 2^{232}$, a 233-bit number. **Run the column split for every $k$:** $(2+\dots+40) = 819$ columns $\times$ 256 keys $= 209{,}664$ scorings, plus 39 outputs to judge by eye. |
| How many pairs? | All adjacent pairs | **Two chunks:** killed above. |

### Faded Example

Same file, truncated to the first 300 bytes. Fill in the blanks, then open the answer.

```text
first  300 bytes: top3=[(29, 2.7395), (15, 2.9965), (31, 3.1048)] rank_of_29=1 pairs_at_29=9
```

1. Chunks of 29 bytes in 300 bytes: `300 // 29 = ___`, so adjacent pairs = ___.
2. Margin between first and second place: `2.9965 − 2.7395 = ___`. On the full file it was 0.39.
3. Can you run the multiples test on 58? Chunks of 58 in 300 bytes = ___, pairs = ___. Decision: proceed, or stop and re-triage?

> [!question] Fill in the three blanks and give your decision  
> Use the rules from the next section: re-triage if the margin is under 0.2 bits per byte or there are fewer than 8 pairs at the best size.

> [!check]- Answer & Why
>
> 1. `300 // 29 = 10` chunks, so **9** pairs, which matches the output. This is below the 98 pairs of the full file, which is why the score is noisier.
> 2. The margin is **0.257**. That is smaller than the full file's 0.39 but still above the 0.2 line.
> 3. `300 // 58 = 5` chunks, so only **4** pairs. That is too few to trust, so the multiples test cannot run here.
>
> **Decision:** proceed, but label 29 as *unconfirmed*. It passes both thresholds only narrowly, and the cheapest falsifier is unavailable, so confirmation has to come from the decrypted columns or from more ciphertext.

### Boundary Conditions & Failure Modes

The thresholds below come from one file [Inference]. Recalibrate them on your own data.

| Situation | Observed | What to do |
| --- | --- | --- |
| **Short ciphertext** | Margin to second place at 2,876 / 1,200 / 580 / 300 bytes: 0.39 / 0.42 / 0.33 / 0.26. Pairs at $k=29$: 98 / 40 / 19 / 9 | The margin shrinks as pairs drop. Aim for at least 20 chunks of the largest size you test. |
| **Scoring the base64 text instead of decoded bytes** | Top four: 20 (2.8129), 36, 32, 12. $k=29$ ranks 26th. The top four sit within 0.06 of each other | A wrong input produces a confident wrong answer. A base64 character is 6 bits of data and does not line up with the key's byte period [Inference]. Always decode first. |
| **Multiples** | 58 and 87 score 2.7830 and 2.7852 | Take the smallest member of the cluster. |
| **Best size at the edge of your range** | not observed | Extend the range and rerun. |
| **Plaintext that is not text-like** | not observed | The dip relies on plaintext bytes sharing bits. For compressed data the dip may be weak or absent [Inference]. |

**Stop and re-triage if any of these holds:**

- The margin to second place is under 0.2 bits per byte.
- Fewer than 8 pairs are available at the best size.
- The best size sits at the range edge.
- Nothing has stood out after 45 minutes.

Re-triage means asking whether this is really repeating-key XOR before spending more time.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem, then a novel case  
> **Part 1 (unassisted).** Close this unit. From a blank file, write `hamming` (with the 37 assertion), `avg_pairs` and a ranking loop. Run it on `ct[10:]`, which is the challenge ciphertext with its first 10 bytes removed. **Before running**, predict which $k$ wins and whether the score changes much.
>
> **Part 2 (novel case).** A teammate pastes this as evidence and says "key length is 20, ship it":  
> `[(20, 2.8129), (36, 2.8601), (32, 2.8655), (12, 2.8666)]`. They ran the same code on the base64 text of the file. What do you tell them, and what do you ask them to rerun?

> [!check]- Answer & Why  
> **Part 1.** The observed result is `[(29, 2.76), (38, 3.154), (9, 3.1644)]`. Removing 10 bytes shifts where chunks begin relative to the key start. It does not change the distance between the two chunks being compared, which is still exactly $k$ bytes. For $k=29$ the pairs stay key-aligned and the key still cancels. So the winner and the score are essentially unchanged (2.76 against 2.7593).
>
> **Part 2.** Don't ship it. The top four scores differ by only 0.06, so nothing stands apart, whereas a real size leads by about 0.39. The numbers come from the encoded text, where $k=29$ ranks 26th. Ask them to base64-decode the file to raw bytes and rerun. Expect a single clear leader if the primitive is right.

### Retention Anchors

**Decision triggers**

- Repeating-key XOR is named or suspected, the key is shorter than the data, and the key length is unknown. Rank key sizes by normalised Hamming distance, averaged over all adjacent pairs.
- A cluster of low scores at $k$, $2k$, $3k$ points to $k$ as the key size.

**Invariants**

- The key cancels exactly when the two compared positions share a key byte. This holds when the guess is a multiple of the true length.
- Always compare bits per byte, never raw bit counts.
- A candidate is only a shortlist entry until its multiples and later its decrypted columns confirm it.

**Error traps**

- Trusting one pair, or the single lowest score.
- Scoring the base64 text instead of the decoded bytes.
- Searching only 2 to 40 when the best size sits at the edge.
- Running the check on too little ciphertext. Count your pairs.

**Next:** ch02.it04, *Assembling the Full Break in XOR With Short or Predictable Keys*.
