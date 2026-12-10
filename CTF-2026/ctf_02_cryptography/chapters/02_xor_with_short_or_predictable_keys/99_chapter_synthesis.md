## Chapter 2 Synthesis: XOR With Short or Predictable Keys

This chapter has one idea repeated at larger scale. XOR is its own inverse, so a key can be recovered from any two of ciphertext, plaintext and key. A one-byte key can be tried exhaustively. A repeating key splits into one-byte problems once you know its length. The length can be measured, or read off a known-plaintext crib. The unit-by-unit anchors are in your notes. This sheet connects them and makes you choose between them.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["XOR is self-inverse: c ^ k = p and p ^ k = c"] --> B["Any one of c, p, k is recoverable from the other two"]
  B --> C["Single-byte key: try all 256 keys, score, rank"]
  B --> H["Known-plaintext crib: k at i mod K = c_i ^ p_i"]
  C --> D["Repeating key: key position = i mod K"]
  D --> E["Column j = ct[j::K], one key byte per column"]
  E --> F["Each column is an independent one-byte problem: cost K x 256, not 256^K"]
  C -.->|"same engine reused per column"| F
  G["Unknown K: normalised Hamming distance, shortlist, multiples confirm"] --> E
  H --> I["Implied key bytes repeat with period K, so the crib also reveals K"]
  I --> G
  F --> J["Assembly pipeline: key size, columns, join key, verify"]
  G --> J
  I --> J
  J --> K["Verify: one dipping column with errors at stride K means one wrong key byte"]
  K -->|"all columns low and flat"| G
  K -->|"one column wrong"| F
  L["Detection signature: constant top bit per column, spread counts, predictable header"] --> M["Choose the tool: one-byte search, repeating-key pipeline, or crib"]
  M --> C
  M --> J
  M --> H
```

**How to read it.** The top chain is why the attack is possible at all. The middle chain is why it is cheap. The bottom loop is how you recover when it goes wrong: a wrong key size sends you back to the key-length table, and a wrong key byte sends you back to one column.

### Side-by-Side Discrimination Table

|  | **One-byte exhaustion** | **Column splitting** | **Key-length search (Hamming)** | **Full-break pipeline** | **Known-plaintext crib** |
| --- | --- | --- | --- | --- | --- |
| **Reach for it when** | The key is one fixed byte, or you are testing that hypothesis | The key repeats and you already know $K$ | The key repeats and $K$ is unknown | A clear dip in the key-length table plus a poor one-byte fit | You can predict a header or phrase and its offset |
| **What it needs** | Enough input to score (not under about 10 bytes) | $K$, plus enough bytes per column | Decoded bytes (not base64 text) and enough pairs | All of the left-hand pieces working together | The crib's offset, and $L \ge K$ for the whole key |
| **Cost** | 256 keys per input | $K \cdot 256$ | A short table over sizes 2 to 40 and sometimes beyond | $K \cdot 256$ plus verification | Almost none; XOR the crib and read off the implied bytes |
| **What confirms it** | A clear margin between the top two scores, and the most frequent byte matching key XOR space | Clear margins in every column | Low scores at $k$, $2k$, $3k$, then decrypted columns | Readable text, plus a healthy score in every column | Implied bytes repeat with period $K$, convincing at $L \ge 2K$ |
| **How it fails** | Thin margin, short input, or a filter that rejects `\n` | Garbled columns, or a wrong $K$ | One pair or one lowest score trusted, edge size missed, too little data | Reading "garbled" as "method wrong" | A mismatch kills that guess, though the method is untouched |
| **What it looks like** | Rank 327 of 327 may be the true line | A top-two tie means the column is unresolved | A shortlist entry is not a key size yet | Whole-file quality can look healthy with one column wrong | Weak on short ciphertext, which is where cribs help most |

**Symptom-to-diagnosis lookup**

| You see | It means | Do next |
| --- | --- | --- |
| One-byte search on the whole ciphertext gives junk with a regular pattern | Repeating key | Get $K$, then split into columns |
| One-byte fit about equals full-key fit | The key is one byte | Stop at the one-byte answer |
| All columns low and flat | The key size is wrong | Return to the key-length table |
| One dipping column, errors at stride $K$ | One wrong key byte | Repair that column |
| Several top sizes share a divisor | The true size is that divisor | Test the divisor first |
| Thin top-score margin, or under about 10 bytes | The result is untrustworthy | Re-triage |
| Crib implied bytes do not repeat at $K$ | That $K$ or offset is dead | Try the next candidate within the timebox |

### Interleaved Practice Set

> [!question] **Problem 1: The pattern in the junk**  
> You run a 256-key single-byte search on a 180-byte ciphertext. The best candidate reads cleanly at positions 0, 5, 10, 15, … and is nonsense in between. What does this tell you, what is your next step, and how much work does the correct approach save over brute-forcing the whole key at once?

> [!check]- Answer & Why
>
> - **Diagnosis:** a repeating-key cipher. A single-byte search on the whole ciphertext only decodes the positions whose key byte equals the tried byte, so the readable positions show up at a regular stride. The stride suggests $K = 5$.
> - **Next step:** treat 5 as a hypothesis. Confirm it in the normalised Hamming table (5, 10, 15 should all score low), then split into columns `ct[j::5]` and solve each one as a one-byte problem.
> - **Savings:** $5 \cdot 256 = 1{,}280$ candidates, against $256^5 \approx 1.1 \times 10^{12}$ for the whole key. Independent columns are why the cost is $K \cdot 256$ and not $256^K$.

> [!question] **Problem 2: A thin table**  
> A key-length table built from only 4 blocks ranks sizes 12 (lowest), 6, 18, 24 as the four best, with 12 ahead of 6 by a hair. Which size do you try first, and why? What two checks must a winner pass before you trust it?

> [!check]- Answer & Why
>
> - **Try 6 first.** The top sizes (12, 18, 24) are all multiples of 6, and the key cancels exactly when the two compared positions share a key byte, which happens at multiples of the true length. When several top sizes share a divisor, the true size is that divisor. A 4-block winner on short ciphertext is the specific case where the single lowest score should not be trusted.
> - **Checks:** (1) the multiples of the candidate also score low, and (2) the decrypted columns resolve with clear margins between the top two scores. A candidate is only a shortlist entry until both hold.
> - **If it fails:** all columns low and flat means the key size is wrong, so go back to the table. Also compare bits per byte, never raw bit counts.

> [!question] **Problem 3: A header and a suspicion**  
> A ciphertext is believed to start with the 7-byte plaintext `%PDF-1.` at offset 0. You suspect $K = 4$. (a) How much of the key does the crib give you, and how convincing is the agreement check? (b) What does a mismatch at position 4 tell you? (c) If the crib instead sat at offset 10, where would implied byte $j$ go?

> [!check]- Answer & Why
>
> - **(a)** Each crib byte gives $k_{\,i \bmod K} = c_i \oplus p_i$. Since $L = 7 \ge K = 4$, the whole key is recovered. Implied bytes at positions 4, 5, 6 must equal those at 0, 1, 2. That is real evidence, but $L < 2K = 8$, so it is not yet convincing. Decrypt the rest and check that it reads as a PDF body.
> - **(b)** A mismatch is a contradiction. It kills this guess (this $K$ or this offset or this crib), not the method. Try the next $K$, and stop at the timebox (10 minutes for cribs, 45 for the whole triage).
> - **(c)** Implied byte $j$ goes to key position $(10 + j) \bmod 4$, using offset $s = 10$ in $(s + j) \bmod K$.

> [!question] **Problem 4: Three bugs and a count**  
> You are searching a hex file for the one line encrypted with a single-byte key. Review this and find three bugs that each cause a wrong or empty result. Then give the number of candidates, and say why `wc -l` might disagree with your line count.
>
> 
>
```python
best = 0
for ln, ct in enumerate(lines):
    for k in range(256):
        pt = bytes(b ^ k for b in ct)
        if not all(32 <= c < 127 for c in pt):
            continue
        s = sum(score(c) for c in pt)
        if s > best:
            best, best_hit = s, (ln, k, pt)
```

> [!check]- Answer & Why
>
> - **Bug 1, the printable filter:** `32 <= c < 127` rejects `\n` (byte 10), so a correct decryption containing a newline, like the one on line 171, is discarded.
> - **Bug 2, raw score sums:** summing scores favours longer lines. Compare per-byte (length-normalised) scores across lines of different length.
> - **Bug 3, `best = 0`:** scores can be negative, so a correct answer scoring below 0 can never beat the initial value and you may end with no hit. Start from negative infinity.
> - **Count:** $256 \times 327 = 83{,}712$ candidates, small enough to try all.
> - **`wc -l` vs 327:** `wc -l` counts newline characters, so a file with no trailing newline reports 326 for 327 lines.
> - **Sanity check afterwards:** the most frequent ciphertext byte is often the key XOR a space. Use it to check the answer, not as the method.
> - **Reuse note:** this same search engine runs on each column in the repeating-key attack. Within one column every candidate has the same length, so the normalisation matters when comparing across lines of different length.

### Novel Transfer Challenge

> [!question] **A sensor with a secret header**  
> A legacy sensor obfuscates its status messages with a repeating XOR key of unknown length. You capture one message: 74 bytes, given as hex. Every message from this device starts with the 6 ASCII bytes `{"id":` at offset 0.
>
> Plan the attack. Cover: (1) your first quick check that this is XOR at all, (2) what the crib gives you for each possible $K$, (3) when you would trust the result and when you would stop and ask for more data, (4) whether you would use the Hamming key-length search, and (5) how you would verify your final key.

> [!check]- Answer & Why
>
> 1. **Detection:** check the top bit of each ciphertext byte, per column once you have a candidate $K$. All 0 is consistent with ASCII text and an ASCII key. Counts spread over up to $K$ values, weak shift and Hamming hints, and a predictable header together fit the signature. A key byte with its top bit set makes that column constant at 1 instead.
> 2. **The crib:** $k_{\,i \bmod K} = c_i \oplus p_i$ for $i = 0 \dots 5$. This gives 6 implied key bytes.
>    - $K \le 3$: $L \ge 2K$, so the implied bytes must visibly repeat with period $K$. For $K = 1$ all six are equal. This is convincing.
>    - $K = 4$ or $5$: $L \ge K$ so the whole key is recovered, but only 2 or 1 bytes overlap. Agreement is weak, so decrypt all 74 bytes and check that it reads as JSON.
>    - $K = 6$: the whole key is recovered with nothing to cross-check. Verify by decryption alone.
>    - $K > 6$: $L < K$, so columns 6 to $K-1$ are still unknown and each needs the 256-candidate search.
> 3. **Trust and stop:** with 74 bytes and $K = 8$, each column has only 9 or 10 bytes, around the "under about 10 bytes" line where a top score is not trustworthy. If margins in those columns are thin, re-triage and ask for more ciphertext. The minimum bytes per column is not measured here ([Unverified]).
> 4. **Hamming:** only as a secondary check. 74 bytes gives few block pairs, so the table is noisy and a single lowest score should not be trusted. The crib is doing the heavy lifting, which is exactly the short-ciphertext case where it earns its keep.
> 5. **Verification:** decrypt everything and look for readable JSON. Check that no column dips with errors at stride $K$, and that the one-byte fit does not match the full-key fit (which would mean a one-byte key). A repair, if needed, goes on that one column, followed by a recheck.
> 6. **Timebox:** a failed crib kills only that $K$ guess. Stop at 10 minutes of cribbing and 45 minutes for the whole triage.
