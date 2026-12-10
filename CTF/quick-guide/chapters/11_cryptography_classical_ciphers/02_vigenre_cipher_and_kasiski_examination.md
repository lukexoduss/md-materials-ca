## Vigenère Cipher and Kasiski Examination

### Underlying Concept: Polyalphabetic Substitution

A Vigenère cipher encrypts plaintext using a repeating keyword, where each letter of the keyword specifies a different Caesar shift applied to the corresponding plaintext letter. This is what distinguishes it from a simple monoalphabetic substitution: the same plaintext letter can map to different ciphertext letters depending on its position relative to the key.

Mathematically, treating A–Z as integers 0–25, encryption is:

$$C_i = (P_i + K_{i \bmod m}) \bmod 26$$

where $P_i$ is the plaintext letter at position $i$, $K$ is the key of length $m$, and $C_i$ is the resulting ciphertext letter. Decryption reverses the operation:

$$P_i = (C_i - K_{i \bmod m}) \bmod 26$$

Because the key repeats every $m$ letters, the cipher is effectively $m$ interleaved Caesar ciphers, each shifting by a different amount. This defeats simple frequency analysis on the ciphertext as a whole, since the letter frequency distribution gets smeared across multiple shifts. However, it does not defeat frequency analysis once the period $m$ is known — at that point, each of the $m$ subsequences (every $m$-th letter) is just a Caesar cipher and can be solved independently.

### What the Challenge Looks Like

A CTF crypto challenge presents this pattern when:

- Ciphertext consists only of letters (sometimes with spacing/punctuation preserved or stripped), and the index of coincidence is noticeably higher than random text but lower than monoalphabetic substitution.
- The challenge name or description references "Vigenère," "polyalphabetic," "repeating key," or shows a keyword-style hint (e.g., a short word given as a "password" or found elsewhere in the challenge).
- The ciphertext is long enough (typically 100+ characters) for statistical methods to work reliably — short ciphertexts make Kasiski and frequency analysis unreliable.

### Recognizing It: Index of Coincidence

The Index of Coincidence (IC) measures the probability that two randomly selected letters from the text are identical. For English plaintext, IC ≈ 0.067. For random/uniformly distributed text (or a well-mixed polyalphabetic cipher), IC ≈ 0.0385 (which is $1/26$).

$$IC = \frac{\sum_{i=0}^{25} n_i(n_i - 1)}{N(N-1)}$$

where $n_i$ is the count of the $i$-th letter and $N$ is total letter count.

A computed IC close to 0.067 suggests monoalphabetic substitution or a Caesar shift (single key). An IC closer to 0.038–0.045 suggests polyalphabetic substitution with a longer effective key — this is your signal to suspect Vigenère and move to Kasiski examination or IC-based key-length testing.

### Kasiski Examination: Finding the Key Length

**Concept.** Because the key repeats, identical plaintext substrings that happen to align with the same key offset will produce identical ciphertext substrings. The Kasiski method searches for repeated substrings (typically length 3+) in the ciphertext, records the distances between their occurrences, and looks for a common factor among those distances — that factor is likely the key length $m$, or a divisor/multiple of it.

**Why it works at a low level.** If a trigram like "THE" appears twice in the plaintext at positions that are a multiple of $m$ apart, both occurrences get encrypted with the exact same sequence of key shifts, producing identical ciphertext trigrams. The distance between repeated ciphertext trigrams is therefore a multiple of $m$. Collect several such distances, compute their GCD (or find the most common factors), and the key length emerges as the most probable common divisor.

**Worked pattern:**
1. Scan ciphertext for repeated substrings of length 3 (or more, for longer keys) using a sliding window.
2. Record the character distance between each pair of repeats.
3. Factor each distance.
4. Tally factor frequency across all distances — the factor appearing most consistently is the likely key length.

This can be automated trivially in Python using a dictionary mapping each trigram to its list of starting positions, then computing pairwise distances and `math.gcd` across them.

### Alternative/Complementary: IC-Based Key Length Testing

A more statistically robust approach (especially for shorter ciphertexts) tests candidate key lengths directly:

1. For each candidate length $m$ from 1 to ~20, split ciphertext into $m$ interleaved subsequences (every $m$-th character starting at offset 0, 1, ..., $m-1$).
2. Compute the average IC across those $m$ subsequences.
3. The candidate $m$ that produces an average IC closest to ~0.067 (English-like) is the likely true key length — because at the correct length, each subsequence is genuinely monoalphabetic.

This is often combined with or used to cross-validate Kasiski results in practice. [Inference] In CTF settings, IC-based testing tends to be preferred for automation because it's purely statistical and doesn't depend on finding repeated substrings, which may be sparse in short ciphertexts.

### Recovering the Key: Frequency Analysis Per Subsequence

Once $m$ is determined, each of the $m$ subsequences is a Caesar cipher. For each subsequence:

1. Compute letter frequency distribution.
2. Compare against the standard English frequency distribution using chi-squared statistic or correlation, testing all 26 possible shifts.
3. The shift minimizing chi-squared (or maximizing correlation with expected frequencies) gives that position's key letter.

$$\chi^2 = \sum_{i=0}^{25} \frac{(O_i - E_i)^2}{E_i}$$

where $O_i$ is observed frequency and $E_i$ is expected English frequency for letter $i$, tested across all 26 shift hypotheses; the shift with lowest $\chi^2$ wins.

Concatenating the recovered shift-letters across all $m$ positions reconstructs the full key.

### Tool Application

- **CyberChef**: "Vigenère Brute Force" and "Frequency Distribution" operations let you visually inspect IC and test key lengths interactively without writing code — useful for quick triage during a competition.
- **dCode / Vigenère Solver**: Online automated solvers; useful as a sanity check but understanding the manual method matters for variants (autokey, running key) these tools may not handle.
- **Python (manual script)**: Most competitors write a quick script combining Kasiski substring-distance scanning with chi-squared scoring per subsequence — this is faster to adapt when the challenge uses a non-standard alphabet or includes digits/symbols in the keystream logic.

### Common CTF Variants and Traps

- **Non-letter ciphertext**: Some challenges apply Vigenère-style shifting to a custom alphabet (e.g., base64 characters, hex digits) rather than A–Z. Recognize this when ciphertext has IC anomalies but isn't pure letters — the same shift-and-repeat logic applies, just on a different modulus.
- **Autokey cipher**: A variant where the key is extended using the plaintext itself after the initial keyword, rather than repeating. This breaks straightforward Kasiski period-finding since the "key" never truly repeats — recognizable when standard Vigenère key-length detection fails to converge on a clean factor.
- **Known-plaintext attack**: If part of the plaintext is guessable (e.g., a flag format like `CTF{`), XOR/subtract it against the corresponding ciphertext to directly recover key letters at those positions — often faster than full Kasiski/IC analysis when a crib is available.
- **Short ciphertext**: With under ~60–80 characters, both Kasiski and IC methods become unreliable [Inference] because there isn't enough statistical signal; in these cases, brute-forcing short key lengths (1–6) combined with dictionary-based key guessing is often more practical than pure cryptanalysis.

### Diagram: Vigenère Encryption Flow

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 320">
\<style\>
.lbl { font-family: monospace; font-size: 14px; fill: #222; }
.box { fill: #eef2f7; stroke: #345; stroke-width: 1.5; }
.arrow { stroke: #345; stroke-width: 1.5; marker-end: url(#arrow); }
.title { font-family: sans-serif; font-size: 15px; fill: #111; font-weight: bold; }
\</style\>
<text x="20" y="25" class="title">Vigenère Encryption Process (svg_diagram)</text>

<text x="20" y="70" class="lbl">Plaintext:  A T T A C K A T D A W N</text>
<text x="20" y="100" class="lbl">Key (rep):  L E M O N L E M O N L E</text>

<rect x="18" y="120" width="700" height="40" class="box" />
<text x="30" y="145" class="lbl">Ci = (Pi + Ki mod m) mod 26   — per-letter Caesar shift</text>

<line x1="368" y1="160" x2="368" y2="195" class="arrow" />

<text x="20" y="225" class="lbl">Ciphertext: L X F O P V E F R N H R</text>

<rect x="18" y="250" width="700" height="50" class="box" />
<text x="30" y="270" class="lbl">Repeated plaintext trigrams at key-aligned offsets</text>
<text x="30" y="288" class="lbl">→ identical ciphertext trigrams → Kasiski distances reveal m</text>
</svg>

### Worked Example Pattern (Conceptual Walkthrough)

Given ciphertext suspected to be Vigenère-encrypted:

1. Compute overall IC. If it lands around 0.04–0.05, proceed.
2. Run Kasiski: find repeated trigrams, compute distances, e.g., distances of 18, 24, 12 appear — GCD-style factor analysis suggests key length 6.
3. Cross-check with IC-per-subsequence test across lengths 1–10; length 6 should show the highest average IC, confirming the Kasiski result.
4. Split ciphertext into 6 subsequences; chi-squared each against English frequency for all 26 shifts; recover 6 key letters.
5. Reassemble key, decrypt full ciphertext, verify output is readable English (or matches expected flag format).

[Unverified] The specific numeric distances and key length above are illustrative for explaining the method, not derived from an actual challenge ciphertext.

### Related Topics

- **Frequency analysis fundamentals** — chi-squared scoring, monogram/bigram/trigram statistics
- **Index of Coincidence deep dive** — mathematical derivation and use in key-length detection beyond Vigenère
- **Autokey and running-key ciphers** — why standard Kasiski fails and what attacks remain viable
- **XOR cipher and known-plaintext/crib-dragging attacks** — the binary-data analog of Vigenère cryptanalysis
- **Hill cipher and matrix-based classical ciphers** — moving beyond simple substitution into linear algebra
- **Substitution cipher solvers** — simulated annealing/hill-climbing approaches for monoalphabetic ciphers without spaces