## Polybius Square and ADFGVX Cipher

### Underlying Concept: Coordinate Substitution

The Polybius square is a substitution scheme that maps each letter to a pair of coordinates rather than another letter, converting an alphabetic message into a numeric (or symbolic) coordinate stream. This coordinate-based representation is the conceptual building block that ADFGVX later builds on by combining it with transposition.

**Constructing the Polybius square.** A 5×5 grid (for the 26-letter Latin alphabet, the same I/J merge convention used in Playfair is typically applied to fit 26 letters into 25 cells) is filled with the alphabet, either in plain order or keyword-mixed order:

```
    1  2  3  4  5
1   A  B  C  D  E
2   F  G  H  I/J K
3   L  M  N  O  P
4   Q  R  S  T  U
5   V  W  X  Y  Z
```

Each letter is encoded as its (row, column) coordinate pair. For example, "H" sits at row 2, column 3, so it encodes as "23." The plaintext "HELLO" becomes the coordinate stream `23 15 31 31 34`.

**Why this matters cryptanalytically.** On its own, the Polybius square is just another monoalphabetic substitution in disguise — each letter still maps to one fixed symbol pair, so it inherits the same frequency-analysis vulnerability as simple substitution once you recognize that each two-digit (or two-symbol) group represents a single letter. Its real significance in CTF contexts is less as a standalone cipher and more as a building block: it converts letters into a coordinate space that can then be manipulated by other operations — most notably, fed into a transposition step, which is exactly what ADFGVX does.

### What a Polybius Square Challenge Looks Like

A CTF challenge signals plain Polybius square encoding when:

- Ciphertext consists entirely of digit pairs (e.g., "23 15 31 31 34") or, more rarely, lowercase/uppercase letter pairs from a 5-symbol set.
- Ciphertext length is always even (digit pairs or symbol pairs), similar to Playfair's even-length signature but distinguishable by the restricted symbol set (typically just 1–5, or a 5-letter symbol alphabet, rather than full A–Z).
- Challenge naming references "Polybius," "checkerboard," "coordinate cipher," or shows a 5×5 grid directly in challenge materials.

**Recognition and solving.** Recognizing the digit-pair pattern (only digits 1–5 appearing, always in pairs) is the primary diagnostic. Solving is typically direct: reconstruct the standard or keyword-mixed grid (brute-forcing keyword candidates if needed, the same dictionary-attack approach used for Playfair), then map each coordinate pair back to its letter. Because the underlying letter-frequency structure is preserved one-to-one (each letter still maps to exactly one coordinate pair, consistently), standard frequency analysis on the coordinate pairs (treating each pair as a single symbol) works identically to monoalphabetic substitution-solving if the grid itself is unknown and not a simple standard A–Z fill.

### ADFGVX Cipher: Polybius + Columnar Transposition Hybrid

**Historical context.** [Unverified — historical claim, verify independently if needed for accuracy-critical use] The ADFGVX cipher was used by the German military during World War I; it's commonly referenced in cryptography education as a notable hybrid cipher combining substitution and transposition layers, which is its primary relevance for CTF purposes regardless of the precise historical details.

**Why these six letters specifically.** The cipher uses a 6×6 Polybius-style grid (to accommodate all 26 letters plus 10 digits = 36 symbols, fitting exactly into a 6×6 grid) with rows and columns labeled using only the letters A, D, F, G, V, X — chosen [Inference] because their Morse code representations are highly dissimilar from one another, reducing transmission/transcription errors in the original telegraphic context, though this specific design rationale should be treated as historical color rather than load-bearing for the CTF-solving technique itself.

**Construction:**

```
    A  D  F  G  V  X
A   8  3  W  I  U  R
D   Q  N  C  Y  P  Z
F   T  6  5  O  9  K
G   1  E  L  X  D  H
V   B  M  S  4  F  2
X   A  G  7  0  J  V
```

(Grid contents are key-dependent and arranged by the cipher's secret key; the above is illustrative layout only.)

**Two-stage encryption process:**

1. **Substitution stage**: Each plaintext letter or digit is replaced by its row/column label pair from the grid (e.g., a character at row G, column D becomes "GD"). This produces an intermediate ciphertext using only the six letters A, D, F, G, V, X — itself a recognizable fingerprint.
2. **Transposition stage**: The resulting ADFGVX-letter stream is then written into a columnar transposition grid under a second secret keyword, and columns are read off in alphabetical keyword order — exactly the columnar transposition mechanism covered previously.

**Why combining these two layers matters cryptanalytically.** The substitution stage alone would be vulnerable to straightforward frequency analysis (since each plaintext character still maps to one fixed pair). The transposition stage scrambles the *order* of these pairs, which breaks the simple positional analysis that would otherwise let you directly read off coordinate pairs sequentially. An attacker must defeat both layers — recovering the transposition key to restore correct pair ordering, and recovering the substitution grid to map pairs back to plaintext — making this meaningfully stronger than either technique alone, which is precisely the design rationale of layered classical ciphers in general.

### What an ADFGVX Challenge Looks Like

- Ciphertext consists **exclusively** of the six letters A, D, F, G, V, X (no other letters, digits, or symbols) — this restricted alphabet is the single strongest and most distinctive fingerprint in classical cryptography; almost no other common CTF cipher produces output using only six specific letters.
- Ciphertext length is even (each plaintext character expands to exactly two ADFGVX symbols before transposition).
- Challenge naming explicitly references "ADFGVX" or "ADFGX" (a simpler 5-letter, letters-only variant without digit support, using just A, D, F, G, X for a 25-cell grid).

### Technique: Attacking ADFGVX

**Step 1 — Recognize the alphabet restriction.** If ciphertext uses only A, D, F, G, V, X, this is close to definitive identification — proceed directly to ADFGVX-specific tooling rather than general substitution or transposition solvers.

**Step 2 — Undo the transposition layer.** This is the harder of the two recovery steps and mirrors the columnar transposition attack covered earlier: factor the ciphertext length to find plausible grid widths, then brute-force or heuristically search column orderings. The scoring function here is different from plain English-text scoring, however — instead of scoring decrypted *text* readability, you score the *intermediate ADFGVX stream* for digraph regularity consistent with a valid Polybius substitution layer (e.g., checking whether reconstructing pairs from the candidate ordering produces internally consistent statistical patterns), since the output at this stage is still in coordinate-pair form, not plaintext.

[Inference] In practice, many CTF and historical cryptanalysis writeups approach this using a "double transposition"-style hill-climbing or simulated-annealing search over column permutations, scoring based on digraph frequency consistency of the resulting reconstructed pair-stream, since this is structurally similar to (though more involved than) the column-order search used for plain columnar transposition.

**Step 3 — Recover the substitution grid.** Once the transposition is undone and you have a clean ADFGVX coordinate-pair stream, recovering the 6×6 grid mapping is conceptually similar to general substitution cryptanalysis — frequency-match coordinate pairs against expected English letter/digit frequency, refine using crib information if available, and reconstruct the grid layout.

**Step 4 — Known-key shortcut.** In CTF settings specifically, [Inference] ADFGVX is more commonly presented with at least one of the two keys (the grid arrangement or the transposition keyword) provided or discoverable elsewhere in the challenge, since full blind cryptanalysis of a properly keyed ADFGVX cipher is substantially harder than most other classical-cipher CTF challenges and less commonly used as a pure "solve from ciphertext alone" puzzle. Always check challenge files, hints, and metadata for a partial key before attempting full cryptanalysis.

### Tool Application

- **CyberChef**: No universally standard built-in "ADFGVX decode" operation in all versions [Unverified — check current CyberChef operation list, as available operations change], but the two stages can be manually composed using its "Columnar Transposition" operation followed by a custom Polybius-square substitution table, or via a custom JavaScript operation if needed.
- **dCode ADFGVX solver**: Provides both encoding/decoding given known keys, and some automated cryptanalysis support for recovering unknown keys — a practical starting point given the complexity of manual recovery.
- **Python (manual implementation)**: For CTF purposes, implementing the two-stage decode (columnar transposition inverse, then Polybius grid lookup) given provided or guessed keys is usually sufficient, since fully automated blind cryptanalysis (combining transposition-order search with substitution-grid recovery) is a substantially larger engineering effort better reserved for genuinely key-blind challenges.

### Common CTF Traps and Variants

- **ADFGX vs. ADFGVX**: The five-letter ADFGX variant (no V, 5×5 grid, letters-only, no digit support) is sometimes used instead — distinguishable by checking whether V appears anywhere in the ciphertext alphabet at all.
- **Polybius square mistaken for simple digit substitution**: A bare Polybius-encoded message (digit pairs, no transposition layer) can be mistaken for a more complex cipher if the solver doesn't first check for the simpler, single-layer possibility — always test the simplest hypothesis (direct Polybius lookup) before assuming a full ADFGVX hybrid is in play.
- **Polybius square with non-standard symbol sets**: Some challenges replace the 1–5 row/column digits with other symbol sets (e.g., a 5×5 grid labeled with different letters, or even emoji/custom symbols) — the underlying coordinate-substitution logic is unchanged, but recognizing the grid dimensions (5×5 vs. 6×6) from the distinct symbol count is the key first step.
- **Multi-stage challenge chains**: ADFGVX or Polybius output is sometimes itself further encoded (base64, hex) as part of a layered challenge — always verify the immediate character set of what you're looking at before assuming you've identified the final cryptanalytic layer.

### Diagram: ADFGVX Two-Stage Process

```mermaid
flowchart TD
    A[Plaintext letters/digits] --> B[Stage 1: Polybius substitution]
    B --> C[6x6 grid lookup - row/col labeled A D F G V X]
    C --> D[Intermediate stream - pairs of ADFGVX letters]
    D --> E[Stage 2: Columnar transposition]
    E --> F[Write pairs into grid under keyword]
    F --> G[Read columns in alphabetical keyword order]
    G --> H[Final ciphertext - only A D F G V X letters]
```

### Worked Example Pattern (Conceptual)

1. Ciphertext observed: uses exclusively the letters A, D, F, G, V, X, even length → strong, near-certain ADFGVX identification.
2. Check challenge materials for a provided transposition keyword or grid layout — suppose the transposition keyword "CIPHER" is given directly.
3. Undo columnar transposition using "CIPHER" 's alphabetical column order to reconstruct the original ADFGVX pair sequence.
4. Suppose the grid layout is also provided or recoverable via a stated keyword — perform direct coordinate-pair lookups to recover plaintext.
5. Verify decrypted output is coherent and matches expected flag format.

[Unverified] The example keyword and process above are illustrative for teaching the method, not derived from an actual CTF challenge.

### Related Topics

- **Rail fence and columnar transposition ciphers** — the transposition stage ADFGVX directly builds upon
- **Playfair cipher** — comparison point for grid-based digraph/coordinate substitution with a similar I/J merge convention
- **Substitution ciphers and frequency analysis** — the underlying vulnerability of the Polybius substitution stage in isolation
- **Layered/multi-stage cipher identification** — general CTF skill of recognizing and peeling back chained encoding/encryption layers
- **Historical military cryptography** — broader context for classical cipher design motivations (useful background, not solving technique)
- **Simulated annealing for combined substitution-transposition cryptanalysis** — the advanced automated approach for blind ADFGVX key recovery