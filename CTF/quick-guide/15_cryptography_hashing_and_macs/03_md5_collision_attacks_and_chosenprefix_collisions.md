## MD5 Collision Attacks and Chosen-Prefix Collisions

---

### The Underlying Computer Science Concept

A **collision** in a hash function $H$ is any pair $(M_1, M_2)$ where $M_1 \neq M_2$ and $H(M_1) = H(M_2)$. By the **birthday paradox**, a hash with $n$-bit output requires only $O(2^{n/2})$ random trials to find a collision — for MD5 with $n = 128$, this is $2^{64}$ operations naively. The cryptographic requirement is that no algorithm does significantly better than this bound.

MD5 fails catastrophically: **differential cryptanalysis** finds collisions in $O(2^{18})$ to $O(2^{24})$ compression function evaluations, far below the birthday bound. This is not a brute-force failure — it is a structural break in the compression function itself.

**Three collision classes, ordered by attacker power:**

$$\text{Identical-prefix} \subset \text{Chosen-prefix} \subset \text{Pre-image (not broken)}$$

Each class strictly extends the previous in what the attacker controls and therefore in practical exploitability.

---

### MD5 Internal Structure — What the Attack Targets

MD5 processes 512-bit (64-byte) blocks. Its compression function $f$ takes:

- A 128-bit chaining state $(A, B, C, D)$ — four 32-bit registers
- A 512-bit message block $M$

And produces a new 128-bit state. The function runs 64 rounds organized into four groups of 16, each using a different non-linear Boolean function:

| Rounds | Function | Expression |
| --- | --- | --- |
| 0–15 | $F$ | $(B \land C) \lor (\lnot B \land D)$ |
| 16–31 | $G$ | $(B \land D) \lor (C \land \lnot D)$ |
| 32–47 | $H$ | $B \oplus C \oplus D$ |
| 48–63 | $I$ | $C \oplus (B \lor \lnot D)$ |

Each round also adds a message word $M[k]$, a constant $T[i] = \lfloor 2^{32} |\sin(i+1)| \rfloor$, and applies a left rotation $\text{ROTL}^s$.

**What differential cryptanalysis targets:** A carefully chosen difference $\Delta M = M_1 \oplus M_2$ between two message blocks can be chosen so that the resulting state difference $\Delta(A,B,C,D)$ propagates through all 64 rounds and **cancels to zero** at the output. When the state difference is zero after the compression function, the two inputs produce the same chaining state — a **collision block pair**.

---

### Differential Cryptanalysis — Conceptual Mechanism

```mermaid
flowchart TD
    IV["Chaining state CV
(same for both paths)"]
    M1["Block M1"]
    M2["Block M2 = M1 ⊕ ΔM
(controlled difference)"]
    IV --> F1["f(CV, M1)"]
    IV --> F2["f(CV, M2)"]
    M1 --> F1
    M2 --> F2
    F1 --> S1["Output state S1"]
    F2 --> S2["Output state S2"]
    S1 --> CMP{"S1 = S2?
Δ cancels to 0?"}
    S2 --> CMP
    CMP -->|"Yes: collision block"| COL["Collision found
for this CV"]
    CMP -->|"No: retry with
different message"| RETRY["Randomize
free message bits
and retry"]
    RETRY --> F1
    RETRY --> F2
```

The difference $\Delta M$ is fixed by the differential path. The attacker randomizes **free bits** in $M$ — message words not constrained by the differential — and recomputes until the difference cancels. Wang et al.'s 2004 attack defines a differential path across all 64 rounds where the probability of cancellation is approximately $2^{-37}$ per block pair attempt, far better than $2^{-128}$ brute force.

**Two-block collision:** MD5 collisions require **two** consecutive 512-bit blocks (1024 bits total), not one. The first collision block sets up an intermediate state; the second block finalizes the cancellation. Both blocks must be found as a pair under the same differential.

---

### Identical-Prefix Collision

**Definition:** Given a fixed prefix $P$, find two different 512-bit blocks $B_1 \neq B_2$ such that:

$$\text{MD5}(P \| B_1 \| S) = \text{MD5}(P \| B_2 \| S)$$

for any arbitrary common suffix $S$.

The prefix $P$ is processed normally, producing a chaining state $CV_P$. The attack then finds a collision block pair $(B_1, B_2)$ starting from $CV_P$. After processing these collision blocks, both paths arrive at the same chaining state $CV'$, and any subsequent data $S$ processed from $CV'$ produces the same final digest.

```mermaid
flowchart LR
    P["Common Prefix P"] --> CVP["Chaining state CV_P"]
    CVP --> F1A["f(CV_P, B1_block1)"]
    CVP --> F2A["f(CV_P, B2_block1)"]
    F1A --> CV1A["CV_1a"]
    F2A --> CV2A["CV_2a"]
    CV1A --> F1B["f(CV_1a, B1_block2)"]
    CV2A --> F2B["f(CV_2a, B2_block2)"]
    F1B --> CVF["CV' (same)"]
    F2B --> CVF
    CVF --> S["Common Suffix S"]
    S --> DIGEST["Same MD5 digest"]
```

**Practical speed:** `fastcoll` (Marc Stevens) produces an identical-prefix MD5 collision in under one second on a modern CPU. The attack is deterministic given the chaining state — it searches the free bits probabilistically until the differential path succeeds.

#### fastcoll

```bash
# Generate a collision pair with empty prefix
fastcoll -o out1.bin out2.bin

# Generate a collision pair with a specified prefix file
fastcoll -p prefix.bin -o out1.bin out2.bin

# Verify
md5sum out1.bin out2.bin
# Both lines should show the same hash
```

**Flag breakdown:**

| Flag | Meaning |
| --- | --- |
| `-p prefix.bin` | Use this file as the common prefix $P$. Processed first to derive $CV_P$. |
| `-o out1.bin out2.bin` | Output the two collision files. Each contains $P \| B_i$. |

**Adding a common suffix:**

```python
# Both files already share the same MD5 after collision blocks.
# Appending identical data to both preserves the collision.
with open('out1.bin', 'rb') as f: data1 = f.read()
with open('out2.bin', 'rb') as f: data2 = f.read()

suffix = b"...common suffix data..."

with open('file1_final.bin', 'wb') as f: f.write(data1 + suffix)
with open('file2_final.bin', 'wb') as f: f.write(data2 + suffix)

import hashlib
h1 = hashlib.md5(data1 + suffix).hexdigest()
h2 = hashlib.md5(data2 + suffix).hexdigest()
assert h1 == h2  # True
```

---

### Chosen-Prefix Collision

**Definition:** Given two arbitrary, independently chosen prefixes $P_1 \neq P_2$, find suffixes $S_1, S_2$ such that:

$$\text{MD5}(P_1 \| S_1) = \text{MD5}(P_2 \| S_2)$$

This is strictly more powerful than identical-prefix collisions. The attacker controls both prefixes completely — they can be semantically meaningful, structurally different documents, X.509 certificate fields, executable headers, etc.

**Why it is harder:** After processing $P_1$ and $P_2$ independently, the chaining states $CV_{P_1}$ and $CV_{P_2}$ are different. The attack must find collision blocks that **bridge the gap** between two arbitrary starting states, not just perturb a single state.

The approach:

1. Compute $\Delta CV = CV_{P_1} \oplus CV_{P_2}$ (the state difference after the two prefixes)
2. Apply a sequence of **near-collision blocks** — block pairs that reduce the state difference bit by bit
3. After enough near-collision rounds, the remaining difference matches a known differential path
4. Apply a final identical-prefix collision block pair from the now-matching states

```mermaid
flowchart TD
    P1["Prefix P1"] --> CV1["CV_P1"]
    P2["Prefix P2"] --> CV2["CV_P2"]
    CV1 --> NC1A["Near-collision
block pair 1
(reduces ΔCV)"]
    CV2 --> NC1B["Near-collision
block pair 1"]
    NC1A --> CV1B["CV_1b"]
    NC1B --> CV2B["CV_2b
ΔCV reduced"]
    CV1B --> NC2A["Near-collision
block pair 2"]
    CV2B --> NC2B["Near-collision
block pair 2"]
    NC2A --> CV1C["CV_1c"]
    NC2B --> CV2C["CV_2c
ΔCV ≈ 0"]
    CV1C --> IPCOL["Identical-prefix
collision blocks"]
    CV2C --> IPCOL
    IPCOL --> CVF["CV_final (same)"]
    CVF --> DIGEST["Same MD5 digest"]
```

**Cost:** Chosen-prefix MD5 collisions require more near-collision block pairs. Stevens' 2007 implementation required approximately $2^{39}$ MD5 evaluations. Leurent and Peyrin's 2019 improvement (Shambles attack) reduced this to approximately $2^{39}$ as well but with improved practicality — hours to days on GPU clusters, not years.

#### hashclash (chosen-prefix)

`hashclash` (Marc Stevens) implements chosen-prefix MD5 collisions. It is computationally intensive and typically requires GPU acceleration for practical use.

```bash
# Clone and build (BlackArch may have a package; otherwise from source)
# hashclash is available at: github.com/cr-marcstevens/hashclash

# Run chosen-prefix collision between two prefix files
./cpc.sh prefix1.bin prefix2.bin

# -j N: use N parallel threads
# Output: collision1.bin, collision2.bin
# Each contains the respective prefix + near-collision + final collision blocks
```

**For CTF purposes:** Chosen-prefix MD5 is rarely required in live CTF competitions due to compute cost. [Inference] Most CTF challenges that require a collision use identical-prefix (fastcoll) or pre-generated chosen-prefix pairs. Recognizing the attack and understanding its implications (certificate forgery, etc.) is more important than executing it from scratch under time pressure.

---

### The Collision Block Difference — What It Looks Like

The two collision blocks produced by fastcoll differ in exactly the bits specified by the differential path. Visually:

```bash
xxd out1.bin | head -8
xxd out2.bin | head -8
# Most bytes are identical; a small number of bytes differ
# The differing bytes are in specific word positions dictated by the differential
```

The differences are typically spread across a handful of 32-bit words in the two 512-bit collision blocks. The rest of the bytes are identical between the two files (including the prefix and any suffix).

---

### Exploiting Collisions — File Format Tricks

For a collision to be meaningful, the two files must be **semantically different** while sharing an MD5 hash. The common suffix trick is one method. Two more powerful techniques:

#### Polyglot files and format-specific prefix engineering

Many file formats (PDF, ZIP, JPEG, PE) allow arbitrary data in specific regions without affecting parsing. The strategy:

1. Craft $P$ to be a valid file header that renders File A when combined with suffix $S_A$
2. Embed the collision blocks $B_1$ in a comment field, unused header region, or ignored padding area
3. Arrange the suffix $S$ so that both collision outputs ($P \| B_1 \| S$ and $P \| B_2 \| S$) parse as two different, valid files

**Example — PDF collision (SHAttered-style, adapted for MD5):**

PDF files can embed arbitrary data in comment lines (lines starting with `%`). The collision blocks are placed inside a PDF comment, making them invisible to the PDF renderer. The suffix then contains two different content streams, selected by a conditional jump using PDF's object cross-reference structure.

This is not trivial to construct manually. The `hashclash` project includes scripts for PDF collision generation. For CTFs, the key insight is:

> If a challenge checks `md5(file) == expected_hash` to verify "authenticity," and you control the file content, an identical-prefix collision may let you submit a file with different content that passes the check.

#### Unicoll — single-byte difference approach

**Unicoll** (a technique from Marc Stevens and others) produces an MD5 collision where the two inputs differ in exactly one byte at a specific offset within the collision block. This allows embedding a collision where flipping a single bit (or byte) produces a completely different semantic meaning — for example:

- `access_level: 0` vs `access_level: 1`
- `is_admin: false` vs `is_admin: true`

If you can control the position of that byte within a structured binary format (e.g., a configuration file, a serialized object, a license file), Unicoll lets you produce two valid, meaningful documents with the same MD5.

[Inference: Unicoll's single-byte constraint requires careful alignment of the target byte to the collision block offset, which demands control over the prefix length and file structure.]

---

### Real-World Attacks Enabled by Chosen-Prefix MD5 Collisions

#### Flame malware (2012)

The Flame malware [Unverified: attribution details are not fully public] used a chosen-prefix MD5 collision to forge a code-signing certificate. The attack created a rogue intermediate CA certificate that appeared to chain to a legitimate Microsoft certificate authority. Key enabling factors:

- Microsoft's Terminal Server Licensing Service used MD5 for certificate signing
- The attacker used a chosen-prefix collision to make their rogue CA certificate hash-match a legitimately signed certificate
- This allowed Flame to appear as a valid Windows Update component

This was the first publicly known exploitation of a chosen-prefix MD5 collision in the wild.

#### Rogue CA certificates (2008 — MD5 Chosen-Prefix, Sotirov et al.)

Sotirov, Stevens, et al. demonstrated a chosen-prefix collision to create a rogue CA certificate signed by a real CA (RapidSSL) that used MD5. The attack required approximately 200 PlayStation 3 consoles running in parallel (approximately $2^{49}$ MD5 evaluations using the SPE processors) and took about two days. The result: a self-signed CA certificate trusted by all browsers of the era.

---

### CTF Challenge Patterns

| What you see | What applies |
| --- | --- |
| `if md5(f1) == md5(f2) and f1 != f2` | Identical-prefix collision — use `fastcoll` |
| Upload two files, both must pass `md5sum` check | Same as above |
| Two PDFs / images must have same MD5 | Identical-prefix with format-aware suffix |
| "Prove these two executables are identical" | MD5 identical-prefix collision |
| License file verified by MD5 | Unicoll if byte position is controllable |
| Certificate chain with MD5 signature | Chosen-prefix collision concept |
| PHP `md5($a) == md5($b)` with `$a !== $b` | Could be collision OR magic hash — check context |

**Distinguishing collision from magic hash:** Magic hashes exploit PHP's loose `==` operator interpreting `0e[digits]` as `0.0`. They do not require a true collision — both inputs simply need MD5 hashes matching the regex `^0e\d+$`. A collision is needed when the comparison is strict (`===`) or performed outside PHP.

---

### Worked CTF Example — Two-File MD5 Collision

**Scenario:** A CTF web challenge lets you upload two files. It checks `md5(file1) == md5(file2)` and `file1 != file2` (byte-level comparison). If both conditions hold, it outputs the flag.

**Step 1:** Generate a collision pair.

```bash
fastcoll -o file1.bin file2.bin
```

**Step 2:** Verify.

```bash
md5sum file1.bin file2.bin
# e.g.:
# d8e8fca2dc0f896fd7cb4cb0031ba249  file1.bin
# d8e8fca2dc0f896fd7cb4cb0031ba249  file2.bin

diff file1.bin file2.bin
# Non-empty: they differ in the collision block bytes
```

**Step 3:** Upload both files to the challenge endpoint.

```python
import requests

with open('file1.bin', 'rb') as f1, open('file2.bin', 'rb') as f2:
    r = requests.post(
        'https://challenge.ctf/upload',
        files={
            'file1': ('file1.bin', f1, 'application/octet-stream'),
            'file2': ('file2.bin', f2, 'application/octet-stream'),
        }
    )
print(r.text)  # flag
```

**Step 4 (if file format is enforced):** If the server requires valid PNG/JPEG/PDF files, prepend a valid header as the prefix:

```bash
# Use a valid PNG header as prefix
fastcoll -p valid_header.png -o col1.bin col2.bin

# Append a valid PNG footer to both
cat png_footer.bin >> col1.bin
cat png_footer.bin >> col2.bin

# Both files are now valid PNGs (visually different in the collision block region)
# and share the same MD5
```

[Inference: Whether the resulting files parse as valid PNGs depends on whether the collision block bytes happen to produce a valid chunk structure. In practice, this requires more careful format engineering and may need `pngcheck` validation.]

---

### Padding Alignment Requirement

For the suffix trick to work (both files hashing identically regardless of suffix), the total length of $P \| B_i$ must be **a multiple of 64 bytes** (the MD5 block size), so that the suffix begins on a fresh block boundary for both files identically.

`fastcoll` handles this automatically when given a prefix: it pads the prefix to the next block boundary before applying the differential, ensuring the output files satisfy this alignment.

If you manually construct a prefix:

```python
# Ensure prefix length is a multiple of 64
prefix = b"your prefix data"
padding_needed = (64 - len(prefix) % 64) % 64
prefix_padded = prefix + b'\x00' * padding_needed

with open('prefix.bin', 'wb') as f:
    f.write(prefix_padded)

# Then: fastcoll -p prefix.bin -o out1.bin out2.bin
```

---

### Verifying and Analyzing Collision Files

```bash
# Check MD5 equality
md5sum file1.bin file2.bin

# Find differing bytes
cmp -l file1.bin file2.bin
# Output: byte_offset val1 val2 (octal)
# Collision blocks differ in specific word positions

# View the differing region
diff <(xxd file1.bin) <(xxd file2.bin)

# Confirm the collision block offset
# For empty prefix: bytes 0–127 contain the two 64-byte collision blocks
# For prefix of length L (padded to 64-byte boundary): collision blocks at L to L+127
```

---

### Summary of Attack Properties

| Property | Identical-Prefix | Chosen-Prefix |
| --- | --- | --- |
| Attacker controls prefix | No (shared fixed $P$) | Yes (arbitrary $P_1, P_2$) |
| Output files share prefix | Yes | No |
| Computational cost | $\approx 2^{16}$–$2^{24}$ | $\approx 2^{39}$ |
| Wall-clock time | $< 1$ second | Hours–days (GPU) |
| Tool | `fastcoll` | `hashclash` |
| CTF practicality | High | Low (pre-computed pairs used) |
| Real-world impact | File integrity bypass | Certificate forgery, malware signing |
| SHA-1 equivalent | `sha1collider` | SHAttered (2017), Shambles (2020) |

---

### SHA-1 Collision Tools for Reference

Although the topic is MD5, SHA-1 collisions follow the same differential structure and are increasingly relevant in CTFs:

```bash
# sha1collider — identical-prefix SHA-1 collision (PDF-aware)
# Generates two PDFs with the same SHA-1 but different content
python3 collide.py --input1 doc1.pdf --input2 doc2.pdf

# Output: two PDFs sharing SHA-1
sha1sum out_doc1.pdf out_doc2.pdf
```

The SHAttered chosen-prefix SHA-1 collision files are publicly available and usable directly in challenges that check `sha1(f1) == sha1(f2)`.

---

**Related Topics**

- SHAttered — SHA-1 chosen-prefix collision deep dive and PDF collision structure
- Unicoll — single-byte MD5 collision for structured data forgery
- hashclash project internals — near-collision block generation, GPU acceleration
- PHP type juggling and magic hashes — `0e` collision bypass without true collisions
- Polyglot files — crafting files valid under multiple format parsers simultaneously
- MD5 in certificate chains — historical CA compromise patterns
- Pre-image attacks on reduced-round MD5 — academic cryptanalysis
- BLAKE3 and SHA-3 — why modern designs avoid Merkle–Damgård
- Git SHA-1 collision implications — object store aliasing and git's SHA-256 migration
- CTF forensics — detecting collision-based file tampering in disk images