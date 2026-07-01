## Rainbow Table Attacks and Salting

### Underlying Concept

A rainbow table attack is a **time-memory tradeoff** technique for inverting a hash function over a bounded input space (e.g., all passwords up to a given length using a given character set), without storing every possible input-output pair explicitly. The core problem it solves: a full lookup table mapping every possible password to its hash would require storage equal to the entire keyspace, which is infeasible for any realistic password space (e.g., $95^8$ possible 8-character printable-ASCII passwords). Rainbow tables compress this storage requirement dramatically at the cost of extra computation during the lookup (cracking) phase.

### The Time-Memory Tradeoff Foundation

The technique originates from Martin Hellman's 1980 time-memory tradeoff method, later improved by Philippe Oechslin's **rainbow chain** structure (2003), which reduced collision-related inefficiencies in Hellman's original scheme. [Unverified] I am citing these names and dates from general cryptographic history as commonly documented, but I have not independently re-verified the original publication details against primary sources in this session, so treat the specific year attributions as needing confirmation if precision matters.

The core idea is a **chain** built by alternating a hash function $H$ and a **reduction function** $R$:

$$P_0 \xrightarrow{H} H_0 \xrightarrow{R} P_1 \xrightarrow{H} H_1 \xrightarrow{R} P_2 \xrightarrow{H} \cdots \xrightarrow{R} P_k$$

Where $P_0$ is a starting plaintext, $H$ is the hash function being attacked, and $R$ is a function that maps a hash output back into the plaintext space (not a true inverse — just a deterministic mapping to *some* plaintext, used to continue the chain). Only the **first plaintext** $P_0$ and the **final plaintext** $P_k$ of each chain are stored; every intermediate value is discarded. This is what gives rainbow tables their storage efficiency — a chain of length $k$ implicitly represents $k$ hash values using only two stored plaintexts.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 240">
<text x="450" y="28" text-anchor="middle" font-size="20" font-weight="bold" fill="#222">Rainbow Chain Structure (svg_diagram)</text>
<rect x="20" y="90" width="80" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="60" y="115" text-anchor="middle" font-size="12">P0 (stored)</text>
<rect x="150" y="90" width="80" height="40" rx="4" fill="#f7d9d9" stroke="#aa2222" />
<text x="190" y="115" text-anchor="middle" font-size="12">H0</text>
<line x1="100" y1="110" x2="150" y2="110" stroke="#333" marker-end="url(#a3)" />
<text x="125" y="100" text-anchor="middle" font-size="10">H</text>
<rect x="280" y="90" width="80" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="320" y="115" text-anchor="middle" font-size="12">P1</text>
<line x1="230" y1="110" x2="280" y2="110" stroke="#333" marker-end="url(#a3)" />
<text x="255" y="100" text-anchor="middle" font-size="10">R0</text>
<rect x="410" y="90" width="80" height="40" rx="4" fill="#f7d9d9" stroke="#aa2222" />
<text x="450" y="115" text-anchor="middle" font-size="12">H1</text>
<line x1="360" y1="110" x2="410" y2="110" stroke="#333" marker-end="url(#a3)" />
<text x="385" y="100" text-anchor="middle" font-size="10">H</text>

<text x="560" y="115" text-anchor="middle" font-size="20">...</text>

<rect x="650" y="90" width="100" height="40" rx="4" fill="#d9f2d9" stroke="#2a8a2a" />
<text x="700" y="115" text-anchor="middle" font-size="12">Pk (stored)</text>
<line x1="600" y1="110" x2="650" y2="110" stroke="#333" marker-end="url(#a3)" />
<text x="625" y="100" text-anchor="middle" font-size="10">Rk-1</text>

<text x="450" y="180" text-anchor="middle" font-size="13" fill="#444">Only P0 and Pk are stored — intermediate H/P values discarded</text>

<text x="450" y="205" text-anchor="middle" font-size="13" fill="#444">Different reduction function R per chain position (this is the "rainbow" property)</text>

</svg>

**The "rainbow" name** comes from using a **different reduction function at each position in the chain** ($R_0, R_1, \ldots, R_{k-1}$, rather than a single reduction function for every step). This specific innovation reduces a major weakness of plain hash chains (Hellman's original method): merging chains, where two different starting points converge into the identical sequence of values and waste table space duplicating the same information. Different per-position reduction functions make such merges far less likely, since a collision must occur at the *same* chain position to actually merge.

### Lookup Phase

To crack a captured hash $H_{\text{target}}$:

1. Apply the **last** reduction function $R_{k-1}$ to $H_{\text{target}}$ to get a candidate $P_k$ value, and check if it matches any stored endpoint in the table.
2. If no match, apply $H \to R_{k-2}$ (i.e., assume the target hash occurred one step earlier in some chain) to get a different candidate endpoint, and check again.
3. Repeat backward through all possible chain positions.
4. On a match against a stored endpoint, **regenerate that entire chain from its stored starting plaintext** $P_0$, stepping forward through $H$ and the position-appropriate $R$ functions, until the intermediate hash equals $H_{\text{target}}$ — the plaintext that produced it at that step is the recovered password.

This regeneration step is why rainbow tables trade computation for storage: the table itself doesn't contain the answer directly, it only tells you *which chain* likely contains it, and you must recompute that chain to extract the actual plaintext.

### Why Salting Defeats This Attack

A rainbow table is built for one specific hash function and **one specific input format**. If the target system computes $H(\text{salt} \,\|\, \text{password})$ with a per-user random salt, the attacker would need a separate rainbow table for every possible salt value, since the table's chains were generated assuming a fixed (saltless) mapping from plaintext to hash. With even a modest salt space (e.g., a 32-bit or larger random salt per user), precomputing tables for every possible salt is computationally and storage-wise infeasible — this defeats the entire economic premise of rainbow tables, which is amortizing precomputation cost across many future targets.

This is the precise distinction worth internalizing for CTF purposes: **salting does not make the hash function itself stronger or slower** — a salted MD5 hash is still computed at the same speed as unsalted MD5. What salting defeats is specifically **precomputation reuse** across multiple targets. An attacker can still brute-force a single salted MD5 hash quickly if the password is weak; they just cannot reuse a precomputed table built for someone else's salt.

### Recognizing the Challenge Type in CTFs

**Pattern 1 — Unsalted fast-hash password databases.** If a challenge provides a dump of `username:md5hash` or `username:sha1hash` pairs with no visible salt, the intended path is very likely cracking via a precomputed table or dictionary attack, not rainbow-table construction from scratch (building one in a CTF time window is rarely the intended difficulty). Standard tools:

```
hashcat -m 0 -a 0 hashes.txt rockyou.txt
```

- `-m 0`: raw MD5 mode
- `-a 0`: dictionary attack mode
- This is dictionary-based cracking, not literally a rainbow table lookup, but solves the same underlying problem (recovering plaintext from an unsalted weak hash) more practically within CTF constraints than generating actual rainbow tables.

**Pattern 2 — Online rainbow table lookup services.** For common unsalted hash algorithms (MD5, SHA-1, NTLM) of common/weak passwords, online precomputed lookup services exist (e.g., CrackStation-style databases). [Unverified] I am not going to assert the current availability, legality-of-use status, or specific URL of any such service without verifying it directly, since these services change and some carry usage restrictions; if this approach is relevant to a specific challenge, verify the current service status independently.

**Pattern 3 — Identifying salted vs. unsalted formats.** If the hash format includes a visible salt component (e.g., `$1$salt$hash` for old-style crypt MD5, or a separate `salt` column/field in a database dump), this signals the challenge intends per-target brute force or a dictionary attack against that specific salted hash, not table reuse. Format recognition determines the correct hashcat mode:

```
hashcat -m 10 hashes.txt rockyou.txt   # md5($pass.$salt) style, format-dependent
hashcat -m 20 hashes.txt rockyou.txt   # md5($salt.$pass) style, format-dependent
```

[Inference] The exact mode number and whether salt is prepended or appended must match the **exact** concatenation order used by the original application, since hashcat needs to replicate the precise byte sequence; mismatched order produces no cracks even with the correct password in the wordlist. I recommend checking `hashcat --example-hashes` or the mode help text to confirm the expected input format before running.

**Pattern 4 — Distinguishing "rainbow table" framing from general "weak hash" framing in challenge descriptions.** A challenge that explicitly mentions "rainbow table" in its flavor text is usually testing conceptual understanding (why salting defeats it) rather than literally requiring the solver to build one; building a rainbow table from scratch is computationally heavy and rarely the intended in-competition workflow, given that wordlist/dictionary attacks usually solve the same practical password-recovery problem faster within a CTF's time budget.

### Why This Works (and Why It Stops Working) at a Low Level

Rainbow tables exploit the fact that, for an **unsalted, deterministic** hash function, $H(\text{password})$ is identical for the same password regardless of which user or system is being attacked — the precomputation work is fully reusable across every future target sharing that hash function and input format. The moment a per-target random value (salt) is mixed into the input before hashing, this reusability assumption breaks: $H(\text{salt}_A \,\|\, \text{password})$ and $H(\text{salt}_B \,\|\, \text{password})$ for the same password are unrelated outputs, so a chain built around one salt's mapping provides no information about another salt's mapping. The defense works purely by destroying the *economics* of precomputation amortization, not by changing the per-guess cost of the hash function itself — which is why salting alone is still considered insufficient for password storage, and pairing it with a deliberately slow, memory-hard function (bcrypt/scrypt/Argon2, covered previously) is the actual current best practice.

**Related Topics**

- Hellman's original time-memory tradeoff method vs. Oechslin's rainbow chain improvement
- `rcracki_mt` and table generation tools (BlackArch) for hands-on rainbow table construction
- Pepper (application-wide secret) vs. salt (per-entry public value) — distinct defensive layer
- NTLM hash cracking specifics (Windows password storage, no native salting — historical weakness)
- Dictionary attack rule engines (hashcat rule files, `best64.rule`, `rockyou-30000.rule`)
- Database dump triage: identifying hash format from CTF-provided leak files