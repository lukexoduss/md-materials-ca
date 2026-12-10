## Password Hashing: bcrypt, scrypt, Argon2 vs MD5/SHA1

### Underlying Concept

General-purpose cryptographic hash functions like MD5, SHA-1, and SHA-256 are designed to be **fast** — this is a deliberate design goal for use cases like file integrity checking, digital signatures, and Merkle tree construction, where speed and low resource usage matter. This same speed becomes a liability when these functions are used to store passwords, because an attacker with a stolen hash database can attempt billions of guesses per second using GPUs or ASICs.

Password hashing functions (bcrypt, scrypt, Argon2, and the older PBKDF2) are deliberately designed to be **slow and/or memory-intensive**, with a tunable **work factor** that lets defenders increase the cost of each hash computation as hardware improves over time. This is the central design philosophy distinguishing password hashing from general-purpose hashing: the goal is not just "produce a fixed-size digest" but "make brute-force search computationally and economically expensive for an attacker while remaining tractable for a legitimate single verification."

### Why MD5/SHA1/SHA256 Are Inappropriate for Passwords

A modern GPU rig can compute MD5 hashes at extremely high rates because the algorithm is optimized for throughput and has no built-in memory or time cost. Once a password hash database is leaked, the realistic attack is **offline brute force**: the attacker is not rate-limited by a login form and can try the entire keyspace (or a wordlist + rules) as fast as their hardware allows.

```
Approximate relative attacker throughput (illustrative ordering, not exact benchmarks):
MD5        — extremely fast, minimal per-guess cost
SHA-1      — extremely fast, minimal per-guess cost
SHA-256    — fast, minimal per-guess cost
bcrypt     — deliberately slow, tunable cost factor
scrypt     — slow AND memory-hard
Argon2     — slow, memory-hard, and tunable for parallelism resistance
```

[Unverified] I cannot verify exact current hash-rate figures (e.g., "X billion MD5/sec on hardware Y") without checking current benchmark data, as these numbers shift constantly with hardware generations; treat any specific throughput number as needing independent verification at the time it matters (e.g., during `hashcat --benchmark` on the actual cracking rig).

### bcrypt

bcrypt is based on the **Blowfish** cipher's key schedule, deliberately modified ("Eksblowfish") to be expensive to set up. Its cost is governed by a single tunable **cost factor** (commonly called "rounds" or "work factor"), where the actual number of key-setup iterations is $2^{\text{cost}}$.

**Format recognition**: bcrypt hashes look like:

```
$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy
```

- `$2b$` (or `$2a$`, `$2y$`) — algorithm identifier/version
- `12` — cost factor (here, $2^{12} = 4096$ key-setup iterations)
- Next 22 characters — base64-like encoded salt
- Remaining characters — the hash output

**Key CTF-relevant property**: bcrypt has a **maximum input length of 72 bytes**; characters beyond that are silently truncated in many implementations. [Unverified] The exact truncation behavior (silent truncation vs. error) varies by library implementation and version, so I cannot state a single universal behavior — this should be verified against the specific library in a given challenge before relying on it as an exploitation vector. This has historically enabled certain truncation-based collision or bypass tricks in specific buggy implementations, though such bugs are implementation-specific rather than a property of the bcrypt algorithm itself.

bcrypt has **no memory-hardness** — it resists brute force purely through CPU time cost, not memory cost, which means an attacker with custom ASIC or FPGA hardware can parallelize bcrypt cracking more efficiently than memory-hard alternatives. [Inference] This is a documented architectural limitation relative to scrypt/Argon2's design goals, following from bcrypt's design predating widespread concern about memory-hard cracking resistance, though I have not verified current real-world ASIC bcrypt-cracking economics.

### scrypt

scrypt was designed explicitly to be **memory-hard**, addressing bcrypt's main weakness. It requires a large, tunable amount of memory (controlled by parameter $N$) to compute, which makes parallel cracking using GPUs/ASICs far less cost-effective, since each parallel unit needs its own large memory allocation rather than sharing cheap compute.

**Parameters**: scrypt takes three main tunables:

- $N$ — CPU/memory cost parameter (must be a power of 2)
- $r$ — block size parameter, affects memory usage per iteration
- $p$ — parallelization parameter

Memory usage scales approximately as $O(N \cdot r)$, so increasing $N$ directly raises the cost of an attacker building dedicated cracking hardware, since memory chips are comparatively expensive and slow to parallelize versus pure compute units.

### Argon2

Argon2 won the [Unverified] — I should not state a specific competition name and year without verifying it directly, so I'll note only that Argon2 is the result of a public password-hashing competition process and is the current recommended default by major security guidance bodies as of recent years, but recommend checking current OWASP/NIST guidance directly for the precise current recommendation status. Argon2 has three variants:

- **Argon2d** — maximizes resistance to GPU cracking via data-dependent memory access, but is more vulnerable to side-channel timing attacks since memory access patterns depend on the password being hashed.
- **Argon2i** — uses data-*independent* memory access, resisting side-channel attacks, at some cost to GPU-cracking resistance.
- **Argon2id** — a hybrid, generally the recommended default, using data-independent access for an initial pass and data-dependent access afterward.

**Format recognition**:

```
$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG
```

- `$argon2id$` — variant identifier
- `v=19` — Argon2 version
- `m=65536` — memory cost in KiB (here, 64 MiB)
- `t=3` — time cost (iteration count)
- `p=4` — parallelism (lanes)
- Followed by base64-encoded salt and hash

The three independently tunable cost dimensions (memory, time, parallelism) give defenders fine-grained control to balance server-side verification cost against attacker brute-force cost, which is considered the most flexible of the current mainstream options. [Inference] This flexibility claim follows from the parameter design itself being independently documented in the Argon2 specification, though I have not cross-verified every comparative security claim against the most recent cryptanalysis literature.

### Salting — Necessary But Not Sufficient

All three (bcrypt, scrypt, Argon2) incorporate a **per-hash random salt automatically** as part of their standard format, which defeats precomputed rainbow table attacks by ensuring identical passwords produce different hashes across users. This is a property MD5/SHA1/SHA256 do **not** provide inherently — if a developer uses plain `sha256(password)` with no salt, identical passwords across different users produce identical hashes, which is both a privacy leak (same-password users are identifiable by hash comparison) and a precomputation target.

Salting alone does **not** make a fast hash function safe for passwords — it only defeats precomputed tables. Per-target brute force against a salted MD5 hash is still extremely cheap, because the per-guess computational cost is still trivial; salting changes the *economics of precomputation*, not the *economics of brute force speed*.

### Recognizing the Challenge Type in CTFs

**Pattern 1 — Identifying the algorithm from format.** Hash identification is usually the first step. Use `hashid` or `hash-identifier` (BlackArch packages) or simply pattern-match the prefix:

```
$2a$, $2b$, $2y$     → bcrypt
$argon2i$, $argon2id$, $argon2d$ → Argon2
$pbkdf2-sha256$      → PBKDF2
32 hex chars, no prefix  → likely MD5
40 hex chars, no prefix  → likely SHA-1
64 hex chars, no prefix  → likely SHA-256
```

**Pattern 2 — Cracking with hashcat.** Mode selection depends on the identified algorithm:

```
hashcat -m 0 hashes.txt rockyou.txt        # raw MD5
hashcat -m 100 hashes.txt rockyou.txt      # raw SHA1
hashcat -m 3200 hashes.txt rockyou.txt     # bcrypt
hashcat -m 19 hashes.txt rockyou.txt       # md5(salt.password) style, varies by exact format
hashcat -m 19500 hashes.txt rockyou.txt    # Argon2id, varies by version
```

- `-m`: selects hash mode/algorithm so hashcat knows how to parse and compute candidate hashes
- `-a 0` (default in basic usage): straight dictionary attack mode
- Argument order: mode flag, attack mode (if specified), hash file, wordlist

[Inference] Specific mode numbers shift across hashcat versions as new modes are added; I recommend confirming exact mode numbers with `hashcat --help | grep -i <algorithm>` on the local installation rather than trusting hardcoded numbers, since this list is illustrative of the pattern rather than a guaranteed-current reference.

**Pattern 3 — Recognizing when cracking is computationally infeasible within a CTF time window.** If a challenge presents an Argon2id hash with high memory/time cost parameters and a strong (non-dictionary) password, the intended solution is very likely **not** brute force — look instead for a logic flaw elsewhere (e.g., a timing side-channel in the comparison, a way to bypass the check entirely via SQL injection or logic error, predictable salt/seed generation, or a backup/debug endpoint that leaks the plaintext). Recognizing "this hash is too expensive to brute force in a CTF timeframe" is itself an important skill — it redirects the investigation toward the actual intended vulnerability rather than wasting compute time.

**Pattern 4 — bcrypt 72-byte truncation tricks.** In specific challenge constructions, if user input is concatenated with a fixed suffix/prefix before bcrypt hashing, exceeding 72 bytes total may cause the meaningful differentiator to be truncated away, potentially causing unrelated inputs to hash identically. This is implementation- and challenge-specific rather than a general bcrypt flaw, and should be verified against the actual library behavior in use rather than assumed.

### Why This Works (or Doesn't) at a Low Level

The defensive strength of bcrypt/scrypt/Argon2 comes from forcing the **verifier's own legitimate cost** (one hash computation per login attempt, which is acceptable at human-interaction timescales of milliseconds) to also be the **attacker's per-guess cost**, with no shortcut available. Unlike MD5/SHA-1/SHA-256, where the compression function can be implemented in highly parallel, pipeline-optimized hardware with no memory bottleneck, the explicit memory-hardness of scrypt and Argon2 forces each parallel attacker compute unit to also carry a proportional, expensive memory allocation — directly limiting how many guesses-per-second-per-dollar an attacker's hardware budget can achieve.

**Related Topics**

- PBKDF2 (NIST-standard, weaker memory-hardness profile than scrypt/Argon2)
- Rainbow table construction and time-memory tradeoff attacks
- Timing side-channel attacks on password comparison logic
- `hashcat`/`John the Ripper` rule-based mutation attacks for dictionary expansion
- Cracking rig hardware economics (GPU vs ASIC vs FPGA tradeoffs) [Unverified specifics]
- Credential stuffing vs. offline brute force — distinguishing CTF challenge framing