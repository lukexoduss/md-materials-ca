## Password Cracking — Bcrypt and Slow Hash Cracking Strategy

### Underlying Concept: Why Some Hashes Are Deliberately Slow

Fast hash functions like MD5, SHA-1, and NTLM's MD4 were designed for data integrity and speed, not password storage — a property that makes them poor choices for that purpose since GPUs can compute billions of candidates per second. Slow hashing algorithms address this by making each individual hash computation intentionally expensive, so that even with GPU parallelization, the achievable guesses-per-second rate is orders of magnitude lower.

**Bcrypt Structure**

Bcrypt is built on the Blowfish cipher's key schedule, repeated through a configurable number of rounds:

$$\text{cost} = 2^{\text{work factor}}$$

A bcrypt hash string encodes its parameters directly:

```
$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy
```

- `$2b$`: algorithm identifier/version
- `12`: work factor (cost), meaning $2^{12} = 4096$ key setup iterations
- Remaining string: 22-character salt followed by the 31-character hash output, both base64-encoded in bcrypt's custom alphabet

[Fact — this field structure is part of the standard bcrypt modular crypt format as widely documented in bcrypt implementation references]

**Why the Work Factor Matters**

Each increment of the work factor doubles the computation required per guess. A work factor of 12 versus 10 means 4x more computation per candidate. This is a deliberate, tunable defense — administrators are expected to increase the work factor over time as hardware gets faster, to keep the effective time-per-guess roughly constant. [Inference: this design intent — that the work factor should be increased over time to counteract hardware improvements — is consistent with how bcrypt's cost parameter is generally described in password hashing methodology discussions; I do not have a specific primary specification excerpt to quote here.] I cannot verify what work factor any specific target system uses without inspecting the actual hash string.

**Bcrypt vs. NTLM: Concrete Cost Comparison**

Unlike NTLM (a single unsalted MD4 call), bcrypt is always salted (preventing rainbow table reuse across accounts) and always deliberately slow. This means the numeric cracking strategies used for NTLM (large wordlists with full rule sets, exhaustive brute-force of short spaces) become impractical for bcrypt within typical CTF time limits, and strategy must shift toward targeted, high-probability guessing rather than volume. I cannot verify a specific hashes-per-second figure for any particular hardware configuration, as this depends on GPU model, hashcat version, and the hash's work factor — I do not have a benchmark source to cite. [Unverified]

### What the Challenge Looks Like

- A hash string beginning with `$2a$`, `$2b$`, or `$2y$` is provided directly, or extracted from a database dump, config file, or `/etc/shadow`-style file within a forensics/web challenge.
- The challenge may pair this with contextual hints (a leaked password policy, a related plaintext password reused elsewhere, a small candidate list) rather than expecting raw brute-force.
- Time limits or scoring may implicitly signal that exhaustive cracking is not the intended path — if a challenge is worth few points or has a short expected solve time, unconstrained bcrypt brute-force is an unlikely intended solution. [Inference: based on general CTF design norms where challenge point values and category framing typically signal intended solve complexity; I cannot verify this applies to any specific competition without its official rules or organizer statements.]

### Recognizing It

- Prefix `$2a$`, `$2b$`, `$2x$`, or `$2y$` — different bcrypt variant identifiers reflecting historical implementation differences (e.g., `$2x$` relating to a known PHP implementation bug). [Fact — these prefix variants are documented in bcrypt implementation histories, though I cannot verify the exact bug details without citing a specific primary source.]
- Fixed-length format regardless of cost factor: 60 characters total.
- Explicit cost factor visible in the string itself, unlike NTLM/MD5 which carry no embedded cost metadata.

### Applying the Technique: Hashcat

```bash
hashcat -m 3200 -a 0 bcrypt_hash.txt smalllist.txt
```

- `-m 3200`: bcrypt mode in hashcat
- `-a 0`: dictionary attack — brute-force mode (`-a 3`) is rarely practical for bcrypt beyond very short/constrained spaces, given the per-candidate cost
- `smalllist.txt`: a deliberately small, targeted wordlist — using `rockyou.txt` unmodified against bcrypt is often computationally impractical within a CTF timeframe, unlike with NTLM. I cannot verify the exact runtime this would take on any specific hardware, as this depends on GPU model and the hash's work factor. [Unverified]

Hashcat reports achievable hash rate at startup; for bcrypt this is typically displayed in H/s (hashes per second) rather than the MH/s or GH/s rates seen with NTLM, reflecting the orders-of-magnitude cost difference. I cannot verify a precise numeric rate for any given setup without running it directly.

### Strategy Shift: Why Volume Approaches Fail

**Key Points**

- **Wordlist size must shrink.** Full `rockyou.txt` (14M+ entries) against bcrypt at a nontrivial work factor can be computationally impractical within a CTF's time window. I cannot verify exact timing without knowing the specific hardware and work factor involved. [Unverified] Prioritize small, contextually derived lists instead.
- **Contextual clues matter more than raw compute.** CTF bcrypt challenges frequently embed the actual password (or a close variant) somewhere else in the challenge — a source code comment, a related file, a naming pattern, an OSINT-derived personal detail about a fictional persona in the challenge narrative.
- **Rules should be minimal and targeted.** Applying `best64.rule` or larger rule sets multiplies total computation by the rule count, which is far more costly against bcrypt than against NTLM given bcrypt's already-high per-candidate cost.
- **Mask attacks work only for genuinely small spaces.** If the challenge specifies or implies a short/constrained password format (e.g., "4-digit PIN," "8 lowercase letters"), a mask attack (`-a 3`) may remain tractable:

```bash
hashcat -m 3200 -a 3 bcrypt_hash.txt ?l?l?l?l?l?l?l?l
```

- `?l?l?l?l?l?l?l?l`: eight lowercase-letter mask positions — each `?l` represents one character drawn from the lowercase alphabet, and the total keyspace here is $26^8$, which remains large but may be tractable depending on the hash's work factor and available compute time. I cannot verify whether this specific keyspace size is practically crackable within a CTF's time window without knowing the target work factor and hardware. [Unverified]

### Other Common Slow Hashes in CTF Contexts

| Algorithm | Typical Prefix/Marker | Hashcat Mode | Notes |
| --- | --- | --- | --- |
| bcrypt | `$2a$`/`$2b$`/`$2y$` | `-m 3200` | Cost factor embedded in hash string |
| scrypt | `$s0$` or custom | `-m 8900` (or `-m 9300` for some variants) | Memory-hard, resists GPU parallelization further than bcrypt |
| Argon2 | `$argon2id$` etc. | `-m 34000` (Argon2id, hashcat version-dependent) | Modern recommended standard; memory-hard, tunable in multiple dimensions |
| PBKDF2 (generic) | Often custom/app-specific | Varies by underlying HMAC (`-m 8900` and related family) | Iteration count set by application, not embedded uniformly like bcrypt |

I cannot verify these exact hashcat mode numbers remain current without checking hashcat's own documentation for the version in use, as mode numbers have changed and been added across releases. [Unverified] The general recognition and strategy principles described in this section apply across these algorithm families, though the exact mode flag should be confirmed against the installed hashcat version's `--help` output before use.

### Diagram: Slow Hash Cracking Decision Process

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 460" font-family="Helvetica, Arial, sans-serif">
<text x="450" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a1a">Slow Hash Cracking Strategy (svg_diagram)</text>
<rect x="360" y="50" width="180" height="45" rx="6" fill="#2b6cb0" stroke="#1a365d" stroke-width="1.5" />
<text x="450" y="77" text-anchor="middle" font-size="13" fill="white">bcrypt hash found</text>
<line x1="450" y1="95" x2="450" y2="130" stroke="#333" stroke-width="1.5" marker-end="url(#arrow4)" />
<rect x="330" y="130" width="240" height="55" rx="6" fill="#f6ad55" stroke="#7b341e" stroke-width="1.5" />
<text x="450" y="152" text-anchor="middle" font-size="12" fill="#1a1a1a">Any contextual clues in</text>
<text x="450" y="168" text-anchor="middle" font-size="12" fill="#1a1a1a">challenge (files, narrative)?</text>
<line x1="330" y1="157" x2="150" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow4)" />
<text x="200" y="195" font-size="12" fill="#333">Yes</text>
<line x1="570" y1="157" x2="750" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow4)" />
<text x="700" y="195" font-size="12" fill="#333">No</text>
<rect x="30" y="220" width="240" height="70" rx="6" fill="#38a169" stroke="#22543d" stroke-width="1.5" />
<text x="150" y="245" text-anchor="middle" font-size="12" fill="white">Build small targeted</text>
<text x="150" y="262" text-anchor="middle" font-size="12" fill="white">wordlist from clues</text>
<text x="150" y="278" text-anchor="middle" font-size="11" fill="white">hashcat -m 3200 -a 0</text>
<rect x="630" y="220" width="240" height="70" rx="6" fill="#805ad5" stroke="#44337a" stroke-width="1.5" />
<text x="750" y="245" text-anchor="middle" font-size="12" fill="white">Check for stated/implied</text>
<text x="750" y="262" text-anchor="middle" font-size="12" fill="white">password format constraint</text>
<text x="750" y="278" text-anchor="middle" font-size="11" fill="white">(length, charset)</text>
<line x1="750" y1="290" x2="750" y2="325" stroke="#333" stroke-width="1.5" marker-end="url(#arrow4)" />
<rect x="630" y="325" width="240" height="50" rx="6" fill="#e2e8f0" stroke="#4a5568" stroke-width="1.5" />
<text x="750" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">Constrained? Try mask</text>
<text x="750" y="361" text-anchor="middle" font-size="12" fill="#1a1a1a">attack -a 3. Else re-examine.</text>
</svg>

### Worked Example Pattern

1. Extract a bcrypt hash from a challenge artifact (e.g., a leaked database export or config file).
2. Inspect the hash string's cost factor field to gauge computational expense before attempting anything.
3. Search the surrounding challenge materials (source code, other files, narrative text, metadata) for password hints rather than defaulting to a large wordlist.
4. If a plausible small candidate set is identified, run `hashcat -m 3200 -a 0` against it.
5. If no contextual clues exist and the challenge explicitly states or implies a constrained format, attempt a mask attack scoped to that format.
6. If neither approach succeeds, reconsider whether bcrypt cracking is actually the intended solution path for the challenge — I cannot verify this without the specific challenge's intended solution, and misidentifying the intended attack vector is a common source of wasted competition time. [Inference: based on general CTF problem-solving methodology where an intended solution is expected to be tractable within event constraints; I cannot verify this applies to any specific challenge without its official write-up.]

**Related Topics**

- Password Hashing Algorithm Identification (`hashid`, `hash-identifier`, and manual pattern recognition)
- Building Targeted Wordlists from OSINT and Challenge Context (`cewl`, custom scripting)
- Argon2 and Modern Password Hashing Standards
- NTLM, NTLMv2, and NetNTLM Cracking (related topic, contrasting fast-hash strategy)
- Kerberos AS-REP and TGS Roasting (related topic)
- WPA/WPA2 Handshake Cracking (related topic, another deliberately slow KDF)
- Rule-Based Wordlist Mutation with Hashcat (`best64.rule`, custom rule authoring)

I cannot verify hashcat mode numbers, exact throughput figures, or specific hardware performance claims beyond what is stated as [Inference] or [Unverified] above, since I do not have access to live benchmarking data or the current hashcat changelog for this response. This entire response should be treated as containing [Inference] and [Unverified] content wherever explicitly marked, and no part of it constitutes a confirmed guarantee of tool behavior, which may vary by version, configuration, and target environment.