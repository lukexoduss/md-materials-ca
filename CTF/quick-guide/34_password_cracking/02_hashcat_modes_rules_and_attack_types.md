## Hashcat Modes, Rules, and Attack Types (svg_diagram)

### Underlying Concept: What Password Hashing Means for Cracking

A password hash is the output of a one-way function $H(x) = y$ where recovering $x$ from $y$ is computationally infeasible by direct inversion. Cracking does not invert the hash — it re-derives $y' = H(x')$ for candidate inputs $x'$ and checks $y' \stackrel{?}{=} y$. This is fundamentally a search problem over the space of possible plaintexts, constrained by the speed at which $H$ can be computed.

The practical implication: cracking speed is dominated by two factors — how fast the hash function can be computed on given hardware (hashes/second), and how well the candidate search space is targeted (the attack strategy). A fast hash like unsalted MD5 might allow tens of billions of guesses per second on a GPU; a deliberately slow hash like bcrypt might allow only thousands. This is why identifying the hash type correctly, and choosing the right attack mode, matters more than raw compute in many CTF password-cracking challenges.

### Recognizing a Hashcat Challenge

**Key Points**

- A file or output contains fixed-length hex or base64 strings (e.g., 32 hex chars = likely MD5, 40 = SHA1, 64 = SHA256).
- A challenge description mentions "crack this hash," "recover the password," or provides a `/etc/shadow`-style dump, a password manager export, a Wi-Fi handshake (`.cap`/`.hccapx`), or an encrypted archive/document.
- The challenge supplies or implies a wordlist, or expects rule-based mutation of a known base word (e.g., a company name, a leaked pattern).

### Identifying Hash Types

Hashcat identifies hash formats by numeric **mode** codes. Correct identification is a prerequisite — feeding the wrong mode guarantees failure regardless of attack strategy.

```
hashcat --identify hash.txt
```

`--identify` inspects the string's structure (length, character set, delimiters, prefixes like `$1$`, `$2y$`, `$6$`) and lists probable modes ranked by likelihood. It does not execute an attack.

Common modes relevant to CTFs:

| Mode | Hash Type | Notes |
| --- | --- | --- |
| 0 | MD5 | Raw, unsalted, 32 hex chars |
| 100 | SHA1 | 40 hex chars |
| 1400 | SHA256 | 64 hex chars |
| 1700 | SHA512 | 128 hex chars |
| 1000 | NTLM | Windows password hash |
| 3200 | bcrypt | `$2a$`/`$2b$`/`$2y$` prefix, slow by design |
| 1800 | sha512crypt | `$6$` prefix, common in `/etc/shadow` |
| 500 | md5crypt | `$1$` prefix |
| 22000 | WPA-PBKDF2-PMKID+EAPOL | Modern Wi-Fi handshake cracking (replaces older 2500/16800) |
| 13100 | Kerberos 5 TGS-REP etype 23 | Kerberoasting |
| 5600 | NetNTLMv2 | Windows network auth capture |

[Unverified] Exact mode numbers can shift or be deprecated between hashcat releases; always confirm with `hashcat --help | grep -i <name>` against the installed version rather than trusting a memorized table.

### Attack Types (`-a` flag)

The `-a` flag selects the **search strategy**, independent of the hash mode (`-m`), which selects the **hash algorithm**.

```
hashcat -m <mode> -a <attack_type> hash.txt [args]
```

**-a 0 — Straight (Dictionary) Attack**

Each line of a wordlist is tried as-is (or as modified by rules — see below) against the hash.

```
hashcat -m 0 -a 0 hash.txt rockyou.txt
```

- `-m 0`: MD5 mode.
- `-a 0`: straight/dictionary attack.
- `rockyou.txt`: the wordlist file, one candidate per line.

Why it works: real-world passwords cluster around common human choices (names, dates, keyboard patterns). A curated wordlist like `rockyou.txt` encodes this empirical distribution, so dictionary attacks succeed disproportionately often against human-chosen passwords compared to brute force of the same size.

**-a 3 — Brute-Force (Mask) Attack**

Exhaustively generates candidates from a defined character set and length, using a **mask** to constrain structure.

```
hashcat -m 0 -a 3 hash.txt ?u?l?l?l?l?d?d
```

- `?u` = uppercase letter, `?l` = lowercase letter, `?d` = digit, `?s` = special character, `?a` = all of the above.
- This mask says: one uppercase, four lowercase, two digits — e.g., `Apple42`.
- Masks reduce the search space compared to naive full-charset brute force by encoding known structural assumptions (e.g., "passwords here look like Word+Digits" from a policy or leak pattern).

Why it works: without a mask, brute force over all printable ASCII at length 8 is on the order of $95^8 \approx 6.6 \times 10^{15}$ candidates — infeasible in a CTF time window. A mask that reflects the actual password policy or observed pattern can shrink this by many orders of magnitude.

**-a 6 — Hybrid: Wordlist + Mask**

Appends mask-generated candidates to each dictionary word.

```
hashcat -m 0 -a 6 hash.txt words.txt ?d?d?d?d
```

Models the common human pattern of "word + suffix" (e.g., `password2024`).

**-a 7 — Hybrid: Mask + Wordlist**

Prepends mask-generated candidates to each dictionary word — the reverse of `-a 6`, for "prefix + word" patterns (e.g., `2024password`).

**-a 1 — Combinator Attack**

Concatenates every word in one wordlist with every word in another (or the same list with itself).

```
hashcat -m 0 -a 1 hash.txt words1.txt words2.txt
```

Useful when a password is suspected to be two dictionary words joined (e.g., `correcthorse`).

### Rules: Structured Mutation of Wordlists

**Key Points**

- Rules are a domain-specific mini-language that transforms each wordlist entry into one or more mutated candidates before hashing, without regenerating the wordlist on disk.
- This exploits the fact that humans mutate base words predictably: capitalization, leetspeak, appended digits, appended punctuation.

```
hashcat -m 0 -a 0 hash.txt rockyou.txt -r rules/best64.rule
```

- `-r rules/best64.rule`: applies each rule line in the file to every wordlist word, multiplying the effective search space by the number of rules without multiplying the wordlist's on-disk size.

Common rule operators:

| Operator | Effect | Example |
| --- | --- | --- |
| `:` | no-op (try word unchanged) | `password` → `password` |
| `l` | lowercase all | `PASSWORD` → `password` |
| `u` | uppercase all | `password` → `PASSWORD` |
| `c` | capitalize first letter | `password` → `Password` |
| `$1` | append character `1` | `password` → `password1` |
| `^1` | prepend character `1` | `password` → `1password` |
| `sa@` | substitute all `a` with `@` | `password` → `p@ssword` |
| `r` | reverse the string | `password` → `drowssap` |

`best64.rule` (bundled with hashcat) encodes 64 of the empirically highest-yield mutations observed across cracked password corpora [Unverified — exact provenance and current composition should be checked against the installed hashcat's `rules/` directory, since rule files are community-maintained and may change between versions]. `rockyou-30000.rule` and `d3ad0ne.rule` are larger, higher-coverage alternatives at the cost of runtime.

Rule-based dictionary attacks work at a lower level because they exploit **redundant entropy** in human password choices: a human who thinks they've added complexity by capitalizing a letter and appending "!" has not meaningfully expanded true entropy relative to an attacker who anticipates that exact mutation class.

### Mermaid: Attack Strategy Decision Flow

```mermaid
flowchart TD
    A[Hash obtained] --> B{Run hashcat --identify}
    B --> C[Determine -m mode]
    C --> D{Known password<br/>pattern or policy?}
    D -->|No, general guess| E[-a 0 dictionary<br/>+ rules e.g. best64]
    D -->|Yes, structured e.g.<br/>Word+4digits| F[-a 6 hybrid<br/>wordlist + mask]
    D -->|Fully unknown short| G[-a 3 mask<br/>brute force]
    D -->|Two-word compound| H[-a 1 combinator]
    E --> I{Cracked?}
    F --> I
    G --> I
    H --> I
    I -->|No| J[Broaden wordlist,<br/>add rules, or<br/>revisit mode ID]
    J --> B
    I -->|Yes| K[Recovered plaintext]
```

### Worked Example: Cracking a CTF Shadow-Style Hash

**Example**

Given hash: `$6$abcd1234$3f9k2j...` (truncated).

1. Recognize the `$6$` prefix as sha512crypt (mode 1800), per the [Unverified — verify against local `hashcat --help` output] standard prefix convention used by glibc `crypt()`.
2. Since sha512crypt is deliberately slow (many internal rounds), a mask brute force is likely too slow in a CTF time budget; a targeted dictionary is preferred.
3. Run:

```
hashcat -m 1800 -a 0 shadow_hash.txt rockyou.txt -r rules/best64.rule -O
```

- `-O`: enables "optimized kernel" mode, which trades support for extremely long passwords for significantly higher throughput — appropriate when the challenge context suggests a short/plausible human password.

4. If unsuccessful, pivot to a challenge-specific wordlist built from OSINT (e.g., `cewl` against a target's website) combined with `-a 6` hybrid masks reflecting an observed policy (e.g., "must include a digit and symbol").

**Output**

```
$6$abcd1234$3f9k2j...:Summer2024!
```

Hashcat appends the recovered plaintext to the hash line (or writes to a `--outfile`) once a candidate's computed hash matches.

### Performance and Session Management

- `--session <name>` / `--restore`: checkpoints long-running cracks so a CTF's time-limited compute session can resume after interruption.
- `-w 3`: workload profile (0=low to 4=nightmare), trading system responsiveness for throughput — relevant on shared or resource-constrained CTF VMs.
- `--force`: bypasses hashcat's hardware/driver sanity warnings; commonly needed in containerized CTF environments lacking a proper GPU driver stack, though this may reduce reliability or fall back to CPU-only cracking. [Inference based on common hashcat behavior in virtualized environments — not confirmed for every setup]
- `hashcat -b`: runs a benchmark across supported modes to estimate hashes/second on the current hardware, useful for time-budgeting an attack before committing to it.

### Why Some Hashes Resist Cracking Entirely

Algorithms like bcrypt (mode 3200), scrypt, and Argon2 are deliberately designed with tunable **work factors** (iteration counts, memory-hardness) so that $H(x)$ itself is expensive to compute even once. This does not make cracking impossible, but it changes the cost model: instead of speed being GPU-bound raw throughput, it becomes bound by the algorithm's designed cost per guess, often making brute-force infeasible within a CTF's time window and shifting strategy toward exploiting weak/predictable plaintext space (dictionary + rules) rather than exhaustive search.

**Related Topics**

- Wordlist generation and augmentation (cewl, crunch, custom OSINT-derived lists)
- Rule-writing syntax for custom `.rule` files
- Attacking encrypted file formats (zip2john, ssh2john, office2john) as a pipeline into hashcat
- WPA/WPA2 handshake capture and PMKID cracking workflow
- Kerberoasting and NetNTLM relay-to-crack pipelines
- Hashcat performance tuning on GPU vs CPU backends
- Salting, peppering, and why they change attack economics