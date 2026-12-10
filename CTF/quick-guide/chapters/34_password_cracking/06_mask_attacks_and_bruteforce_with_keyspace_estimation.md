## Mask Attacks and Brute-Force with Keyspace Estimation

### Underlying Concept

Brute-force password cracking is an exhaustive search over a defined keyspace: the set of all possible strings a hash could correspond to. Formally, for a charset of size $c$ and password length $l$, the total number of candidates is:

$$N = c^l$$

If length is variable across a range $[l_{min}, l_{max}]$, the total keyspace is the sum across all lengths:

$$N = \sum_{l=l_{min}}^{l_{max}} c^l$$

Pure brute-force tries every combination in this space with no assumptions about structure. A **mask attack** is a constrained brute-force where the attacker specifies the character class allowed at each position, shrinking the keyspace by exploiting known or assumed password structure (e.g., "capital letter, then 5 lowercase, then 2 digits" instead of "any 8 characters from a 95-char set").

The core CS idea being applied is **search space reduction through prior knowledge**. This is the same principle behind pruning in search algorithms — the smaller and better-informed the space, the faster the search converges, assuming the prior is correct. If the prior is wrong, the correct password may not be reachable at all within that mask.

### What the Challenge Looks Like

- A hash (MD5, SHA1, NTLM, bcrypt, etc.) is given, often with a hint about password policy ("passwords are 8 characters, start with uppercase, end with a digit").
- A password-protected archive (ZIP, RAR, 7z) or document (PDF, Office) is provided, and the challenge implies the password follows a known pattern (e.g., "flag format reused as password structure," a company naming convention, a known wordlist-adjacent pattern).
- Metadata, challenge description, or prior recon (OSINT stage of a multi-stage CTF) gives structural hints: length, charset, prefix/suffix, or a partial known substring.
- A weak KDF or fast hash (unsalted MD5/SHA1) signals brute-force is computationally feasible; a slow hash (bcrypt, scrypt, Argon2) signals brute-force is likely infeasible without strong structural constraints, pushing the solver toward a mask or dictionary+rule hybrid instead.

### How to Recognize It as the Correct Approach

Use mask/brute-force when:

- The password length is short (typically ≤ 8–10 characters for fast hashes) **or** heavily constrained in structure.
- The hash type is fast to compute (MD5, SHA1, NTLM) — high hashes/sec throughput makes exhaustive search tractable.
- There is no useful wordlist match (dictionary attacks and rule-based mutation attacks have already failed or clearly don't apply).
- The challenge explicitly states or implies a format (this is the biggest tell — CTF authors often leak the mask in the description).

Avoid brute-force when:

- The hash is a slow KDF (bcrypt, Argon2, PBKDF2 with high iteration counts) and length/charset is large — keyspace becomes computationally infeasible on commodity hardware. [Inference] In such cases, the intended solution is almost always a leaked wordlist, a dictionary attack, or exploiting a logic flaw elsewhere, not brute-force.

### Tool and Technique

**hashcat** is the standard tool for mask attacks (attack mode `-a 3`).

```
hashcat -a 3 -m 0 hash.txt ?u?l?l?l?l?l?d?d
```

- `-a 3`: attack mode 3 = brute-force/mask attack.
- `-m 0`: hash type identifier (0 = MD5; use `hashcat -h` or `hashcat --example-hashes` to find the correct mode number for the target hash format).
- `?u?l?l?l?l?l?d?d`: the mask itself, defining character class per position:
  - `?l` = lowercase (a–z, 26 chars)
  - `?u` = uppercase (A–Z, 26 chars)
  - `?d` = digit (0–9, 10 chars)
  - `?s` = special/symbol characters
  - `?a` = all printable ASCII (`?l?u?d?s` combined)
  - `?b` = full byte range (0x00–0xff), used for non-ASCII or binary-aware searches

Custom charsets can be defined with `-1`, `-2`, `-3`, `-4` flags to build reusable placeholder classes, e.g.:

```
hashcat -a 3 -m 0 hash.txt -1 ?d?s ?u?l?l?l?l?l1
```

Here `-1 ?d?s` defines a custom class combining digits and symbols, referenced later as `1` in the mask.

**Incremental mode** searches all lengths up to a max, rather than a fixed-length mask:

```
hashcat -a 3 -m 0 hash.txt --increment --increment-min=4 --increment-max=8 ?a?a?a?a?a?a?a?a
```

- `--increment`: enables variable-length search.
- `--increment-min` / `--increment-max`: bounds on password length tried.

**John the Ripper** supports a similar concept via `--mask`:

```
john --format=raw-md5 --mask='?u?l?l?l?l?l?d?d' hash.txt
```

For archive/document passwords, extract the hash first with tools like `zip2john`, `rar2john`, or `office2john`, then feed the resulting hash into hashcat/John — the mask logic applies identically once the hash is in crackable form.

### Why It Works at a Low Level

Hash functions used for password storage (in the fast-hash case) are deterministic and unkeyed: given the same input, they always produce the same output, with no computational shortcut to invert them. The only feasible attack is forward search — hash a candidate, compare to the target digest, repeat. GPUs make this fast because hashing is embarrassingly parallel: each candidate is independent, so thousands of candidates can be hashed simultaneously across GPU cores. hashcat exploits this via OpenCL/CUDA kernels.

A mask attack reduces wall-clock time by reducing $N$ directly, not by changing the per-candidate cost. This is why estimating keyspace before running an attack matters: it tells you whether the search is tractable at your available hash rate.

### Keyspace Estimation

Given hash rate $R$ (hashes/sec, reported by hashcat as a benchmark, e.g. via `hashcat -b -m 0`) and keyspace $N$, worst-case time to exhaust the space is:

$$T = \frac{N}{R}$$

Expected time to find the password (assuming uniform random distribution and the password is in the space) is half that:

$$T_{expected} = \frac{N}{2R}$$

**Worked example:**

Mask: `?u?l?l?l?l?l?d?d` (1 uppercase, 5 lowercase, 2 digits, fixed length 8).

$$N = 26^1 \times 26^5 \times 10^2 = 26^6 \times 100$$



$$26^6 = 308{,}915{,}776$$



$$N = 308{,}915{,}776 \times 100 = 30{,}891{,}577{,}600$$

At a hash rate of, say, $R = 10{,}000{,}000{,}000$ MD5/sec (10 GH/s, plausible for a modern high-end GPU on unsalted MD5 — [Unverified] exact figure depends on hardware, driver, and hashcat version; check `hashcat -b` output on the actual machine):

$$T = \frac{30{,}891{,}577{,}600}{10{,}000{,}000{,}000} \approx 3.09 \text{ seconds}$$

This is why fast hashes with short, constrained masks are trivially breakable, while the same mask against bcrypt (typically ~10²–10⁴ hashes/sec depending on cost factor) would take proportionally 10⁶–10⁸ times longer — potentially hours to years. Always run `hashcat -b -m <mode>` on the actual challenge hash type before committing to a brute-force strategy, since real hash rates vary significantly by hardware.

hashcat also prints estimated keyspace and time directly:

```
hashcat -a 3 -m 0 hash.txt ?u?l?l?l?l?l?d?d --keyspace
```

- `--keyspace`: computes and prints $N$ without running the attack, letting you sanity-check feasibility before committing GPU time.

### Practical Workflow Pattern

1. Identify hash type (`hashid`, `hash-identifier`, or context clues from the challenge/file format).
2. Extract hash if embedded in a file (`zip2john`, `office2john`, etc.).
3. Benchmark hash rate: `hashcat -b -m <mode>`.
4. Determine mask from challenge hints (length, charset, known prefix/suffix).
5. Compute or check keyspace: `hashcat ... --keyspace`.
6. Estimate time via $T = N / R$; if infeasible, reconsider — narrow the mask further (recon for more structural hints), pivot to dictionary+rules, or reassess whether brute-force is the intended path at all.
7. Run the attack: `hashcat -a 3 -m <mode> hash.txt <mask> -o cracked.txt`.
   - `-o cracked.txt`: writes recovered plaintext:hash pairs to file.

Diagram of the decision flow:

```mermaid
flowchart TD
    A[Hash + hint acquired] --> B{Hash type fast or slow KDF?}
    B -->|Fast: MD5/SHA1/NTLM| C{Structural hint known?}
    B -->|Slow: bcrypt/Argon2/PBKDF2| D[Reconsider: dictionary/rules
or logic flaw elsewhere]
    C -->|Yes, e.g. length+charset| E[Build mask]
    C -->|No| F[Consider incremental mode
or dictionary attack first]
    E --> G[Estimate keyspace: N = c^l]
    G --> H{Feasible at benchmarked hash rate?}
    H -->|Yes| I[Run hashcat -a 3 with mask]
    H -->|No| J[Narrow mask further
via more recon]
    I --> K[Recovered plaintext]
```

**Related Topics**

- Dictionary attacks and rule-based mutation (hashcat rule engine, best64.rule, OneRuleToRuleThemAll)
- Hybrid attacks (`-a 6`, `-a 7`: dictionary + mask combination)
- Hash identification and mode selection (`hashid`, hashcat `--example-hashes`)
- Salting and its effect on keyspace/rate (why salted hashes resist rainbow tables but not brute-force scaling)
- Rainbow tables vs. brute-force tradeoffs (precomputation vs. real-time search)
- Password policy analysis as an OSINT/recon step feeding mask construction
- GPU architecture and parallel hashing throughput (why hash rate varies by algorithm and hardware)