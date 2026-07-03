## John the Ripper Usage and Rule-Based Cracking (svg_diagram)

### Underlying Concept: Format Detection and the Crack Loop

John the Ripper (JtR) operates on the same core loop as any offline cracker: for a target hash $y$, iterate candidate plaintexts $x'$, compute $y' = H(x')$ under the identified algorithm and parameters (salt, iteration count, encoding), and compare $y' \stackrel{?}{=} y$. What distinguishes JtR architecturally from a tool like hashcat is its **format** system: instead of a numeric mode flag, JtR uses named "formats" (e.g., `md5crypt`, `nt`, `bcrypt`, `wpapsk`) that encapsulate both the hash-computation routine and CPU-optimized (or GPU, via `--format=*-opencl` variants) implementations. This makes JtR historically CPU-first in design, though OpenCL formats exist for many algorithms. [Unverified] The relative CPU/GPU performance balance versus hashcat depends on the specific algorithm, hardware, and JtR build in use, and should not be assumed without benchmarking.

### Recognizing a John Challenge

**Key Points**

- A file uses a nonstandard or composite hash format that doesn't cleanly match a hashcat mode (e.g., password-protected ZIP/RAR/PDF/SSH keys, which require format-specific hash extraction before cracking).
- The CTF provides `/etc/passwd` and `/etc/shadow` together — JtR's `unshadow` utility is specifically built for this pairing.
- A challenge description mentions "john," `.john`, `--wordlist`, or supplies a `john.pot` file (John's output/session cache).

### The `*2john` Extraction Pipeline

Many real-world artifacts (encrypted archives, documents, private keys) are not raw hashes — they are files containing embedded key-derivation material. JtR ships a family of helper scripts that extract this material into a crackable hash string.

```
zip2john protected.zip > zip.hash
john --wordlist=rockyou.txt zip.hash
```

- `zip2john`: parses the ZIP's local file header and central directory to extract the encryption metadata (salt, verification bytes, and for AE-2/WinZip AES, the authentication code) into JtR's internal hash line format.
- The output is redirected to `zip.hash`, which is then fed to `john` as an ordinary hash file — `john` autodetects the format embedded in the string's prefix (e.g., `$zip$`, `$rar5$`, `$office$`).

Common extraction scripts: `ssh2john` (encrypted OpenSSH private keys), `office2john` (Word/Excel/PowerPoint), `pdf2john`, `rar2john`, `keepass2john`, `bitlocker2john`. [Unverified] The exact list of `*2john` scripts bundled varies by JtR build (jumbo vs. core) and distribution packaging — the BlackArch package should be checked directly (`pacman -Ql john` or the install directory) rather than assumed from memory.

### Combining `/etc/passwd` and `/etc/shadow`

```
unshadow passwd.txt shadow.txt > combined.txt
john --wordlist=rockyou.txt combined.txt
```

- `unshadow`: merges the username/UID/GID fields from `passwd.txt` with the actual hash field from `shadow.txt` into the single-line colon-delimited format JtR expects (`user:hash:uid:gid:...`).
- This step exists because on real Linux systems, `/etc/passwd` is world-readable but no longer stores hashes directly (a legacy layout); `/etc/shadow` holds the hash but is root-only. A CTF that hands you both files unmerged is testing recognition of this legacy split.

### Attack Modes in John

**Single Crack Mode**

```
john --single --format=md5crypt hash.txt
```

- `--single`: generates candidates from context available in the login/GECOS fields of the input itself (username, full name fields from `/etc/passwd`), then applies a large built-in rule set to those context-derived words.
- Why it works: administrators and CTF challenge authors sometimes set passwords derived from the username itself (e.g., user `admin` with password `admin123` or `Admin!`). This mode targets that specific weak-password class before falling back to external wordlists, and is typically fast to run first.

**Wordlist Mode**

```
john --wordlist=rockyou.txt --rules=best64 hash.txt
```

- `--wordlist=`: the base dictionary file.
- `--rules=best64`: applies a named rule set (defined in `john.conf`) to mutate each wordlist entry before hashing — conceptually identical to hashcat's `-r` flag, but JtR's rule syntax and rule-set names are its own (see below).
- Omitting `--rules` tries each wordlist entry unmodified only.

**Incremental (Brute-Force) Mode**

```
john --incremental=Digits hash.txt
```

- `--incremental=<mode>`: brute-forces using a **trained character-frequency model**, not a naive fixed charset. JtR ships modes like `Digits`, `Alpha`, `Alnum`, `ASCII`, `All`, each built from Markov-style frequency tables of real password corpora, so likely character sequences are tried before unlikely ones.
- This differs conceptually from hashcat's `-a 3` masks, which enforce fixed positional structure (`?u?l?l?l?l`). JtR's incremental mode instead orders the full search space by statistical likelihood, which [Inference — based on how frequency-ordered search works] can find common passwords faster on average within a fixed length, without requiring the tester to specify an exact structural mask in advance. This is a reasoned inference about the search-ordering mechanism, not a benchmarked performance claim.

**Format-restricted cracking**

```
john --format=nt --wordlist=rockyou.txt hash.txt
```

- `--format=`: forces a specific hash algorithm interpretation when the hash string's format is ambiguous or JtR's autodetection guesses incorrectly. `nt` = Windows NTLM.

### Rule-Based Cracking: JtR's Rule Syntax

**Key Points**

- Rules in JtR are defined as named sections in `john.conf` (or a custom rules file), each containing lines of rule expressions applied to every wordlist word.
- The rule language predates and differs syntactically from hashcat's, though both encode the same underlying idea: human passwords are base words plus predictable mutations.

Example custom rule section:

```
[List.Rules:Custom]
c $1 $2 $3
Az"!"
so0
sa@
```

- `c`: capitalize the first letter of the word.
- `$1 $2 $3`: append the characters `1`, `2`, `3` in sequence (each `$N` appends one character).
- `Az"!"`: append the literal string `!` at the end (`Az` = "append string at end," followed by the quoted string).
- `so0`: substitute the letter `o` with the digit `0`.
- `sa@`: substitute the letter `a` with `@`.

Invoke with:

```
john --wordlist=words.txt --rules=Custom hash.txt
```

Why rule-based mutation works at a low level: it exploits the fact that a human-perceived "strong" password (e.g., `Passw0rd!`) is derived from a low-entropy base word (`password`) via a small, predictable transformation. The effective search space explored is `|wordlist| × |ruleset|`, which remains tractable, versus the enormously larger space of all strings satisfying the same length/charset constraints via naive brute force.

### Session Management and Pot File

- `--session=<name>`: names a running crack session so it can be paused (Ctrl+C) and resumed (`--restore=<name>`), relevant for CTF time-boxed compute.
- `~/.john/john.pot` (or a configured path): a cache of every hash JtR has successfully cracked across all runs, keyed by hash value. This means re-running John against a previously cracked hash returns instantly from cache rather than recomputing — worth checking early in a challenge if a similar hash was seen before.
- `john --show hash.txt`: displays cracked plaintexts for a hash file by cross-referencing against the pot file, without re-running any cracking.

### Mermaid: John the Ripper Workflow

```mermaid
flowchart TD
    A[Artifact obtained:<br/>zip/pdf/ssh key/shadow file] --> B{Raw hash or<br/>needs extraction?}
    B -->|Needs extraction| C[Run appropriate<br/>*2john script]
    C --> D[Produces JtR-format<br/>hash string]
    B -->|Already a hash| D
    D --> E{Likely weak/<br/>context-derived password?}
    E -->|Yes| F[--single mode]
    E -->|Unknown, general| G[--wordlist + --rules]
    E -->|Short, fully unknown| H[--incremental mode]
    F --> I{Cracked?}
    G --> I
    H --> I
    I -->|Yes| J[john --show<br/>to reveal plaintext]
    I -->|No| K[Try different format,<br/>larger wordlist, or<br/>different rule set]
    K --> B
```

### Worked Example: Cracking an SSH Private Key Passphrase

**Example**

Given `id_rsa` (an encrypted OpenSSH private key) recovered from a CTF filesystem image:

1. Extract the hash:

```
ssh2john id_rsa > ssh.hash
```

`ssh2john` parses the PEM-encoded key structure to identify the KDF and cipher parameters protecting the private key material, encoding them into a JtR-crackable line.

2. Attempt a dictionary + rules pass:

```
john --wordlist=rockyou.txt --rules=best64 ssh.hash
```

3. If unsuccessful, escalate to incremental mode constrained to a plausible length, if challenge context (e.g., a hint about passphrase length) supports it:

```
john --incremental=ASCII --max-length=10 ssh.hash
```

**Output**

```
john --show ssh.hash
id_rsa:hunter2fish
```

JtR reports the recovered passphrase alongside the identifier from the hash line.

### JtR vs. Hashcat: When to Prefer Each

[Inference] Based on documented architectural differences (JtR's format/rule ecosystem versus hashcat's mode/mask ecosystem), a reasonable working heuristic is: prefer JtR when the target requires a `*2john`-style extraction from a structured file format (JtR's extraction tooling is more comprehensive for this niche), and prefer hashcat when raw GPU throughput against a well-known fast hash (MD5, NTLM, SHA family) is the priority. This is a general strategy inference, not a benchmarked or guaranteed performance ordering — actual throughput depends on the specific hardware, JtR build (core vs. jumbo), and hash algorithm involved, and results should be confirmed with `--test` (JtR) or `-b` (hashcat) benchmarking on the target system before committing to one tool under time pressure.

**Related Topics**

- Building and tuning custom JtR rule files for challenge-specific password policies
- `*2john` extraction across less common formats (KeePass, BitLocker, LUKS, Word/Excel legacy vs. OOXML)
- JtR jumbo vs. core edition feature differences on BlackArch
- Combining John's `--single` context-derived wordlists with hashcat for cross-tool pipelines
- Markov-chain-based candidate generation (`--markov` in hashcat, `--incremental` in JtR) compared mathematically
- Salted vs. unsalted hash cracking economics and rainbow table tradeoffs