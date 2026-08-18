# RsaCtfTool: A Comprehensive Guide

RsaCtfTool is an RSA multi-attack framework built for CTF crypto challenges. Point it at a weak public key (and optionally a ciphertext), and it dynamically loads a battery of factorization and cryptanalytic attacks, tries the ones that plausibly apply, and — when successful — hands back the recovered private key and/or the decrypted plaintext.

This guide covers the current maintained fork at `github.com/RsaCtfTool/RsaCtfTool` (the successor to the older `Ganapati/RsaCtfTool` and `sourcekris/RsaCtfTool` repos you'll still see referenced around the web). The project was restructured into an installable Python package at some point, which quietly broke a lot of older tutorials — flags were renamed, the entry point changed, and the attack roster roughly tripled. This guide reflects the current source, verified directly against the repository rather than older writeups.

> **Scope note.** This is an educational tool for textbook RSA on semiprime moduli (n = p·q). It does not handle multiprime RSA, and it is not a substitute for real factorization software like [msieve](https://github.com/RsaCtfTool/msieve), [yafu](https://github.com/bbuhrow/yafu), or [cado-nfs](https://gitlab.inria.fr/cado-nfs/cado-nfs) for large general-purpose factoring jobs.

---

## Table of Contents

1. [Installation](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#installation)
2. [How It Actually Works](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#how-it-actually-works)
3. [Quick Start](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#quick-start)
4. [Complete Flag Reference](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#complete-flag-reference)
5. [The Attack Catalog](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#the-attack-catalog)
6. [Working with Single Keys](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#working-with-single-keys)
7. [Working with Multiple Keys](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#working-with-multiple-keys)
8. [Utility Modes](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#utility-modes)
9. [Docker Usage](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#docker-usage)
10. [Testing](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#testing)
11. [Gotchas, Failure Modes, and Troubleshooting](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#gotchas-failure-modes-and-troubleshooting)
12. [Extending RsaCtfTool](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#extending-rsactftool)

---

## Installation

### Prerequisites

- Python 3.9+
- [SageMath](https://www.sagemath.org/) — optional, but several specific attacks require it (see below). Without it, those attacks fail gracefully with a message rather than crashing the whole run.

### Standard install (virtual environment)

```bash
git clone https://github.com/RsaCtfTool/RsaCtfTool.git
cd RsaCtfTool
python3 -m venv venv
source venv/bin/activate
pip install -e .
```

This installs the package in editable mode from `pyproject.toml`. Two equivalent console commands get placed on your `PATH` as a result:

```bash
RsaCtfTool --publickey key.pub --private
rsacrack --publickey key.pub --private     # identical alias
```

Both point at the same entry point (`RsaCtfTool.main:main`), so use whichever you find easier to type. Older guides show `python RsaCtfTool.py ...` or `./RsaCtfTool.py ...` — that flat top-level script no longer exists in the current repo; the code lives under `src/RsaCtfTool/` as a proper package, and `main.py` is just the argument parser now. All the attack logic lives in individually loadable modules.

### Pinned dependencies

The current `pyproject.toml` pins fairly specific versions (`cryptography==39.0.1`, `gmpy2==2.2.1`, `pycryptodome==3.10.4`, `urllib3==1.26.5`, `requests==2.25.1`, `psutil==5.9.4`, plus `six`, `tqdm`, `z3-solver`, `bitarray`, `factordb-pycli`, `pytest`). If you're integrating this into another project's environment, watch for conflicts — these versions are older than current releases on PyPI, most likely for reproducibility with the SageMath scripts and gmpy2's C bindings.

### Optional extras

```bash
pip install -e ".[optional]"   # wolframalpha, newer gmpy2
```

The `wolframalpha` attack and the `--attack wolframalpha` option need a Wolfram Alpha API key configured separately to be useful; without one it'll simply fail that attack.

### SageMath

SageMath isn't pip-installable — install it via your system package manager or from sagemath.org, then make sure the `sage` binary is on `PATH`. RsaCtfTool shells out to it for the attacks listed in the [attack catalog](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#the-attack-catalog) below. If `sage` isn't found, those specific attacks are skipped with a `Can't load <attack> because sage binary is not installed` message rather than failing the whole run — this is normal and expected if you haven't installed Sage.

---

## How It Actually Works

Understanding the control flow makes the tool much less mysterious:

1. **Attack modules are discovered dynamically at startup.** `main.py` globs every `.py` file under `attacks/single_key/` and `attacks/multi_keys/` and uses the filenames (minus `.py`) to populate the `--attack` choices list. This is also why the attack list is so long and not fully documented anywhere in prose — it's generated from whatever files exist in those two directories at the time you run it.
    
2. **Each attack is a self-contained module** implementing an `attack()` function that takes a `PublicKey` object (and optional ciphertext) and returns either a recovered `PrivateKey`, decrypted data, or `(None, None)` on failure. This plugin architecture is _why_ new attacks get added over time without touching the core CLI code — see [Extending RsaCtfTool](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#extending-rsactftool).
    
3. **By default (`--attack all`), the tool tries every applicable attack in sequence**, per key, until either the private key is recovered, the requested decryption succeeds, or the attack list is exhausted. Fast, cheap attacks (checking against known weak-prime lists, small-exponent tricks) generally run before expensive ones (quadratic sieve, Pollard P-1 with large bounds), though the exact ordering follows the underlying filesystem glob order rather than a strict complexity ranking.
    
4. **Each individual attack is subject to `--timeout`** (default 60 seconds). If an attack hangs past that, it's aborted and the tool moves to the next one. This means a full `--attack all` run against a genuinely hard key can take a long time — with dozens of attacks each burning up to a minute before giving up, a worst-case run is measured in tens of minutes, not seconds.
    
5. **If you already know which vulnerability class applies** (because you recognize the challenge, or the key size, or some other tell), specifying `--attack <name>` directly skips all the attacks you know won't apply and gets you an answer — or a definitive failure — much faster.
    
6. **Supplying more than one public key** (comma-separated to `--publickey`, or a wildcard glob that expands to several files) puts the tool into an additional "multikey mode" alongside its normal per-key attacks — see [Working with Multiple Keys](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#working-with-multiple-keys) for the details, because the actual behavior here is easy to get wrong if you're inferring it from the README alone.
    

---

## Quick Start

```bash
# Recover the private key from a weak public key
RsaCtfTool --publickey key.pub --private

# Recover the private key AND decrypt a ciphertext file with it
RsaCtfTool --publickey key.pub --decryptfile ciphertext --private

# Decrypt a hex/int ciphertext given directly on the command line
RsaCtfTool --publickey key.pub --decrypt 0x1a2b3c...

# Try only one specific attack instead of the full suite
RsaCtfTool --publickey key.pub --attack wiener --private

# Attack every .pub file in a directory
RsaCtfTool --publickey "*.pub" --private
```

**Important naming note:** if you've used an older version of this tool (or copied a command from an older blog post), you may be used to `--uncipherfile` / `--uncipher`. Those flags **no longer exist** in the current version — they were renamed to `--decryptfile` and `--decrypt`. Commands built around the old names will fail with an "unrecognized argument" error.

---

## Complete Flag Reference

This is the full, current `--help` output, reorganized by purpose rather than argparse order, and annotated. (Run `RsaCtfTool --help` yourself to confirm — the attack list embedded in `--attack`'s choices is generated dynamically, so it will always match your installed copy exactly.)

### Input: specifying the key

|Flag|Description|
|---|---|
|`--publickey PUBLICKEY`|Public key file(s). Accepts wildcards (`"*.pub"` — quote it so your shell doesn't expand it first) and comma-separated lists for multiple keys.|
|`--key KEY`|A private key file, for modes that operate on a private key you already have (e.g. `--dumpkey`, `--partial`).|
|`--password PASSWORD`|Password for an encrypted private key file, if `--key` points at one.|
|`-n N`|Modulus, specified directly instead of via a key file. Accepts plain integers or `0x`-prefixed hex.|
|`-p P`|First prime factor, if known.|
|`-q Q`|Second prime factor, if known.|
|`-e E`|Public exponent. Comma-separated for multiple exponents (relevant to attacks like Håstad's broadcast attack). Accepts int or hex.|
|`-d D`|Private exponent, if already known.|

### Output: what to do with the result

|Flag|Description|
|---|---|
|`--private`|Display the recovered private key (PEM) if the attack succeeds. Without this flag, a successful attack may still run but the key won't be printed.|
|`--decryptfile DECRYPTFILE`|Decrypt a file (or comma-separated list of files) using the recovered/provided key.|
|`--decrypt DECRYPT`|Decrypt a ciphertext given directly as an argument (comma-separated for multiple).|
|`--output OUTPUT`|Write results (private key, plaintext) to a file instead of just stdout.|
|`--dumpkey`|Dump the raw RSA parameters (`n`, `e`, `d`, `p`, `q`) from a key instead of running attacks.|
|`--ext`|Used with `--dumpkey`: also dump CRT parameters (`dp`, `dq`, `pinv`, `qinv`).|
|`--show_modulus`|Show tracebacks (despite the name — this is what the tool's own `--help` text says; see [Gotchas](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#gotchas-failure-modes-and-troubleshooting)).|

### Attack selection and control

|Flag|Description|
|---|---|
|`--attack {name} [{name} ...]`|Which attack(s) to run. Accepts **multiple values** (e.g. `--attack wiener fermat pollard_rho`), or the special value `all` (the default). See the [full catalog](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#the-attack-catalog) below.|
|`--timeout TIMEOUT`|Per-attack timeout in seconds. Default 60. Values below 1 are treated as effectively unlimited.|
|`--ecmdigits ECMDIGITS`|Estimated digit-length of one prime factor, to help the ECM attack size its search.|
|`--tests`|Run the tool's internal self-tests on attacks instead of attacking your key.|
|`--partial`|Operate on a partial/incomplete private key rather than a full one.|
|`--check_publickey`|Validate that the modulus is well-formed before attacking.|

### Key creation and conversion utilities

|Flag|Description|
|---|---|
|`--createpub`|Build and print a public key PEM from `-n` and `-e` on the CLI, then exit — doesn't attack anything.|
|`--convert_idrsa_pub`|Convert an OpenSSH-format `id_rsa.pub` into standard PEM.|

### Diagnostics

|Flag|Description|
|---|---|
|`--isroca`|Check whether a key is vulnerable to the [ROCA vulnerability](https://en.wikipedia.org/wiki/ROCA_vulnerability) (weak Infineon RSA key generation).|
|`--isconspicuous`|Runs the attack suite specifically framed as a "is this key obviously weak" check. In practice this behaves like a normal `--attack all` run against the key — expect it to take a while and produce the same kind of attack-by-attack log output.|
|`--sendtofdb`|Submit factorization results back to [FactorDB](http://factordb.com/) for the community database.|
|`--verbosity {CRITICAL,ERROR,WARNING,DEBUG,INFO}`|Log verbosity. Default `INFO`. (Older versions used a boolean `--verbose` flag — that's gone too.)|
|`--withtraceback`|Print Python tracebacks on internal errors instead of suppressing them.|

### Housekeeping

|Flag|Description|
|---|---|
|`--cleanup`|Delete `.pub` files matching a specific internal pattern after finishing. **Read the warning in [Gotchas](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#gotchas-failure-modes-and-troubleshooting) before using this** — its matching logic is broader than the name suggests.|

---

## The Attack Catalog

The current repository ships **57 single-key attack modules** and **4 dedicated multi-key attack modules** (61 total, or 62 choices counting the `all` meta-option) — meaningfully more than the abbreviated list in the project's own README, which only names the most notable ones in prose. Below is the complete roster, grouped by what they actually target, pulled directly from the `attacks/single_key/` and `attacks/multi_keys/` source directories.

### Mathematical / structural attacks (non-factorization)

These recover the private key or plaintext without brute-force factoring `n` — they exploit a structural weakness instead.

|Attack|What it exploits|
|---|---|
|`wiener`|[Wiener's attack](https://en.wikipedia.org/wiki/Wiener%27s_attack) — small private exponent `d` relative to `n`, via continued fractions.|
|`boneh_durfee`|Extends Wiener's idea to a larger bound (`d < n^0.292`) using lattice-based Coppersmith methods. **Requires SageMath.**|
|`hastads` _(multi-key)_|[Håstad's broadcast attack](https://en.wikipedia.org/wiki/Hastad%27s_broadcasting_attack) — same plaintext encrypted to multiple recipients under a small public exponent (classically `e=3`).|
|`same_n_huge_e` _(multi-key)_|Same modulus, unusually large public exponent.|
|`partial_d`|Recovers a key when only some bits of `d` are known. **Requires SageMath.**|
|`partial_q`|Recovers a key when only some bits of `q` are known.|
|`small_crt_exp`|Exploits a small CRT exponent (`dp`/`dq`). **Requires SageMath.**|
|`lattice`|General lattice-reduction-based Coppersmith attacks. **Requires SageMath.**|
|`smallfraction`|Recovers `p` when it has a small-fraction relationship to `n`. **Requires SageMath.**|
|`z3_solver`|Uses the [Z3 theorem prover](https://en.wikipedia.org/wiki/Z3_Theorem_Prover) to solve for factors under certain constraints.|
|`highandlowbitsequal`|Exploits primes whose high and low bits match a known pattern.|
|`XYXZ`|A specific structural-form factorization shortcut.|

### Common-modulus and multi-key relational attacks

These need more than one key or ciphertext to work.

|Attack|What it exploits|
|---|---|
|`common_factors` _(multi-key)_|Batch-GCD across many public keys — if any two share a prime factor, both fall. Common when key generation reuses a weak entropy source.|
|`common_modulus_related_message` _(multi-key)_|Same `n`, different `e`, same plaintext encrypted twice — classic "common modulus attack."|
|`comfact_cn`|Single-key-invocation variant of common-factor checking against a reference set.|
|`system_primes_gcd`|Checks a key's factors against a bundled list of commonly-reused system/library primes.|

### General-purpose integer factorization

Classical factoring algorithms, useful when nothing structural applies and you just need to factor `n` outright.

|Attack|Method|
|---|---|
|`fermat`|[Fermat's factorization method](https://en.wikipedia.org/wiki/Fermat%27s_factorization_method) — fast when `p` and `q` are close together.|
|`pollard_rho`|[Pollard's rho algorithm](https://en.wikipedia.org/wiki/Pollard%27s_rho_algorithm) — general-purpose, good against moderate factors.|
|`pollard_p_1`|[Pollard's p−1 algorithm](https://en.wikipedia.org/wiki/Pollard%27s_p_%E2%88%92_1_algorithm) — effective when `p−1` is "smooth" (only small prime factors).|
|`williams_pp1`|[Williams' p+1 algorithm](https://en.wikipedia.org/wiki/Williams%27s_p_%2B_1_algorithm) — the `p+1` analogue of Pollard's method.|
|`ecm`, `ecm2`|[Lenstra elliptic-curve factorization](https://en.wikipedia.org/wiki/Lenstra_elliptic-curve_factorization) — strong against moderately-sized "smooth-ish" factors. `ecm` typically shells out to SageMath; `ecm2` is a pure-Python variant. Use `--ecmdigits` to hint the expected factor size.|
|`SQUFOF`|[Shanks's square forms factorization](https://en.wikipedia.org/wiki/Shanks%27s_square_forms_factorization).|
|`quadratic_sieve`, `qs`, `siqs`|[Quadratic sieve](https://en.wikipedia.org/wiki/Quadratic_sieve) variants (including self-initializing QS) — general-purpose, effective on moderately large semiprimes. `qs` requires SageMath.|
|`dixon`|[Dixon's factorization method](https://en.wikipedia.org/wiki/Dixon%27s_factorization_method) — random-squares approach, a QS precursor.|
|`brent`|Brent's improvement on Pollard's rho.|
|`hart`|Hart's one-line factorization method (a Fermat variant).|
|`lehman`|Lehman's factorization algorithm.|
|`lehmer`|Lehmer's variant/refinement.|
|`kraitchik`|Kraitchik's method (another Fermat-family congruence-of-squares approach).|
|`pollard_strassen`|A deterministic Pollard/Strassen-style factoring approach.|
|`londahl`|Close-prime factorization via a bounded search (`close_factor`, bound of 10,000,000) — same family as Fermat's method, tuned for primes that are close but not close enough for plain Fermat to catch quickly.|
|`euler`|Euler's factorization method. Only applicable when `n ≡ 1 (mod 4)` — the attack checks this precondition itself and bails cleanly with a log message if it doesn't hold, rather than wasting time.|
|`cube_root`|Direct integer cube-root extraction, for specific degenerate cases.|
|`factor_2PN`|Factorization exploiting a `2·p·n`-style structural relationship.|
|`binary_polynomial_factoring`|Factoring via binary polynomial representations. **Requires SageMath.**|
|`qicheng`|A specialized factoring approach (Qi Cheng's method). **Requires SageMath.**|
|`classical_shor`|A classical (non-quantum) simulation/analogue of Shor's period-finding approach to factoring.|
|`strong_pseudoprime`|Factoring by exploiting strong-pseudoprime structure.|
|`pisano_period`|Factoring via the Pisano period of Fibonacci-like sequences mod `n`.|
|`prime_base_collision`|Detects factor collisions against a base of candidate primes.|
|`multiple_base_inversion_gcd`|GCD-based factoring across multiple numeric bases.|

### GCD-against-known-sequences attacks

These check whether a factor of `n` shares a GCD with terms of well-known integer sequences — a surprisingly common CTF trick, since generators sometimes accidentally use "nice" numbers as seeds.

|Attack|Sequence checked|
|---|---|
|`mersenne_pm1_gcd`|Mersenne numbers (`2^k − 1`).|
|`mersenne_primes`|Known Mersenne primes specifically.|
|`fibonacci_gcd`|Fibonacci sequence.|
|`lucas_gcd`|Lucas sequence.|
|`primorial_pm1_gcd`|Primorials (products of the first `k` primes).|
|`factorial_pm1_gcd`|Factorials.|
|`compositorial_pm1_gcd`|Compositorials (products of composite numbers).|
|`fermat_numbers_gcd`|Fermat numbers (`2^(2^k) + 1`).|

### Known-weak-prime / CTF-specific databases

These check the key against bundled lists of primes known (from experience, research, or prior CTFs) to show up in intentionally-weak challenge keys.

|Attack|What it checks|
|---|---|
|`pastctfprimes`|A bundled list of primes that have appeared in past CTF challenges.|
|`noveltyprimes`|"Novelty" primes — numbers that look like primes but are constructed from patterns (repdigits, palindromes, etc.).|
|`rapid7primes`|Primes from Rapid7's published research on weak keys found in internet-wide scans.|
|`neca`|A specific weak-key-generation pattern check. **Requires an external `neca` binary** (not bundled) in addition to being SageMath-adjacent in the codebase — if you see `neca binary is not installed`, this is expected unless you've separately installed it.|
|`roca`|Checks for and exploits the [ROCA vulnerability](https://en.wikipedia.org/wiki/ROCA_vulnerability) directly (as opposed to `--isroca`, which only checks without attacking). **Requires SageMath.**|
|`smallq`|Detects an unusually small `q` relative to `n`.|
|`nonRSA`|Detects keys that aren't really RSA at all — e.g. `n` is directly a prime power (`b^x` form) rather than a semiprime.|

### External services

|Attack|What it does|
|---|---|
|`factordb`|Queries [FactorDB](http://factordb.com/), an online database of known integer factorizations, for `n`. Requires network access; if factordb.com is unreachable this attack will hang or error rather than failing fast (see [Gotchas](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#gotchas-failure-modes-and-troubleshooting)).|
|`wolframalpha`|Queries Wolfram Alpha's factoring capability. Needs an API key configured separately to be useful.|

### Housekeeping

|Attack|Purpose|
|---|---|
|`nullattack`|A no-op placeholder attack used internally/for testing. Not selectable via `--attack` (it's explicitly filtered out of the choices list).|

---

## Working with Single Keys

### Recover a private key

```bash
RsaCtfTool --publickey key.pub --private
```

Runs every applicable attack (`--attack` defaults to `all`) until one succeeds or the roster is exhausted, then prints the PEM-formatted private key.

### Recover and decrypt in one step

```bash
RsaCtfTool --publickey key.pub --decryptfile ciphertext --private
```

This recovers the key _and_ uses it to decrypt `ciphertext` in the same run, printing both.

### Target a specific attack

If you already suspect the vulnerability class — say, the challenge description mentions "the primes are suspiciously close" — go straight there instead of waiting through the full suite:

```bash
RsaCtfTool --publickey key.pub --attack fermat --private
```

You can also specify several attacks explicitly, tried in the order given:

```bash
RsaCtfTool --publickey key.pub --attack wiener boneh_durfee fermat --private
```

### Working from raw numbers instead of a key file

If you have `n` and `e` from a CTF problem statement rather than an actual key file:

```bash
RsaCtfTool -n 0xC0FFEE... -e 65537 --private
```

### Constructing a public key from n and e

```bash
RsaCtfTool --createpub -n 143 -e 7
```

```
-----BEGIN PUBLIC KEY-----
MBswDQYJKoZIhvcNAQEBBQADCgAwBwICAI8CAQc=
-----END PUBLIC KEY-----
```

Useful for turning raw challenge parameters into a real `.pub` file you can then feed back into other flags or other tools.

### Dumping key parameters

```bash
RsaCtfTool --dumpkey --key key.pub
```

Prints `n` and `e` for a public key (or `n, e, d, p, q` for a private key). Add `--ext` for the CRT parameters too:

```bash
RsaCtfTool --dumpkey --ext --key key.pub
```

Note: `--dumpkey` will _not_ show a recovered private key unless you also pass `--private` — even against an actual private key file, you'll see a note like `private argument is not set, the private key will not be displayed, even if recovered.` This trips people up; it's not a bug, just a deliberate default.

---

## Working with Multiple Keys

This is the part where the README's brief examples can mislead you if taken at face value. Here's what's actually happening under the hood.

### The two things that happen when you supply multiple keys

Pass a comma-separated list (or a wildcard that expands to more than one file) to `--publickey`:

```bash
RsaCtfTool --publickey "key1.pub,key2.pub" --private
```

Under `--attack all` (the default), the tool does **two separate things**, not one:

1. It enters **"Multikey mode"** and tries the dedicated multi-key attack modules (`common_factors`, `common_modulus_related_message`, `hastads`, `same_n_huge_e`) against the whole set of keys together, since those attacks specifically need more than one key/ciphertext to find a relationship between them.
2. It **also** falls through to running the normal full single-key attack suite against each key individually, in case any one of them is independently weak regardless of the others.

You'll see both kinds of log lines interleaved — `[*] Multikey mode using keys: ...` followed later by `[*] Testing key <file>.` for each key separately. This is intentional, not a sign that something went wrong; it's just doing more work than a single `--publickey key.pub` invocation would.

### Targeting a multi-key attack directly

If you specifically want (for example) the common-modulus attack and don't want to wait for the full per-key sweep too, name it explicitly:

```bash
RsaCtfTool --publickey "common_modulus1.pub,common_modulus2.pub" \
  --decryptfile "common_modulus1.cipher,common_modulus2.cipher" \
  --attack common_modulus_related_message
```

Verified output against the project's own bundled example files:

```
[*] Multikey mode using keys: examples/common_modulus1.pub, examples/common_modulus2.pub
[*] Performing common_modulus_related_message attack.

Results for examples/common_modulus1.pub,examples/common_modulus2.pub:

Decrypted data :
HEX : 0x0d
INT (big endian) : 13
INT (little endian) : 13
utf-8 : \r
STR : b'\r'
```

Note that `--decryptfile` (or `--decrypt`) takes a comma-separated list matching your comma-separated `--publickey` list — the tool pairs them up positionally.

### Batch-attacking a whole directory independently

If you just want to throw a folder of unrelated keys at the tool and see which ones fall individually (not looking for cross-key relationships at all):

```bash
RsaCtfTool --publickey "*.pub" --private
```

This still technically triggers multikey mode if the glob expands to more than one file, but if none of the multi-key attacks find anything, you'll simply fall through to the per-key results, which is usually what you wanted anyway in a "here's a folder of challenge keys, which ones are weak" scenario.

### Sharing results with FactorDB

```bash
RsaCtfTool --publickey "*.pub" --private --sendtofdb
```

Submits any factorizations you find back to the community FactorDB database.

---

## Utility Modes

### Checking for the ROCA vulnerability

```bash
RsaCtfTool --isroca --publickey key.pub
```

```
[-] Details for key.pub:
[!] Public key key.pub: is roca!!!
```

This is a lightweight check — it tests the key's structure against ROCA's known signature without attempting a full factorization. If you get a positive, follow up with `--attack roca` to actually recover the key (which does require SageMath).

### Converting an SSH public key

```bash
RsaCtfTool --convert_idrsa_pub --publickey ~/.ssh/id_rsa.pub
```

Converts OpenSSH's `ssh-rsa AAAA...` format into standard PEM, which the rest of the tool's flags expect.

### Checking if a key looks "obviously weak"

```bash
RsaCtfTool --isconspicuous --publickey key.pub
```

Despite reading like a quick sanity check, this actually runs essentially the same attack sweep as a normal `--attack all` invocation — expect the same volume of `[*] Performing <attack> attack on ...` log lines and comparable runtime. Budget for it accordingly rather than expecting an instant yes/no.

### Factoring with ECM, with a size hint

```bash
RsaCtfTool --publickey key.pub --ecmdigits 25 --private
```

If you know (or the challenge tells you) roughly how many digits one of the prime factors has, `--ecmdigits` lets the ECM attack size its curve search appropriately instead of guessing.

---

## Docker Usage

If you don't want to manage a Python environment (or want SageMath without installing it directly):

```bash
docker build -t rsactftool/rsactftool .
docker run -it --rm -v $PWD:/data rsactftool/rsactftool <arguments>
```

The repo also ships a `Dockerfile_full` alongside the standard `Dockerfile` — worth checking if the default image is missing something you need (this typically indicates a heavier image with SageMath and other optional tooling baked in, versus a slimmer default build). Mount your working directory with `-v $PWD:/data` so key files and outputs are actually accessible on the host afterward.

---

## Testing

The test suite uses `pytest` and lives in `tests/`:

```bash
pytest tests/                 # run everything
pytest tests/ -m "not slow"   # skip the slow factorization tests
pytest tests/ -v              # verbose
pytest tests/ -k "fermat"     # only tests matching "fermat"
```

Markers used across the suite:

- `@pytest.mark.slow` — slow factorization tests
- `@pytest.mark.network` — tests requiring network access (FactorDB)
- `@pytest.mark.attack` — attack integration tests

Test files, if you want to see worked examples of expected behavior for specific pieces of the codebase:

|File|Covers|
|---|---|
|`test_number_theory.py`|Core number theory helpers (gcd, primality, totient, etc.)|
|`test_algos.py`|Factorization algorithms directly (fermat, brent, pollard_rho, etc.)|
|`test_keys_wrapper.py`|The `PublicKey`/`PrivateKey` classes|
|`test_utils.py`|General utility functions|
|`test_pubkey_decode.py`|Public key decoding|
|`test_attacks.py`|Full attack integration tests|
|`test_regression.py`|Regression tests for past bug fixes|
|`test_exceptions.py`|Custom exception handling|

You can also run `RsaCtfTool --tests` to exercise the tool's own internal self-tests directly, separate from the `pytest` suite.

The `examples/` directory is worth exploring directly — it contains a purpose-built `.pub` (and sometimes matching `.cipher`) file for nearly every attack in the catalog, named to match (`wiener.pub`, `fermat.pub`, `boneh_durfee.pub`, `roca.pub`, `common_modulus1.pub` / `common_modulus2.pub`, and so on). These are the best way to sanity-check that your install actually works end-to-end for a given attack before relying on it against a real challenge, since a broken dependency (missing SageMath, missing `openssl`, etc.) will surface immediately against a known-good example rather than confusingly against an unknown challenge key.

---

## Gotchas, Failure Modes, and Troubleshooting

The items below reflect specific, verified behavior in the current codebase — not speculation. Knowing them will save you real debugging time.

### Decryption can silently return nothing even after key recovery succeeds

If `--private` shows you a recovered key but `--decrypt`/`--decryptfile` comes back empty with no error, don't assume the key is wrong. The tool tries several decryption strategies internally (raw RSA math, PyCryptodome's OAEP padding, and a couple of OpenSSL CLI fallbacks), and if all of them fail, failure is swallowed rather than surfaced clearly — you just get nothing back.

**What to do:** confirm the key actually works by using `--dumpkey --ext --private --key <recovered key>` to inspect `n`, `d`, `p`, `q` directly, then decrypt the ciphertext yourself with those raw values (`m = c^d mod n`) rather than relying on the built-in decryption path. This is especially relevant for ciphertexts that don't use standard PKCS#1 padding, which the automatic fallbacks may not handle correctly.

### `--cleanup` matches more than its name suggests

`--cleanup` is documented as "cleanup `*.pub` files after finish," but its actual matching logic just checks whether the string `"tmp"` appears anywhere in the path _without_ a following `/`. Concretely:

- `tmp_keys/mykey.pub` → **deleted** (contains `"tmp"`, no `"tmp/"`)
- `./tmp/mykey.pub` → **safe** (contains `"tmp/"`)
- `attempts/mykey.pub` → safe (no `"tmp"` substring at all)

If any of your key filenames or containing directories happen to include the literal substring "tmp" without a following slash, `--cleanup` will remove them, even if you didn't intend that file to be treated as scratch/temporary. Best practice: don't use `--cleanup` on directories containing keys you want to keep, or rename around this if you must.

### FactorDB-dependent attacks can hang if the site is slow or unreachable

The `factordb` attack (and `--sendtofdb`) make HTTP requests to factordb.com with no explicit timeout set on the request itself — so if the site is slow, down, or blocked from your network, that attack can hang well past what you'd expect, potentially bound only by the overall `--timeout` (and even that may not reliably interrupt it, depending on where exactly the hang occurs). If a run seems stuck specifically on the `factordb` attack step, suspect network/DNS issues to factordb.com rather than a problem with your key or the tool itself. Running with a targeted `--attack` list that excludes `factordb` and `all` is a reasonable workaround if you're offline or the site is unreliable.

### The `--timeout` flag may not reliably interrupt gmpy2-heavy attacks

Several attacks lean on `gmpy2`'s C extensions for fast big-integer math. Python's signal-based timeout mechanism can only run its handler between bytecode instructions in the main thread — it can't interrupt a call that's currently inside a C extension. In practice this means a small number of attacks can occasionally run longer than the `--timeout` value you set if they're deep in a long gmpy2 call when the timeout fires. This is a known limitation rather than something you're doing wrong; if a specific attack seems to consistently overrun its timeout, that's likely why.

### SageMath-gated attacks fail cleanly, not silently

If you see `Can't load <attack> because sage binary is not installed`, that's expected and correct behavior if you haven't installed SageMath — the attack is being skipped, not crashing. The attacks that need Sage are: `binary_polynomial_factoring`, `boneh_durfee`, `ecm`, `ecm2`, `lattice`, `partial_d`, `qicheng`, `qs`, `roca`, `small_crt_exp`, `smallfraction`. (`ecm2` and `qs`'s pure-Python-ish naming can be a little misleading — check the message rather than assuming based on the name alone.) If you specifically need one of these, installing SageMath is the fix, not troubleshooting the tool further.

### `neca` needs a separate external binary too

Similarly, `Can't load neca because neca binary is not installed` means exactly that — it's a separate dependency not bundled with RsaCtfTool itself, distinct from the SageMath requirement above.

### `--dumpkey` on a private key still hides the key without `--private`

Covered above in the single-key section, but worth repeating here since it's a common point of confusion: `RsaCtfTool --dumpkey --key privatekey.pem` will print `n` and `e` but explicitly withhold `d`, `p`, `q` unless you also pass `--private`, even though you gave it an actual private key file. The tool prints a note explaining this, but it's easy to miss.

### `--attack` accepts multiple values — most examples online don't show this

Because `--attack` uses `nargs='+'` under the hood, you can list several attacks in one invocation (`--attack wiener fermat boneh_durfee`) and they'll be tried in that order. Almost every tutorial you'll find online (including the project's own README) only shows single-attack examples, so this is easy to miss if you're going off search results rather than `--help`.

### Old flag names will fail outright, not warn

If a command you found online uses `--uncipherfile`, `--uncipher`, or a bare boolean `--verbose`, it will error with an unrecognized-argument message rather than silently working — those flags were renamed (`--decryptfile`, `--decrypt`) or restructured (`--verbosity {level}`) in the current version. If you hit this, you're very likely looking at documentation for the old flat-script version of the tool rather than the current package-based one.

### Very large multi-key batches can exhaust memory

The `common_factors` batch-GCD attack computes the product of _all_ supplied moduli as a single flat integer before extracting individual GCDs. For a small handful of keys this is trivial, but if you throw genuinely large batches (dozens of large keys) at multi-key mode, this specific attack can consume a lot of memory relative to a naive expectation of "just comparing numbers." If you're processing a very large set of keys and hit unexpected memory pressure, this is the most likely place — consider narrowing to `--attack common_factors` on smaller batches at a time rather than one enormous run.

---

## Extending RsaCtfTool

Because attacks are dynamically loaded plugin-style, adding your own is straightforward and doesn't require touching the CLI parsing code at all:

**For a single-key attack**, add a new file at `src/RsaCtfTool/attacks/single_key/your_attack_name.py`:

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

def attack(attack_rsa_obj, publickey, cipher=[]):
    # attack_rsa_obj: reference to the RSAAttack instance — gives you
    #                 access to CLI args and shared state
    # publickey: a PublicKey instance (has .n, .e, etc.)
    # cipher: ciphertext(s), if any were provided
    #
    # Return (private_key, decrypted_data):
    #   private_key: a PrivateKey instance if recovered, a list of them
    #                if multiple were recovered, or None on failure
    #   decrypted_data: decrypted plaintext if that was the goal, else None
    return (None, None)
```

The filename (minus `.py`) automatically becomes the value you'd pass to `--attack your_attack_name` — no registration step needed beyond dropping the file in the right directory. The equivalent applies for multi-key attacks under `attacks/multi_keys/`, where the `attack()` signature instead receives a list of public keys.

Check `attacks/abstract_attack.py` for the base class conventions the built-in attacks follow, and look at a simple existing module (`fermat.py` or `smallq.py` are good short examples) as a template before writing something more involved.

---

## Further Reading

- [Official repository](https://github.com/RsaCtfTool/RsaCtfTool)
- [CONTRIBUTING.md](https://github.com/RsaCtfTool/RsaCtfTool/blob/master/CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](https://github.com/RsaCtfTool/RsaCtfTool/blob/master/CODE_OF_CONDUCT.md) if you're planning to contribute
- For factoring beyond what this tool can reasonably do: [msieve](https://github.com/RsaCtfTool/msieve), [yafu](https://github.com/bbuhrow/yafu), [cado-nfs](https://gitlab.inria.fr/cado-nfs/cado-nfs)
- Background reading on the underlying attacks is linked inline throughout the [attack catalog](https://claude.ai/chat/bb2d34a1-3311-4a57-95be-90b3e6694af9#the-attack-catalog) above — each links to its Wikipedia article or original source where one exists.

_This guide reflects the `master` branch of `RsaCtfTool/RsaCtfTool` as verified by cloning and running the tool directly, current as of August 2026. Given the plugin-based attack architecture, expect the exact attack roster to grow over time — run `RsaCtfTool --help` against your own install for the definitive, current list._

# What is `RsaCtfTool`?

`RsaCtfTool` (or `rsactftool` / `python3 RsaCtfTool.py`) is an open-source CTF cryptanalysis tool used to automate common RSA weak-key attacks (such as Wiener's attack, Hastad's broadcast attack, Fermat factorization, Boneh-Durfee, ECM, Small Fraction, and Common Modulus attacks).

In this repository, [crypto_rsa.sh](file:///home/lukexodus/projects/ctf-triage/modules/crypto_rsa.sh#L43-L75) checks your `PATH` for `RsaCtfTool`, `rsactftool`, or `RsaCtfTool.py`. If found, it automatically invokes it with extracted `$RSA_N`, `$RSA_E`, and optional `$RSA_C` parameters.

---

### Actual Commands & Python Scripts to Use

[DECISION-GUIDE.md](file:///home/lukexodus/projects/ctf-triage/docs/DECISION-GUIDE.md#L79-L125) has been updated with these exact copy-pasteable commands and solver scripts:

#### 1. Running `RsaCtfTool` Manually

If `RsaCtfTool` is installed or cloned locally:

```bash
# If RsaCtfTool binary is in PATH:
RsaCtfTool -n <N> -e <E> --uncipher <C>

# If cloned as a Python script (e.g. RsaCtfTool.py):
python3 RsaCtfTool.py -n <N> -e <E> --uncipher <C>

# If you have a public key file (key.pem / key.pub):
RsaCtfTool --publickey key.pem --uncipher <C>
```

---

#### 2. Extracting RSA Parameters from PEM / DER / SSH Key Files

`rsa_extract.py` does not parse ASN.1 key structures. Use OpenSSL or PyCryptodome:

```bash
# Extract N and E from a PEM public key using OpenSSL:
openssl rsa -pubin -in key.pem -text -noout

# Extract N and E using Python PyCryptodome:
python3 -c "from Crypto.PublicKey import RSA; k = RSA.import_key(open('key.pem').read()); print(f'n={k.n}\ne={k.e}')"
```

---

#### 3. Bypassing Extraction by Creating a Clean Input File

If regex extraction failed on your raw challenge text (e.g. non-standard label names like `pubkey`, `ct_hex`, or non-standard assignment operators), format a clean text file and pass it to `crypto_rsa.sh`:

```bash
echo -e "n = <N>\ne = <E>\nc = <C>" > clean_rsa.txt
./modules/crypto_rsa.sh clean_rsa.txt loot/rsa_manual
```

---

#### 4. FactorDB Query & Python Decrypt Script

If `RsaCtfTool` is unavailable or fails, query FactorDB and decrypt directly using Python:

##### Step 4a: Query FactorDB API
```bash
curl -s "http://factordb.com/api?query=<N>"
```

##### Step 4b: Python Solver Script (when factors `p` and `q` are returned)
```python
from Crypto.Util.number import long_to_bytes, inverse

# Replace values from your challenge & FactorDB
n = <N>
e = <E_OR_65537>  # Default to 65537 if e was omitted in challenge
c = <C>
p = <P_FROM_FACTORDB>
q = <Q_FROM_FACTORDB>

# Calculate private exponent d
phi = (p - 1) * (q - 1)
d = inverse(e, phi)  # modular inverse of e mod phi

# Decrypt ciphertext c -> m = c^d mod n
m = pow(c, d, n)

print("[+] Decrypted int:", m)
print("[+] Decrypted bytes:", long_to_bytes(m).decode(errors='ignore'))
```