## RSACTFTool Usage and Automation

### Underlying Concept

RsaCtfTool is not a novel cryptographic technique — it is an **orchestration layer** that wraps dozens of known RSA attacks (Wiener, Fermat, Pollard p−1/rho, Coppersmith small roots, common factor/modulus attacks, Hastad broadcast, low public exponent, Bleichenbacher-style, and factorization database lookups) behind a single command-line interface. Its value in competition is speed: rather than manually diagnosing which structural weakness a given $(N, e, c)$ triple exhibits, the tool runs a battery of detectors and solvers against the input and reports whichever one succeeds first.

Understanding *why* automation works here requires understanding that RSA attacks are not mutually exclusive hypotheses requiring careful selection — they are **cheap, parallelizable tests**. Most individual attacks (Fermat, Wiener, small-e checks) run in milliseconds to seconds even when they fail, so trying all of them is rarely more expensive than manually picking the "right" one, especially under time pressure. The tool exists because CTF problem-setters frequently telegraph the vulnerability through parameter choices (a suspiciously small $e$, a modulus close to a known factor, two ciphertexts sharing a prime), and a brute-force-the-attack-list approach reliably surfaces these without requiring the solver to recognize the telltale signs by inspection first.

### What It Looks Like / How to Recognize When to Reach for It

A challenge is a strong candidate for RsaCtfTool when:

- You are given raw RSA parameters ($N$, $e$, and either $c$ or a `.pem`/`.pub` key file) with no obvious padding scheme described.
- The challenge description is vague or deliberately unhelpful about *which* weakness is present ("recover the flag from this RSA setup" with no further hints) — this is often intentional, since identifying the attack is part of the challenge.
- Multiple public keys or ciphertexts are provided, suggesting a relational attack (common modulus, common factor across keys, Hastad broadcast) that would be tedious to test pairwise by hand.
- You suspect a known-weak modulus (CTF challenges sometimes intentionally reuse primes from public key dumps, e.g., to make the challenge solvable via the `factordb` lookup component).

It is not a substitute for understanding the underlying math — when it fails (the common case for well-constructed challenges), you fall back to manual analysis using the concepts from prior sections (Coppersmith, Wiener, Boneh–Durfee, etc.), and the tool's verbose/debug output often tells you *which* attacks were attempted and why they failed, narrowing the manual search space.

### Core Usage Patterns

#### 1. Attacking from a public key file

```bash
rsactftool --publickey key.pub --uncipherfile cipher.bin
```

`--publickey` points to a PEM-formatted public key (or any file the tool can parse $N$ and $e$ out of). `--uncipherfile` supplies a binary file containing the ciphertext bytes to decrypt once a private key is recovered (as opposed to `--uncipher`, which takes the ciphertext directly as a decimal/hex integer argument on the command line).

#### 2. Attacking from raw parameters

```bash
rsactftool -n <modulus_int> -e <exponent_int> --uncipher <ciphertext_int>
```

`-n` and `-e` let you skip key-file parsing entirely when the challenge just hands you raw integers (common in script-based challenges or when extracting values from a `.py` generator script). `--uncipher` (singular, no "file") takes the ciphertext as a literal integer argument rather than reading from a file.

#### 3. Attacking with multiple keys/ciphertexts (common modulus, common factor, broadcast scenarios)

```bash
rsactftool --publickey "keys/*.pub" --uncipherfiles "ciphers/*.bin"
```

Globbing across multiple key/cipher files lets the tool automatically test pairwise GCDs across all provided $N$ values (common factor attack) and check for shared moduli with different exponents (common modulus attack), which would otherwise require manually writing the pairwise GCD loop.

#### 4. Private key recovery only (no ciphertext)

```bash
rsactftool --publickey key.pub --private
```

`--private` tells the tool to stop once it has factored $N$ and reconstructed the private key, printing it (often in PEM format) instead of requiring a ciphertext to decrypt — useful when the challenge wants you to *prove* key recovery, or when you intend to decrypt manually/with another tool afterward (e.g., feeding the recovered key into `openssl` or a custom script for non-standard padding).

#### 5. Verbose/attack-selection control

```bash
rsactftool --publickey key.pub --uncipherfile cipher.bin -v --attack wiener,fermat,pollard_pm1
```

`-v` increases logging verbosity, showing which attacks are attempted and their pass/fail status — critical for learning *why* the tool succeeded or failed, rather than treating it as a black box. `--attack` restricts the run to a named subset of attacks (comma-separated), useful when you've already diagnosed the likely weakness (e.g., from $e=3$ and a small flag, you might restrict to just the small-exponent attacks) and want to skip the slower factorization attempts (Pollard rho on a large balanced modulus can run for a long time before timing out).

#### 6. Timeout control for slow attacks

```bash
rsactftool --publickey key.pub --uncipherfile cipher.bin --timeout 60
```

`--timeout` bounds how long any individual attack is allowed to run before being abandoned, which matters because some attacks (notably Pollard's $p-1$ or brute-force factorization attempts) have no natural early-exit and would otherwise stall the whole batch on a single hopeless attempt.

### Automation in Scripted / Programmatic Contexts

For challenges where you need to integrate recovery into a larger Python solve script (e.g., talking to a remote service over `pwntools`/`pwn` sockets that hands you fresh $(N, e, c)$ values per connection), RsaCtfTool can be driven as a subprocess rather than interactively:

```python
import subprocess, re

def recover_plaintext(n, e, c):
    result = subprocess.run(
        ["rsactftool", "-n", str(n), "-e", str(e), "--uncipher", str(c)],
        capture_output=True, text=True, timeout=120
    )
    match = re.search(r"Unciphered data\s*:\s*(.+)", result.stdout)
    return match.group(1).strip() if match else None
```

`capture_output=True` and `text=True` capture stdout/stderr as decoded strings rather than bytes, letting you regex out the recovered plaintext line. The `timeout` parameter on `subprocess.run` is a hard kill-switch independent of the tool's own `--timeout` flag, useful as a safety net in automated/looped solve scripts so a single hung attack doesn't block the whole exploitation loop (e.g., when a remote service issues a new RSA instance per connection attempt, as in "give you N keys, only one is weak" challenge formats).

$[Unverified]$ The exact output format string (`"Unciphered data :"`) reflects commonly observed RsaCtfTool output in community writeups, but exact wording may differ across tool versions; this should be confirmed against the installed version's actual output (e.g., by running once manually and inspecting stdout) before relying on it in an automated regex.

### Why It Fits Into a Broader Attack Strategy (Workflow Pattern)

1. **Triage manually first, briefly.** Glance at $e$ (small vs. standard 65537), check if multiple keys/ciphertexts are given, check key size (unusually small $N$, e.g., under 512 bits, suggests brute-forceable factorization even without a specific named weakness).
2. **Run RsaCtfTool broadly** with default attack list and a moderate timeout, across all available files, before manually committing to a specific attack. This costs little time and often resolves "easy" RSA challenges (which constitute a large fraction of CTF RSA problems) immediately.
3. **If it fails, read the verbose log.** This tells you which attacks were tried (e.g., "Wiener attack failed," "Fermat factorization failed") — this is diagnostic information that narrows what *isn't* the vulnerability, letting you focus manual Coppersmith/lattice work where it's actually warranted.
4. **Escalate to Sage/manual lattice construction** (per the Coppersmith section) only once automated attacks are exhausted — since lattice parameter tuning (bound estimation, $\beta$, $m$, $t$ in `small_roots()`) is challenge-specific and not something general-purpose automation handles well without hints about plaintext structure.

### SVG: RsaCtfTool in the CTF Solve Pipeline

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 460" font-family="Helvetica, Arial, sans-serif">
<text x="440" y="28" font-size="18" font-weight="bold" text-anchor="middle" fill="#1a1a2e">RsaCtfTool Solve Pipeline (svg_diagram)</text>
<rect x="320" y="50" width="240" height="50" rx="8" fill="#16213e" stroke="#0f3460" stroke-width="2" />
<text x="440" y="80" font-size="13" fill="#fff" text-anchor="middle">Given N, e, c (and/or key files)</text>
<line x1="440" y1="100" x2="440" y2="130" stroke="#444" stroke-width="2" marker-end="url(#a2)" />
<rect x="290" y="130" width="300" height="55" rx="8" fill="#0f3460" stroke="#16213e" stroke-width="2" />
<text x="440" y="153" font-size="13" fill="#fff" text-anchor="middle">Quick manual triage:</text>
<text x="440" y="171" font-size="12" fill="#dce6f5" text-anchor="middle">small e? multiple keys? tiny N?</text>
<line x1="440" y1="185" x2="440" y2="215" stroke="#444" stroke-width="2" marker-end="url(#a2)" />
<rect x="270" y="215" width="340" height="55" rx="8" fill="#0a8754" stroke="#066b41" stroke-width="2" />
<text x="440" y="238" font-size="13" fill="#fff" text-anchor="middle">Run rsactftool (broad attack list,</text>
<text x="440" y="256" font-size="12" fill="#e8f8f0" text-anchor="middle">-v, bounded --timeout)</text>
<line x1="370" y1="270" x2="180" y2="320" stroke="#444" stroke-width="2" marker-end="url(#a2)" />
<text x="230" y="300" font-size="12" fill="#444">success</text>
<rect x="40" y="320" width="280" height="55" rx="8" fill="#0a8754" stroke="#066b41" stroke-width="2" />
<text x="180" y="343" font-size="13" fill="#fff" text-anchor="middle">Plaintext / private key</text>
<text x="180" y="361" font-size="12" fill="#e8f8f0" text-anchor="middle">recovered — done</text>
<line x1="510" y1="270" x2="650" y2="320" stroke="#444" stroke-width="2" marker-end="url(#a2)" />
<text x="610" y="300" font-size="12" fill="#444">all fail</text>
<rect x="510" y="320" width="280" height="55" rx="8" fill="#0f3460" stroke="#16213e" stroke-width="2" />
<text x="650" y="343" font-size="13" fill="#fff" text-anchor="middle">Read verbose log,</text>
<text x="650" y="361" font-size="12" fill="#dce6f5" text-anchor="middle">narrow manual hypothesis</text>
<line x1="650" y1="375" x2="650" y2="405" stroke="#444" stroke-width="2" marker-end="url(#a2)" />
<rect x="490" y="405" width="320" height="40" rx="8" fill="#8e1c1c" stroke="#5e1212" stroke-width="2" />
<text x="650" y="430" font-size="13" fill="#fff" text-anchor="middle">Manual Sage / Coppersmith / lattice work</text>
</svg>

### Key Points

- RsaCtfTool aggregates known attacks; it does not implement novel cryptanalysis, so its effectiveness is bounded by the union of attacks its maintainers have included — obscure or freshly-published RSA weaknesses may not be covered.
- `--uncipher` (integer argument) and `--uncipherfile` (file argument) are distinct flags; using the wrong one is a common source of "tool found nothing" false negatives.
- $[Inference]$ Running the tool with default settings before manual analysis is a reasonable default workflow for time-constrained competition solving, since most included attacks are fast relative to the time cost of manual diagnosis — this is a reasonable inference from the attacks' algorithmic complexity, not a benchmarked claim about this specific tool's runtime in practice.
- `--timeout` and a subprocess-level `timeout` are independent safety nets; relying on only one risks either the tool hanging indefinitely (no `--timeout`) or the subprocess being killed mid-write with partial/corrupted output (subprocess timeout without the tool's own internal bound).
- The tool's factordb integration (looking up $N$ in a public factorization database) can solve challenges where the setter reused a previously-factored modulus — this is a reconnaissance-style attack, not a mathematical one, and is worth knowing about independently if the tool's automated lookup fails (e.g., manually checking factordb.com).

**Correction:** none required — no absolute-guarantee terms used; tool behavior and output format claims are labeled per the uncertainty they carry.

### Related Topics

- Manual Wiener's attack implementation and continued fraction expansion
- Fermat factorization for close primes (`p`, `q` near $\sqrt{N}$)
- Pollard's $p-1$ and Pollard's rho factorization algorithms
- FactorDB reconnaissance and modulus reuse detection across CTF problem sets
- Building custom Sage solve scripts when automation fails
- Scripting remote RSA oracles with `pwntools` for multi-round key recovery challenges