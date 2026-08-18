## Algorithm Recovery from Compiled Logic

### Identification: Recognizing Which Algorithm You're Looking At

**Key Points**
- Algorithm recovery is the step after pseudocode triage: you've found the relevant function, and now must identify *which* known algorithm (or algorithm family) it implements so you can either reimplement it directly or exploit known weaknesses.
- Recognizable structural fingerprints save enormous time: constant tables (S-boxes, magic numbers like `0x9E3779B9` for golden-ratio hashing, `0x67452301` for MD5/SHA initialization vectors) are the fastest possible identification signal — search for them before reading logic line by line.
- Loop-shape fingerprints matter: 64/80-round loops with bitwise rotate+XOR suggest a hash function (MD5, SHA-1, SHA-256); a loop with modular exponentiation suggests RSA; a loop XOR-ing against a repeating short buffer suggests a stream cipher or simple XOR "encryption"; nested loops with array shuffling suggest a block cipher permutation (AES S-box/ShiftRows-like) or an RC4 KSA/PRGA.
- Check constants against public databases before trying to derive the algorithm from first principles — this is almost always faster.

### Decision Tree: Algorithm Family Triage

```mermaid
flowchart TD
    A[Function identified as crypto/encoding-relevant] --> B{Hardcoded constant table present?}
    B -->|Yes| C[Search constant against known crypto IV/S-box databases]
    B -->|No obvious table| D{Loop count fixed and large e.g. 16/64/80 rounds?}
    C --> E[Match found?]
    E -->|Yes| F[Confirmed: standard algorithm, use library reimplementation]
    E -->|No match| G[Possibly custom/modified standard algorithm]
    D -->|Yes| H[Likely block cipher or hash function - inspect round function]
    D -->|No, single pass over data| I{XOR/add against repeating key observed?}
    I -->|Yes| J[Stream cipher / simple XOR encoding]
    I -->|No| K{Modular exponentiation or large-integer math?}
    K -->|Yes| L[RSA or Diffie-Hellman family]
    K -->|No| M[Custom/bespoke algorithm - full manual trace required]
    H --> N{Round function matches known cipher structure?}
    N -->|Yes, matches AES/DES/etc structure| F
    N -->|No, unfamiliar structure| G
    G --> M
```

### Investigative Questions, In Order

1. **Are there any hardcoded constants, tables, or magic numbers in the function?** Extract every literal value and check it against known cryptographic constants before doing anything else — a single matched constant can identify an entire algorithm in seconds.
2. **What is the loop structure — fixed round count, data-length-dependent, or single-pass?** Fixed large round counts (16, 32, 64, 80) strongly suggest a standardized cipher or hash; single-pass loops suggest simpler XOR/additive schemes; data-dependent branching within a loop suggests a custom or non-standard transform.
3. **Is arithmetic dominated by XOR/shift/rotate, or by multiply/modulo on large values?** This is the fastest triage discriminator between symmetric-key/hash-style algorithms and public-key/number-theoretic algorithms.
4. **Does the function operate on fixed-size blocks (8/16 bytes) or a byte stream of arbitrary length?** Block-based processing suggests a block cipher (DES=8 bytes, AES=16 bytes); stream-based suggests RC4-style or simple XOR.
5. **If no match to a known algorithm is found, is the structure derivative of a known algorithm with modified constants** (a common CTF technique — "AES but with a custom S-box", "MD5 but truncated")? Check whether the *skeleton* matches even if constants don't, since many challenge authors deliberately tweak standard algorithms rather than invent new ones.

### Tool-and-Command Cheatsheet

**Constant/Signature Identification**
```bash
# Search binary for known crypto constants directly
grep -a "67452301\|efcdab89\|98badcfe" binary   # MD5/SHA1 IVs (byte-order dependent, check both)

# Use signature-detection plugins in your decompiler
# Ghidra: "FindCrypt" script (community plugin) scans for known constant tables
# IDA: "findcrypt2" / "Signsrch" plugins do the same

# Manual constant lookup once extracted
python3 -c "print(hex(0x9E3779B9))"   # cross-reference against known algorithm constant lists
```

**CyberChef for Rapid Hypothesis Testing**
```
# Paste extracted ciphertext/data and try common recipes rapidly:
# XOR Brute Force, From Base64, RC4, AES Decrypt, MD5, etc.
# Fastest way to validate a hypothesis about the algorithm without writing code first
```

**Extracting and Verifying Round Functions**
```python
# Once round function is identified, verify against a reference implementation
import hashlib
# Compare intermediate values from binary execution (via debugger) against
# a known-good Python implementation of the suspected algorithm, round by round

# Example: verifying suspected MD5 against actual hashlib output
test_input = b"test"
print(hashlib.md5(test_input).hexdigest())
# breakpoint after round 1 in debugger, compare intermediate state
```

**Confirming via Dynamic Tracing**
```bash
gdb -x trace_rounds.gdb ./binary
# trace_rounds.gdb: set breakpoints inside the loop, dump register/memory state
# each iteration, diff against expected algorithm's known intermediate values
```

**Recovering Bespoke/Modified Algorithms**
```python
# When no standard algorithm matches, extract the transform as a black-box function
# and empirically characterize it:
def probe(input_byte):
    # call into binary via ctypes, ptrace injection, or manual emulation (unicorn engine)
    pass

# Unicorn Engine for emulating just the suspect function without full binary execution
from unicorn import *
# load just the function's bytes, set up registers/stack, single-step, observe output
```

### Common Red Herrings and Misdiagnosis Traps

- **Assuming a custom-looking transform is fully bespoke when it's actually a modified standard algorithm.** Challenge authors frequently take AES, RC4, or MD5 and tweak one constant or step — always check whether the *skeleton* matches a known algorithm even when constants don't.
- **Misidentifying a hash function as encryption (or vice versa).** Hash functions are one-way and irreversible by design; if you're looking for a "decrypt" routine and the function has no inverse operations (no corresponding decrypt-mode branch, no key-dependent invertible steps), you're likely looking at a hash, and brute-forcing/dictionary attack is the correct approach, not "decryption."
- **Confusing encoding with encryption.** Base64, hex encoding, and similar reversible-without-a-key transforms are sometimes mistaken for "weak encryption" — check whether a key/secret is actually involved in the transform before assuming cryptographic weakness is the intended attack surface.
- **Missing that the "algorithm" is actually two layers composed** (e.g., XOR then Base64, or custom substitution then standard hash) — recovering only the outer layer and concluding the analysis prematurely is a common CTF trap.
- **Over-trusting automated signature-detection plugins.** FindCrypt/Signsrch catch textbook constant tables but miss algorithms with constants computed at runtime, byte-swapped, or split across multiple variables — a clean scan result doesn't guarantee "no known algorithm present."
- **Assuming large numbers automatically mean RSA.** Big-integer arithmetic also appears in Diffie-Hellman, ECC, and various PRNGs — confirm the specific operation (modular exponentiation vs. point multiplication vs. linear congruential stepping) before committing to an RSA-specific attack strategy.

### Getting Unstuck: Pivot Checklist

- **Run the constant-extraction step again, more thoroughly.** If initial FindCrypt/Signsrch scans found nothing, manually extract every immediate value in the function and check each individually — automated tools miss constants that are computed rather than hardcoded, or stored byte-reversed.
- **Emulate the isolated function rather than fighting full-binary execution.** Unicorn Engine or Qiling let you run just the suspect code block in isolation, feed it controlled input, and observe output — this turns "reverse the algorithm" into "characterize a black box," which is often faster.
- **Diff against multiple candidate reference implementations simultaneously.** Rather than committing to one hypothesis (e.g., "this is AES"), run several candidate algorithms against the same test input and compare intermediate/final outputs to whichever matches.
- **Search the challenge's surrounding context for hints** — file names, function names left in by accident, README/challenge description phrasing ("classic cipher," "roll your own crypto") often name the algorithm family directly.
- **Try treating the transform as pure black-box and brute-force small keyspaces** even without full algorithm identification — if the key or parameter space is small enough, you may not need to fully recover the algorithm to solve the challenge.
- **Step back and check whether recovery is even necessary.** Some challenges only require *reversing* the specific transform for the specific given input, not full general algorithm identification — a targeted symbolic execution or dynamic trace may get you the answer without ever naming the algorithm.
- **Bring in symbolic execution when manual tracing stalls.** Tools like `angr` can symbolically explore the function and solve for inputs that produce a target output, sidestepping full algorithm comprehension entirely.

**Related Topics**
- Cryptography — Classical Cipher Identification (structural fingerprinting for simpler cases)
- Cryptography — RSA Common Attacks (once modular exponentiation is confirmed)
- Reverse Engineering — Decompiler-Assisted Pseudocode Triage (previous session)
- Reverse Engineering — Symbolic Execution with angr (deeper coverage of the black-box solving approach)
- Cryptography — XOR and Encoding Chains (layered transform identification)