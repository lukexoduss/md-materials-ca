## Blind Drill: Unlabelled Retired Challenges

**Verification status.** Everything marked "observed" below was run in this session on **Ubuntu 24.04.5 LTS with Python 3.12.3, standard library only, no extra packages**. That is not the Debian/Kali lab image. [Inference] The scripts use only `random`, `os`, `sys`, `json` and big-integer arithmetic, so I expect identical output on your pinned Debian image, but I have not run it there. Rerun and compare. Timeboxes are marked [Inference] because they are estimates, not measurements.

### Advance Organizer

**Where you are.** This is the last unit of the cryptography chapter set. Every earlier unit handed you a named attack. This one removes the names.

**Prerequisites (one line each):**

- **XOR / known plaintext (ch02.it05):** a repeated key byte leaves a skewed byte distribution, and a guessed word exposes the key.
- **Stream mode (ch03.it05):** the ciphertext is as long as the plaintext, and a reused nonce means a reused keystream.
- **ECB (ch04.it05):** identical plaintext blocks give identical ciphertext blocks.
- **CBC (ch05.it06):** an IV plus a distinct error response for bad padding means a padding oracle.
- **Weak randomness (ch06.it05):** a non-cryptographic generator with a small seed space can be replayed.
- **Hash/MAC (ch07.it06):** a secret-prefix MAC or an early-exit comparison leaks.
- **Oracle and nonce (ch09.it05):** a decryption-side leak or a repeated `r` in signatures names the attack.

**Problem this unit solves.** You can follow a solution you have read. This unit tests whether you can produce one from a blank file. The skill is three-part:

- **Mixed-class triage under a time limit:** classify several unlabelled artifacts with the cheapest measurements.
- **From-blank-file reimplementation:** write each attack from primitives with no notes.
- **Post-solve error log:** record every wrong turn so the next drill starts from your real weak spots.

> [!question] Entry Prediction  
> Last week you read a worked solution to a single-byte XOR challenge and thought "that's easy." Predict: if you close the solution and write the attack from an empty file, which will go wrong first: (a) the loop over keys, (b) the scoring function, or (c) deciding the winner when scores are close? Commit to one, with a reason.
>
> > [!check]- Answer & Why  
> > There is no universal answer, which is the point. [Inference] Observed patterns in this kind of drill suggest (b) and (c) fail most often. The loop is mechanical, but a scoring function has to be *invented*, and reading a finished one never forced you to choose penalties or margins. In the run below, the best score beat the runner-up by only 4 points (17 vs 13). The decision rule that settled it was the flag-format check, not the score. If you predicted (a), that is a legitimate data point for your error log.

### Concrete-to-Abstract Model

**Concrete case: a retired public challenge, solved cold.** Cryptopals Set 1, Challenge 3 (single-byte XOR). Cryptopals is a publicly archived exercise set, not a live competition. Its hex string is public.

**Trigger artifact.** One hex string, no key, and the bytes decode to mostly non-printable junk. That matches the XOR detection signature: the plaintext is English-like and the key is one byte.

**Alternatives rejected:**

- **Block cipher:** the length is 34 bytes, which is not a multiple of 16.
- **Hash:** a digest would have a fixed standard length, and this one doesn't.

**Environment:** Ubuntu 24.04.5, Python 3.12.3, stdlib only. File `c3.py`, written from a blank file:

```python
ct = bytes.fromhex("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")
FREQ = "etaoin shrdlu"
def score(b):
    return sum(1 for c in b.lower() if chr(c) in FREQ) - 5*sum(1 for c in b if c < 32 or c > 126)
ranked = sorted(((score(bytes(x ^ k for x in ct)), k) for k in range(256)), reverse=True)
for s, k in ranked[:3]:
    print(s, k, bytes(x ^ k for x in ct))
```

**Observed output:**

```
23 88 b"Cooking MC's like a pound of bacon"
20 95 b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
17 94 b'Eiimoha&KE!u&jomc&g&vishb&i`&dgeih'
```

**Structure of the triage.** Every attack in this chapter set shares one skeleton:

```mermaid
flowchart TD
  A[Unlabelled artifact] --> B[Cheap measurements: length, bit length, distinct bytes, repeats]
  B --> C{Which signature matches?}
  C -->|n is small relative to c, e=3| D[Message-power test]
  C -->|skewed bytes, one key byte| E[256-key search]
  C -->|two same-length ciphertexts| F[Keystream reuse]
  D --> G[Cheapest falsifying test]
  E --> G
  F --> G
  G -->|passes| H[Implement full attack, check flag format]
  G -->|fails| I[Re-triage: next signature]
```

**Invariant.** Measure first, name second, falsify cheaply third, implement last. You are not allowed to skip to implementation.

### Worked → Faded Practice + Misconception Repair

#### Building the drill

I wrote a generator, `gen.py`. It is my own lab tool, not a public challenge. It makes three artifacts with fresh random keys and plaintexts, strips their names, and shuffles them. The answer key goes into a `.seal` file you do not open until you are done.

```python
import random, sys, os, json
seed = int(sys.argv[1]); R = random.Random(seed)
def is_prime(n):
    if n < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29):
        if n % p == 0: return n == p
    d, s = n-1, 0
    while d % 2 == 0: d//=2; s+=1
    for _ in range(20):
        a = R.randrange(2, n-1); x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(s-1):
            x = pow(x, 2, n)
            if x == n-1: break
        else: return False
    return True
def prime(bits):
    while True:
        p = R.getrandbits(bits) | (1 << (bits-1)) | 1
        if p % 3 != 1 and is_prime(p): return p
words = ["ember","lantern","orchid","granite","harbor","vector","saddle","quartz"]
def msg(): return ("flag{%s_%s_%d}" % (R.choice(words), R.choice(words), R.randrange(1000))).encode()
out = {}
k = R.randrange(1, 256); m = msg()
out["a"] = bytes(x ^ k for x in m).hex()
p, q = prime(512), prime(512); m2 = msg()
out["b"] = "n=%d\ne=3\nc=%d\n" % (p*q, pow(int.from_bytes(m2,"big"), 3, p*q))
ks = bytes(R.randrange(256) for _ in range(40)); m3, m4 = msg(), msg()
out["c"] = "\n".join(bytes(x^y for x,y in zip(mm.ljust(40,b"_"), ks)).hex() for mm in (m3, m4))
names = list(out); R.shuffle(names)
os.makedirs("drill_%d" % seed, exist_ok=True)
key = {}
for i, nm in enumerate(names):
    fn = "art%d.txt" % (i+1); open("drill_%d/%s" % (seed, fn), "w").write(out[nm]); key[fn] = nm
json.dump({"answers_sealed": key}, open("drill_%d.seal" % seed, "w"))
```

`triage.py` is the only helper you may use during triage. It prints measurements and never names an attack:

```python
import sys
t = open(sys.argv[1]).read().strip()
lines = t.splitlines()
print("lines:", len(lines))
if t.startswith("n="):
    kv = dict(l.split("=") for l in lines)
    print("n bits:", int(kv["n"]).bit_length(), "e:", kv["e"], "c bits:", int(kv["c"]).bit_length())
else:
    for l in lines:
        b = bytes.fromhex(l); print("len:", len(b), "distinct bytes:", len(set(b)))
```

**Observed for demonstration seed 7** (`python3 gen.py 7`, then `triage.py` on each file). **Do not use seed 7 for your own drill. Pick your own seed.**

| File | Observed measurements |
| --- | --- |
| `art1.txt` | 2 lines; both 40 bytes; 36 and 38 distinct bytes |
| `art2.txt` | `n` is 1023 bits, `e` is 3, `c` is 549 bits |
| `art3.txt` | 1 line; 23 bytes; 16 distinct bytes |

#### Worked triage (seed 7), with decisions

**`art2` (RSA-like).**

- **Trigger artifact:** `e` is 3, and `c` is about 549 bits against a 1023-bit `n`. The message-power rule says: if $m^3 < n$, the modulus never wraps, so $c = m^3$ exactly and an integer cube root recovers $m$.
- **Rejected alternative:** factoring the 1023-bit `n`. It is the expensive path, and the public-value audit order puts the cheap test first.
- **Cheapest falsifying test:** compute the integer cube root of `c` and check whether cubing it gives `c` back.

Cold-written `cube.py` used binary search on the root, with `lo` and `hi` as the search bounds. **Observed:**

```
exact cube: True | root bits: 183 | c < n: True
starts with flag{: True | len: 23
```

The root is 183 bits, and $3 \times 183 = 549$. That matches the 549-bit ciphertext, so the modulus never wrapped.

**`art3` (one line, 23 bytes, 16 distinct bytes).** A short string with few distinct values looks like one repeated key byte over text, so I ran the 256-key search. **Observed:** best score 17, second 13, `starts flag{: True`. The margin is thin, which is why the flag-format check is the real decision rule.

**`art1` (two 40-byte lines).** Two equal-length ciphertexts is the keystream-reuse tell. I have deliberately not run the full attack here. That is yours to do.

**Stop and re-triage if:** after a single artifact has taken you 10 minutes without a passing falsifying test, move to the next artifact. [Inference] That is a reasonable novice threshold, not a measured one.

**Wrong hypothesis, killed.** "`art2` has a 1023-bit modulus, so this is a factoring problem."

- **Evidence that kills it:** the exact-cube test passed, so no factoring was needed.
- **Misconception corrected:** a large `n` does *not* imply a hard problem. The relation between `c`, `n` and `e` decides.

> [!question] Faded Step  
> Your own seed gives you an artifact with two hex lines of equal length, 40 bytes each. You XOR the two lines together byte by byte. What does the result contain, and what is your next move?
>
> > [!check]- Answer & Why  
> > XORing two ciphertexts made with the same keystream cancels the keystream, leaving plaintext₁ XOR plaintext₂. Next, guess a word at a position, such as the `flag{` prefix, XOR it into that region of the combined line, and see whether readable text appears in the other message. This is the crib step from the repeated-nonce unit (ch09.it04). If the result is junk at every offset you try, re-triage: the keystreams may differ.

**Misconception repair.** The hypothesis "being able to follow an earlier solution means I can reproduce it" is tested by the protocol below, not by argument.

1. Close every note and every earlier solution.
2. Open an empty file and attempt each artifact. [Inference] A realistic novice budget is about 15 minutes per artifact.
3. Only after you submit or time out, open the `.seal` file.

#### Post-solve error log

Create one line per wrong turn, in this form:

| Artifact | What I hypothesised | Evidence I ignored or missed | What cost time | Fix for next drill |
| --- | --- | --- | --- | --- |

Include every dead end, even ones that took a minute. The log is the output of the drill. The flags are not.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Explain why the cheapest falsifying test for `art2` was "cube-root and cube back" rather than starting a factoring tool. Use the numbers 183, 549, 1023.
>
> > [!check]- Answer & Why  
> > The ciphertext is 549 bits, which equals $3 \times 183$, and 549 is far below the 1023-bit modulus. If the message power is smaller than the modulus, no reduction ever happened, so $c = m^3$ exactly. That makes an integer cube root a one-line test that either succeeds or fails fast. Factoring a 1023-bit `n` is the expensive path and is only justified if this test fails.

> [!question] Novel application  
> A fresh drill gives you one artifact: `n` is 2048 bits, `e` is 65537, `c` is 2046 bits. Does the message-power test apply? What would you do next?
>
> > [!check]- Answer & Why  
> > No. With $e = 65537$, a message would need to be under about 0.03 bits ($2048/65537$) to avoid wrapping, so $m^e$ always wraps and the cube-root-style test cannot succeed. Re-triage using the rest of the public-value audit order: check whether other moduli exist to test with a pairwise gcd, check whether any oracle (parity or blinding) is offered, and only then consider factoring. The decision comes from `n`, `e` and the artifact count, not from the size of `c` alone.

### Retention Anchors

**Core primitives**

- Triage card: primitive, misuse class, cheapest falsifying test, timebox, re-triage trigger.
- Cheap measurements before any attack: length, bit length, distinct bytes, repeated chunks.
- Flag-format check as the final arbiter when scores are close.

**Causal edges**

- Small-exponent and small-message together mean no wraparound, so an integer root works.
- Two equal-length ciphertexts mean a likely reused keystream, so their XOR cancels it.
- A following solution is not evidence of recall. Only the cold attempt is.

**Boundary conditions**

- The message-power test fails for $e = 65537$ on realistic messages.
- A scoring function with a thin margin needs an independent check.
- Retired challenges only. Do not apply this drill to a live competition.

**Retired anchors for the drill** (publicly archived Cryptopals items; fetch each from its own site and read it only after your attempt):

- Set 1, Challenge 3: single-byte XOR.
- Set 3, Challenges 19 and 20: fixed-nonce stream mode.
- Set 3, Challenge 17: CBC padding oracle.
- Set 5, Challenge 40: e=3 broadcast.
- Set 6, Challenges 41 and 46: RSA oracles.
- Set 6, Challenges 43 and 44: DSA nonce.
