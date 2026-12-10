## Parity Oracle by Interval Halving

### Advance Organizer

**Prerequisite refresher (ch09.it01, Unpadded RSA Recovery Oracle):** you already exploited the fact that raw RSA is *multiplicative* — $c \cdot r^e \bmod n$ decrypts to $r \cdot m \bmod n$ — to blind a forbidden ciphertext past a filter and then unblind the result with $r^{-1}$.

**Goal of this unit:** recognize a *different* misuse of that same multiplicative fact — a decryption oracle that leaks only **one bit per query** (even/odd) — and implement, from primitives, a binary search that turns 1024 single-bit answers into the full plaintext integer.

**When this applies — the detection artifact:** you have the public key $(n,e)$, a target ciphertext $c$, and a callable oracle, but the oracle does **not** hand you plaintext. It hands you exactly the least-significant bit (LSB — the last binary digit, which is 0 for an even integer and 1 for an odd one) of whatever it decrypts, for *any* ciphertext you submit, and the scheme is raw/unpadded RSA (no OAEP or PKCS#1 check guarding the path you're hitting). If the oracle instead gave you full plaintext except for the one forbidden ciphertext, that's last unit's blinding attack, not this one. If the oracle instead told you only whether padding was well-formed, that's the same *one-bit-leak pattern* you've already seen as a **padding validity leak** on CBC ciphertexts (ch08) — same shape of weakness, different primitive, different math, out of scope here.

### Entry Prediction

> [!question] Entry Prediction  
> The oracle gives you exactly 1 bit out of a ~1024-bit secret, and it's deterministic — calling it twice on the *same* ciphertext gives the same bit. Predict: can repeated single-bit answers ever recover the whole message? And where does the naive plan "just call the oracle on the original $c$ a thousand times" fail?

> [!check]- Answer & Why  
> Calling the oracle on the same $c$ forever yields the same bit forever — zero new information, because decryption is a pure function. The fix is to feed the oracle a *different, mathematically related* ciphertext each round — one that decrypts to a known multiple of $m$ — so each query answers a genuinely different question ("is $2^k \cdot m \bmod n$ above or below some threshold?") instead of the same one. That's the whole trick: you're not decrypting faster, you're asking better questions.

### Conceptual Why + Worked Example

#### Doubling the hidden message, without the key

Raw RSA encryption is $c = m^e \bmod n$. Because modular exponentiation distributes over multiplication, $(2m)^e \bmod n = 2^e \cdot m^e \bmod n = (2^e \bmod n) \cdot c \bmod n$. So if you precompute the fixed constant $\text{mult} = 2^e \bmod n$ once (public key only — no $d$ needed), then $c' = c \cdot \text{mult} \bmod n$ decrypts to $2m \bmod n$. You have just **doubled the hidden message inside the ciphertext**, blind. Multiply again and you get $4m \bmod n$, then $8m \bmod n$, and so on — this is the *same* multiplicative-blinding mechanism from ch09.it01, reused with a running factor of 2 instead of a one-shot random $r$.

#### Why the parity bit locates a half-interval

$n$ is odd — it's the product of two odd primes. Doubling $m$ repeatedly mod $n$ either (a) doesn't wrap past $n$, so the value just doubles and stays even, or (b) wraps, i.e. $2^k m \bmod n = 2^k m - n$, and since $n$ is odd, (even) − (odd) = odd. So the **one-bit parity leak** of $2^k m \bmod n$ tells you, each round, whether the running value is still below $n$ or has wrapped — and that maps directly onto *which half of the current known interval* $m$ sits in. Track $[\text{lower}, \text{upper})$, starting at $[0, n)$. Each round: even → $m$ is in the lower half (`upper = mid`); odd → $m$ is in the upper half (`lower = mid`). The interval's width exactly halves every round.

**Concrete trace, $n=91$ (= 7·13), $e=5$, secret $m=15$**, scaled down from the real challenge so you can follow every digit by hand:

| Round | c_running | oracle bit | interval after |
| --- | --- | --- | --- |
| 1 | 88 | 0 (even) | [0, 45.5) |
| 2 | 86 | 0 | [0, 22.75) |
| 3 | 22 | 1 (odd) | [11.375, 22.75) |
| 4 | 67 | 0 | [11.375, 17.0625) |
| 5 | 51 | 1 | [14.21875, 17.0625) |
| 6 | 85 | 0 | [14.21875, 15.640625) |
| 7 | 81 | 1 | [14.9296875, 15.640625) |

After exactly $\lceil \log_2 91 \rceil = 7$ rounds the interval width drops below 1, pinning $m = \lceil 14.9296875 \rceil = 15$ — correct. (Verified by direct execution, not hand-arithmetic: `python3` run above.)

**Interval narrowing toward m=15 (svg_diagram)**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 180" role="img">  
<title>Interval narrowing toward m=15 across rounds 1, 3, 7 (svg_diagram)</title>  
<line x1="30" y1="30" x2="730" y2="30" stroke="#888" stroke-width="2" />  
<text x="25" y="20" font-size="12" text-anchor="middle">0</text>  
<text x="730" y="20" font-size="12" text-anchor="end">91 (n)</text>  
<line x1="145.4" y1="10" x2="145.4" y2="160" stroke="#c00" stroke-width="1" stroke-dasharray="3,3" />  
<text x="145.4" y="8" font-size="11" fill="#c00" text-anchor="middle">m=15</text>  
<line x1="30" y1="60" x2="380" y2="60" stroke="`#2266cc`" stroke-width="6" />  
<text x="385" y="64" font-size="12">round 1: [0, 45.5)</text>  
<line x1="117.5" y1="100" x2="205" y2="100" stroke="`#2266cc`" stroke-width="6" />  
<text x="210" y="104" font-size="12">round 3: [11.4, 22.75)</text>  
<line x1="144.85" y1="140" x2="150.3" y2="140" stroke="`#2266cc`" stroke-width="8" />  
<text x="155" y="144" font-size="12">round 7: [14.93, 15.64) → m=15</text>  
</svg>

#### The halving loop, structurally

```mermaid
flowchart TD
    A["Have: public n, e; target ciphertext c;<br/>oracle(ct) returns 0 (even) or 1 (odd)"] --> B["lower = 0, upper = n<br/>mult = 2^e mod n  (public-key only)"]
    B --> C["c_running = (c_running * mult) mod n"]
    C --> D["bit = oracle(c_running)"]
    D -->|bit = 0, even| E["upper = (lower + upper) / 2"]
    D -->|bit = 1, odd| F["lower = (lower + upper) / 2"]
    E --> G{"upper - lower >= 1 ?"}
    F --> G
    G -->|yes, keep going| C
    G -->|no, width < 1| H["m = ceil(lower); int -> bytes"]
```

#### Exact interval bounds — the misconception that corrupts output

> Hypothesis to kill: "float bounds are close enough for a 1024-bit number." They are not.

A Python `float` has ~53 bits of mantissa precision. A 1024-bit modulus needs 1024 bits of precision carried through 1024 successive halvings. Float bounds silently lose resolution after roughly the first 50 rounds, and every round after that is deciding between two numbers that are *already indistinguishable* in floating point — garbage in, garbage out for the remaining ~970 rounds. This is why **exact interval bounds** (Python's `fractions.Fraction`, or equivalently tracking a numerator over a power-of-two denominator) are not a style preference — they're the difference between a recovered flag and binary noise.

#### Real target: Cryptopals Set 6, Challenge 46

This is a retired, publicly archived practice challenge (`cryptopals.com/sets/6/challenges/46`, "RSA parity oracle"). The task: generate a 1024-bit RSA keypair, encrypt the fixed, challenge-specified base64 blob

`VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==`

(decodes — verified below — to `That's why I found you don't play around with the Funky Cold Medina`), expose an oracle that returns only the decrypted LSB, and recover the message using only $(n,e)$, $c$, and that oracle.

**Lab image:** Debian 12 (bookworm), `python3` 3.11, standard library only — no pip packages, so no package-version pinning beyond the interpreter (textbook Miller–Rabin for keygen, `pow()` for modexp, `fractions.Fraction` for exact bounds). Verified run, core attack code as actually executed:

```python
def oracle(ciphertext):
    return pow(ciphertext, d, n) & 1          # the ONLY bit this function reveals

mult = pow(2, e, n)
lower, upper = Fraction(0, 1), Fraction(n, 1)
c_running, queries = c, 0
while upper - lower >= 1:
    c_running = (c_running * mult) % n
    queries += 1
    mid = (lower + upper) / 2
    if oracle(c_running) == 0:
        upper = mid
    else:
        lower = mid
m = math.ceil(lower)
```

```
$ python3 rsa_parity.py
n bit length: 1024
queries used: 1024  n.bit_length(): 1024
exact recovered bytes: b"That's why I found you don't play around with the Funky Cold Medina"
matches original: True
float recovered bytes: b"That's \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
```

Note the symmetry with the toy trace: **exactly** `bit_length(n)` queries — 1024, not more, not fewer — because width $n/2^{1024} < 1$ is precisely the point where only one integer fits. This is the **query accounting** check: if your run count diverges from `n.bit_length()`, your branch logic or interval math has a bug before you've even looked at the output. The float column is the misconception killed in the flesh: the first 7 bytes (`That's` , which happen to fall within float's surviving precision) are correct, and everything past them is zeroed garbage — not approximately wrong, catastrophically wrong.

### Faded Example

Classic textbook RSA instance (Rivest–Shamir–Adleman's own illustrative modulus, widely reproduced): $n = 3233$ ($=61 \times 53$), $e = 17$, secret $m = 65$, $c = 2790$, $\text{mult} = 2^{17} \bmod 3233 = 1752$. $n.bit\_length() = 12$, so expect exactly 12 queries.

Rounds 1–4 are worked for you:

| Round | c_running | bit | interval after |
| --- | --- | --- | --- |
| 1 | 3017 | 0 | [0, 1616.5) |
| 2 | 3062 | 0 | [0, 808.25) |
| 3 | 1077 | 0 | [0, 404.125) |
| 4 | 2065 | 0 | [0, 202.0625) |

> [!question] Your turn — rounds 5 and 6  
> Round 5: compute `c_running = (2065 * 1752) mod 3233`, then the oracle reports **bit = 0**. What is the new interval? Round 6: compute the next `c_running` from round 5's value, the oracle reports **bit = 1**. What is the interval now? (You only need the interval, not the running ciphertext value, to continue — but compute both so you can sanity-check against the loop invariant that width halves exactly each round.)

> [!check]- Answer & Why  
> Round 5: $c_{\text{running}} = (2065 \times 1752) \bmod 3233 = 153$. mid of $[0, 202.0625)$ is $101.03125$. bit=0 (even) → interval becomes $[0, 101.03125)$.  
> Round 6: $c_{\text{running}} = (153 \times 1752) \bmod 3233 = 2950$. mid of $[0, 101.03125)$ is $50.515625$. bit=1 (odd) → interval becomes $[50.515625, 101.03125)$.  
> *Why this is right:* each bit answers "is $m$ in the lower or upper half of the **current** interval", never the original $[0,n)$ — the interval you carry forward **is** the accumulated answer. Continuing the identical procedure for rounds 7–12 (verified): $[63.14, 75.77) \to [63.14, 69.46) \to [63.14, 66.30) \to [64.72, 66.30) \to [64.72, 65.51)$, giving $m = \lceil 64.72 \rceil = 65$ — matching the known secret. 12 queries total, exactly $\text{bit\_length}(3233)$.

### Boundary Conditions & Failure Modes

| Signal you observe | What it means | Fix / re-triage |
| --- | --- | --- |
| Query count far from `n.bit_length()` | Branch logic swapped (even/odd mapped to wrong half), or loop condition off | Re-derive from the round-1 base case by hand against a known small $n,m$ before trusting the 1024-bit run |
| Recovered plaintext correct for a prefix, then garbage/null bytes | Classic float-precision collapse (see above) | Switch bounds to `Fraction` or integer numerator/denominator pairs — never `float`, ever, for this attack |
| Oracle answers depend on *structure* (padding valid/invalid), not raw parity | Wrong misuse class — this is a **padding validity leak**, not a parity leak; the multiplicative-doubling math here doesn't apply | Re-triage: confirm from the service's own behavior (and source, if available) that it is computing `pow(c,d,n) & 1` on an **unpadded** integer, not checking padding bytes |
| $n$ turns out even | Broken/malformed key (shouldn't happen for valid RSA — both primes are odd) | Stop; this isn't a parity-oracle target, something upstream is wrong |
| Final recovered bytes aren't printable ASCII / no flag-format match | Off-by-one in the stopping condition (stopped one round early, leaving a 2-way ambiguity) | Run one more query, or brute-force the 2 remaining candidates against a flag-format check — cheaper than re-running 1024 queries |

**Stop-and-re-triage timebox:** implementing and debugging this cleanly (keygen, oracle stub, exact-bounds loop) is realistically 45–60 minutes for a novice; the 1024 queries themselves run in well under a second, so if you're still debugging past the hour mark, the bug is almost certainly the even/odd branch assignment or a stray `float()` cast, not the algorithm.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> $n = 35$, $e = 5$, target ciphertext $c = 24$, $\text{mult} = 2^5 \bmod 35 = 32$. Run the full interval-halving procedure by hand (you will need exactly `bit_length(35) = 6` oracle queries) to recover $m$. At each round compute `c_running`, decide the bit by computing $\text{pow}(c\_running, d, 35)$ with $d=5$ (given here only so you can self-check — a real attacker would not have $d$), and update the interval.

> [!check]- Answer & Why  
> Verified trace: round 1: c=33, bit=1 → [17.5, 35); round 2: c=6, bit=0 → [17.5, 26.25); round 3: c=17, bit=0 → [17.5, 21.875); round 4: c=19, bit=0 → [17.5, 19.6875); round 5: c=13, bit=1 → [18.59375, 19.6875); round 6: c=31, bit=0 → [18.59375, 19.140625). $m = \lceil 18.59375 \rceil = 19$ — exactly 6 queries, matching $\text{bit\_length}(35)=6$, because $35/2^6 = 0.547 < 1$ guarantees a unique integer.

> [!question] Novel transfer case  
> A retired netcat-style crypto challenge hands you a 1024-bit public key file ($n$, $e=65537$) and a socket that, for any hex ciphertext you send, replies with only the literal string `EVEN` or `ODD`. The README states the service does `int(hexin,16) -> pow(c,d,n) -> result % 2`, with no padding scheme mentioned. (a) Name the primitive and misuse class. (b) Name the two implementation details you must get exactly right to avoid silently corrupting the recovered flag. (c) State your query budget before you start.

> [!check]- Answer & Why  
> (a) Raw/unpadded RSA, one-bit parity-leak misuse class — the artifact that triggers this specific attack (rather than the blinding attack from ch09.it01, or a padding-validity attack) is that the oracle leaks exactly one bit of *every* ciphertext you submit, not full plaintext for everything-but-one ciphertext, and there's no padding check in the leak path. (b) Track interval bounds as exact rationals/integers, never floats; and get the even/odd → lower-half/upper-half branch mapping right on round 1 against a tiny hand-checked $n$ before trusting it at 1024 bits. (c) Exactly `n.bit_length()` queries — 1024 — no more, no fewer; a query count mismatch at the end is your first correctness check, before you even look at the recovered bytes.

### Retention Anchors

- **Decision trigger:** oracle leaks one bit per query, any ciphertext accepted, no padding in the leak path → interval halving by doubling. Full-plaintext-except-one-ciphertext → blinding/unblinding (ch09.it01) instead. Valid/invalid-structure bit → a **padding validity leak**, different primitive family (ch08).
- **Invariant to hold onto:** interval width is always $n / 2^{\text{rounds so far}}$; the loop is *done*, not *stuck*, exactly when that width drops below 1 — which happens after exactly `n.bit_length()` rounds, every time, for every modulus. Use that number as a built-in self-check, not just a stopping condition.
- **Common error trap:** float bounds. There is no "close enough" here — the failure mode is catastrophic, not graceful, because precision loss compounds across every remaining round once it starts.
- **Spiral connections:** the "one bit is enough if you can ask the right sequence of questions" shape is the same lesson as ch05.it03's single validity bit; the *mechanism* you're abusing — multiplying a known ciphertext property through $m^e \bmod n$ without the private key — is the same multiplicative lever as ch08.it05's unwrapped small-exponent recovery, just aimed at halving an interval instead of taking a direct root.
- **Next:** ch09.it03 moves from a decryption-side single-bit leak to a signing-side structural leak — different artifact, different detection step, same family of chapter.
