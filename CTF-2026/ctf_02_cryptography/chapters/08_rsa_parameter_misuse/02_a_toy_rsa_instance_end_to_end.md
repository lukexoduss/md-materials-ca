## A Toy RSA Instance End to End

### Advance Organizer

**Where you are.** Chapter 8 is about RSA parameter misuse. You cannot spot a misuse until you can build the correct thing, so this unit builds RSA from scratch for tiny numbers and then for 1023-bit numbers.

**What you already have.**

- *ch08.it01:* the Euclidean algorithm finds $\gcd(a,b)$, and back-substitution turns it into a modular inverse.
- *ch00.it06:* a byte string is one big integer, so `b"hello"` is a number you can do arithmetic on.

**What this unit adds (three ideas).**

1. **Public modulus and exponent.** The pair $(n, e)$ is the public key. $n$ is the number you take remainders by, and $e$ is how many times you multiply.
2. **Private exponent from the prime factors.** The secret $d$ is an inverse computed modulo $(p-1)(q-1)$, which needs $p$ and $q$ separately.
3. **Square-and-multiply.** This is how to compute $m^e \bmod n$ without ever writing down the astronomically large $m^e$.

**Problem solved.** Cryptopals Set 5, Challenge 39 asks you to implement RSA. The page defines $n = p \cdot q$ and the "totient" as $(p-1)(q-1)$, fixes $e = 3$, computes $d$ as the inverse of $e$ modulo the totient, and gives $\text{invmod}(17, 3120) = 2753$ as a check value. That check value is our anchor. [cryptopals](https://cryptopals.com/sets/5/challenges/39)

**Lab record (rule 2).**

- **Observed on:** Ubuntu 24.04.5 LTS, `python3` 3.12.3, standard library only. I could not run Debian or Kali in this session.
- **On your pinned Debian image:** record `python3 --version` in your predict-then-run transcript. The scripts should run unchanged, but that is `[Inference]`, not observed.
- **Timebox for a novice:** about 25 minutes for the paper part and about 40 minutes for the code.

> [!question] Entry Prediction  
> Paper instance: $p=5$, $q=11$, so $n=55$, and the public $e=3$. To decrypt you need $d$ with $e \cdot d \equiv 1$. Your Euclidean-algorithm tool needs a modulus to invert against. Predict which one gives a $d$ that works: **55**, **54**, or **40**? Commit to an answer before you read on.
>
> > [!check]- Answer & Why  
> > **40**, which is $(5-1)(11-1)$. Exponents get reduced modulo $(p-1)(q-1)$, not modulo $n$. The tempting choices fail for different reasons. 55 is $n$ itself. 54 is $n-1$, which would be right only if $n$ were prime. $n = 5 \cdot 11$ is not prime. The second half of this unit tests the 54-style guess on a bigger instance and shows it fail.

### Concrete-to-Abstract Model

#### Concrete: the paper instance

Here is $p=5$, $q=11$, $e=3$ end to end.

| Step | Computation | Value | Public or secret |
| --- | --- | --- | --- |
| 1 | $n = p \cdot q$ | 55 | public |
| 2 | $\varphi = (p-1)(q-1)$ | 40 | secret |
| 3 | $\gcd(e, \varphi) = \gcd(3, 40)$ | 1, so an inverse exists |  |
| 4 | $d = e^{-1} \bmod 40$ | 27, because $3 \cdot 27 = 81 = 2 \cdot 40 + 1$ | secret |
| 5 | Encrypt $m = 42$: $42^3 \bmod 55$ | $c = 3$ | $c$ is public |
| 6 | Decrypt: $3^{27} \bmod 55$ | 42 |  |

All of step 6 is on the table below, and it runs without ever writing down $3^{27}$.

#### Square-and-multiply, from bits

Write the exponent in binary: $27 = 11011_2$. Start with `result = 1`. For each bit from the left, square `result`, then multiply by the base if the bit is 1. Take the remainder mod 55 after every operation.

| Bit | Square | Multiply by 3? | `result` mod 55 |
| --- | --- | --- | --- |
| 1 | $1^2=1$ | yes → 3 | 3 |
| 1 | $3^2=9$ | yes → 27 | 27 |
| 0 | $27^2=729 \to 14$ | no | 14 |
| 1 | $14^2=196 \to 31$ | yes → 93 → 38 | 38 |
| 1 | $38^2=1444 \to 14$ | yes → 42 | **42** ✓ |

**Why bother.** Computing $m^d$ in full, then taking the remainder, builds a number with about $d \times \text{bitlen}(m)$ bits. For a 1024-bit $d$ that is far too large to store. Square-and-multiply keeps every intermediate value below $n$ and uses about one squaring plus at most one multiplication per bit of the exponent. It is the divide-and-conquer idea you already know, applied to exponents.

#### Structure

```mermaid
flowchart LR
  subgraph SECRET["Secret inventory"]
    P["p, q"] --> PHI["phi = (p-1)(q-1)"]
    PHI --> D["d = inverse of e mod phi"]
  end
  subgraph PUBLIC["Public inventory"]
    N["n = p*q"]
    E["e (gcd(e, phi) = 1)"]
  end
  P --> N
  E --> D
  M["m (integer less than n)"] -->|"m^e mod n"| C["c"]
  C -->|"c^d mod n"| M2["m recovered"]
  N -.-> M
  D -.-> C
```

**Invariant.** $e \cdot d = 1 + k\varphi$ for some whole number $k$. Euler's theorem says $m^{\varphi} \equiv 1 \pmod n$ when $m$ shares no factor with $n$. So $m^{ed} = m \cdot (m^{\varphi})^k \equiv m$. That is the reason decryption undoes encryption.

Euler's theorem is an established fact, not something derived here. The worked example below checks it exhaustively for $n=3233$.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: the Challenge 39 check value, by hand

**Setup.** $p=61$, $q=53$, so $n=3233$, $\varphi = 60 \cdot 52 = 3120$, and $e=17$.

**Decision.** We need $17^{-1} \bmod 3120$. We invert modulo $\varphi$, not modulo $n$, because the exponent arithmetic wraps at $\varphi$. We use the Euclidean table and back-substitution from ch08.it01 rather than trying values, because guessing among 3120 candidates is slow and error-prone.

**Forward pass.**

- $3120 = 183 \cdot 17 + 9$
- $17 = 1 \cdot 9 + 8$
- $9 = 1 \cdot 8 + 1$

The remainder 1 means $\gcd = 1$, so an inverse exists.

**Back-substitution.**

- $1 = 9 - 8$
- $1 = 9 - (17 - 9) = 2 \cdot 9 - 17$
- $1 = 2(3120 - 183 \cdot 17) - 17 = 2 \cdot 3120 - 367 \cdot 17$

So $17 \cdot (-367) \equiv 1 \pmod{3120}$, and $-367 + 3120 = \mathbf{2753}$. This matches the challenge's check value.

**Code check (observed).** Save this as `toy.py`:

```python
def egcd(a, b):
    if b == 0:
        return (a, 1, 0)          # (gcd, x, y) with a*x + b*y == gcd
    g, x, y = egcd(b, a % b)
    return (g, y, x - (a // b) * y)

def invmod(a, m):
    g, x, _ = egcd(a, m)
    assert g == 1, "no inverse"   # the gcd test from ch08.it01
    return x % m

def powmod(base, exp, mod, trace=False):
    result = 1
    for bit in bin(exp)[2:]:      # exponent bits, left to right
        result = (result * result) % mod          # square
        if bit == '1':
            result = (result * base) % mod        # multiply
        if trace:
            print(f"  bit {bit}: result = {result}")
    return result

p, q = 5, 11
n, phi, e = p*q, (p-1)*(q-1), 3
d = invmod(e, phi)
print("paper: n, phi, e, d =", n, phi, e, d, " check e*d % phi =", (e*d) % phi)
m = 42
c = powmod(m, e, n)
print("c =", c)
print("m back (trace of 3^27 mod 55):")
back = powmod(c, d, n, trace=True)
print("m back =", back)
assert back == m
print("invmod(17, 3120) =", invmod(17, 3120))
p, q = 61, 53
n, phi, e = p*q, (p-1)*(q-1), 17
d = invmod(e, phi)
print("n, phi, e, d =", n, phi, e, d)
m = 65
c = powmod(m, e, n); print("c =", c, " back =", powmod(c, d, n))
```

Run it with `python3 toy.py`. Observed output:

```text
paper: n, phi, e, d = 55 40 3 27  check e*d % phi = 1
c = 3
m back (trace of 3^27 mod 55):
  bit 1: result = 3
  bit 1: result = 27
  bit 0: result = 14
  bit 1: result = 38
  bit 1: result = 42
m back = 42
invmod(17, 3120) = 2753
n, phi, e, d = 3233 3120 17 2753
c = 2790  back = 65
```

The trace matches the hand table, and $65 \to 2790 \to 65$ is the round trip for the 61×53 key.

**Stop and re-triage if:**

- `e*d % phi` prints anything other than 1. Fix $d$ before encrypting anything.
- The `assert g == 1` fires. Your $e$ shares a factor with $\varphi$, so pick a different $e$.
- You have spent more than 25 minutes on paper arithmetic. Move to the code and let it check your hand work.

#### Faded step

> [!question] Faded Step  
> Use $p=7$, $q=13$, $e=5$. Compute $\varphi$ and check that an inverse exists. Then compute $d$, and encrypt $m=10$ using the square-and-multiply method on exponent $5 = 101_2$. You get the first step free: $\varphi = 6 \cdot 12 = 72$.
>
> > [!check]- Answer & Why  
> > $\gcd(5, 72) = 1$, so $d$ exists. $72 = 14 \cdot 5 + 2$, $5 = 2 \cdot 2 + 1$, and back-substitution gives $d = 29$, because $5 \cdot 29 = 145 = 2 \cdot 72 + 1$. For the encryption, $n = 91$ and the bits are 1, 0, 1:
> >
> > - bit 1: $1 \to 1 \to 10$
> > - bit 0: $10^2 = 100 \to 9$
> > - bit 1: $9^2 = 81$, then $81 \cdot 10 = 810 \to 82$
> >
> > So $c = 82$. I checked $d$ and $c$ with `invmod(5,72)` and `powmod(10,5,91)` and got 29 and 82. The same run decrypted back to 10.

#### Detection step: what tells you this is RSA

| Artifact in the problem | Primitive it points to | Rejected alternative and why |
| --- | --- | --- |
| An integer $n = p \cdot q$, a small $e$, and a request for $d$ or a round trip, as in the Challenge 39 statement | Textbook RSA | Diffie-Hellman involves a prime $p$, a base $g$ and exchanged values, but has no "invert $e$" step |
| Exponent arithmetic with an inverse modulo $(p-1)(q-1)$ | RSA key generation | An inverse modulo $n$ alone would be wrong. The failed path below shows why |

Challenge 39 is a build-it task with no ciphertext file, so this rehearses the recognition step without a captured $c$. Real artifact triples ($n$, $e$, $c$) belong to the retired challenges in the next units. I am not inventing one here.

#### Failed path: the wrong hypothesis

**Hypothesis (wrong).** "The modulus $n$ is public, so I can get $d$ from $n$ and $e$ alone." The closest thing that seems to work is treating $n$ like a prime and using $n-1$ as the modulus for the inverse. For $n=3233$ that gives $\varphi' = 3232$.

**Test.** Run this against the 61×53 key from `toy.py`:

```python
bad_d = invmod(e, n-1)
print("bad d (phi guessed as n-1) =", bad_d, " decrypt c ->", powmod(c, bad_d, n), "(want 65)")
ok = sum(1 for x in range(2, n) if powmod(powmod(x, e, n), bad_d, n) == x)
print("messages recovered by wrong d:", ok, "of", n-2)
ok2 = sum(1 for x in range(2, n) if powmod(powmod(x, e, n), d, n) == x)
print("messages recovered by right d:", ok2, "of", n-2)
```

Observed output:

```text
bad d (phi guessed as n-1) = 1521  decrypt c -> 712 (want 65)
messages recovered by wrong d: 23 of 3231
messages recovered by right d: 3231 of 3231
```

**Evidence and verdict.**

- The wrong $d$ decrypts $2790$ to $712$, not $65$.
- It survives for only 23 of 3231 messages. Those are coincidences, like a stopped clock being right twice a day.
- The true $d$ recovers every message, which is also an exhaustive check of the invariant for this key.

The hypothesis is dead. $\varphi$ is built from $p-1$ and $q-1$, so you need the factors of $n$ to form it. Knowing $n$ alone is not enough. That is also why keeping $p$ and $q$ secret matters.

### Exit Check (Production & Transfer)

Now scale the same code to the Challenge 39 size. Save this as `ch39.py` next to `toy.py`. It uses the byte-to-integer conversion from ch00.it06.

```python
import random
from toy import egcd, invmod, powmod

def is_probable_prime(n, rng, rounds=20):   # supplied helper: treat as a black box
    if n < 4: return n in (2, 3)
    if n % 2 == 0: return False
    s, r = 0, n - 1
    while r % 2 == 0: s, r = s + 1, r // 2
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = powmod(a, r, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1: break
        else:
            return False
    return True

def gen_prime(bits, e, rng):
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if egcd(e, cand - 1)[0] == 1 and is_probable_prime(cand, rng):
            return cand

def keygen(bits, e, rng):
    p = gen_prime(bits, e, rng)
    q = gen_prime(bits, e, rng)
    while q == p: q = gen_prime(bits, e, rng)
    n, et = p * q, (p - 1) * (q - 1)
    return (e, n), (invmod(e, et), n)

def b2i(b): return int.from_bytes(b, "big")
def i2b(i): return i.to_bytes((i.bit_length() + 7) // 8, "big")

for e in (3, 65537):
    rng = random.Random(39)            # fixed seed so you can reproduce it: NOT secure
    pub, priv = keygen(512, e, rng)
    n = pub[1]
    print(f"e={e}: n has {n.bit_length()} bits")
    msg = b"flag-shaped test string, not a real flag"
    c = powmod(b2i(msg), pub[0], n)
    back = i2b(powmod(c, priv[0], n))
    print("  round trip:", back)
    assert back == msg
    assert c == pow(b2i(msg), e, n)    # cross-check against Python's built-in
```

Observed output, trimmed to the lines this script itself prints. Importing `toy.py` also reruns its prints, and I dropped a `c bits` field from the `e=3` line.

```text
e=3: n has 1023 bits
  round trip: b'flag-shaped test string, not a real flag'
e=65537: n has 1023 bits
  round trip: b'flag-shaped test string, not a real flag'
```

The code never calls `pow()` for the RSA math itself. Only the `assert` uses it, as an independent check.

Two notes on the output:

- $n$ is 1023 bits rather than 1024. Two 512-bit primes with their top bit set multiply to either 1023 or 1024 bits.
- The challenge fixes $e=3$. Any $e$ with $\gcd(e,\varphi)=1$ makes the round trip work, which the run confirms with 65537 as well. Whether a given $e$ is a good choice is a separate question for later units.

**Stop and re-triage if:**

- The `assert` on the round trip fails. Check that the message, as an integer, is smaller than $n$.
- Key generation takes more than a minute. Test `gen_prime` at 64 bits first.
- You have spent more than 40 minutes on the code. Compare each function against the paper results above.

> [!question] Exit Check  
> **Part A (causal).** Explain in two or three sentences why decryption needs $\varphi = (p-1)(q-1)$, and why knowing only $n$ and $e$ does not let you form it.
>
> **Part B (transfer).** Alice's key uses $p=7$, $q=17$, $e=5$, so $n=119$. A teammate computes $5^{-1} \bmod 119 = 24$, since $5 \cdot 24 = 120 = 119 + 1$, and claims $d = 24$. The message $m=2$ encrypts to $c=32$. Predict what $c^{24} \bmod 119$ returns. Then give the correct $d$, and say whether $e=6$ would be a valid public exponent for this key.
>
> > [!check]- Answer & Why  
> > **Part A.** Decryption undoes encryption because $e \cdot d \equiv 1$ modulo $\varphi$. Then $m^{ed}$ collapses back to $m$ by the invariant. $\varphi$ is computed from $p-1$ and $q-1$, which are only available if you hold the factors. The public $n$ is just their product, so knowing $n$ without the factors leaves you unable to form $\varphi$. The wrong-$d$ experiment above showed the result: 23 of 3231 messages survived.
> >
> > **Part B.** The teammate inverted modulo $n$ instead of modulo $\varphi$, which is the same mistake as the $n-1$ path. Running `powmod(32, 24, 119)` printed **1**, not 2. The correct modulus is $\varphi = 6 \cdot 16 = 96$. Running `invmod(5, 96)` printed **77**, and `powmod(32, 77, 119)` printed **2** ✓. For $e=6$, `egcd(6, 96)` printed `(6, 1, 0)`, so the gcd is 6, not 1. No inverse exists, so $e=6$ is invalid for this key.

### Retention Anchors

**Core primitives**

- The public key is $(n, e)$ with $n = p \cdot q$. The secret side is $p$, $q$, $\varphi = (p-1)(q-1)$ and $d$.
- Encrypt with $c = m^e \bmod n$. Decrypt with $m = c^d \bmod n$.
- Square-and-multiply scans the exponent's bits and takes a remainder after every step. This is what makes 1024-bit exponents feasible.

**Causal edges**

- $p, q \Rightarrow \varphi \Rightarrow d$. Without the factors there is no $\varphi$, and without $\varphi$ there is no correct $d$.
- $e \cdot d \equiv 1 \pmod \varphi$ together with Euler's theorem is what makes decrypt undo encrypt.
- Before any $d$ is trusted, run the check `e*d % phi == 1`.

**Boundary conditions**

- $\gcd(e, \varphi)$ must be 1, or $d$ does not exist.
- The message integer must be smaller than $n$. By the wraparound-as-remainder idea, a larger $m$ comes back as $m \bmod n$.
- A fixed random seed, as in `ch39.py`, is for reproducibility only. It is not safe key generation.
- The hypothesis that $d$ follows from $n$ alone is refuted. The next unit, ch08.it03, asks what changes when $n$ can be split into its factors.
