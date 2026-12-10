## Factorable Modulus

### Advance Organizer

**Goal.** Given an RSA challenge, you will:

- read the modulus size from the artifact alone,
- get its prime factors,
- rebuild the private key, and
- decrypt the flag with code you wrote.

**Refreshers.**

- *A Toy RSA Instance End to End (ch08.it02):* RSA locks a message $m$ as $c = m^e \bmod n$ and unlocks it with $m = c^d \bmod n$, where $d$ is the inverse of $e$ modulo $\varphi=(p-1)(q-1)$.
- *Counting Before Computing (ch00.it07):* before running a search, count how many candidates it has and divide by your speed.

**New terms.**

- The *modulus* $n$ is the public number that is the product of two secret primes, $n = p \cdot q$.
- *Factoring* means recovering $p$ and $q$ from $n$.
- *Bit length* is how many binary digits $n$ has.

| New idea | One-line meaning |
| --- | --- |
| Modulus bit-length triage | Read `n.bit_length()` to decide whether factoring is realistic. |
| Factor lookup or factoring tool | Ask a database of known factorizations first, then run a free factoring program. |
| Key reconstruction from factors | Turn $p, q$ into $\varphi$, then $d$, then the plaintext. |

**Applies when:** the artifacts give only $c$, $n$ and $e$, and `n.bit_length()` is a few hundred bits or fewer.

**Timebox (novice):**

| Phase | Time |
| --- | --- |
| Triage | 2 min |
| Lookup | 5 min |
| Local factoring, if the lookup fails | 30 min |
| Writing the decrypt | 20 min |

**Stop and re-triage if** `n.bit_length()` is over about 330, or local factoring has run 30 minutes with no factor, or $p \cdot q \ne n$, or the decrypted bytes don't start with `picoCTF{`.

**Environment.** The course lab image is Debian. Everything below was run on an Ubuntu 24.04.5 LTS authoring sandbox with the same package names. Versions are the Ubuntu ones and were not re-recorded on Debian [Unverified on Debian]. Every tool is free.

**Artifact.** picoCTF 2021, *Mind your Ps and Qs* (Cryptography, retired). The challenge text reads: "In RSA, a small e value can be problematic, but what about N?" Values differ per player, so flags differ. Our worked instance comes from the [ir0nstone writeup](https://ir0nstone.gitbook.io/notes/writeups/picogym/cryptography/mind-your-ps-and-qs).

> [!question] Entry Prediction  
> You hold $c$, $n$, $e = 65537$, and $n$ has 81 decimal digits. Predict two things before reading on.
>
> 1. Does the "obvious" search, trying every divisor of $n$ up to $\sqrt{n}$, finish in a human lifetime?
> 2. The challenge text asks "what about N?". Which of the three public values is the suspect?

> [!check]- Answer & Why
>
> 1. No. $\sqrt{n} \approx 2.5\times10^{40}$ divisors, and at a generous $10^9$ divisions per second that is about $8\times10^{23}$ years. The count is computed in the transcript below.
> 2. $n$ is the suspect. $e = 65537$ is the standard exponent, so it is not the flaw. The hint contrasts "small e" with "what about N?", so the weakness is a modulus small enough to split with smarter algorithms than trial division.

### Conceptual Why + Worked Example

#### Why factoring is the whole attack

**Concrete.** In the toy instance, $n = 3233 = 61 \cdot 53$, $e = 17$, $d = 2753$. Encrypting $m = 65$ gives $c = 2790$, and decrypting returns 65. The code below reproduces both numbers.

**Representational.** The private exponent $d$ depends on one hidden quantity, $\varphi = (p-1)(q-1)$. Everyone can see $n$, and only the factors turn $n$ into $\varphi$.

```mermaid
flowchart TD
  A["Artifacts: c, n, e"] --> B{"n.bit_length()"}
  B -- "small (a few hundred bits)" --> C["Factor lookup, else local factoring tool"]
  B -- "large (1024+ bits)" --> X["Stop: re-triage, flaw is elsewhere"]
  C --> D["p, q  (check p*q == n)"]
  D --> E["phi = (p-1)(q-1)"]
  E --> F["d = e inverse mod phi (egcd)"]
  F --> G["m = c^d mod n"]
  G --> H{"starts with picoCTF{ ?"}
  H -- yes --> I["Flag"]
  H -- no --> Y["Re-check e, c, byte order"]
```

**Abstract.** RSA's security equals the cost of factoring $n$. Making $n$ longer raises that cost steeply, and making it shorter lowers it. Nothing else in the scheme protects you.

#### Step 1: Triage by modulus size

**Trigger:** a values file with $c$, $n$, $e$ and no other clues.

```bash
# base: Debian lab image (observed on Ubuntu 24.04.5 LTS) | python3 3.13.18, stdlib only
python3 -I triage.py     # triage.py = the 6-line script below
```

```python
from math import isqrt
n = 631371953793368771804570727896887140714495090919073481680274581226742748040342637
print("bits:", n.bit_length(), " decimal digits:", len(str(n)))
r = isqrt(n)
print("trial divisors up to sqrt(n): about", f"{r:.2e}", "(a", r.bit_length(), "bit number)")
secs = r / 1e9
print("at 1e9 divisions/s:", f"{secs:.2e}", "seconds =", f"{secs/31_557_600:.2e}", "years")
```

Observed output:

```text
bits: 269  decimal digits: 81
trial divisors up to sqrt(n): about 2.51e+40 (a 135 bit number)
at 1e9 divisions/s: 2.51e+31 seconds = 7.96e+23 years
```

| Band | What it means | Source of the claim |
| --- | --- | --- |
| Under about 100 bits | Trial division or similar tools finish in seconds | [Inference] |
| About 100 to 330 bits | Free tools such as ECM or quadratic sieve work in minutes to hours on a laptop | Observed: 269 bits took 455 s below |
| About 330 to 512 bits | Look it up first, because your own factoring probably exceeds a CTF timebox | [Inference] |
| 1024 bits and up | No public method splits these in practice, so the flaw is elsewhere | The largest public RSA challenge factorization is 829 bits; [Unverified] that I did not re-check this today |

**Decision.** 269 bits falls in the "free tools" band. Brute-force trial division is rejected by the counting above.

#### Step 2: Get the factors, including the dead ends

Try a lookup first. [FactorDB](https://factordb.com) is a public database of known factorizations. The writeup author found this $n$ already there, but I couldn't reach the site from the sandbox, so today's contents are [Unverified]. Another solver used the free web tool [Alpertron ECM](https://vivian-dai.github.io/PicoCTF2021-Writeup/Cryptography/Mind%20your%20Ps%20and%20Qs) instead. If you have no browser, use a local tool. Here are the three local attempts, in the order I ran them:

```bash
# base: Debian lab image (observed on Ubuntu 24.04.5 LTS) | coreutils 9.4 (/usr/bin/factor)
timeout 20 factor 631371953793368771804570727896887140714495090919073481680274581226742748040342637; echo "exit=$?"
```

```text
exit=124
```

Rejected: `factor` printed nothing in 20 s (exit 124 means `timeout` killed it). It uses methods suited to much smaller numbers.

```bash
# base: Debian lab image (observed on Ubuntu 24.04.5 LTS) | pari-gp 2.15.4-2.1build1 (apt install pari-gp)
echo 'factor(631371953793368771804570727896887140714495090919073481680274581226742748040342637)' | gp -q
```

```text
  ***   at top-level: factor(631371953793368771804570727896887140714...
  *** factor: the PARI stack overflows !
  current stack size: 8000000 (7.629 Mbytes)
```

This died after 139 s. The tool is right but its default memory is too small, and its hint names the fix. Raise the limit:

```bash
printf 'default(parisizemax, 2000000000);\nprint(factor(631371953793368771804570727896887140714495090919073481680274581226742748040342637));\n' > f.gp
gp -q f.gp
```

```text
[1461849912200000206276283741896701133693, 1; 431899300006243611356963607089521499045809, 1]
```

This finished in 455 s wall time on a 2-core sandbox. The "increasing stack size" lines on screen are warnings, not errors. The matrix lists each prime with its exponent 1.

For comparison, `ecm` from `gmp-ecm` 7.0.5+ds-1build1, run with `-c 3000 3000000` on one core, found nothing in about 10 minutes before I stopped it. That is a real data point: the tool choice mattered.

#### Step 3: Rebuild the key from primitives

The script below was run end to end; it contains no wrapper library.

```bash
# base: Debian lab image (observed on Ubuntu 24.04.5 LTS) | python3 3.13.18, stdlib only
python3 -I solve.py
```

```python
def egcd(a, b):
    """Return (g, x, y) with a*x + b*y == g == gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y

def modinv(e, phi):
    g, x, _ = egcd(e, phi)
    assert g == 1, "e shares a factor with phi: no inverse exists"
    return x % phi

def modpow(b, x, n):
    """Square-and-multiply: b^x mod n."""
    r, b = 1, b % n
    while x:
        if x & 1:
            r = (r * b) % n
        b = (b * b) % n
        x >>= 1
    return r

def int_to_bytes(m):
    return m.to_bytes((m.bit_length() + 7) // 8, "big")

def rsa_decrypt_from_factor(n, e, c, p):
    assert n % p == 0 and 1 < p < n, "p does not divide n"
    q = n // p
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    assert (e * d) % phi == 1
    m = modpow(c, d, n)
    assert m == pow(c, d, n)
    assert modpow(m, e, n) == c, "round-trip failed"
    return int_to_bytes(m), d

# test on the textbook toy instance
pt, d = rsa_decrypt_from_factor(3233, 17, modpow(65, 17, 3233), 61)
assert d == 2753 and int.from_bytes(pt, "big") == 65
print("toy test ok: c =", modpow(65, 17, 3233), " d =", d)

# real artifact: picoCTF 2021 "Mind your Ps and Qs"
c = 421345306292040663864066688931456845278496274597031632020995583473619804626233684
n = 631371953793368771804570727896887140714495090919073481680274581226742748040342637
e = 65537
p = 1461849912200000206276283741896701133693
flag, d = rsa_decrypt_from_factor(n, e, c, p)
print("q =", n // p)
print("d =", d)
print(flag)
```

Observed output:

```text
toy test ok: c = 2790  d = 2753
q = 431899300006243611356963607089521499045809
d = 86820026055294556838164569629472617179839240561509150603097892917271661878321409
b'picoCTF{sma11_N_n0_g0od_55304594}'
```

**Why each part is there:**

- The toy test runs first, so a bug shows up on numbers you can check by hand.
- `egcd` and `modinv` are the Euclidean algorithm with back-substitution, and the assertion catches the case where the inverse does not exist.
- `modpow` is square-and-multiply, so $c^d$ never grows into an astronomically large integer. The line comparing it with Python's built-in `pow` is a cross-check.
- The final `modpow(m, e, n) == c` is the round trip: re-encrypting the answer must reproduce $c$.
- `int_to_bytes` reverses the "bytes to big integer" step from CTF01.

#### Step 4: Verify

You have three independent checks:

1. $p \cdot q = n$.
2. The round-trip assertion passes.
3. The plaintext starts with `picoCTF{` (the flag-format check).

**The wrong hypothesis, killed.** The claim "RSA is secure regardless of modulus size" is false for this artifact. The 269-bit $n$ split into two primes of 40 and 42 digits in 455 s, and the resulting key decrypts to a flag.

### Faded Example

Same challenge, another player's instance, taken from the [vivian-dai writeup](https://vivian-dai.github.io/PicoCTF2021-Writeup/Cryptography/Mind%20your%20Ps%20and%20Qs). That writeup published $n$, $c$ and $\varphi$ but not the primes. I recovered $p$ and $q$ from $n$ and $\varphi$ and confirmed $p \cdot q = n$ in code. Paste the helper functions from `solve.py` above the lines below, then fill each `____`.

```python
n = 1280678415822214057864524798453297819181910621573945477544758171055968245116423923
c = 62324783949134119159408816513334912534343517300880137691662780895409992760262021
e = 65537
p = 1899107986527483535344517113948531328331
q = 674357869540600933870145899564746495319033
assert p * q == n
phi = ____        # step A
d   = ____        # step B: which helper, and with which two arguments?
m   = ____        # step C
print(____)       # step D: turn the integer back into bytes
```

> [!question] Fill steps A to D  
> Write the four missing expressions, and predict whether the output will start with `picoCTF{`.

> [!check]- Answer & Why
>
> 
>
```python
phi = (p - 1) * (q - 1)
d   = modinv(e, phi)
m   = modpow(c, d, n)
print(int_to_bytes(m))
```
>
> Observed output: `b'picoCTF{sma11_N_n0_g0od_05012767}'`, which matches the flag in that writeup.
>
> Why: $\varphi$ needs both primes, $d$ is the inverse of $e$ modulo $\varphi$ (not modulo $n$), and decryption exponentiates modulo $n$. The `int_to_bytes` call is needed because `print(m)` would show only a large decimal integer.

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Move |
| --- | --- | --- |
| `n.bit_length()` is 1024 or more | Factoring is out of reach for a CTF timebox | Stop and re-triage; the flaw is elsewhere (later units) |
| Lookup returns "unknown" and local factoring runs 30 minutes with no result | Too big for your hardware, or a bad tool setting | Check the tool's memory settings (the PARI stack error above), then re-triage |
| Decryption returns random bytes | Used $n$ instead of $\varphi$ to invert $e$, or swapped $c$ and $n$ | Re-check which number goes where; the round-trip assertion should have fired |
| `assert g == 1` fires | $e$ shares a factor with $\varphi$, so no $d$ exists | Re-check the factors; this means the factors are wrong or the challenge is a different kind |
| Flag appears reversed | Your decryption code reads bytes in the other order | Reverse the result; one writeup hit this using a Java `BigInteger` |
| Lookup shows "composite" with no factors | Nothing is known about this $n$ | Fall through to the local tool |

**Limits of this procedure.** It only works when the primes are findable at your bit length. If $n$ has more than two prime factors, then $\varphi$ is the product of $(p_i - 1)$ over every factor; the transfer case below does this.

### Exit Check (Unassisted Problem & Transfer)

**Problem.** Another instance of the same challenge (values reproduced from public copies of this challenge; I didn't re-fetch a source page, but the arithmetic checks out):

```text
c = 964354128913912393938480857590969826308054462950561875638492039363373779803642185
n = 1584586296183412107468474423529992275940096154074798537916936609523894209759157543
e = 65537
```

> [!question] Unassisted problem  
> Starting from the three numbers above, run triage, get the factors, and recover the flag with your own code (use only your `solve.py` helpers). State your bit-length decision before you factor. Timebox: 45 minutes.

> [!check]- Answer & Why  
> Triage: `n.bit_length()` is 270 and $n$ has 82 digits, so the same band as the worked example: lookup, then a free tool.
>
> Factors (checked by $p \cdot q = n$):
>
> - $p = 2434792384523484381583634042478415057961$
> - $q = 650809615742055581459820253356987396346063$
>
> Rebuilding $\varphi$, $d$ and $m$ with the steps A to D above gives `picoCTF{sma11_N_n0_g0od_73918962}`. I computed this with Python's built-in `pow` rather than your helpers; the logic is identical.
>
> A different flag from the worked example is expected, because the challenge generates different values per player.

> [!question] Transfer: three primes  
> A factor lookup on a modulus returns three primes, not two: $n = 11 \cdot 13 \cdot 17 = 2431$, with $e = 7$ and $c = 2388$. What is $\varphi$, what is $d$, and what plaintext do you get? (Hand-checkable toy, not a challenge artifact.)

> [!check]- Answer & Why  
> $\varphi = (11-1)(13-1)(17-1) = 1920$. The inverse of 7 modulo 1920 is $d = 823$, since $7 \cdot 823 = 5761 = 3 \cdot 1920 + 1$. Then $2388^{823} \bmod 2431 = 100$, which I confirmed in a run.
>
> The rule extends because $\varphi$ is the product of $(p_i - 1)$ over every prime factor. The two-prime formula $(p-1)(q-1)$ is just that rule with two terms.

### Retention Anchors

**Decision triggers**

- A values file with only $c$, $n$, $e$ means check `n.bit_length()` first.
- 269 to 270 bits means a lookup or free factoring tool will work.
- 1024 bits or more means stop and look elsewhere.

**Invariants (run these assertions every time)**

- $p \cdot q = n$.
- $e \cdot d \equiv 1 \pmod{\varphi}$.
- Re-encrypting the plaintext gives back $c$.
- The result starts with `picoCTF{`.

**Error traps**

- Inverting $e$ modulo $n$ instead of $\varphi$.
- Copying digits wrong into a lookup or tool (always re-run `p * q == n`).
- Giving up when the tool's default memory is too small, as with PARI.
- Treating tool choice as irrelevant: `factor` and one `ecm` run found nothing in minutes, while `gp` finished in 455 s.

**Sources:** [ir0nstone writeup](https://ir0nstone.gitbook.io/notes/writeups/picogym/cryptography/mind-your-ps-and-qs), [vivian-dai writeup](https://vivian-dai.github.io/PicoCTF2021-Writeup/Cryptography/Mind%20your%20Ps%20and%20Qs)
