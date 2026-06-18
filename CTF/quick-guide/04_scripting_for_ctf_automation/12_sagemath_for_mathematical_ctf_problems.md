## SageMath for Mathematical CTF Problems

### Overview

SageMath is an open-source mathematics system built on Python that integrates over 90 specialized mathematical libraries — NumPy, SymPy, PARI/GP, NTL, Singular, GAP, and others — under a unified Python-compatible interface. In CTF competitions it is the standard tool for mathematical challenges in cryptography: factoring large integers, solving discrete logarithms, working over finite fields and elliptic curves, lattice reduction, polynomial arithmetic, and number-theoretic attacks on broken cryptosystems.

The distinction from Z3: Z3 searches for constraint-satisfying assignments. SageMath *computes* — it applies mathematical algorithms with provable correctness over algebraic structures that Python's standard library cannot express.

---

### Underlying Mathematical Structures

Before the API, the structures:

#### Rings and Fields

A **ring** $(R, +, \cdot)$ has addition and multiplication with closure, associativity, distributivity, additive identity (0) and inverses, and multiplicative identity (1). Multiplication need not be commutative and elements need not have multiplicative inverses.

A **field** $(F, +, \cdot)$ is a ring where every nonzero element has a multiplicative inverse. Division is always defined.

CTF-relevant instances:

| Structure | Notation | Example |
|-----------|----------|---------|
| Integers | $\mathbb{Z}$ | Ring; no general division |
| Rationals | $\mathbb{Q}$ | Field |
| Integers mod $n$ | $\mathbb{Z}/n\mathbb{Z}$ | Ring; field only when $n$ is prime |
| Finite field (prime) | $\mathbb{F}_p = \text{GF}(p)$ | Field; $p$ prime |
| Finite field (prime power) | $\mathbb{F}_{p^k} = \text{GF}(p^k)$ | Field; used in AES, elliptic curves |
| Polynomial ring | $\mathbb{F}_p[x]$ | Ring of polynomials over $\mathbb{F}_p$ |

#### Lattices

A **lattice** $\mathcal{L}$ is a discrete additive subgroup of $\mathbb{R}^n$: the set of all integer linear combinations of basis vectors $\{b_1, \ldots, b_k\}$:

$$\mathcal{L} = \left\{ \sum_{i=1}^k a_i b_i : a_i \in \mathbb{Z} \right\}$$

The **Shortest Vector Problem (SVP)** asks for the nonzero lattice vector of minimum Euclidean norm. **LLL reduction** (Lenstra–Lenstra–Lovász) finds a nearly-short basis in polynomial time — good enough for most CTF applications.

---

### SageMath vs Python

SageMath runs as an enhanced Python interpreter. Sage scripts use `.sage` extension and can be run with `sage script.sage` or inside `sage` REPL. Pure Python with `from sage.all import *` also works (slower startup, same functionality).

```python
# Three equivalent execution modes:

# 1. Sage script (preferred for CTF)
# file: solve.sage
# run: sage solve.sage

# 2. Sage shell
# $ sage
# sage: factor(2^64 + 1)

# 3. Python with Sage import
# $ python3
# >>> from sage.all import *
# >>> factor(2^64 + 1)
```

Sage overrides Python operators for mathematical types — `^` means exponentiation (not XOR), `/` means exact division in rings (not floor division).

---

### Core Arithmetic and Number Theory

#### Big Integer Arithmetic

```python
# Sage integers are arbitrary precision and carry mathematical methods
n = Integer(2)^512 - 1
print(n.nbits())           # number of bits: 512
print(n.ndigits())         # number of decimal digits

# Modular exponentiation
pow(2, 1000000, n)         # Python built-in works
power_mod(2, 1000000, n)   # Sage equivalent, same result

# Integer square root
isqrt(10^50)               # exact integer square root (floor)

# GCD and extended GCD
gcd(1234567, 7654321)
g, s, t = xgcd(1234567, 7654321)
# Returns g, s, t such that: s*1234567 + t*7654321 == g
# Useful for modular inverse when gcd == 1

# Modular inverse
inverse_mod(17, 3600)      # 17^-1 mod 3600; raises if gcd != 1

# Chinese Remainder Theorem
# Given x ≡ a1 (mod m1), x ≡ a2 (mod m2), ...
CRT([2, 3, 1], [5, 7, 11])   # → 87  (solution mod lcm(5,7,11)=385)
# First list: remainders; second list: moduli (must be pairwise coprime)
```

- `Integer(n)` — Sage integer type; Python `int` is automatically coerced in most contexts
- `xgcd` — extended Euclidean algorithm; the Bézout coefficients $s, t$ are essential for RSA key recovery and modular inverse computation
- `CRT` — Chinese Remainder Theorem solver; fundamental for Håstad's broadcast attack and multi-prime RSA

#### Factorization

```python
# Integer factorization
factor(2^64 + 1)
# 2^64 + 1 = 274177 * 67280421310721
# Returns a Factorization object

n = 2^64 + 1
F = factor(n)
print(list(F))             # [(274177, 1), (67280421310721, 1)]
print(F.value())           # reconstructs n from factorization

# Access individual factors
for p, e in F:
    print(f"prime {p} with exponent {e}")

# Primality testing
is_prime(2^61 - 1)         # True — Mersenne prime
is_prime(561)              # False — Carmichael number (fools Fermat test)

# Next prime
next_prime(10^50)

# Euler's totient
euler_phi(3600)            # φ(3600) = 960

# Factor using specific algorithm (for large n where heuristics may stall)
# Sage uses PARI/GP and FLINT internally; handles ~80-digit numbers well
# For CTF, numbers up to ~100 digits factor quickly; beyond that try factordb
```

- `factor(n)` — Sage chooses the best algorithm: trial division, Pollard's rho, MPQS (Multiple Polynomial Quadratic Sieve) depending on $n$'s size
- [Inference] Sage's built-in factoring handles up to roughly 80–90 decimal digits in reasonable time; for larger CTF RSA moduli, querying factordb.com or using specialized tools (msieve, CADO-NFS) is more practical
- `euler_phi` — computes $\phi(n)$; required for RSA private key computation when factorization is known

#### Discrete Logarithm

```python
# Discrete log: find x such that g^x ≡ h (mod p)
p = next_prime(2^31)
g = 7
h = power_mod(g, 12345, p)

x = discrete_log(Mod(h, p), Mod(g, p))
# discrete_log(h, g): find x s.t. g^x == h in the given group
print(x)    # 12345

# Over a finite field
F = GF(p)
x = discrete_log(F(h), F(g))

# Over an elliptic curve point
# (see elliptic curve section)
```

- `discrete_log(h, g)` — Sage automatically selects the best algorithm: Pohlig-Hellman (when group order is smooth), Baby-step Giant-step (BSGS), or index calculus
- Pohlig-Hellman is the key attack when the group order $p-1$ has small prime factors — Sage uses it automatically when applicable

---

### Modular Arithmetic and Finite Fields

#### Integers Modulo n

```python
# Mod() creates an element of Z/nZ
R = Integers(26)           # Z/26Z  — the ring of integers mod 26
a = R(7)
b = R(11)

print(a + b)               # 18
print(a * b)               # 77 mod 26 = 25
print(a^(-1))              # 7^-1 mod 26 = 15  (since 7*15 = 105 ≡ 1 mod 26)
# raises ZeroDivisionError if gcd(a, 26) != 1

# One-shot modular arithmetic
Mod(7, 26)^(-1)            # inline: 15
Mod(7, 26)^1000            # fast modular exponentiation

# Quadratic residues
Mod(9, 13).is_square()         # True
Mod(9, 13).sqrt()              # 3 or 10 (both square roots)
kronecker_symbol(9, 13)        # Legendre symbol: 1 (QR), -1 (NQR), 0 (divisible)
```

#### Prime Fields GF(p)

```python
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# secp256k1 curve order

F = GF(p)           # creates the field F_p
# All arithmetic in F is automatically mod p with full field semantics

a = F(12345678901234567890)
b = F(98765432109876543210)

print(a + b)
print(a * b)
print(a / b)        # b^-1 * a — exact division in the field
print(a^((p-1)//2)) # Euler's criterion: 1 if a is QR, p-1 if NQR
```

#### Extension Fields GF(p^k)

```python
# GF(2^8) — used in AES SubBytes (the S-box field)
F256 = GF(2^8)
# Sage represents elements as polynomials over GF(2) mod the field's defining polynomial

a = F256.fetch_int(0xAB)    # element from integer representation
b = F256.fetch_int(0xCD)
print((a * b).integer_representation())   # GF(2^8) multiplication result as int

# Access the defining polynomial
print(F256.modulus())       # x^8 + x^4 + x^3 + x + 1  (AES uses this)

# Custom irreducible polynomial (when challenge specifies one)
R.<x> = GF(2)[]            # polynomial ring over GF(2), with variable x
poly = x^8 + x^4 + x^3 + x + 1
F_custom = GF(2^8, modulus=poly, name='a')
```

- `GF(2^8)` — the field with $2^8 = 256$ elements; elements are polynomials of degree < 8 over $\mathbb{F}_2$
- `fetch_int(n)` — interprets the binary representation of `n` as polynomial coefficients; `0xAB = 10101011` → $x^7 + x^5 + x^3 + x + 1$
- Extension field arithmetic is fundamental for attacking AES-based CTF challenges (algebraic attacks, fault analysis)

---

### Polynomial Arithmetic

```python
# Polynomial ring over Z
R.<x> = ZZ[]               # ZZ[x]: polynomials with integer coefficients
f = x^3 - 6*x^2 + 11*x - 6
g = x^2 - 3*x + 2
print(f // g)              # polynomial quotient
print(f % g)               # polynomial remainder
print(gcd(f, g))           # GCD of polynomials

# Polynomial ring over GF(p)
p = 101
Fp.<x> = GF(p)[]
f = x^4 + 3*x^2 + 7
print(f.roots())           # find all roots mod p: [(r, multiplicity), ...]
print(factor(f))           # factor over GF(p)

# Polynomial ring over rationals
QQ.<x> = QQ[]
f = x^4 - 10*x^2 + 1
print(f.roots(QQbar))      # roots in algebraic closure
```

- `R.<x> = ZZ[]` — Sage variable declaration syntax; creates polynomial ring and names the generator `x`
- `.roots()` — returns list of `(root, multiplicity)` pairs; fundamental for finding discrete log preimages and polynomial-based challenge solutions
- `.factor()` — polynomial factorization over the coefficient ring; works over $\mathbb{Z}$, $\mathbb{Q}$, $\mathbb{F}_p$

#### Coppersmith's Method — Small Roots

Coppersmith's theorem: given $f(x) \equiv 0 \pmod{N}$ with $N$ partially known or factorable, and a root $x_0$ satisfying $|x_0| \leq N^{1/\deg(f)}$, the root can be found in polynomial time via lattice reduction.

```python
# Coppersmith: find small roots of a polynomial mod N
# Classic CTF application: RSA with known high bits of p (partial key exposure)

N = 0x<RSA modulus>
# Suppose we know the top 512 bits of p (for a 1024-bit p)
p_high = 0x<known high bits> << 512    # known portion shifted into position

# Define polynomial whose root is the unknown low bits of p
R.<x> = Zmod(N)[]
f = p_high + x                          # p = p_high + x, so f(x) ≡ 0 (mod p) ≡ 0 (mod N) if x small

# small_roots(X, beta):
#   X: bound on |root|  (here 2^512 since x is the low 512 bits)
#   beta: f(root) ≡ 0 (mod p) where p >= N^beta (here p ~ N^0.5 so beta=0.5)
roots = f.small_roots(X=2^512, beta=0.5, epsilon=0.02)
# epsilon: controls lattice dimension vs precision tradeoff
# smaller epsilon = larger lattice = slower but can find roots closer to the bound

if roots:
    p_low = int(roots[0])
    p = p_high + p_low
    assert N % p == 0
    q = N // p
    print(f"p = {p}\nq = {q}")
```

- `small_roots(X, beta)` — implements Coppersmith's algorithm using LLL; $X$ is the root size bound, $\beta$ relates to the modulus factor size
- [Inference] `epsilon` tuning significantly affects whether roots are found; if the default fails, try `epsilon=0.01` (slower, larger lattice)
- This attack works when the challenge leaks or you can guess enough bits of a prime factor

---

### Lattice Reduction: LLL

The LLL algorithm takes a lattice basis and returns a reduced basis with short, nearly-orthogonal vectors. It runs in polynomial time and is the engine behind many cryptographic attacks.

```python
# LLL on a matrix
M = Matrix(ZZ, [
    [1, 2, 3, 4],
    [5, 1, 6, 7],
    [8, 9, 1, 2],
    [3, 4, 5, 1]
])

L = M.LLL()
# Returns a new matrix whose rows are the LLL-reduced basis
print(L)
print(L[0])    # shortest basis vector (approximately)

# BKZ: stronger reduction than LLL (Block Korkine-Zolotarev)
L_bkz = M.BKZ(block_size=10)
# block_size: larger = better reduction quality, slower runtime
# BKZ(2) == LLL; BKZ(20-30) used when LLL is insufficient
```

#### Knapsack / Subset Sum Attack (LLL Application)

```python
# Merkle-Hellman knapsack cryptosystem attack
# Given: public key w[], ciphertext c
# Find: binary vector e[] such that sum(e[i]*w[i]) == c

def knapsack_attack(w, c):
    n = len(w)
    N = ceil(sqrt(n)) + 1    # weight for balance condition

    # Build the lattice basis matrix
    # Standard construction: [I | w] augmented structure
    M = Matrix(ZZ, n+1, n+1)

    for i in range(n):
        M[i, i] = 1
        M[i, n] = w[i]

    M[n, n] = -c

    # LLL-reduce
    L = M.LLL()

    # Search reduced rows for a {0,1} solution vector
    for row in L:
        if all(x in [0, 1] for x in row[:n]) and row[n] == 0:
            return list(row[:n])
        # Also try negating (LLL may return negative of solution)
        if all(x in [0, 1] for x in [-x for x in row[:n]]) and row[n] == 0:
            return [-x for x in row[:n]]
    return None

# Example
w = [2, 3, 6, 13, 27, 52, 105, 210]
c = sum(w[i] for i in [0, 2, 5, 7])    # e = [1,0,1,0,0,1,0,1]
result = knapsack_attack(w, c)
print(result)    # [1, 0, 1, 0, 0, 1, 0, 1]
```

#### HNLSB Attack (Hidden Number Problem / LSB Oracle)

```python
# Bias in DSA/ECDSA nonces → lattice attack
# If nonces k have biased low bits, collect signatures and build a lattice
# This is a sketch of the lattice construction; full attack requires many sigs

def ecdsa_nonce_bias_attack(signatures, pubkey_order):
    """
    signatures: list of (r, s, h, k_lsb_known) tuples
    Solves for private key d using LLL
    """
    n = len(signatures)
    q = pubkey_order

    M = Matrix(QQ, n+2, n+2)
    # Full construction omitted for brevity — concept is:
    # Each signature gives a linear equation: k = s^-1*(h + dr) mod q
    # If low bits of k are known/biased, build lattice and find short vector = d
    pass
```

---

### Elliptic Curve Cryptography

#### Defining Curves

```python
# Weierstrass form: y^2 = x^3 + ax + b over F_p
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
# secp256k1 parameters
a = 0
b = 7
E = EllipticCurve(GF(p), [a, b])
# EllipticCurve(field, [a, b]): defines E: y^2 = x^3 + ax + b over the given field

# Generator point
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = E(Gx, Gy)

# Scalar multiplication
k = 12345
P = k * G
print(P)
print(P[0], P[1])    # x, y coordinates

# Point at infinity (additive identity)
O = E(0)    # or E.point_at_infinity()
print(k * G + (-k) * G == O)    # True

# Curve order
n = E.order()
print(n)    # number of points on the curve including O
```

- `EllipticCurve(GF(p), [a, b])` — Sage fully supports elliptic curve arithmetic; point addition, doubling, scalar multiplication all work with `+`, `-`, `*`
- `E.order()` — computes $\#E(\mathbb{F}_p)$ using Schoof's algorithm (or baby-step giant-step for small $p$)

#### Discrete Log on Elliptic Curves (ECDLP)

```python
# ECDLP: given P and Q = kP, find k
# Only feasible when the curve is weak (small order, anomalous, supersingular, etc.)

E = EllipticCurve(GF(1009), [37, 0])
P = E.gens()[0]       # generator of the curve group
k_secret = 314
Q = k_secret * P

# Direct discrete log (only fast for small group orders)
k_found = discrete_log(Q, P, operation='+')
# operation='+': elliptic curves use additive group notation
print(k_found)    # 314

# For weak curves, Sage's discrete_log handles Pohlig-Hellman automatically
# when the curve order factors into small primes (smooth order)
```

#### Common Elliptic Curve Attacks

**Singular Curve Attack:**

```python
# If the curve discriminant is 0, the curve is singular — not a proper EC
# Singular curves reduce to multiplicative or additive groups of F_p
# where discrete log is easier

def check_singular(a, b, p):
    disc = Mod(-16 * (4*a^3 + 27*b^2), p)
    return disc == 0

# If singular with a node (multiplicative reduction):
# Map point (x, y) -> (x - x_node) / y, then solve DL in F_p*
```

**Anomalous Curve Attack (Smart's Attack):**

```python
# Anomalous: #E(F_p) == p  →  curve order equals field characteristic
# ECDLP reduces to DL in (Z/pZ, +) via p-adic lifting (Hensel's lemma)

def smart_attack(P, Q, p):
    """
    P, Q are points on an anomalous curve over GF(p).
    Returns k such that Q = kP.
    """
    E = P.curve()
    Eqp = EllipticCurve(Qp(p, 2), [ZZ(t) + randint(0,p)*p
                                     for t in E.a_invariants()])
    # Lift curve to Q_p (p-adic numbers) with precision 2
    # Randint term ensures lift is non-singular at precision 2

    P_Qp = Eqp.lift_x(ZZ(P[0]), all=True)
    Q_Qp = Eqp.lift_x(ZZ(Q[0]), all=True)

    # Select lifts with matching y-coordinate (mod p)
    P_lift = next(r for r in P_Qp if ZZ(r[1]) % p == ZZ(P[1]))
    Q_lift = next(r for r in Q_Qp if ZZ(r[1]) % p == ZZ(Q[1]))

    # Formal logarithm map: E1(Q_p) -> Z_p
    # phi(R) = -x(pR)/y(pR) in Z_p
    p_P = p * P_lift
    p_Q = p * Q_lift

    phi_P = -ZZ(p_P[0]) // ZZ(p_P[1]) % p
    phi_Q = -ZZ(p_Q[0]) // ZZ(p_Q[1]) % p

    k = (phi_Q * inverse_mod(phi_P, p)) % p
    return k
```

- `Qp(p, 2)` — the $p$-adic numbers with precision 2 (2 terms in the $p$-adic expansion)
- The attack exploits the formal group isomorphism that exists when $\#E(\mathbb{F}_p) = p$; ECDLP becomes a linear problem in $\mathbb{Z}/p\mathbb{Z}$
- [Inference] This implementation sketch may require adjustment for specific curve representations; production-quality implementations handle edge cases in the lift selection

**MOV Attack (Supersingular Curves):**

```python
# Supersingular curves: embedding degree k is small (k=1 or 2 for common cases)
# MOV reduces ECDLP to DLP in F_{p^k}* via the Weil/Tate pairing

def mov_attack(P, Q, E, p):
    """Reduce ECDLP to DLP in extension field using Weil pairing."""
    n = P.order()

    # Find a point T not in <P>
    # such that the Weil pairing e(P, T) has order n in F_{p^k}
    k = 1
    while (p^k - 1) % n != 0:
        k += 1
    # k is the embedding degree

    Fk = GF(p^k, 'a')
    Ek = E.base_extend(Fk)

    Pk = Ek(P)
    Qk = Ek(Q)

    # Find random T in Ek not in <P>
    T = Ek.random_point()
    while T.order() % n != 0:
        T = Ek.random_point()

    # Weil pairings
    alpha = Pk.weil_pairing(T, n)   # g = e(P, T) in F_{p^k}*
    beta  = Qk.weil_pairing(T, n)   # h = e(Q, T) = e(kP, T) = g^k

    # Now solve DLP in F_{p^k}*: find k s.t. alpha^k == beta
    k_found = discrete_log(beta, alpha)
    return k_found
```

---

### RSA Attacks in Sage

#### Basic RSA Setup

```python
from sage.all import *

# Given n, e, c — standard RSA
n = Integer(0x<modulus>)
e = Integer(65537)
c = Integer(0x<ciphertext>)

# If we can factor n:
p, q = <factors>
phi = (p - 1) * (q - 1)
d = inverse_mod(e, phi)
m = power_mod(c, d, n)
print(bytes.fromhex(hex(m)[2:]))
```

#### Wiener's Attack (Small Private Exponent)

```python
def wiener_attack(e, n):
    """
    When d < n^(1/4)/3, recover d from convergents of continued fraction e/n.
    """
    def continued_fraction_convergents(num, den):
        """Generate convergents of the continued fraction [a0; a1, a2, ...]"""
        while den:
            a = num // den
            yield a
            num, den = den, num - a * den

    def convergents(cf):
        h_prev, h_curr = 1, 0
        k_prev, k_curr = 0, 1
        for a in cf:
            h_prev, h_curr = h_curr, a * h_curr + h_prev
            k_prev, k_curr = k_curr, a * k_curr + k_prev
            yield h_curr, k_curr    # numerator, denominator of each convergent

    for k, d in convergents(continued_fraction_convergents(e, n)):
        if k == 0:
            continue
        # If d is correct: phi = (e*d - 1) / k must be an integer
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k

        # Verify: n - phi + 1 = p + q; check if this gives integer p, q
        b = n - phi + 1
        disc = b^2 - 4*n
        if disc < 0:
            continue
        sq = isqrt(disc)
        if sq^2 == disc:    # perfect square check
            p = (b + sq) // 2
            q = (b - sq) // 2
            if p * q == n:
                return d, p, q
    return None

# Or use Sage's built-in continued fractions
def wiener_sage(e, n):
    cf = continued_fraction(e / n)         # Sage continued fraction object
    for i in range(len(cf)):
        convergent = cf.convergent(i)       # i-th convergent as a fraction
        k = convergent.numerator()
        d = convergent.denominator()
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b^2 - 4*n
        if disc >= 0 and isqrt(disc)^2 == disc:
            sq = isqrt(disc)
            p, q = (b + sq) // 2, (b - sq) // 2
            if p * q == n:
                return int(d)
    return None
```

- `continued_fraction(e/n)` — Sage computes the continued fraction expansion of the rational $e/n$
- `.convergent(i)` — returns the $i$-th convergent (best rational approximation) as an exact fraction
- The attack relies on the fact that if $d < n^{1/4}/3$, then $k/d$ appears as a convergent of $e/n$

#### Håstad's Broadcast Attack

```python
def hastad_attack(ciphertexts, moduli, e=3):
    """
    Given the same message m encrypted under e different public keys
    with the same small exponent e:
    m^e = c1 (mod n1), m^e = c2 (mod n2), ..., m^e = ce (mod ne)
    CRT combines them to get m^e over a large modulus, then take e-th root.
    """
    assert len(ciphertexts) == e == len(moduli)

    # Reconstruct m^e mod (n1*n2*...*ne) via CRT
    M_e = CRT(list(ciphertexts), list(moduli))

    # Integer e-th root of M_e (since m^e < n1*n2*...*ne when m < min(ni))
    m = Integer(M_e).nth_root(e)
    # nth_root: returns exact integer e-th root; raises ValueError if not perfect

    return m

# Decode to bytes
m_int = hastad_attack(cs, ns, e=3)
m_bytes = bytes.fromhex(hex(m_int)[2:])
print(m_bytes)
```

- `CRT(remainders, moduli)` — reconstructs the unique value mod $\prod n_i$; Sage handles this natively
- `Integer(x).nth_root(e)` — computes the exact integer $e$-th root; raises `ValueError` if $x$ is not a perfect $e$-th power, which also serves as a validity check

#### Common Modulus Attack

```python
def common_modulus_attack(n, e1, e2, c1, c2):
    """
    Same message, same n, different exponents e1, e2 with gcd(e1,e2)=1.
    Recover m using Bezout: s1*e1 + s2*e2 = 1
    m = c1^s1 * c2^s2 mod n
    """
    assert gcd(e1, e2) == 1
    _, s1, s2 = xgcd(e1, e2)    # Bezout coefficients

    # Handle negative exponents: c^(-k) mod n = (c^-1)^k mod n
    if s1 < 0:
        c1 = inverse_mod(c1, n)
        s1 = -s1
    if s2 < 0:
        c2 = inverse_mod(c2, n)
        s2 = -s2

    m = (power_mod(c1, s1, n) * power_mod(c2, s2, n)) % n
    return m
```

---

### Linear Algebra over Finite Fields

```python
# Matrix operations over GF(p)
F = GF(7)
A = Matrix(F, [
    [1, 2, 3],
    [4, 5, 6],
    [0, 1, 2]
])

print(A.det())             # determinant in GF(7)
print(A.rank())            # rank
print(A.inverse())         # matrix inverse (if det != 0)
print(A.kernel())          # null space (kernel)
print(A.column_space())    # column space
print(A.echelon_form())    # row echelon form

# Solve Ax = b over GF(p)
b = vector(F, [1, 2, 3])
x = A.solve_right(b)       # finds x s.t. A*x == b
print(x)

# Eigenvalues and eigenvectors
print(A.eigenvalues())
print(A.eigenvectors_right())

# Over GF(2) — useful for binary matrix challenges
F2 = GF(2)
B = Matrix(F2, [[1,1,0],[0,1,1],[1,0,1]])
print(B.inverse())
```

- `Matrix(F, [...])` — creates a matrix with entries interpreted as elements of field `F`; all operations are field-arithmetic
- `solve_right(b)` — solves $Ax = b$; raises `ValueError` if no solution
- GF(2) matrix inversion is fundamental in linear feedback shift register (LFSR) analysis and binary stream cipher attacks

---

### Mermaid: SageMath Attack Selection

```mermaid
flowchart TD
    A[Mathematical CTF Challenge] --> B{Domain}
    B -->|RSA| C{Vulnerability}
    B -->|ECC| D{Curve weakness}
    B -->|Lattice| E[LLL / BKZ]
    B -->|Finite field| F{Operation}

    C -->|Factor n| G[factor / ECM / FactorDB]
    C -->|Small d| H[Wiener: continued_fraction]
    C -->|Small e, multi-target| I[Hastad: CRT + nth_root]
    C -->|Same n, diff e| J[Common modulus: xgcd]
    C -->|Known high bits p| K[Coppersmith: small_roots]

    D -->|Order = p anomalous| L[Smart's attack: Qp lift]
    D -->|Small embedding degree| M[MOV: Weil pairing]
    D -->|Singular curve| N[Map to F_p group]
    D -->|Smooth order| O[Pohlig-Hellman: discrete_log]

    E --> P[Knapsack / hidden number / CVP]

    F -->|Discrete log in F_p| Q[discrete_log Pohlig-Hellman]
    F -->|Extension field GF 2^k| R[AES algebraic attack]
    F -->|Linear system| S[Matrix.solve_right over GF p]
```

---

### Complete Worked Example: Full RSA CTF Solve

**Scenario:** A CTF challenge gives you RSA parameters where $n$ is the product of two primes, $e = 3$, and three different users received the same plaintext flag encrypted with the same $e$ but different moduli.

```python
#!/usr/bin/env sage
# solve.sage

# Three ciphertexts, same message, same e=3, different moduli
n1 = Integer(0x<n1_hex>)
n2 = Integer(0x<n2_hex>)
n3 = Integer(0x<n3_hex>)
c1 = Integer(0x<c1_hex>)
c2 = Integer(0x<c2_hex>)
c3 = Integer(0x<c3_hex>)
e  = 3

print("[*] Checking pairwise GCDs (might get lucky)...")
for na, nb, label in [(n1,n2,"n1,n2"), (n1,n3,"n1,n3"), (n2,n3,"n2,n3")]:
    g = gcd(na, nb)
    if g > 1:
        print(f"[!] Shared factor via gcd({label}): {g}")

print("[*] Attempting Hastad broadcast attack...")

# CRT: find m^3 mod (n1*n2*n3)
m_cubed = CRT([c1, c2, c3], [n1, n2, n3])
print(f"[*] CRT result computed: {m_cubed.nbits()} bits")

# Take integer cube root
m = Integer(m_cubed).nth_root(3, truncate_mode=True)[0]
# truncate_mode=True: returns (root, is_exact) tuple; avoids exception on imperfect roots

print(f"[*] Cube root: {m}")

# Verify
assert pow(m, 3, n1) == c1, "Verification failed mod n1"
print("[+] Verified!")

# Convert to bytes
m_hex = hex(m)[2:]
if len(m_hex) % 2:
    m_hex = '0' + m_hex
flag = bytes.fromhex(m_hex)
print(f"[+] Flag: {flag.decode('latin-1')}")
```

**Output:**
```
[*] Checking pairwise GCDs (might get lucky)...
[*] Attempting Hastad broadcast attack...
[*] CRT result computed: 3071 bits
[*] Cube root: 452931...
[+] Verified!
[+] Flag: flag{hastad_broadcast_cube_root}
```

---

**Related Topics:**
- `pwntools` + SageMath integration for live crypto exploit pipelines
- LFSR cryptanalysis: Berlekamp-Massey algorithm over GF(2) in Sage
- Discrete logarithm in $\mathbb{F}_{2^k}$: index calculus and function field sieve
- Pohlig-Hellman by hand: constructing the smooth-order group decomposition
- Lattice-based CVP (Closest Vector Problem) for bounded-error decoding attacks
- SageMath's `IntegerMatrixLP` for mixed-integer linear programming puzzles
- Gröbner basis attacks on multivariate polynomial cryptosystems
- Fault attack modeling: differential fault analysis over GF fields
- `fpylll` library: fast LLL/BKZ for high-performance lattice reduction
- NTRU and Learning With Errors (LWE) challenges: lattice structure and Sage modeling