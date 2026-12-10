## Broadcast Attack With Three Moduli

### Advance Organizer

You are at **Chapter 8 (RSA Parameter Misuse), Unit 50 of 57**. Two units back (**ch08.it05**) you learned that if the plaintext $m$ is small enough that $m^e < n$, then $c = m^e \bmod n$ never wraps around — the mod operation does nothing, and $c$ *is* $m^e$ as an ordinary integer. Further back (**ch08.it01**) you built modular inverses by hand with the Euclidean algorithm and back-substitution.

This unit fuses those two facts into an attack that needs **no private key at all**. The problem it solves: a server (or three independent servers) encrypts the *same* short message $m$ with RSA exponent $e=3$ for three different recipients, using three different public moduli $n_1, n_2, n_3$. You only see the three ciphertexts and the three moduli. You never see $p$, $q$, or $d$. You recover $m$ anyway.

This is Håstad's broadcast attack, and it is the exact subject of **Cryptopals Set 5, Challenge 40** ("Implement an E=3 RSA Broadcast attack"), a retired, publicly archived self-study challenge still hosted at cryptopals.com.

**One-sentence refreshers:**

- ch08.it05: with a small exponent and a small message, $m^e$ fits under $n$ with no wraparound, so the ciphertext is the exact integer power.
- ch08.it01: a modular inverse $y$ of $a$ mod $n$ satisfies $a \cdot y \equiv 1 \pmod n$, and you find it by running the Euclidean algorithm forward and back-substituting.

> [!question] Entry Prediction  
> You intercept three ciphertexts, each RSA-encrypted with $e=3$ under a *different* modulus, and you're told they all encrypt the *same* plaintext $m$. You have no private key for any of the three. Before reading further: do you think it's possible to recover $m$ exactly, using only the three ciphertexts and the three public moduli? If yes, what single number would you need to compute that ties all three remainders together?
>
> > [!check]- Answer & Why  
> > Yes — and the number you need is a value $M$ that simultaneously satisfies all three remainder conditions at once ($M \equiv c_1 \bmod n_1$, $M \equiv c_2 \bmod n_2$, $M \equiv c_3 \bmod n_3$). If the moduli share no common factors, exactly one such $M$ exists in the range $[0, n_1 n_2 n_3)$, and — because $m^3$ is smaller than that range — $M$ turns out to equal $m^3$ exactly, not just congruent to it. Cube-rooting $M$ as a plain integer then gives $m$. The rest of this unit builds that $M$ from scratch.

---

### Concrete-to-Abstract Model

**Concrete — hand-sized numbers, no RSA yet.** Forget encryption for a moment. Suppose someone tells you three facts about a secret whole number $x$:

| Fact | Meaning |
| --- | --- |
| $x \equiv 2 \pmod 3$ | $x$ leaves remainder 2 when divided by 3 |
| $x \equiv 3 \pmod 5$ | $x$ leaves remainder 3 when divided by 5 |
| $x \equiv 2 \pmod 7$ | $x$ leaves remainder 2 when divided by 7 |

The moduli $3, 5, 7$ share no common factor with each other — this is the **pairwise coprime requirement**, and it's what makes a single consistent $x$ exist at all in the range $[0, 3 \cdot 5 \cdot 7)$. Build it by weighting each remainder:

```
python3 (Ubuntu 24.04 LTS, python3 3.12.3, sympy for mod_inverse)
>>> from sympy import mod_inverse
>>> N = 3*5*7
>>> total  = 2 * (N//3) * mod_inverse(N//3, 3)
>>> total += 3 * (N//5) * mod_inverse(N//5, 5)
>>> total += 2 * (N//7) * mod_inverse(N//7, 7)
>>> total % N
23
```

Observed output: `x = 23`. Check it yourself: $23 = 7\cdot3+2$, $23=4\cdot5+3$, $23=3\cdot7+2$. All three constraints hold at once. This mechanical recipe — multiply each remainder by "everything except that modulus" and its inverse, sum, reduce mod the product — is the **Chinese Remainder Theorem (CRT) combination**. The three original facts together form a **simultaneous remainder system**: not one equation, but a set of them that pin down one unique answer.

**Representational — the same recipe wired to the broadcast attack.**

```mermaid
flowchart TD
    M["plaintext m (same message)"] -->|encrypt, e=3, n1| C1["c1 = m^3 mod n1"]
    M -->|encrypt, e=3, n2| C2["c2 = m^3 mod n2"]
    M -->|encrypt, e=3, n3| C3["c3 = m^3 mod n3"]
    C1 --> CRT["CRT combination
(pairwise-coprime n1,n2,n3)"]
    C2 --> CRT
    C3 --> CRT
    CRT --> BIG["M, 0 <= M < n1*n2*n3"]
    BIG -->|"m^3 < n1*n2*n3, so M = m^3 exactly"| ROOT["integer cube root of M"]
    ROOT --> OUT["recovered m"]
```

**Abstract — the invariant.** A simultaneous remainder system over pairwise coprime moduli $n_1, \dots, n_k$ has **exactly one** solution $M$ in $[0, N)$ where $N = n_1 n_2 \cdots n_k$. That's CRT's uniqueness guarantee — it says nothing about what $M$ *means*. The broadcast attack's trick is bolting on a second fact from ch08.it05: if $m^3 < N$, then the unique $M$ that CRT hands you isn't just *congruent* to $m^3$ in each modulus — it *is* $m^3$, full stop, because there's no room for it to wrap. Both conditions — pairwise coprime moduli, and message power smaller than the product — must hold, or the invariant breaks.

---

### Worked → Faded Practice + Misconception Repair

**Detection step first.** What tells you this attack — and not some other RSA misuse — applies? Three artifacts, together:

1. The public exponent $e$ is small (here, $3$) — a secret and public value inventory check you already run on sight.
2. You have **three or more** ciphertexts under **three or more distinct, pairwise coprime moduli**.
3. You have reason to believe (from the challenge's own wording, a repeated API call, or a protocol that broadcasts one message to many recipients) that the **underlying plaintext is the same** across them.

Primitive here is plain **textbook RSA encryption**; the **misuse class** is "same low-exponent message, no padding, broadcast to multiple public keys" — nothing about the private key is weak; the *protocol* is.

**Worked example (verified, structurally identical to Cryptopals Challenge 40 — that challenge uses real 1024-bit moduli; these are shrunk to hand-checkable size):**

```
python3 (Ubuntu 24.04 LTS, python3 3.12.3, sympy)
n1, n2, n3 = 143, 323, 667      # = 11*13, 17*19, 23*29 — pairwise coprime
e = 3
m = 42                          # m^3 = 74088 < n1*n2*n3 = 30808063 (individual c_i wrap mod n_i; only m^3 < N matters)
c1, c2, c3 = pow(m,e,n1), pow(m,e,n2), pow(m,e,n3)
# observed: c1=14, c2=121, c3=51
```

Step-by-step rationale:

1. **Check the precondition.** `gcd(143,323)=1`, `gcd(143,667)=1`, `gcd(323,667)=1` — pairwise coprime confirmed, CRT applies.
2. **Check wraparound-free.** $m^3 = 74088$. $N = 143 \cdot 323 \cdot 667 = 30{,}808{,}063$. $74088 < N$ — confirmed, so the CRT output will equal $m^3$ exactly, not merely be congruent to it.
3. **Combine.** Run the same weighted-sum recipe as the tiny example, now with $(c_1,c_2,c_3)=(14,121,51)$ against $(n_1,n_2,n_3)$:

```
total = 0
for ci, ni in zip([14,121,51],[143,323,667]):
    Ni = 30808063 // ni
    yi = mod_inverse(Ni, ni)
    total += ci * Ni * yi
M = total % 30808063
# observed: M = 74088
```

4. **Cube-root as a plain integer** (binary search over integers, established in ch08.it05 — no modular step left, this is ordinary arithmetic):

```
lo, hi = 0, M
while lo < hi:
    mid = (lo+hi+1)//2
    if mid**3 <= M: lo = mid
    else: hi = mid-1
# observed: lo = 42  -- matches m exactly
```

$m=42$ recovered with zero private-key material touched.

**Faded step — you fill the gap:**

> [!question] Faded Practice  
> Using the same three moduli $(143, 323, 667)$ and $e=3$, suppose the intercepted ciphertexts are $c_1=27, c_2=8, c_3=64$. Before combining anything: what must you verify about $m$ before trusting that CRT's output $M$ equals $m^3$ exactly, and what's the one-line check?
>
> > [!check]- Answer & Why  
> > You must verify $m^3 < n_1 n_2 n_3$ — concretely, that the recovered $M$, once cube-rooted, satisfies $(\text{cube root})^3 == M$ exactly (not just approximately). If it doesn't, either the pairwise-coprime precondition failed, or the "same message" assumption is false, and you re-triage rather than trust a garbage $m$. This is the **cheapest falsifying test** for the whole attack: one cubing-back comparison, no re-running CRT.

**Misconception repair.** Hypothesis under test: *"any three ciphertexts encrypted with $e=3$ work, regardless of whether they carry the same message."* Kill it with real numbers — same moduli, but three **different** messages $m_1=42, m_2=50, m_3=37$:

```
c1,c2,c3 = pow(42,3,143), pow(50,3,323), pow(37,3,667)
# observed: c1=14, c2=322, c3=628
M = <same CRT combination> → observed: M = 4853720
cube_root(M) = 169,  169**3 = 4826809  ≠  4853720   -- NOT a perfect cube
```

The cube-root check fails cleanly: $169^3 \ne M$. The combined $M$ isn't anyone's $m^3$ — it's just the unique CRT solution to three constraints that happen not to share an underlying message. **The attack needs identical plaintext across all three ciphertexts, not merely a shared exponent.** That's the artifact that kills the hypothesis: a non-perfect-cube result.

**Stop and re-triage if:** the recovered value isn't a perfect cube, or two of your "distinct" moduli share a factor (gcd sweep — established — catches this in one line), or you only have two ciphertexts, not three (two remainder constraints alone don't pin $m^3$ under $N$). **Timebox:** verifying preconditions and running the combination by hand/script should take a novice under 10 minutes on toy-sized numbers; if you're still debugging past that, re-check your modulus ordering before suspecting the math.

---

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> Explain, in your own words, *why* three ciphertexts under three pairwise-coprime moduli with $e=3$ are enough to break textbook RSA here — specifically, why does the CRT-combined value $M$ end up being $m^3$ as an exact integer, rather than just some number congruent to $m^3$ in each modulus?
>
> > [!check]- Answer & Why  
> > CRT's uniqueness guarantee says there's exactly one $M$ in $[0, N)$ satisfying all three congruences, where $N = n_1 n_2 n_3$. Separately, $m^3$ itself satisfies all three congruences by construction (each $c_i$ *is* $m^3 \bmod n_i$), and if $m < $ every $n_i$, then $m^3 < N$ too. So $m^3$ is *a* number in $[0,N)$ satisfying all three congruences — and since there's only one such number, $M$ must equal $m^3$ on the nose, not merely share remainders with it. No modular reduction survives on $m^3$ itself because it never needed to wrap in the first place.

> [!question] Novel Application  
> You find four ciphertexts, each RSA-encrypted with $e=5$ under four different, pairwise-coprime 2048-bit moduli, and you're told they all carry the same short plaintext. Does the broadcast attack still apply, and if so, what single number in the setup changes from the $e=3$ / three-modulus case you just learned?
>
> > [!check]- Answer & Why  
> > No, not reliably with only four moduli — CRT doesn't care what the exponent is, only that you have **at least as many pairwise-coprime moduli as the exponent value** (five for $e=5$, not three), so that $m^e < n_1 n_2 \cdots n_k$ holds. With only four moduli here, $m^5$ might exceed their product $N$, and the CRT output would no longer be guaranteed to equal $m^5$ exactly — collect a fifth modulus/ciphertext pair before trusting the fifth-root round-trip.

---

### Retention Anchors

**Core primitives used (all previously established, nothing borrowed from forward units):**

- Modular inverse via Euclidean algorithm + back-substitution (ch08.it01)
- Message power smaller than modulus → no wraparound (ch08.it05)
- Integer root by binary search, applied here as integer cube root
- Pairwise gcd sweep as the precondition check

**New this unit (3 of 4 budget used):**

- **Simultaneous remainder system** — several congruences on one unknown, taken together.
- **Chinese Remainder Theorem combination** — the weighted-sum recipe that produces the unique value satisfying all of them.
- **Pairwise coprime requirement** — the condition on the moduli that makes that unique value exist.

**Causal edge to hold onto:** same plaintext + small exponent + enough pairwise-coprime moduli ⟹ CRT output equals the plaintext's exact power, not just a congruence ⟹ integer root recovers the plaintext, no private key required.

**Boundary conditions:**

- Fewer moduli than the exponent requires → CRT output may not equal the true power; always confirm with the root-and-cube-back check.
- Moduli not pairwise coprime → CRT's uniqueness breaks; run the gcd sweep first, every time.
- Different underlying plaintexts per ciphertext → combination succeeds mechanically but produces a non-perfect-power number; that failure *is* the signal, not a bug to debug around.

**Next up (ch08.it07):** recognizing the artifact signature that tells you *which* RSA-misuse attack — of several — a given $(n, e, \text{ciphertext count})$ combination points to, before you commit to implementing one.
