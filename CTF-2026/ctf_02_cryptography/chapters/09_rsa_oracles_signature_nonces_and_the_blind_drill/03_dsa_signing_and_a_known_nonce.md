## DSA Signing and a Known Nonce

### Advance Organizer

You're at ch09.it03 — Chapter 9, "RSA Oracles, Signature Nonces and the Blind Drill," unit 54 of 57. Two units ago you broke RSA by abusing its *public* math (factoring $n$, exploiting $e$). This unit moves to a different primitive: **DSA**, the Digital Signature Algorithm. Here the attack surface isn't the modulus — it's a single throwaway number the signer generates fresh for every signature, called the **nonce** ($k$). If that number ever leaks, or is drawn from too small a space, the *entire private key falls out in one division*.

**Prerequisite refreshers (one sentence each):**

- ch08.it01 (gcd and modular inverse by table): you already have a working `invmod(a, q)` — DSA key recovery is just one call to it.
- ch08.it02 (toy RSA end to end): you already know the pattern "public parameters + private secret + one equation relating them" — DSA has the same shape, different equation.
- ch07.it01 (message padding and chaining state): you already hash arbitrary-length messages to a fixed digest — DSA signs that digest, not the raw message.

**Problem this unit solves:** given a DSA signature, its public key, and a *known or guessable* nonce, recover the signer's private key $x$ — with pure arithmetic, no brute force of $x$ itself.

> [!question] Entry Prediction  
> DSA signing produces a pair $(r, s)$ from a random nonce $k$, the private key $x$, and the message hash $H$. Before reading further: if an attacker learns the exact value of $k$ used for one signature, do you think recovering $x$ requires (a) trying every possible $x$ until one fits, or (b) solving one equation directly for $x$? Commit to an answer and a one-sentence reason.  
> [!check]- Answer & Why  
> (b). The signing equation $s = k^{-1}(H + xr) \bmod q$ is linear in $x$ once $k$ is known — every other symbol ($s$, $k$, $H$, $r$) is already visible in the signature or hash. Rearranging a single equation (ch08) isolates $x$ directly. No search over $x$'s space (which is as large as $q$, ~$2^{160}$) is ever needed. This is the core asymmetry the rest of the unit exploits.

### Concrete-to-Abstract Model

**Grounded case — toy numbers you can hand-check.** Use parameters small enough to verify on paper: $p=23$, $q=11$, $g=4$ (chosen so $g^q \bmod p = 1$ and $q \mid p-1$, the two structural requirements of DSA's group).

Signer picks private key $x=7$, computes public key $y = g^x \bmod p = 4^7 \bmod 23 = 8$.

To sign a message with hash $H=5$, the signer draws a nonce $k=2$ and computes:

$$
r = (g^k \bmod p) \bmod q = (4^2 \bmod 23) \bmod 11 = 16 \bmod 11 = 5
$$

$$
s = k^{-1}(H + xr) \bmod q = 2^{-1}(5 + 7\cdot5) \bmod 11 = 6 \cdot 40 \bmod 11 = 9
$$

Signature: $(r,s) = (5, 9)$.

Now the attacker, who knows only $p,q,g,y,H,r,s$ — and somehow learns $k=2$ — rearranges:

$$
x = \frac{s k - H}{r} \bmod q = (sk - H)\cdot r^{-1} \bmod q = (9\cdot2 - 5)\cdot 5^{-1} \bmod 11 = 13 \cdot 9 \bmod 11 = 7
$$

Recovered $x=7$ — exact match. Verified in sandbox (Debian 24.04 base, Python 3.12.3, stdlib only):

```
$ python3 toy.py
y,r,s = 8 5 9
x_rec = 7 ok
```

**Structural diagram** — what each symbol is and where it lives:

```mermaid
flowchart LR
  subgraph Public["Public (attacker sees)"]
    p["p, q, g — group params"]
    y["y = g^x mod p — public key"]
    H["H = hash(msg)"]
    rs["r, s — the signature"]
  end
  subgraph Secret["Secret (signer only)"]
    x["x — private key"]
    k["k — per-signature nonce"]
  end
  k -- "leaked or guessed" --> Attack["x = (s·k − H)·r⁻¹ mod q"]
  rs --> Attack
  H --> Attack
  Attack --> x
```

```
**Invariant:** *A nonce is a one-time pad on the private key inside the signing equation.* Reuse ch06's framing (ch06.it01, brute-forcing a time seed) — there you brute-forced a small *public* randomness space to find a seed; here, if $k$'s space is small, you brute-force $k$ itself (not $x$), and each candidate $k$ gives you a candidate $x$ for free via the equation above. Spiral link to ch08.it01: the division in that formula is modular — it's literally the same `invmod(r, q)` call you already wrote.

### Worked → Faded Practice + Misconception Repair

**The real artifact: Cryptopals Set 6, Challenge 43** ("DSA key recovery from nonce," retired, publicly archived at cryptopals.com/sets/6/challenges/43). This is the canonical exercise for this exact technique, used across the field.

Given, verbatim from the challenge:
```

p = 800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e6  
5eac698c1702578b07dc2a1076da241c76c62d374d8389ea5aeffd3226a0530  
cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab5949  
4232c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a5844  
71bb1  
q = f4f47f05794b256174bba6e9b396a7707e563c5b  
g = 5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4  
046c8db53039db620c094c9fa077ef389b5322a559946a71903f990f1f7e0e0  
25e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608  
c887892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc9530  
 2291  
y = 84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4b  
debf2955b4736012f21a08084056b19bcd7fee56048e004e44984e2f411788e  
fdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d2  
3eb095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99e  
a17  
r = 548099063082341131477253921760299949438196259240  
s = 857042759984254168557880549501802188789837994940

```
Message (SHA-1 given as `d2d0714f...` — **detection step for this attack class**: a stated fact that "k values were generated between 0 and 2^16" is the artifact that tells you this is a *weak-nonce* DSA problem, not a generic key-recovery or RSA problem. Without that stated bound, you'd re-triage — see timebox below).

**Annotated worked steps:**

1. *Hash the message, convert to integer.* ch07's chaining-state hash gives you SHA-1; byte-string-to-big-integer conversion (established) turns the hex digest into $H$.
2. *Audit the public values first* (established: public-value audit order). Checked in sandbox: $q \mid (p-1)$ holds, and $g^q \bmod p = 1$ holds — this confirms a standards-conforming group, so the equation from the toy case applies unmodified.
3. *Search $k$ over the stated bound, not over $x$.* The challenge states $k \in [0, 2^{16}]$ — 65,537 candidates, a search space size you already know how to reason about (ch08/ch09 established: search space size, expected trials). For each candidate $k$, compute $x$ via the rearranged equation, then test it against the *public* key $y = g^x \bmod p$ — this is the falsifying test, and it's cheap (one modexp), so testing all 65,537 costs seconds, not minutes.
```

$ python3 c43.py # Debian 24.04, Python 3.12.3, stdlib only (hashlib, pow(x,-1,m))  
sizes: p bits 1024 q bits 160  
sha1(msg) = d2d0714f014a9784047eaeccf956520045c45265 True  
g^q mod p == 1 ? True ; (p-1)%q ==0 ? True  
k = 16575 x = 0x15fb2873d16b3e129ff76d0918fd7ada54659e49 searched 16576 guesses in 8.3s  
fingerprint 0954edd5e0afe5542a4adf012611a91912a3ec16 True  
resign matches: True True

```
The recovered $x$'s SHA-1 fingerprint matches the challenge's stated target (`0954edd5...`) exactly, and re-signing the message with the recovered $(x,k)$ reproduces $(r,s)$ exactly — both independent confirmations that this isn't a false positive.

**Timebox and re-triage trigger:** this search should resolve in well under a minute of compute on any Debian-class VM. If you've swept the full stated $k$-range and *no* candidate's $y$ matches, stop and re-triage — your hash input is probably wrong (trailing-newline/whitespace mismatches are the usual culprit; confirmed in sandbox that even this exact message hashes differently with a trailing newline stripped vs. kept), not that the attack class is wrong.

> [!check]- Faded Step: what would you compute first, before touching any of r, s, or H?
> You'd convert the message to its SHA-1 digest and then to an integer $H$ — the rearranged equation needs $H$ as a number, and nothing else can be computed first because every other term in $x = (sk-H)r^{-1} \bmod q$ is either already given or depends on the guessed $k$.

**Misconception repair.** Hypothesis a learner might hold: *"The nonce is harmless if the private key itself is large (160-bit $q$), because brute-forcing $x$ directly is still infeasible."* This confuses the size of $x$'s space with the size of $k$'s space — they're unrelated once the signing equation is rearranged. The attack never searches $x$'s space at all; it searches $k$'s space (here, 16 bits) and derives $x$ in closed form for each guess. Killed by the sandbox run above: $x$ is a full 160-bit number, yet it was recovered in 16,576 cheap steps because the *nonce*, not the key, was small. Key size is irrelevant to this attack; nonce entropy is everything.

### Exit Check (Production & Transfer)

> [!question] Causal explanation
> Explain in your own words why knowing $k$ turns DSA signature forgery-by-key-recovery into "rearranging one equation" rather than a search problem — reference which values are public versus secret.
> [!check]- Answer & Why
> The signing equation $s = k^{-1}(H+xr) \bmod q$ has exactly one unknown once $k$ is known: $x$. Every other symbol — $s$, $r$, $H$, $q$ — is either part of the public signature or publicly derivable (hash of the message). An equation with one unknown is solved by algebraic rearrangement (ch08's "solving for any operand"), not search. The *only* thing standing between an attacker and the private key is the secrecy (or sufficient entropy) of $k$ — this is why DSA implementations are specified to draw $k$ uniformly from the full range $[1, q-1]$ using a cryptographic RNG, and why a bug that narrows that range (like the 16-bit bound in Challenge 43) is catastrophic rather than merely "a bit weaker."

> [!question] Novel application
> Suppose you're handed a DSA signature where you don't know $k$ at all, but you're told the signer's RNG seeds from the system clock at a resolution of 1-second ticks observable from a timestamp in the message. Which established concept from ch06 would you reach for first, and what would you be brute-forcing — $k$ or $x$?
> [!check]- Answer & Why
> You'd reach for ch06.it01 (brute-forcing a time seed) — you'd brute-force the *seed* (and hence the small set of candidate $k$ values it could produce), exactly as you brute-forced $k$'s 16-bit range here, and then feed each candidate $k$ through this unit's same rearranged equation to test against $y$. You would never brute-force $x$ directly — that remains infeasible regardless of how $k$ was generated. This is the spiral link: a narrow $k$-space, however it arises (explicit bound, weak RNG, or — as previewed next unit — *reuse* across two signatures), is always attacked the same way: derive $x$ in closed form per candidate, filter with the public-key test.

### Retention Anchors

**Core primitives introduced this unit:**
- **Signature pair $(r,s)$** — $r$ derived from $g^k \bmod p \bmod q$; $s$ binds $k$, $H$, $x$, $r$ together.
- **Per-signature nonce ($k$)** — must be fresh, secret, and full-entropy over $[1,q-1]$; it is the hidden one-time pad on $x$.
- **Solving for the private key** — $x = (sk - H)\cdot r^{-1} \bmod q$, a direct application of modular inverse (ch08) to an equation with one unknown.

**Causal edge:** known-or-guessable $k$ → closed-form $x$ per candidate → public-key test ($y \stackrel{?}{=} g^x \bmod p$) filters false candidates cheaply.

**Boundary condition:** this attack requires $k$ to be *known or confined to a searchable space* for *at least one* signature. It does **not** apply when $k$ is fresh, full-entropy, and unknown for every signature — that's a different misuse class (nonce *reuse* across two signatures), which is next unit's territory and is explicitly out of bounds here.

**Stop-and-re-triage condition:** if the public-value audit ($q \mid p-1$, $g^q \equiv 1$) fails, or if no $k$ in the stated/assumed range reproduces $y$, the artifacts don't match this attack — re-examine whether you're even looking at standards-conforming DSA before spending more time searching.

*Next unit (ch09.it04): DSA nonce recovery when the same $k$ is reused across two different signatures — no bound on $k$'s range required at all.*


```
