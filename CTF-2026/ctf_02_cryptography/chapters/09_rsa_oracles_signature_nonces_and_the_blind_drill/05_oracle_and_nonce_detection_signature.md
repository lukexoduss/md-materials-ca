## Oracle and Nonce Detection Signature

### Advance Organizer

Chapter 9 so far gave you two separate hammers. ch09.it02 taught interval halving against an RSA **parity oracle** — a service that leaks one bit of the plaintext per query. ch09.it04 taught how to recover a DSA private key once you are *handed* two signatures that reused the same nonce $k$. ch08.it07 taught how to read $(n, e)$ and decide whether the RSA parameters themselves are the hole.

None of those units asked you to notice which hammer applies. In a real box — a zip with a server script, a public key, and no label — nobody tells you "this is a parity oracle" or "these two signatures share a nonce." You get artifacts and 90 minutes. This unit builds the two recognition skills that sit in front of the mechanisms you already own:

- **Decryption-side leak tell** — spotting that a service's *visible behavior* (not its parameters) depends on the plaintext.
- **Signature collision and weak-nonce tell** — spotting that a batch of signatures hides a repeated or related nonce, before anyone tells you so.

Get the tell wrong and you spend your timebox running the wrong attack against parameters that were never broken.

> [!question] Entry Prediction  
> A challenge hands you an RSA public key $(n, e)$ with no small factors, no shared modulus with another ciphertext, and an ordinary $e = 65537$ — every parameter check from ch08.it07 passes clean. Is the challenge unbreakable? What single additional fact about the *service* (not the numbers) would change your answer?

> [!check]- Answer & Why  
> Not unbreakable — just not broken by a **parameter** attack. Passing ch08.it07's checks only rules out one misuse class. The fact that flips everything: if the service's response (an error string, a timing difference, an accept/reject) changes depending on some property of the *decrypted* plaintext, you have an oracle, and the attack lives in querying that oracle, never in the public numbers. Parameter-clean and oracle-vulnerable are independent facts about the same target.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Picture a vending machine that reads your card, decrypts a stored balance internally, and then does exactly one of two things: prints a receipt, or flashes an error. You never see the balance. But if you can hand it a *modified* card and watch which of the two outcomes comes back, you learn something true about the balance every time — not because you broke the lock, but because the machine's outward behavior is wired to what's behind the lock.

Now picture two padlocks opened with the same oddly-shaped master key, photographed from slightly different angles. Overlay the photos and the one shape that's identical in both — the key silhouette — becomes solvable, even though you never saw the key alone.

**Representational.** Both scenarios reduce to one row each in a lookup you run during triage:

| Artifact you can observe | What it implies | Attack family (already established) |
| --- | --- | --- |
| Service output changes with a crafted-ciphertext resend | plaintext-dependent branching exists | Oracle attack (interval halving, ch09.it02) |
| Two signatures share the same $r$ | same nonce $k$ signed two messages | Nonce recovery (ch09.it04) |
| $(n,e)$ look ordinary, no service, no repeated $r$ | neither tell fires here | Re-check parameters (ch08.it07) or escalate |

**Abstract invariant.** Strip the story away and both tells are the same shape: *find a quantity that an attacker can perturb, and a response that changes only because the hidden secret changed with it.*

$$
\text{Oracle tell: } \; \text{response} = f(\text{decrypt}(c)), \quad f \text{ observable, decrypt}(\cdot) \text{ hidden}
$$

$$
\text{Nonce tell: } \; r_1 = g^{k_1}\bmod p \bmod q, \quad r_2 = g^{k_2}\bmod p \bmod q, \quad r_1 = r_2 \implies k_1 = k_2
$$

The second equation is exactly the **Matching r detection** mechanism from ch09.it04 — this unit's job is noticing that equality in an unlabeled batch, not deriving it again.

---

### First-Principles Mechanism & Misconceptions

**Why the oracle tell generalizes.** ch09.it02 taught one surface form of the leak: a parity bit. But the *causal* reason the attack works has nothing to do with parity specifically — it's that RSA's multiplicative property (established: $(m_1 \cdot m_2)^e = m_1^e \cdot m_2^e \bmod n$) lets an attacker rescale the hidden plaintext by any chosen factor $s$, and *any* observable function of the rescaled plaintext — parity, "looks like valid padding," a timing threshold — gives one bit (or more) of information per query. The detection signature is never "is it a parity oracle specifically" — it's "does the response depend on the decrypted value at all."

Toy verification (Debian 12 "bookworm" lab image, `python3` 3.11.2, standard library only — `pow()` and plain integer arithmetic, no package installs required):

```python
# n = p*q = 61*53 = 3233, e = 17, toy RSA -- NOT secure size, hand-checkable only
n, e, d = 3233, 17, 2753          # d verified: e*d mod phi(n) == 1
secret_m, c = 43, 706             # c = pow(43, 17, 3233)

def parity_oracle(c):   return pow(c, d, n) % 2
def validity_oracle(c): return pow(c, d, n) <= 100   # Bleichenbacher-style accept/reject

def scale(c, s): return (c * pow(s, e, n)) % n

print(parity_oracle(c), validity_oracle(c))          # baseline
print(parity_oracle(scale(c, 2)), validity_oracle(scale(c, 2)))  # m*2=86
print(parity_oracle(scale(c, 3)), validity_oracle(scale(c, 3)))  # m*3=129
```

Observed output:

```
1 True
0 True
1 False
```

Scaling by $s=2$ flips only the parity bit (43→86, even, still ≤100). Scaling by $s=3$ flips only the validity bit (86→129... actually 43→129, odd, now over the cap). Two visibly different server behaviors — a boolean parity flag and a boolean accept/reject flag — are the **same misuse class**, because both move in lockstep with the hidden plaintext and neither depends on the raw bytes of $c$.

**Why the nonce tell generalizes.** ch09.it04 showed you the algebra once you already knew $r_1 = r_2$. The causal reason two matching $r$ values are fatal: $s = k^{-1}(H(m) + xr) \bmod q$ has two unknowns, $k$ and $x$. One signature is one equation — unsolvable. Two signatures with the **same** $r$ (hence the same $k$) are two linear equations in the same two unknowns — solvable by subtraction, which is exactly the established **Eliminating the unknown across two signatures** mechanism. The new skill is scanning a batch for that equality yourself.

> **Predict → Refute → Repair**  
> **Predict:** "A challenge with a normal-looking RSA modulus, standard $e=65537$, no shared factors — that's unbreakable; the numbers are clean."  
> **Refute:** The ROBOT attack (Böck, Somorovsky & Young, USENIX Security 2018; robotattack.org) broke TLS RSA decryption on roughly a third of Alexa Top 100 sites in 2017 — including facebook.com's certificate — using keys of entirely ordinary size and exponent. The assigned CVEs (CVE-2017-13099 WolfSSL, CVE-2017-1000385 Erlang/OTP, CVE-2017-17382 Citrix, among others) were all against implementations whose RSA *parameters* were fine; the hole was server behavior distinguishing valid from invalid PKCS#1 padding via TCP resets, timeouts, or duplicated alerts.  
> **Repair:** Parameter-clean (ch08.it07) and oracle-vulnerable (this unit) are independent axes. Checking one tells you nothing about the other — both checks run, every time, before you declare a challenge unbreakable.

---

### Contrasting Cases

| Case | Artifacts present | Tell that fires | Why |
| --- | --- | --- | --- |
| Cryptopals Set 6 #46, "RSA parity oracle" | Live service, decrypts and leaks LSB per query | Decryption-side leak | Response is $f(\text{decrypt}(c))$; no signatures anywhere |
| Cryptopals Set 6 #43/#44, "DSA nonce recovery" | Offline file of DSA signatures under one pubkey $y$ (real published value: `2d026f4b...f821`) | Signature collision / weak-nonce | Scanning the batch finds $r_1 = r_2$ across two messages — no network service to query at all |
| Sony PS3 ECDSA signing key (fail0verflow, 27C3, 2010) | A pile of *already-signed* firmware, no oracle, no server | Signature collision / weak-nonce (extreme form: $k$ was not just repeated by accident but **static** across every signature ever issued) | Same equality, $r_1=r_2=\dots=r_n$, holds across the *entire* signing history — the Cryptopals #44 page itself notes this is the same math that "broke the PS3" |
| **Non-example** — Cryptopals Set 6 #42, Bleichenbacher e=3 forgery | Clean RSA params, a verifier that under-checks a padding suffix, no repeated signatures, no decryption oracle | **Neither tell fires** | This is a forgery against a sloppy *verifier implementation*, a third thing entirely — correctly triaging "neither tell" here stops you from forcing an interval-halving or nonce-elimination script onto a bug they don't apply to |

```mermaid
flowchart TD
    A[Artifacts in hand: pubkey, service behavior, signature set] --> B{Service response<br/>changes with decrypted<br/>value on resend?}
    B -- yes --> C[Decryption-side leak tell<br/>-> run oracle attack, ch09.it02]
    B -- no --> D{Two or more signatures<br/>share the same r?}
    D -- yes --> E[Signature collision / weak-nonce tell<br/>-> eliminate unknown across pair, ch09.it04]
    D -- no --> F[Neither tell fires<br/>-> re-check parameters, ch08.it07,<br/>or escalate: this is not this unit's class]
```

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Two DSA signatures over different messages, same public $y$, turn out to have $r_1 = r_2 = r$. Write the two formulas you'd apply, in order, to recover first $k$ and then the private key $x$.

> [!check]- Answer & Why
>
> $$
> k = \frac{H(m_1) - H(m_2)}{s_1 - s_2} \bmod q \qquad x = \frac{s_1 k - H(m_1)}{r} \bmod q
> $$
>
> First formula comes from subtracting the two signature equations (both share $k$ and $r$, so those terms cancel into a single linear relation in $k$). Second is the established **Solving for the private key** step from ch09.it04, now that $k$ is known. All division is modular inverse mod $q$ — this is exactly the verified toy run: $k=42$, $x=21$ recovered from `(h1-h2)*invmod((s1-s2)%q, q) % q` and `(s1*k - h1)*invmod(r1, q) % q`.

> [!question] Discrimination  
> A retired challenge gives you a server binary that signs arbitrary strings on request with ECDSA, and nothing else — no decryption endpoint, no file of pre-made signatures. Which tell do you reach for first, and what's the first thing you do with the service?

> [!check]- Answer & Why  
> Signature collision / weak-nonce tell. There's no decryption happening anywhere, so the oracle tell has nothing to attach to. The first move is to *request signatures* yourself (you control the input, per the established **Attacker-controlled input** concept) until you can scan the resulting $r$ values for a repeat — you manufacture the batch that ch09.it04's elimination needs, rather than waiting to be handed one.

> [!question] Novel transfer  
> The established concept list already names "Key-Recovery Attacks on ECDSA with Biased Nonces" as a harder relative of repeated-nonce recovery — nonces that are merely *related* (e.g., share known low-order bits) rather than identical. Would the signature-collision tell, as stated in this unit ("$r_1 = r_2$"), catch a biased-but-not-equal nonce pair on its own?

> [!check]- Answer & Why  
> No, and that's the honest limit of this unit's tell: exact $r$ equality is the cheapest, falsifiable first test (established **Cheapest falsifying test**), but a biased generator can produce *different* $r$ values whose underlying $k$'s are still statistically related — a lattice-style attack, not a plain two-equation elimination. The re-triage trigger here: if your signature batch shows **no** exact $r$ match but the nonce source looks suspicious (small-range PRNG, truncated output, timestamp-seeded), that's your signal to stop forcing this unit's exact-match test and flag the challenge for the biased-nonce family instead of declaring it unbreakable.

> [!question] Spiral link  
> ch05.it06 taught a CBC detection signature (plaintext structure recoverable without the key, via padding-oracle behavior). ch08.it07 taught an RSA parameter detection signature. How does today's unit sit relative to both?

> [!check]- Answer & Why  
> All three are instances of one triage discipline: before attacking, name the artifact that licenses the attack. ch05.it06's padding-oracle tell and this unit's decryption-side leak tell are the *same abstract shape* (observable behavior keyed to a hidden value) applied to two different primitives — a block cipher's padding check versus RSA's decrypted plaintext. ch08.it07's parameter tell and this unit's nonce tell are both about auditing *public or repeated values* (moduli, $r$'s) for a structural accident, rather than querying a live service at all. Recognizing which of these four tells, if any, actually fires is the whole discipline this chapter is building toward.

---

### Retention Anchors

**Primitives (lean, no restatement of ch09.it02/it04 mechanics):**

- Decryption-side leak tell — any externally observable behavior that is a function of the decrypted plaintext, regardless of its surface form (parity bit, accept/reject, timing).
- Signature collision and weak-nonce tell — a repeated $r$ across two or more signatures under one key, found by scanning, not by being told.

**Causal edges:**

- RSA's multiplicative homomorphism → lets an attacker *move* the hidden plaintext across an oracle's decision boundary → any boundary-crossing behavior, of any shape, is attackable the same way.
- Shared nonce $k$ in two DSA/ECDSA signatures → shared $r$ → two linear equations, one unknown each → solvable by elimination, already established.

**Refuted misconceptions:**

- "Clean $(n,e)$ means unbreakable" — killed by the ROBOT CVE catalog: clean parameters, broken service behavior, real production TLS stacks compromised.

**Timebox & re-triage:** 90 minutes for this triage pass. Stop and re-triage if (a) a padding/validity check turns out to be strictly and verifiably correct under repeated probing — the oracle tell doesn't fire, don't keep querying — or (b) a signature batch shows no exact $r$ match and nonce bias is suspected — the plain elimination formula doesn't apply; flag for escalation rather than forcing it.

**Next:** ch09.it06 — Blind Drill: Unlabelled Retired Challenges in RSA Oracles, Signature Nonces and the Blind Drill.
