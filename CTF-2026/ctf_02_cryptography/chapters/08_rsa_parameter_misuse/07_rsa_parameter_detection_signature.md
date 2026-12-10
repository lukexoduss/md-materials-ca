## RSA Parameter Detection Signature

### Advance Organizer

You have spent three units each learning one RSA parameter-misuse attack in isolation: factoring a weak modulus (ch08.it03), pulling a shared prime out of two keys with a single `gcd` call (ch08.it04), and reconstructing a broadcast plaintext from three moduli via CRT (ch08.it06), with a small-exponent root recovery sitting in between (ch08.it05). Each of those units handed you the artifact already labeled — "here is a factorable modulus," "here are three broadcast ciphertexts." Real engagements and real CTF dumps never come pre-labeled. You get a modulus, an exponent, and however many ciphertexts the target happened to produce, and nothing tells you which of the four techniques you already know applies.

This unit teaches the step that sits in front of all four: reading the bare public values — bit-length of `n`, the value of `e`, and how many `(n, c)` pairs you're holding — and deciding, cheaply, which attack to try first. This is the "detection signature" half of `ch01.it04`'s triage card (Primitive, Misuse, Kill Test, Timebox) applied specifically to RSA parameter misuse. Nothing new is implemented here; what's new is the order you check things in, and when to stop checking and escalate.

> [!question] Entry Prediction  
> A challenge server hands you a fresh 2048-bit-ish modulus `n` and a ciphertext `c` on every connection. `e = 17` on every connection. You collect three connections and look at your three `(n, c)` pairs: all three `n` are different, `e` is the same low number every time, and the three ciphertexts are presumably encryptions of the same flag. Before reading on: which of your four known attacks fires here, and what is the one concrete number you'd check first to confirm it?
>
> > [!check]- Answer & Why  
> > This is the broadcast signature (ch08.it06): same small `e`, multiple *distinct* moduli, same underlying message. The one number to check first is not the moduli at all — it's whether you have **at least `e` pairs**. With `e = 17` you need 17 distinct `(n, c)` samples, not 3, before CRT-and-root will produce the right answer; three samples under `e = 17` will combine to garbage. This exact setup — `e = 17`, repeated connections, same flag — is documented in a public N00bzCTF23 crypto write-up, where the solver explicitly notes the attack needs *e* ciphertexts under *e* distinct moduli before Håstad's broadcast attack can run.The attack takes advantage of the same message being encrypted with the same small exponent under different moduli, and recovering the plaintext requires as many distinct ciphertext/modulus pairs as the exponent value. [github](https://supasuge.github.io/posts/n00bzctf23)

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Four real, retired write-ups, stripped to only what you'd see before doing any work:

| # | What you're handed |
| --- | --- |
| A | `e = 3`, one modulus, one ciphertext |
| B | Two moduli `n1`, `n2`, same `e`, two ciphertexts, flag was split in half |
| C | Seven `(n, c)` blocks, `e = 3` on every block |
| D | `e` is a 300+ digit number, single modulus, single ciphertext |

A is NahamCon CTF23's "RSA Intro," part 2: a flag encrypted with `e = 3` under one modulus — small enough, and short enough, that the solver takes a direct integer cube root of the ciphertext and reads the flag straight off, since an exponent of 3 makes the ciphertext vulnerable to a cube-root attack with no factoring of `n` involved at all. B is bcactf 5.0's "Encryptor Shop": two public keys, and the solver's own script computes `gcd(n1, n2)` to pull out the shared prime before reconstructing the private exponent and decrypting. C is a broadcast-style challenge documented as "Endless Emails" [Unverified attribution to CryptoHack specifically], where `e = 3` is fixed across all seven blocks and the solver has to try combinations of three blocks at a time until one combination's CRT-and-cube-root lands on a readable flag. The output file contains seven blocks, each an RSA modulus, public exponent, and ciphertext, with the modulus differing in every block but the exponent fixed at 3. D is picoCTF 2018's "Super Safe RSA 2," where the exponent is enormous rather than small — none of your four techniques apply, and the real solver had to look up and apply Wiener's attack instead, a technique outside this chapter's toolkit. [infosecwriteups](https://infosecwriteups.com/nahamcon-ctf23-71d85011643a)[github](https://frontinus.github.io/ctf/cryptography/2025/04/12/Endless-Emails-CTF.html)

**Representational.** Three axes decide everything, cheapest check first:

| Axis you can read for free | What it tells you | Attack | Prereq unit |
| --- | --- | --- | --- |
| bit-length of `n` (or a factor-DB hit) | modulus is weak on its own | Factor directly | ch08.it03 |
| `gcd(n_i, n_j)` across multiple moduli | two keys share a prime | Shared-prime factor | ch08.it04 |
| `e` small, exactly one `(n,c)` pair, root round-trips | message never wrapped mod `n` | Direct integer root | ch08.it05 |
| `e` small, ≥ `e` distinct `(n,c)` pairs, same plaintext | message broadcast under many keys | CRT + integer root | ch08.it06 |
| `e` huge, or same `n` reused with different `e` | neither of the above | none of these four — re-triage | ch09+ |

**Abstract invariant.** This is the unit's one new procedure, **public-value audit order**: run the cheapest falsifying test for each row top-to-bottom against whatever `{n_i}`, `e`, and ciphertext count you were actually given, stopping at the first row whose test passes. Pairwise gcd and integer-root checks cost milliseconds regardless of modulus size, so they're always worth running before any attempt at factoring. This audit order is what turns "I know four attacks" into **attack selection from n, e, and ciphertext count** — a function of exactly three observable numbers, nothing secret required:

```mermaid
flowchart TD
    Start["Inventory: n or n_i, e, ciphertext count k"] --> Q1{"n bit-length small,<br/>or hits a factor DB?"}
    Q1 -- "yes" --> A1["ch08.it03: factor n directly"]
    Q1 -- "no" --> Q2{"k >= 2 distinct n_i?<br/>any gcd(n_i,n_j) > 1?"}
    Q2 -- "yes" --> A2["ch08.it04: shared-prime factor"]
    Q2 -- "no" --> Q3{"e small (<=~17)?"}
    Q3 -- "no, e huge or irregular" --> R["re-triage: no signature fires,<br/>timebox hit, defer to ch09"]
    Q3 -- "yes" --> Q4{"k, same plaintext,<br/>distinct n_i?"}
    Q4 -- "k = 1" --> Q5{"integer e-th root<br/>of c round-trips?"}
    Q5 -- "yes" --> A3["ch08.it05: direct root,<br/>no wraparound"]
    Q5 -- "no" --> R
    Q4 -- "k >= e" --> A4["ch08.it06: CRT + integer root"]
    Q4 -- "1 < k < e" --> W["collect more samples,<br/>attack not yet runnable"]
```

### First-Principles Mechanism & Misconceptions

Why this order and not some other? Causally, each test's cost is independent of modulus size except the first. `gcd(n_i, n_j)` via the Euclidean algorithm is polynomial-time whether `n` is 256 bits or 4096 — so it costs nothing to try even when you don't expect it to fire, which is why "sharing test" sits ahead of "exponent test" rather than behind it. An integer `e`-th root is similarly cheap: binary search over an integer root is fast regardless of `n`'s size, so checking "does the root round-trip with no remainder" is nearly free, while actual factoring of a full-size modulus is the one test on this list that can burn your whole timebox for nothing if `n` isn't actually weak — which is exactly why it's gated behind a bit-length or factor-DB check first, not attempted blind.

> [!question] Predict  
> You're handed `(n, e=3, c)` — one modulus, one ciphertext, nothing else. A teammate says "we can't do anything until we factor `n`." Do you agree?
>
> > [!check]- Refute & Repair  
> > No — and NahamCon CTF23's "RSA Intro" part 2 is the counterexample: with `e = 3` and the flag short enough relative to the modulus, the plaintext is recovered by taking the integer cube root of the ciphertext directly — iroot(ct, 3) — with the modulus never factored at all. **Misconception refuted:** "factoring is the only way to break RSA." **Repair:** recovering the secret only requires undoing whichever operation was done without proper mixing — here, the exponentiation itself never wrapped around `n`, so cube-rooting over the integers undoes it. Factoring is one lever among several, not the lever. [infosecwriteups](https://infosecwriteups.com/nahamcon-ctf23-71d85011643a)

### Contrasting Cases

| Case | `n` | `e` | ciphertext count | fires? | why |
| --- | --- | --- | --- | --- | --- |
| bcactf "Encryptor Shop" | two distinct `n1`, `n2` | same, ordinary | 2 | **shared-prime** | computing gcd(n1, n2) recovers the shared prime p, from which q and r follow and the private exponent for n2 can be reconstructed to decrypt the flag |
| N00bzCTF23 server | many distinct `n_i` per connection | 17 (small) | ≥17 needed | **broadcast** | the same flag is encrypted with the same small exponent under a fresh modulus on every connection, which is the textbook setup for Håstad's broadcast attack once enough pairs are collected |
| NahamCon "RSA Intro" pt.2 | one | 3 | 1 | **no-wraparound root** | message short enough that `m^3 < n` |
| Backdoor CTF 2015 "Rsalot" | 100 distinct `n_i` | ordinary | 100 | **shared-prime, at scale** | with a large collection of public keys the natural suspicion is that at least one pair shares a prime factor, found by taking the pairwise gcd across the keys rather than by any single factoring attempt |
| picoCTF 2018 "Super Safe RSA 2" (non-example) | one, full-size | *hundreds of digits* | 1 | **none fire** | `e` isn't small — the audit's exponent test never passes, and no amount of gcd or root-checking saves you; the real exponent here was so large it pointed to Wiener's attack, a technique with its own detection signature outside this unit's four |
| common-modulus variant (near miss) | one `n`, shared | two *different* `e` values, same `c`→ different `c` | 2 | **also doesn't fire** | this is the mirror image of broadcast — same `n`, different `e` — and the correct response is still "not one of my four," not "force the broadcast attack to fit" [ctftime.org +2](https://ctftime.org/writeup/39274) |

The last two rows are the point of this unit: recognizing when the audit genuinely comes up empty is as much a skill as recognizing when it hits. A same-modulus, different-exponent setup is solved with an extended-gcd combination of the two exponents, not with Håstad's broadcast attack — a different technique entirely, flagged here only so you don't misapply broadcast reflexively whenever two ciphertexts of the same message appear. [ctftime](https://ctftime.org/writeup/32460)

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Across the four signatures, exactly one test's cost scales with the size of `n` and can blow your 45-minute timebox if you run it blind. Which one, and what do you check first to avoid wasting the timebox on it?
>
> > [!check]- Answer & Why  
> > Direct factoring. You gate it behind a bit-length check and a factor-database lookup first — both effectively free — and only attempt real factoring if one of those comes back suspicious. The other three tests (gcd, root round-trip, CRT+root once you already have ≥e pairs) are cheap regardless of modulus size, so they cost nothing to try even on a hunch.

> [!question] Discrimination  
> You're given seven `(n, c)` blocks. `e = 3` in every block. All seven moduli are different. What's your first move, and why isn't it simply "run the broadcast attack on all seven at once"?
>
> > [!check]- Answer & Why  
> > Broadcast fires (small, constant `e`, several distinct moduli, presumably one message) — but CRT-and-root needs exactly `e` samples combined correctly, not all seven thrown in together, since a wrong combination just produces a wrong integer. With more ciphertext/modulus pairs on hand than the exponent requires, the correct move is to search combinations of the right size — e.g. trying every subset of three pairs — until one subset's combined root lands on a readable plaintext. Seven blocks under `e = 3` means searching combinations of three, not forcing all seven through CRT at once. [ctftime](https://ctftime.org/writeup/9601)

> [!question] Novel transfer  
> A different, unseen write-up reports: "the flag is split and encrypted under two keys; description says 'same message, small e, different moduli'; we found the vulnerability by noting the moduli weren't coprime." Classify the signature, and name the one thing about "not coprime" that should make you double-check before running a stock broadcast script.
>
> > [!check]- Answer & Why  
> > Signature is broadcast — small `e`, multiple distinct moduli, same message — matching the documented pattern from Backdoor CTF 2023's "something in common," a classic broadcast attack using the same message, a small exponent of 3, and different moduli. The flag in "non-coprime moduli": your sharing test (pairwise gcd) should be run *before* you trust CRT's assumptions, because CRT's simultaneous-remainder combination requires pairwise-coprime moduli — if the moduli here actually share a factor, you're sitting on a shared-prime case layered under what looked like a broadcast case, and gcd tells you which one you actually have. [ctftime](https://ctftime.org/writeup/38377)

> [!question] Spiral link  
> Name the one-sentence refresher for ch08.it03 (Factorable Modulus) and ch08.it05 (Small Exponent, No Wraparound), and say which single audit-order question separates them.
>
> > [!check]- Answer & Why  
> > ch08.it03: when `n` itself is small or weak enough to factor directly (trial division, Pollard's rho, or a factor-DB hit), you recover `d` from the factors and decrypt normally. ch08.it05: when `e` is small and the plaintext is short enough that `m^e` never wrapped past `n`, you skip modular exponentiation entirely and take an integer `e`-th root of `c`. The separating question: "is the bit-length of `n` itself the weak point, or is it the relationship between `m^e` and `n` that's weak?" — the former is about the modulus, the latter is about the exponent and message size, and they produce opposite first moves (factor vs. root).

### Retention Anchors

- **Audit order (cheapest first):** bit-length/factor-DB check → pairwise gcd across any distinct moduli → is `e` small → (if `k=1`) does the integer root round-trip → (if `k≥e`) CRT + root.
- **Causal edge:** gcd and integer-root checks cost the same regardless of `n`'s size; factoring is the one test whose cost scales with `n`, so it's gated behind the cheap checks, never run first on a hunch.
- **Timebox:** 45 minutes across all four checks; if none fires — `e` is huge, or you have a same-`n`/different-`e` pair instead of same-`e`/different-`n` — stop and escalate rather than forcing a script to run.
- **Refuted misconception:** factoring `n` is not required to break RSA; NahamCon's `e=3` cube-root recovery broke the ciphertext with `n` never factored.
- **Near-miss pair to keep straight:** broadcast = same `e`, different `n`, same message. Common-modulus = same `n`, different `e`, same message. Confusing the two means applying CRT to the wrong axis.
