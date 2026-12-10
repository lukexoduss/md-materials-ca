## Full Padding Oracle Decryption

*Chapter 5/10 — AES‑CBC: Chaining, Forgery and the Padding Oracle · Unit 31/57 (ch05.it04)*

### Advance Organizer

**Goal.** Given only a CBC ciphertext, the IV, and a yes/no padding-validity signal from a decryption endpoint, recover the *entire* plaintext of *every* block — not just the one byte you already know how to pull out — without ever learning the key.

**Prerequisite refresher (ch05.it03, one sentence).** You already built an oracle query that recovers a single byte of a CBC block's *intermediate state* — the value $I = D_k(C_i)$ before it is XORed with the previous block — by flipping the last byte of a crafted "previous block" until the decrypted candidate ends in a valid `0x01` pad, and you learned to double-check that hit against a false-positive collision.

**When this procedure applies.** You are looking at: (a) ciphertext that is a multiple of 16 bytes (established: *Length and common-divisor test*), (b) a decryption path that validates PKCS#7 padding, and (c) two outcomes you can tell apart from the outside — any two, however crude. That triple is the **detection artifact**. It is not "CBC exists," it is not "the response is slow sometimes" — it is specifically *padding gets checked and the checking is visible*. That's the misuse class (padding-oracle) sitting on top of the primitive (AES-CBC); the decision these two facts hand you is "recover plaintext via oracle," not "search for the key" and not "forge a cookie" (established: *Recovery versus forgery selection* — this unit stays on the recovery branch).

---

> [!question] Entry Prediction  
> You know how to recover byte 16 (the last byte) of a block: brute-force the crafted byte at position 15 until the oracle says the padding is valid, which happens when the candidate plaintext ends in `0x01`.
>
> Now predict: you want byte 15 next. Suppose you leave your crafted previous-block byte at position 15 **exactly as you left it** (the value that produced `0x01`), and start brute-forcing position 14 instead, hoping the oracle will again say "valid" for exactly one lucky guess. What actually happens when you run this?

> [!check]- Answer & Why  
> Every single one of the 256 guesses at position 14 comes back **valid**. You get no signal at all.
>
> Why: PKCS#7 validity for a buffer ending in `0x01` only inspects the *last byte*. As long as position 15 still decrypts to `0x01`, the byte at position 14 is irrelevant to the padding check — it could be anything. You built an oracle that happens to always say yes, which is as useless as an oracle that always says no. The fix isn't a smarter guess — it's changing what you're asking the oracle to check. That's the concept this unit introduces: you must **re-target the suffix** so the padding check now depends on *two* bytes agreeing, which is exactly what makes position 14 distinguishing again.

---

### Conceptual Why + Worked Example

**Pre-training the new term.** "Suffix re-targeting" means: every time you move one byte to the left, you don't just leave the already-solved bytes alone — you **overwrite them** so that, combined with the new byte you're guessing, they produce the *next* pad value (`0x02 0x02`, then `0x03 0x03 0x03`, …) instead of the old one (`0x01`). You can do this with certainty, not guessing, because by the time you need to re-target position 14 you already know the true intermediate byte at position 15 ($I[15]$) from the previous step. The formula, for any already-solved index $i$ to the right of your current target, at pad value $p$:

$$
A[i] = I[i] \oplus p
$$

This forces that byte of the candidate plaintext to read as $p$, no matter what the real previous block was — because the oracle only ever sees your crafted block $A$, never the real one, until the very last step where you combine $I$ with the *real* previous block to get actual plaintext.

**Why this is safe to brute-force.** At pad value $p \ge 2$, the suffix is already pinned to exact known values by construction, so there is only one way to get a "valid" response: the new byte must also equal $p$ after XOR. No ambiguity is possible here — ambiguity can only happen at $p=1$, before any suffix byte is pinned (that's why the false-positive check from ch05.it03 only runs once per block, at the very first step).

#### Detection → decision, in one table

| Observable | Established concept it instantiates | Decision |
| --- | --- | --- |
| Ciphertext length is a multiple of 16 | *Length and common-divisor test* | Block cipher, block size 16 |
| Decryption path validates PKCS#7 before using plaintext | *Padding validity leak* | Oracle exists |
| Two distinguishable responses exist for "bad" vs "fine" | *Oracle as a queryable function* | Attack is runnable — see refutation below |
| Attacker fully controls the bytes feeding the target block | *Attacker-controlled input* | Two-block sandwich is buildable |

> [!failure] Wrong hypothesis, killed  
> **Hypothesis:** "This only works if the server is careless enough to hand back the decrypted plaintext, or at least a detailed stack trace naming the exact byte that's wrong." **Evidence that kills it:** the oracle in ch05.it03 and in this unit is a single boolean. It never sees plaintext. **Real-world instance:** Microsoft's own advisory for the ASP.NET padding-oracle flaw describes nothing more exotic than an information-disclosure vulnerability caused by improper error handling during encryption padding verification, which let an attacker read server-encrypted data such as the view state. Black-box testers found this because ASP.NET simply throws a `CryptographicException: Padding is invalid and cannot be removed` when the decrypted padding is broken — one exception, present or absent, is the entire oracle. Java's `BadPaddingException` is cited right alongside it as the same pattern in a different stack. Nothing about plaintext leakage is required; two distinguishable responses is the whole bar. [microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-070)[owasp](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/09-Weak_Cryptography/02-Padding_Oracle/)

#### Worked example: Cryptopals Set 3, Challenge 17 (real artifact)

Environment: Ubuntu 24.04.5 LTS, Python 3.12.3, `cryptography` 50.0.2 (pure ECB primitive, CBC chaining and the oracle written by hand — no library CBC/padding calls, so nothing is hidden).

Plaintext is the official challenge-17 candidate string, taken verbatim from the challenge page (not invented):

```
b64decode("MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=")
 = b'000000Now that the party is jumping'   (35 bytes)
```

Encrypted under a fixed demo key/IV (server secret, never read by the attack code):

```
KEY = 1f3c9a0b5d7e2f41c8b60a93de451f88
IV  = 00112233445566778899aabbccddeeff
C1  = 9a80592f49ed969b210e399f0ee9be93
C2  = f8f0d2866afa97b4cd5fd09194270bbc
C3  = ce4df8e1c9febfbfa345fb30dbd17f00
```

Recovering block 1 (previous block = real IV), observed trace:

```
pad_val= 1  target=15  guess solved=0x8a -> I[15]=0x8b  P[15]='t'
pad_val= 2  target=14  guess solved=0xcc -> I[14]=0xce  P[14]=' '
pad_val= 3  target=13  guess solved=0xaa -> I[13]=0xa9  P[13]='t'
```

Walking pad_val 1 → 2: the solved byte at position 15 (`0x8a`) is **not** reused as-is. It gets **re-targeted**: $A[15] = I[15] \oplus 2 = 0x8b \oplus 2 = 0x89$. Only then does brute-forcing position 14 produce a clean single hit (`0xcc`), because now the oracle requires *both* trailing bytes to read `0x02 0x02` — exactly the fix predicted above.

```mermaid
flowchart TB
    subgraph QUERY["one oracle query, ~128 tries per byte on average"]
    AA["crafted block A, disposable"] --> DEC["AES-ECB decrypt of target block C_i"]
    DEC --> XR["XOR with A gives candidate plaintext"]
    XR --> CK{"PKCS7 valid"}
    CK -- yes --> KEEP["keep guess: I at target = A at target XOR pad_val"]
    CK -- no --> NEXT["try next of 256"]
    end
    subgraph CHAIN["block-by-block recovery, outer loop"]
    IVB["IV"] --> BB1["block 1: solve I1, then P1 = I1 XOR IV"]
    BB1 --> BB2["block 2: solve I2, then P2 = I2 XOR C1"]
    BB2 --> BB3["block 3: solve I3, then P3 = I3 XOR C2"]
    end
```

Continuing the same subroutine across all three ciphertext blocks, re-anchoring each time to the *real* preceding block for the final XOR:

```
block 1 -> b'000000Now that t'
block 2 -> b'he party is jump'
block 3 -> b'ing\r\r\r\r\r\r\r\r\r\r\r\r\r'   (PKCS7 padding 0x0d x 13)

recovered (padding stripped): b'000000Now that the party is jumping'
matches real plaintext: True
total oracle queries used: 6678
```

That final match is your cheapest falsifying test: if it fails, something in the suffix re-targeting or the chaining is wrong, and you re-derive before trusting any byte.

---

### Faded Example

Same block 1, same keys. You're told only: $I[15]=0x8b$, $I[14]=0xce$, and the real previous block is the IV `00112233445566778899aabbccddeeff`. You are now moving to **pad_val = 3**.

> [!question] Faded step 1 — compute the re-targeted suffix  
> What values must you write into $A[15]$ and $A[14]$ before you brute-force the next byte, and which index are you brute-forcing?

> [!check]- Answer & Why  
> $A[15] = I[15] \oplus 3 = 0x8b \oplus 0x03 = 0x88$  
> $A[14] = I[14] \oplus 3 = 0xce \oplus 0x03 = 0xcd$  
> Target index = 13 (the next byte to the left).  
> Why: pad value 3 requires the last three bytes of the candidate to all read `0x03`. The two already-known bytes must be forced to read `0x03` using the formula $A[i]=I[i]\oplus p$; only the new byte at index 13 is still free, which is exactly what makes it the thing you brute-force.

> [!question] Faded step 2 — interpret the hit  
> Brute-forcing index 13 against the real oracle returns "valid" at guess `0xaa`. What is $I[13]$, and what is the actual plaintext byte $P[13]$?

> [!check]- Answer & Why  
> $I[13] = 0xaa \oplus 3 = 0xa9$.  
> $P[13] = I[13] \oplus \text{IV}[13] = 0xa9 \oplus 0xdd = 0x74 = \texttt{'t'}$.  
> Why: the crafted byte only ever tells you about the *intermediate* state (undoing your own XOR trick). To get the byte the server actually encrypted, you must XOR that intermediate value with the **real** preceding block — IV for block 1 — never with your disposable $A$. This matches the real recorded trace exactly (`P[13]='t'`), confirming "000000Now that **t**..." is on track.

---

### Boundary Conditions & Failure Modes

- **False positives only threaten pad_val = 1.** Once any suffix byte is pinned by re-targeting, a second valid-looking guess is structurally impossible — the check at $p\ge2$ is a logical AND over pinned bytes, so skip the disambiguation re-query there; running it anyway just wastes queries, it isn't wrong.
- **You need control over the bytes immediately preceding the target block in whatever request format reaches the decryptor** — a cookie, a query-string ciphertext blob, a ViewState parameter — not control over the key or the real plaintext. If the transport won't accept an attacker-edited "previous block" at all, this unit's technique stalls; whether a *fixed* IV changes what's attackable is the next unit's problem, not this one's.
- **Stop-and-re-triage condition:** if any single byte position runs through all 256 guesses with zero "valid" responses, do not keep looping — that means either the block boundary is off by one, the oracle is wired to the wrong pair of blocks, or re-targeting wasn't applied before this step. Re-check wiring before re-running.
- **[Inference] Timebox for a novice,** based on how long first implementations of this pattern typically take to get right, not on a measured study: budget roughly 45–75 minutes to get one block's byte-by-byte loop correct and self-verifying, and another 15–20 minutes to wrap it in the block-by-block outer loop.
- **Query budget is real.** Average case is ~128 guesses/byte, 16 bytes/block (established: *Expected trials*, *Search space size*); a slow or rate-limited oracle turns a quick exercise into a multi-hour one — that's when *Query accounting* becomes the thing you watch, not the cryptography.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted — block 2  
> You now move to block 2: target ciphertext `C2 = f8f0d2866afa97b4cd5fd09194270bbc`, real previous block `C1 = 9a80592f49ed969b210e399f0ee9be93` (not the IV). Does the suffix re-targeting formula or brute-force mechanics change at all compared to block 1? What's the *only* thing that's different?

> [!check]- Answer & Why  
> Nothing about the mechanics changes — same formula $A[i]=I[i]\oplus p$, same 16-step pad_val loop, same single false-positive check at $p=1$. The only difference is the **anchor** used in the final XOR: $P_2 = I_2 \oplus C_1$ instead of $P_2 = I_1 \oplus \text{IV}$. This is the whole content of "block-by-block recovery" — one subroutine, re-anchored each time to whatever the *real* preceding ciphertext block is, exactly the structural swap already familiar from ch04.it03's byte-at-a-time suffix recovery, where the thing that advanced each round was the known prefix, not the subroutine itself.

> [!question] Transfer — novel case  
> A different target ciphertext is 5 blocks long (80 bytes after PKCS#7 padding). Using *Expected trials* at ~128 guesses/byte, estimate the expected total oracle queries, and compare that estimate's reliability against what you actually observed for the 3-block example above.

> [!check]- Answer & Why  
> $80 \text{ bytes} \times 128 \approx 10{,}240$ expected queries, plus a handful of negligible false-positive re-checks (at most one extra per block).  
> Reliability check: the 3-block worked example (48 bytes) predicted $48\times128=6144$, but the real run measured **6678** — about 9% higher, from false-positive retries occasionally consuming a few extra guesses at $p=1$ in some blocks. That gap is the *Chance coincidence rate* concept showing up as real variance, not a bug — expect your own run on the 5-block case to land a little above 10,240, not exactly on it.

---

### Retention Anchors

| Trigger | Response |
| --- | --- |
| CBC ciphertext + any two distinguishable responses from a decryptor that checks PKCS#7 | Reach for padding-oracle recovery, not key search, not forgery |
| About to brute-force byte $k{-}1$ after solving byte $k$ | Re-target every solved suffix byte to the new pad value **first** |
| Oracle says "valid" at pad_val = 1 | Run the false-positive disambiguation check once; never at higher pad values |
| Final plaintext byte needed | XOR intermediate state with the **real** previous block/IV — never with the disposable crafted block |
| Every guess in a position returns "valid" | Stop: suffix wasn't re-targeted, or block wiring is off — don't keep guessing |

**Invariant:** this attack never touches the key. It converts a boolean oracle into full plaintext recovery (and, left unexploited here per *Recovery versus forgery selection*, the same intermediate state would also let you forge new valid ciphertext).

**Common error trap:** forgetting re-targeting is the single most common reason this "almost works" — the oracle keeps returning true for everything, which looks like success but carries zero information, as the entry prediction showed.

---

*Next: ch05.it05 — IV Misuse: When the IV Is the Key, same chapter.*
