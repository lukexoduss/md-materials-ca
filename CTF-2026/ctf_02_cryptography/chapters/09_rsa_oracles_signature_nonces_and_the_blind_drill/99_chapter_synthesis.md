## Chapter 9 Synthesis: RSA Oracles, Signature Nonces and the Blind Drill

### Cross-Unit Mental Model Map

```mermaid
graph TD
    A["RSA multiplicative property<br/>E(m)·E(s) ≡ E(m·s) mod n"] --> B["it01: Decryption oracle returns<br/>full plaintext for any ciphertext<br/>→ blind, decrypt, unblind"]
    A --> C["it02: Oracle leaks only ONE bit<br/>(parity) per query<br/>→ same lever, aimed at halving"]
    C --> D["Interval width = n / 2^rounds<br/>done after bit_length(n) rounds"]
    B --> E["it05a: Decryption-side leak tell —<br/>any boundary behavior fn(plaintext)<br/>is attackable the same way"]
    D --> E

    F["DSA signing equation<br/>s = k⁻¹(H + x·r) mod q"] --> G["it03: k known/guessable for<br/>ONE signature → solve x directly"]
    F --> H["it04: SAME k reused across TWO<br/>signatures → same r → subtract<br/>equations, eliminate x"]
    G -.->|"formula reused to<br/>back-substitute"| H
    G --> I["it05b: Signature collision tell —<br/>scan dump, group by r"]
    H --> I

    E --> J["it06: Blind Drill —<br/>triage card: primitive, misuse class,<br/>cheapest falsifying test, timebox"]
    I --> J

    K["ch08 padding-validity oracle<br/>(different family, out of scope here)"]:::other -.->|"NOT this chapter's mechanism"| E
    classDef other stroke-dasharray: 5 5
```

### Side-by-Side Discrimination Table

| Confusable pair | Signal that tells them apart | What you actually solve for | Failure mode if confused | Shared root mechanism |
| --- | --- | --- | --- | --- |
| **it01** Unpadded RSA recovery oracle **vs.** **it02** Parity oracle halving | it01: oracle hands back the **full plaintext** for an arbitrary ciphertext. it02: oracle hands back **one bit** (parity/accept-reject) per query. | it01: $m = p' \cdot s^{-1} \bmod n$ in a single blind/decrypt/unblind round. it02: narrow $[0,n)$ to the true $m$ over exactly `n.bit_length()` rounds, each round doubling the ciphertext and halving the interval. | Treating a 1-bit leak as if one query suffices (it01 logic applied to it02 data) — you'll get a plausible-looking but wrong plaintext after round 1. Conversely, over-querying a full-decrypt oracle as if it only gives a bit wastes the budget. | Both ride the identical relation $E(m)\cdot E(s)\equiv E(m\cdot s)\pmod n$ — it02 is it01's lever aimed at a narrower channel. |
| **it03** DSA known nonce **vs.** **it04** DSA repeated nonce | it03: $k$ is known/guessable for **one** signature (side channel, weak RNG range). it04: $k$ is **unknown** for both, but you can prove reuse because **two signatures share the same $r$**. | it03: $x = (sk - H)\cdot r^{-1} \bmod q$ directly. it04: subtract the two $s$-equations to isolate $k$ first, then feed that $k$ into it03's own formula. | Trying it04's subtraction when $r_1 \ne r_2$ (different $k$s — nothing cancels). Trying it03's formula when you don't actually know $k$ and only *suspect* reuse — you need the match first. | Both exploit $k$ as the hidden one-time pad binding $x$ into $s$; it04 is it03's two-equation generalization. |
| **it05a** Decryption-side leak tell **vs.** **it05b** Signature collision/weak-nonce tell | it05a: artifact is a **ciphertext + oracle endpoint**; behavior is a function of decrypted plaintext (parity, timing, accept/reject). it05b: artifact is a **batch of signatures**; the tell is a **repeated $r$** found by scanning, not told to you. | it05a → route into it01/it02 depending on bit-vs-full leak. it05b → route into it04 (or it03 if $k$ is independently known). | Mistaking a ch08 **padding-validity** bit (valid/invalid structure) for a decryption-side plaintext-functional bit — different primitive family, not this chapter's attack. Mistaking a **repeated message** (different $r$) for a repeated **nonce** (same $r$) — group by $r$, never by message text. | Both are detection signatures layered on top of it01–it04's mechanics — same family, different artifact shape. |
| it04 **repeated-$r$ pair** that is actually an **exact duplicate** | $s_1 - s_2 = 0$ and $H_1 = H_2$ — the "collision" is just the same signature twice, not two distinct equations. | Nothing — zero over zero, undefined. | Forcing the elimination formula anyway and getting a division-by-zero or garbage $x$ that fails the $g^x \bmod p = y$ check. | Reminds you the invariant ("$r$ depends on $k$ alone") only yields *new information* when the two equations are genuinely distinct. |

### Interleaved Practice Set

> [!question] A diagnostic RSA endpoint decrypts any ciphertext you submit but only ever answers with `EVEN` or `ODD`. You have one target ciphertext $c$ encrypted under the same public key $(n,e)$. Which it0x attack applies, and why doesn't the it01 blind/unblind shortcut finish it in one query?  
> [!check]- Answer & Why  
> This is **it02** (parity oracle, interval halving), not it01. The oracle leaks exactly one bit per query (parity of the plaintext), not the plaintext itself — so a single blind-and-unblind round (it01's move) has nothing to unblind *from*; you'd only recover one bit of $m$, not $m$. You still use the *same* multiplicative lever ($c \cdot 2^e \bmod n$ each round shifts the unknown plaintext by a known factor of 2, and the returned parity bit tells you which half of the current interval $m$ fell into), but you need `n.bit_length()` queries, halving the interval each time, with exact rational/integer bounds throughout — float bounds is the catastrophic error trap called out for this unit, since precision loss compounds every remaining round.

> [!question] You've recovered $k$ for one DSA signature via a side-channel leak (it03's precondition). Separately, in the same signature dump, you notice two *other* signatures share an $r$ value, but their messages are byte-for-byte identical. Should you chase the shared-$r$ pair, the known-$k$ signature, or both?  
> [!check]- Answer & Why  
> Chase only the **known-$k$ signature** (it03): $x = (sk - H)\cdot r^{-1} \bmod q$ gives you the private key directly once you verify $g^x \bmod p = y$. The shared-$r$ pair is a **dead end** — it04's elimination needs $s_1 - s_2 \ne 0$ with $H_1 \ne H_2$; identical messages under the same $r$ mean identical $s$ values too, so you'd be dividing $0$ by $0$. This is exactly the "exact duplicate" boundary condition from it04's error traps: a repeated $r$ is only exploitable when it comes from two *distinct* messages, not two copies of the same one.

> [!question] An RSA diagnostic endpoint returns full decrypted plaintext for any syntactically well-formed ciphertext, but returns a generic `Invalid padding` error for malformed ones. You want to decrypt a captured well-formed ciphertext $c$. Which chapter-9 attack do you reach for, and what do you deliberately ignore?  
> [!check]- Answer & Why  
> Reach for **it01** (unpadded RSA recovery oracle via blinding/unblinding): since the endpoint hands back the **full plaintext** for any valid ciphertext, you compute $c' = c \cdot s^e \bmod n$ for a fresh $s$ with $\gcd(s,n)=1$, submit $c'$, get $p' = m\cdot s \bmod n$ back, and unblind with $m = p'\cdot s^{-1} \bmod n$ using the extended-Euclid `modinv`. You deliberately **ignore** the `Invalid padding` branch — that's a validity-bit oracle belonging to a different primitive family (ch08's padding-oracle class), and chasing it here would be solving the wrong problem: you already have a cleaner, full-plaintext leak path that needs it, so the malformed-ciphertext behavior is irrelevant noise for this attack.

> [!question] You scan 50 DSA signatures from one key (it06-style triage) and find exactly one pair sharing $r$, with two genuinely different messages. Before trusting any recovered key, what two independent checks does the chapter insist you run, and at what stage does each belong?  
> [!check]- Answer & Why  
> First, **before** doing any arithmetic: the public-value audit from it03 — confirm $q \mid p-1$ and $g^q \equiv 1 \pmod p$. If this fails, you're not even looking at standards-conforming DSA, and the whole attack family is mis-triaged (it05's stop-and-re-triage condition). Second, **after** recovering a candidate $x$ via it04's subtraction-then-back-substitution: confirm $g^x \bmod p = y$. This is the cheap falsifying test that catches arithmetic slips (sign errors from working mod $q$ when $s_1 - s_2$ goes negative, or a mis-paired record) before you commit to a wrong key. The first check validates the *artifact*; the second validates your *derivation* — skipping either is exactly how a near-miss gets treated as a win.

### Novel Transfer Challenge

> [!question] A legacy token service does two unrelated things with one key material set: (1) it signs session assertions with DSA, and (2) it exposes a "diagnostics" endpoint that decrypts any RSA ciphertext and returns the raw bytes verbatim — no padding, no structure check. During an audit you collect 40 signed assertions and one encrypted refresh-token blob you'd like to read. Among the 40 assertions, all $r$ values are distinct **except** two, belonging to the messages `session:alice:1700000000` and `session:alice:1700000000:renew`. Lay out your attack plan, in order, with the cheapest falsifying test for each step before you invest further effort.  
> [!check]- Answer & Why  
> Two **independent** attacks apply here, because two different artifact families are present — this is the kind of unlabeled, dual-surface scenario it06's triage card is built for:
>
> **Track 1 — DSA (it04, repeated nonce):** The two messages are genuinely different, so this is *not* the exact-duplicate dead end from the practice set above — it's a real reusable $k$. Cheapest falsifying test first: run the public-value audit ($q\mid p-1$, $g^q\equiv 1$) to confirm standards-conforming DSA. Then subtract the two signature equations to solve for $k$, feed $k$ into it03's single-equation formula to get $x$, and falsify/confirm with $g^x \bmod p = y$ before trusting the recovered key.
>
> **Track 2 — RSA (it01, unpadded recovery oracle):** The diagnostics endpoint returns full plaintext for arbitrary ciphertexts with no padding check — textbook RSA, oracle-misuse bug, not a weak-key bug. Cheapest falsifying test: pick a random $s$, confirm $\gcd(s,n)=1$ (retry on failure — cheap), compute $c' = c\cdot s^e \bmod n$, submit it, and unblind $m = p'\cdot s^{-1}\bmod n$ with `modinv`.
>
> **Why both, and why independently:** breaking the DSA signing key does not help decrypt the RSA blob, and vice versa — they are separate secrets ($x$ for signing, the RSA private exponent for decryption) exploited through separate oracles. What unifies them, and is the actual "transfer" insight, is that both stem from the same root cause this chapter has been building toward: textbook/unpadded primitives exposed through *any* oracle-shaped endpoint are attackable regardless of key strength, whether the leaking artifact is a ciphertext-decryption channel or a signature's nonce. The two tracks should be run in parallel, each timeboxed and re-triaged independently if its own falsifying test fails — a stall on one track is not evidence against the other.
