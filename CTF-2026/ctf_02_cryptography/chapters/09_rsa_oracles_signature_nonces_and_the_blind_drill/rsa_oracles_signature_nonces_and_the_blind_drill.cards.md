---
deck: Tech::CA-CTF::ctf_02_cryptography
tags: [weave, ch09]
status: draft
---

<!-- anki-mod: 1796868254 -->
<!-- anki-hash: c1db0b1307 -->
<!-- anki-id: 1796868254032 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] Why does asking the oracle to decrypt $c' = c \cdot s^e \bmod n$ reveal anything about the captured $m$?  
A: Textbook RSA is multiplicative, so $c'$ decrypts to $m \cdot s \bmod n$, which is the target plaintext scaled by a value you chose.  
Extra: $E(m)\cdot E(s) \equiv E(m s) \pmod n$ is the one fact the whole attack rests on.
---
<!-- anki-mod: 1796868254 -->
<!-- anki-hash: c6c1ca6c93 -->
<!-- anki-id: 1796868254210 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] A service refuses to decrypt the exact captured ciphertext but decrypts anything else. What is the three-step recovery?  
A: Blind: $c' = c \cdot s^e \bmod n$. Query the oracle to get $p' = m s \bmod n$. Unblind: $m = p' \cdot s^{-1} \bmod n$.  
Extra: The filter only sees $c'$, a different integer from $c$, so the refusal never triggers.
---
<!-- anki-mod: 1796868254 -->
<!-- anki-hash: 5ee8be941a -->
<!-- anki-id: 1796868254351 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] Why does a hash-of-ciphertext (or integer-equality) replay filter fail against blinding?  
A: It blocks syntactic repetition only. $c'$ is a different integer, and the filter never evaluates the modular relationship between $c'$ and $c$.  
Extra: Defending this needs the plaintext's structure to be checked or randomized, not the ciphertext's bytes.
---
<!-- anki-mod: 1796868254 -->
<!-- anki-hash: 0bb2f0ba5d -->
<!-- anki-id: 1796868254521 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] Does the blinding attack require a weak or factorable modulus?  
A: No. It works against a fully strong RSA key.  
Extra: It is an oracle-misuse bug, not a key-generation bug, so strong $(n, e)$ gives no protection.
---
<!-- anki-mod: 1796868254 -->
<!-- anki-hash: 7c9f43128e -->
<!-- anki-id: 1796868254665 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] What condition must the blinding factor $s$ satisfy, and what do you do if it fails?  
A: $\gcd(s, n) = 1$. If not, $s^{-1}$ doesn't exist, so pick a fresh $s$ and retry.  
Extra: A failed `modinv` is cheap to detect and cheap to retry. It is not a dead end.
---
<!-- anki-mod: 1796868254 -->
<!-- anki-hash: 9bf111ac78 -->
<!-- anki-id: 1796868254828 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] You blind with the wrong key's exponent, $s^{e'}$ with $e'$ from a different key. What do you get back?  
A: Unrelated garbage plaintext, not a near-miss.  
Extra: The multiplicative relationship holds only under the same $(n, e)$ the captured ciphertext was produced with.
---
<!-- anki-mod: 1796868254 -->
<!-- anki-hash: 734fc90e61 -->
<!-- anki-id: 1796868254981 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] Why must unblinding use extended-Euclid `modinv` rather than `//`?  
A: $s^{-1}$ is a modular inverse, not the rational $1/s$. Integer division returns a floor that is meaningless mod $n$.  
Extra: Reuse the `modinv` from `ch08.it01`.
---
<!-- anki-mod: 1796868255 -->
<!-- anki-hash: ea14ce822f -->
<!-- anki-id: 1796868255151 -->
<!-- status: approved -->
Q: [Ch09 / Unpadded RSA Recovery Oracle] Why would OAEP or PKCS#1 padding break the clean $m \cdot s \bmod n$ readout?  
A: Padding randomizes or structures the plaintext before encryption, so the multiplicative structure no longer survives end to end.  
Extra: Padding-aware oracles are a separate later unit.
---
<!-- anki-mod: 1796868255 -->
<!-- anki-hash: 7ef23866ae -->
<!-- anki-id: 1796868255303 -->
<!-- status: approved -->
Q: [Ch09 / Parity Oracle] An oracle accepts any ciphertext and leaks only one bit of the plaintext (its parity), with no padding in the leak path. Which technique applies?  
A: Interval halving by repeated doubling, one bit per query.  
Extra: If instead you get the full plaintext for every ciphertext except one, use blinding/unblinding.
---
<!-- anki-mod: 1796868255 -->
<!-- anki-hash: 06ed464d21 -->
<!-- anki-id: 1796868255452 -->
<!-- status: approved -->
Q: [Ch09 / Parity Oracle] Why does the parity of $2m \bmod n$ tell you which half of the interval $m$ is in?  
A: $n$ is odd. If $2m < n$, the result is even. If $2m \ge n$, it wraps to $2m - n$, which is odd.  
Extra: You submit $c \cdot 2^e \bmod n$, so the oracle sees $2m \bmod n$ without the private key.
---
<!-- anki-mod: 1796868255 -->
<!-- anki-hash: 3f38a51db0 -->
<!-- anki-id: 1796868255608 -->
<!-- status: approved -->
Q: [Ch09 / Parity Oracle] After $k$ rounds of halving, what is the interval width, and when is the loop *done* rather than *stuck*?  
A: Width is $n / 2^k$. It is done when the width drops below 1, after exactly `n.bit_length()` rounds.  
Extra: Use that round count as a built-in self-check, not just a stopping condition.
---
<!-- anki-mod: 1796868255 -->
<!-- anki-hash: 8671bc58de -->
<!-- anki-id: 1796868255747 -->
<!-- status: approved -->
Q: [Ch09 / Parity Oracle] Why are float interval bounds a catastrophic bug here, not a graceful one?  
A: Precision loss compounds across every remaining round once it starts, so the recovered plaintext is wrong with no partial credit.  
Extra: Use exact integer or rational arithmetic (for example `Fraction`).
---
<!-- anki-mod: 1796868255 -->
<!-- anki-hash: 4bc04252c1 -->
<!-- anki-id: 1796868255921 -->
<!-- status: approved -->
Q: [Ch09 / Parity Oracle vs Padding Validity] The oracle leaks a valid/invalid-structure bit rather than a plaintext-parity bit. Which family is it?  
A: A padding validity leak, a different primitive family from parity-oracle interval halving (ch08).  
Extra: Both leak one bit, but the bit's meaning determines the query strategy.
---
<!-- anki-mod: 1796868256 -->
<!-- anki-hash: aba2392752 -->
<!-- anki-id: 1796868256089 -->
<!-- status: approved -->
Q: [Ch09 / Oracle Detection] What single property makes any decryption-side behavior attackable, whatever its surface form (parity, accept/reject, timing)?  
A: The behavior is a function of the decrypted plaintext, and RSA's multiplicative homomorphism lets you move the hidden plaintext across the oracle's decision boundary.  
Extra: Spotting the tell matters more than recognizing the specific oracle shape.
---
<!-- anki-mod: 1796868256 -->
<!-- anki-hash: f90e30c3db -->
<!-- anki-id: 1796868256271 -->
<!-- status: approved -->
Q: [Ch09 / Oracle Detection] A scanner shows a service with perfectly clean $(n, e)$. Why is "clean parameters, so unbreakable" still wrong?  
A: The ROBOT CVE catalog shows real production TLS stacks broken through server behavior despite clean parameters.  
Extra: Audit the service's observable behavior, not just the key.
---
<!-- anki-mod: 1796868256 -->
<!-- anki-hash: 09bb138d40 -->
<!-- anki-id: 1796868256453 -->
<!-- status: approved -->
Q: [Ch09 / DSA Known Nonce] Why is the per-signature nonce $k$ described as a hidden one-time pad on the private key $x$?  
A: $s$ binds $k$, $H$, $x$, and $r$ together, so $k$ masks $x$. Once $k$ is known, the mask is gone and one unknown remains.  
Extra: This is why $k$ must be fresh, secret, and full-entropy over $[1, q-1]$.
---
<!-- anki-mod: 1796868256 -->
<!-- anki-hash: 6cc53c8b96 -->
<!-- anki-id: 1796868256616 -->
<!-- status: approved -->
Q: [Ch09 / DSA Known Nonce] Given $(r, s)$, hash $H$, and a known $k$, how do you recover $x$?  
A: $x = (s k - H) \cdot r^{-1} \bmod q$.  
Extra: It is $s = k^{-1}(H + x r) \bmod q$ solved for $x$ with the modular inverse from ch08.
---
<!-- anki-mod: 1796868256 -->
<!-- anki-hash: 94986bd270 -->
<!-- anki-id: 1796868256796 -->
<!-- status: approved -->
Q: [Ch09 / DSA Known Nonce] $k$ is only known to lie in a small searchable range. How do you find the right candidate without trusting any single guess?  
A: For each candidate $k$, compute $x$ and test $g^x \bmod p \stackrel{?}{=} y$. Only the true key passes.  
Extra: The public-key test is a cheap filter that kills false candidates.
---
<!-- anki-mod: 1796868256 -->
<!-- anki-hash: 17ebb53c46 -->
<!-- anki-id: 1796868256950 -->
<!-- status: approved -->
Q: [Ch09 / DSA Known Nonce] When does the known-nonce attack *not* apply?  
A: When $k$ is fresh, full-entropy, and unknown for every signature. Nonce reuse across signatures is a different misuse class.  
Extra: The attack needs $k$ known or confined to a searchable space for at least one signature.
---
<!-- anki-mod: 1796868257 -->
<!-- anki-hash: 319a6537e6 -->
<!-- anki-id: 1796868257113 -->
<!-- status: approved -->
Q: [Ch09 / DSA Known Nonce] No $k$ in your assumed range reproduces $y$, or $q \mid p-1$ / $g^q \equiv 1$ fails. What should you do?  
A: Stop and re-triage. The artifacts probably aren't standards-conforming DSA, or the nonce assumption is wrong.  
Extra: Re-examine what you are looking at before spending more search time.
---
<!-- anki-mod: 1796868257 -->
<!-- anki-hash: ead547c17d -->
<!-- anki-id: 1796868257253 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] You have a pile of signatures under one key. What do you group by first, and why?  
A: Group by $r$. Since $r = (g^k \bmod p) \bmod q$ depends on $k$ alone, the same $k$ gives the same $r$.  
Extra: A repeated $r$ across *different messages* is the trigger.
---
<!-- anki-mod: 1796868257 -->
<!-- anki-hash: 910acd96f5 -->
<!-- anki-id: 1796868257415 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] Contrast: the same message appears twice with different $r$ values. Is that a repeated-nonce trigger?  
A: No. Different $r$ means different $k$, so there is no reuse to exploit.  
Extra: Pairing records by message text instead of by $r$ is the classic wrong move.
---
<!-- anki-mod: 1796868257 -->
<!-- anki-hash: 180c625bdf -->
<!-- anki-id: 1796868257546 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] Why does subtracting the two signature equations eliminate $x$?  
A: The term $x \cdot r$ appears identically in both, since $r$ is shared, so $s_1 - s_2 = k^{-1}(H_1 - H_2) \bmod q$.  
Extra: Then $k = (H_1 - H_2)(s_1 - s_2)^{-1} \bmod q$.
---
<!-- anki-mod: 1796868257 -->
<!-- anki-hash: dad5068350 -->
<!-- anki-id: 1796868257705 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] Once $k$ is recovered from two signatures sharing $r$, what finishes the job and how do you confirm it?  
A: Apply the known-nonce formula $x = (s_1 k - H_1) \cdot r^{-1} \bmod q$, then confirm $g^x \bmod p = y$.  
Extra: Never trust a recovered key before the public-key check.
---
<!-- anki-mod: 1796868257 -->
<!-- anki-hash: 47a3e9424d -->
<!-- anki-id: 1796868257856 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] What goes wrong if two records are an exact duplicate (same message, same signature)?  
A: $s_1 - s_2 = 0$ and $H_1 - H_2 = 0$, so you get zero over zero and no information about $k$.  
Extra: A genuine trigger needs different messages sharing the same $r$.
---
<!-- anki-mod: 1796868258 -->
<!-- anki-hash: dff62f0f52 -->
<!-- anki-id: 1796868258004 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] You recompute $H$ and the recovered $x$ never verifies against $y$. Which input-level bug is the likely culprit?  
A: The message was altered, for example a dropped trailing space, which corrupts $H$.  
Extra: Hash the exact original bytes. Also reduce negative $s_1 - s_2$ mod $q$.
---
<!-- anki-mod: 1796868258 -->
<!-- anki-hash: 09bd2ebdbc -->
<!-- anki-id: 1796868258147 -->
<!-- status: approved -->
Q: [Ch09 / Repeated Nonce] How does repeated-nonce DSA recovery relate to the fixed-nonce column attack in ch03.it02?  
A: Both exploit one secret value reused across messages. DSA reveals the key from two exact equations, with no statistics needed.  
Extra: Same lesson (secret reuse), different mechanism: algebra versus statistics.
---
<!-- anki-mod: 1796868258 -->
<!-- anki-hash: d0b4230ada -->
<!-- anki-id: 1796868258315 -->
<!-- status: approved -->
Q: [Ch09 / Nonce Detection] A signature batch shows no exact $r$ match but you suspect biased nonces. Does the elimination formula still apply?  
A: No. Elimination needs an exact shared $r$, so flag it for escalation rather than forcing it.  
Extra: Biased-nonce attacks are a different technique family.
---
<!-- anki-mod: 1796868258 -->
<!-- anki-hash: a950dd1e5d -->
<!-- anki-id: 1796868258519 -->
<!-- status: approved -->
Q: [Ch09 / Triage Discipline] A padding/validity check holds up under repeated probing and the oracle tell never fires. What do you do?  
A: Stop querying and re-triage. Don't keep probing a check that is strictly and verifiably correct.  
Extra: The 90-minute triage timebox exists to force this decision.
---
<!-- anki-mod: 1796868258 -->
<!-- anki-hash: c2b9802e75 -->
<!-- anki-id: 1796868258711 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] What five fields make up the triage card you fill before attacking an unlabelled challenge?  
A: Primitive, misuse class, cheapest falsifying test, timebox, and re-triage trigger.  
Extra: Writing them first forces a falsifiable hypothesis before any effort is spent.
---
<!-- anki-mod: 1796868258 -->
<!-- anki-hash: 60c1bec032 -->
<!-- anki-id: 1796868258890 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] Why take cheap measurements (length, bit length, distinct bytes, repeated chunks) before any attack?  
A: They discriminate between primitives at near-zero cost, so you pick the right attack instead of trying them in sequence.  
Extra: Equal-length ciphertexts, repeated blocks, and byte-value spread each point to a different family.
---
<!-- anki-mod: 1796868259 -->
<!-- anki-hash: 6e2d0fc607 -->
<!-- anki-id: 1796868259039 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] Small $e$ and a small message together: which attack does this suggest and why does it work?  
A: An integer $e$-th root of the ciphertext, because $m^e < n$ means no modular wraparound occurred.  
Extra: This message-power test fails for $e = 65537$ on realistic messages, where $m^e \gg n$.
---
<!-- anki-mod: 1796868259 -->
<!-- anki-hash: 697f8c1ddc -->
<!-- anki-id: 1796868259201 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] Two ciphertexts have equal length and plausibly share a keystream. What is the first move?  
A: XOR them. The reused keystream cancels, leaving $p_1 \oplus p_2$.  
Extra: Fixed-nonce stream-mode challenges (Set 3, 19/20) drill this shape.
---
<!-- anki-mod: 1796868259 -->
<!-- anki-hash: fd4b35fe4d -->
<!-- anki-id: 1796868259392 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] Candidate scores are close and the scoring margin is thin. What is the arbiter?  
A: Check the flag format on each candidate's output.  
Extra: A thin-margin scorer needs an independent check, because the score alone can be wrong.
---
<!-- anki-mod: 1796868259 -->
<!-- anki-hash: 2080c9a8c2 -->
<!-- anki-id: 1796868259546 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] Why must you attempt a retired challenge cold before reading its write-up?  
A: Only a cold attempt tests retrieval. Following a solution you've just seen feels like recall but isn't evidence of it.  
Extra: Read the solution only after your attempt, then compare.
---
<!-- anki-mod: 1796868259 -->
<!-- anki-hash: 7a79fa102d -->
<!-- anki-id: 1796868259714 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill] Why is the blind drill restricted to retired challenges?  
A: The drill is practice on publicly archived items with known solutions. It must not be pointed at a live competition.  
Extra: Fetch each retired item from its own site and read it only after your attempt.
---
<!-- anki-mod: 1796868259 -->
<!-- anki-hash: 339ac9dcd1 -->
<!-- anki-id: 1796868259882 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill Transfer] Cryptopals Set 6, Challenge 41 maps to which Chapter 9 technique?  
A: The unpadded RSA recovery oracle: blind the captured ciphertext, query, then unblind.  
Extra: Challenge 46 (the parity oracle) maps to interval halving instead.
---
<!-- anki-mod: 1796868260 -->
<!-- anki-hash: 606b3ccca6 -->
<!-- anki-id: 1796868260050 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill Transfer] Cryptopals Set 6, Challenge 44 gives you a pile of DSA signatures. What is your first triage step?  
A: Group by $r$ to find a repeated nonce, then eliminate $x$ and confirm with $g^x \bmod p = y$.  
Extra: Challenge 43 is the known-nonce variant, where $k$ is confined to a searchable range.
---
<!-- anki-mod: 1796868260 -->
<!-- anki-hash: 9757c73acc -->
<!-- anki-id: 1796868260230 -->
<!-- status: approved -->
Q: [Ch09 / Blind Drill Transfer] Cryptopals Set 3, Challenge 17 (CBC padding oracle) leaks a valid/invalid bit. Which Chapter 9 technique does it *not* use?  
A: Parity-oracle interval halving. It's a padding validity leak, a different primitive family.  
Extra: The bit's meaning, not its count, determines the query strategy.
