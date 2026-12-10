---
deck: Tech::CA-CTF::ctf_02_cryptography
tags: [weave, ch08]
status: draft
---

<!-- anki-mod: 1796868249 -->
<!-- anki-hash: ec45eaa0d5 -->
<!-- anki-id: 1796868249161 -->
<!-- status: approved -->
Q: [Ch08 / gcd and Modular Inverse] Why does a·x mod m have no undo when gcd(a, m) > 1?  
A: Distinct inputs collide on the same output, so the output no longer identifies which input produced it.  
Extra: Seen in the 6x mod 9 table and the k=2 byte case. Modulus 256 inverts only odd multipliers.
---
<!-- anki-mod: 1796868249 -->
<!-- anki-hash: 2659a2ec0e -->
<!-- anki-id: 1796868249297 -->
<!-- status: approved -->
Q: [Ch08 / gcd and Modular Inverse] You back-substitute to get an inverse, and the product check (a·t) mod m = 1 fails twice. What do you do?  
A: Stop and recompute every q·b + r line of the remainder chain.  
Extra: The check is the arbiter. A failing check means an arithmetic slip in the chain, never a reason to trust the candidate.
---
<!-- anki-mod: 1796868249 -->
<!-- anki-hash: c9b9e3b4b7 -->
<!-- anki-id: 1796868249433 -->
<!-- status: approved -->
Q: [Ch08 / Toy RSA] Why does decryption m = c^d mod n undo encryption c = m^e mod n?  
A: Because e·d ≡ 1 (mod φ), and Euler's theorem makes m^(e·d) reduce back to m mod n.  
Extra: This is why d must be built from φ and not from n.
---
<!-- anki-mod: 1796868249 -->
<!-- anki-hash: 42b8ed6ac8 -->
<!-- anki-id: 1796868249577 -->
<!-- status: approved -->
Q: [Ch08 / Toy RSA] Contrast the hypothesis "d can be computed from n alone" with what the toy instance showed.  
A: Refuted. d needs φ = (p−1)(q−1), and φ requires the factors p and q.  
Extra: Public (n, e) alone gives no φ, so factoring is the bridge the later units ask about.
---
<!-- anki-mod: 1796868249 -->
<!-- anki-hash: 969c9b5773 -->
<!-- anki-id: 1796868249723 -->
<!-- status: approved -->
Q: [Ch08 / Toy RSA] A toy instance gives you a candidate d. What assertion do you run before trusting it, and what is the common mistake behind a failure?  
A: Assert e·d % φ == 1. The common mistake is inverting e modulo n instead of modulo φ.  
Extra: The inverse must live in the modulus where the exponent arithmetic wraps, and that modulus is φ.
---
<!-- anki-mod: 1796868249 -->
<!-- anki-hash: a4c188a2d4 -->
<!-- anki-id: 1796868249877 -->
<!-- status: approved -->
Q: [Ch08 / Toy RSA] What happens if the message integer m is larger than n?  
A: Decryption returns m mod n, not m.  
Extra: Encryption wraps m into the range 0 to n−1, so the original value is lost.
---
<!-- anki-mod: 1796868250 -->
<!-- anki-hash: 5efd6223ce -->
<!-- anki-id: 1796868250022 -->
<!-- status: approved -->
Q: [Ch08 / Factorable Modulus] A challenge hands you only c, n, e. What is the first check, and how do its results route your next step?  
A: Check n.bit_length(). About 270 bits means a factor lookup or free tool will work. 1024 bits or more means stop and look for a different weakness.  
Extra: Factoring cost scales with n, so size decides whether it is worth attempting at all.
---
<!-- anki-mod: 1796868250 -->
<!-- anki-hash: f7fe8ac93a -->
<!-- anki-id: 1796868250196 -->
<!-- status: approved -->
Q: [Ch08 / Factorable Modulus] You recovered candidate p and q for n. Which four assertions confirm the whole chain?  
A: p·q == n, e·d % φ == 1, re-encrypting the plaintext gives back c, and the result starts with the flag prefix.  
Extra: The first catches digit-copy errors, the second a wrong inverse, the third a wrong decrypt, the fourth a wrong decoding.
---
<!-- anki-mod: 1796868250 -->
<!-- anki-hash: 1203e4f84e -->
<!-- anki-id: 1796868250388 -->
<!-- status: approved -->
Q: [Ch08 / Factorable Modulus] Why does tool choice matter when factoring a ~270-bit modulus?  
A: Methods differ widely in practice: `factor` and one `ecm` run found nothing in minutes, while `gp` finished in 455 s.  
Extra: If a tool fails on a feasible size, check its memory defaults (PARI's stack) before concluding the modulus is unfactorable.
---
<!-- anki-mod: 1796868250 -->
<!-- anki-hash: a33b1623e5 -->
<!-- anki-id: 1796868250631 -->
<!-- status: approved -->
Q: [Ch08 / Shared Primes] Given a bundle of several RSA moduli, what do you run before trying to factor any single one, and why?  
A: A pairwise gcd sweep over the moduli. It is cheap and can reveal a shared prime that single-key factoring never would.  
Extra: gcd(N_i, N_j) depends only on the moduli, so it needs no exponent and no factoring.
---
<!-- anki-mod: 1796868250 -->
<!-- anki-hash: 8a3e6a339f -->
<!-- anki-id: 1796868250768 -->
<!-- status: approved -->
Q: [Ch08 / Shared Primes] What do the possible outcomes of gcd(N_i, N_j) mean?  
A: 1 means no shared factor. A value strictly between 1 and the smaller modulus means a shared prime, and both keys factor. A value equal to the modulus means the key is duplicated.  
Extra: Confirm 1 < g < min(N_i, N_j) before declaring a shared-prime break.
---
<!-- anki-mod: 1796868250 -->
<!-- anki-hash: 5612051fa0 -->
<!-- anki-id: 1796868250938 -->
<!-- status: approved -->
Q: [Ch08 / Shared Primes] You have n keys. Why is checking only n−1 pairs a mistake?  
A: A shared prime can exist between any two keys, so the sweep needs all C(n, 2) pairs.  
Extra: Testing keys only against the first one misses shared primes among the others.
---
<!-- anki-mod: 1796868251 -->
<!-- anki-hash: 324846880b -->
<!-- anki-id: 1796868251088 -->
<!-- status: approved -->
Q: [Ch08 / Shared Primes] Why would two independently generated moduli ever share a prime?  
A: Weak randomness, such as predictable PRNG state at device first boot, makes different devices draw the same prime.  
Extra: This links ch06.it05's weak-RNG signature to RSA: shared primes are what that flaw looks like in a key.
---
<!-- anki-mod: 1796868251 -->
<!-- anki-hash: 32da87ec18 -->
<!-- anki-id: 1796868251228 -->
<!-- status: approved -->
Q: [Ch08 / Shared Primes] Why can the Euclidean algorithm you did by hand on 4-digit numbers find a shared prime in 512-bit moduli?  
A: Its cost grows with the number of digits (roughly linearly), not with the size of any factor, so it stays fast at 512 bits.  
Extra: Factoring is the step whose cost explodes with size, and the gcd sweep avoids it entirely.
---
<!-- anki-mod: 1796868251 -->
<!-- anki-hash: 7acce99f33 -->
<!-- anki-id: 1796868251395 -->
<!-- status: approved -->
Q: [Ch08 / Small Exponent] Why does c = m^e mod N equal m^e exactly in the no-wraparound case?  
A: Because when m^e < N the modulus never wraps, so the remainder is the number itself.  
Extra: Only then does an ordinary integer e-th root recover m without the private key.
---
<!-- anki-mod: 1796868251 -->
<!-- anki-hash: 3af70bf83b -->
<!-- anki-id: 1796868251619 -->
<!-- status: approved -->
Q: [Ch08 / Small Exponent] You see e = 3, no stated padding, and a short plaintext. What quick bit-length heuristic predicts success, and what are its limits?  
A: Compare e × bitlen(m) with bitlen(N). Comfortably under predicts no wraparound, and at or over predicts wraparound.  
Extra: It is a triage shortcut only. The real proof is the exact-root check m**e == c.
---
<!-- anki-mod: 1796868251 -->
<!-- anki-hash: d2b1a2cca0 -->
<!-- anki-id: 1796868251826 -->
<!-- status: approved -->
Q: [Ch08 / Small Exponent] Why must you always verify m**e == c after taking the root?  
A: Because a binary-search root returns some integer even when no exact root exists, and a wrong one decodes to plausible garbage.  
Extra: A passing check proves no wraparound happened; a failing one means this is a different scenario.
---
<!-- anki-mod: 1796868252 -->
<!-- anki-hash: 011f759f13 -->
<!-- anki-id: 1796868252031 -->
<!-- status: approved -->
Q: [Ch08 / Small Exponent] Contrast float e-th roots with integer binary-search roots for recovering m.  
A: Floats lose precision on large numbers and corrupt trailing bytes, while an integer binary search gives the exact result.  
Extra: This failed on two independent real artifacts, so never trust a float root at any precision.
---
<!-- anki-mod: 1796868252 -->
<!-- anki-hash: 7556f818e2 -->
<!-- anki-id: 1796868252177 -->
<!-- status: approved -->
Q: [Ch08 / Small Exponent] Your exact-root check fails. What should you do?  
A: Confirm the failure within the timebox, then re-triage to a wraparound scenario such as broadcast. Do not try to fix float precision.  
Extra: A failed check is information about which misuse class you are in, not a bug to patch around.
---
<!-- anki-mod: 1796868252 -->
<!-- anki-hash: 1024c43d2c -->
<!-- anki-id: 1796868252335 -->
<!-- status: approved -->
Q: [Ch08 / Broadcast Attack] Why does CRT recover the plaintext's exact power in a broadcast with e = 3?  
A: With three pairwise-coprime moduli, CRT gives m³ mod N₁N₂N₃, and since m³ < N₁N₂N₃ that value is m³ itself.  
Extra: An integer cube root of it then recovers m with no private key.
---
<!-- anki-mod: 1796868252 -->
<!-- anki-hash: 6e7c6894b4 -->
<!-- anki-id: 1796868252508 -->
<!-- status: approved -->
Q: [Ch08 / Broadcast Attack] What condition on the moduli must hold before CRT combination is valid, and how do you check it?  
A: The moduli must be pairwise coprime. Run the pairwise gcd sweep first.  
Extra: Without coprimality, the CRT solution is not unique and the recipe breaks.
---
<!-- anki-mod: 1796868252 -->
<!-- anki-hash: 43480f75af -->
<!-- anki-id: 1796868252703 -->
<!-- status: approved -->
Q: [Ch08 / Broadcast Attack] You run CRT and take the root, but the result is not an exact perfect power. What does that tell you?  
A: The ciphertexts probably encrypt different plaintexts, or too few moduli were used, so the combination is not an exact m^e.  
Extra: Treat this as a diagnostic signal. Check the cube-back (root^e == CRT value) before decoding.
---
<!-- anki-mod: 1796868252 -->
<!-- anki-hash: e6ed010f12 -->
<!-- anki-id: 1796868252880 -->
<!-- status: approved -->
Q: [Ch08 / Broadcast Attack] How many ciphertexts does a broadcast attack need for exponent e, and why that many?  
A: At least e ciphertexts of the same message under distinct moduli, because m^e must stay below the product of the moduli.  
Extra: Fewer than e moduli may leave the product smaller than m^e, so wraparound survives.
---
<!-- anki-mod: 1796868253 -->
<!-- anki-hash: 7182177784 -->
<!-- anki-id: 1796868253039 -->
<!-- status: approved -->
Q: [Ch08 / Detection Signature] Contrast broadcast with common-modulus.  
A: Broadcast is same e, different n, same message, and it uses CRT. Common-modulus is same n, different e, same message.  
Extra: Applying CRT to the common-modulus setup means working on the wrong axis; match the artifact's repeated parameter first.
---
<!-- anki-mod: 1796868253 -->
<!-- anki-hash: 52e3cd2581 -->
<!-- anki-id: 1796868253245 -->
<!-- status: approved -->
Q: [Ch08 / Detection Signature] Why is the audit ordered bit-length check, then gcd sweep, then small-e tests, then CRT?  
A: Cheapest first: gcd and integer-root costs stay low as n grows, while factoring cost scales with n.  
Extra: Factoring is gated behind cheap checks and never run first on a hunch.
---
<!-- anki-mod: 1796868253 -->
<!-- anki-hash: 60b8605c31 -->
<!-- anki-id: 1796868253455 -->
<!-- status: approved -->
Q: [Ch08 / Detection Signature] Transfer: you get a single key with e = 3 and one short ciphertext (k = 1). Which check applies, and what is the fallback?  
A: Try the exact integer root and verify m**e == c. If it fails, either gather more ciphertexts (k ≥ e) for CRT or escalate.  
Extra: The count of ciphertexts k decides between the root test and the CRT path.
---
<!-- anki-mod: 1796868253 -->
<!-- anki-hash: 6c04fbc290 -->
<!-- anki-id: 1796868253629 -->
<!-- status: approved -->
Q: [Ch08 / Detection Signature] Transfer: you hold two ciphertexts under the same n with different e values, and they decrypt to the same message. Which family is this, and why not CRT?  
A: This is the common-modulus family, since n repeats and the exponents differ. CRT requires distinct moduli, which you do not have.  
Extra: This pattern is outside the four-check audit, so escalate rather than force a broadcast script.
---
<!-- anki-mod: 1796868253 -->
<!-- anki-hash: cac1916215 -->
<!-- anki-id: 1796868253768 -->
<!-- status: approved -->
Q: [Ch08 / Detection Signature] What is the refuted misconception about breaking RSA, and what evidence refuted it?  
A: That you must factor n. NahamCon's e = 3 cube-root recovery broke the ciphertext with n never factored.  
Extra: Parameter misuse can leak the plaintext directly, so factoring is only one route.
---
<!-- anki-mod: 1796868253 -->
<!-- anki-hash: 9569fc185b -->
<!-- anki-id: 1796868253899 -->
<!-- status: approved -->
Q: [Ch08 / Detection Signature] When no audit check fires within the 45-minute timebox, what should you do?  
A: Stop and escalate: e is likely large, or the setup is same-n/different-e, rather than forcing a script to run.  
Extra: The timebox prevents sinking time into an attack the artifact does not support.
