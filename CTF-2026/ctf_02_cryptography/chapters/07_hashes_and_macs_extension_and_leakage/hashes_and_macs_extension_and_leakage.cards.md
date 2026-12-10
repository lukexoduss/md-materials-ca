---
deck: Tech::CA-CTF::ctf_02_cryptography
tags: [weave, ch07]
status: draft
---

<!-- status: approved -->
Selecting high-yield cards for the timing attack and detection sections
---
<!-- status: approved -->
**Q:** [Ch07 / Padding] Why can two SHA-1 messages of different byte lengths never collide in their final padded block?  
**A:** The last 8 bytes of every padded stream encode the original bit-length, so distinct lengths force distinct final blocks even if everything before the padding matched.  
**Extra:** This is the causal reason length is appended at all — it's not a checksum, it's a length-binding mechanism baked into Merkle–Damgård.
---
<!-- status: approved -->
**Q:** [Ch07 / Padding — Boundary] A message has `L mod 64 = 60`. What happens to its padding?  
**A:** It spills into an extra block, because 60 bytes leaves only 4 bytes in the current block — not enough for the `0x80` byte plus the 8-byte length field.  
**Extra:** The spill threshold is `L mod 64 ∈ [56, 63]`; at exactly `L mod 64 = 0` you instead get a whole padding-only block.
---
<!-- status: approved -->
**Q:** [Ch07 / Padding — Contrast] You see 2–3 suspicious bytes at the tail of a buffer. How do you tell a PKCS#7 pad count from a SHA-1 length field?  
**A:** They occupy similar tail positions but encode unrelated things — PKCS#7 states *how many bytes were added*; SHA-1's field states *how long the whole message was*, in bits, big-endian, over 8 bytes.  
**Extra:** Conflating them is a classic source of "my padding looks right but the digest is wrong" bugs.
---
<!-- status: approved -->
**Q:** [Ch07 / Padding — Transfer] Your padded buffer's length isn't a multiple of 64, or the last 8 bytes don't equal `8L`. What's your next move?  
**A:** Re-triage the padding routine before touching the compression function — the bug is almost certainly in byte construction, not hashing logic.  
**Extra:** This is the cheapest falsifying check for padding bugs; verify it before debugging anything downstream.
---
<!-- status: approved -->
**Q:** [Ch07 / Compression — Decision] You need a 40-hex-digit digest, but starting from a chaining state *you* choose rather than the standard IV. What tool do you reach for?  
**A:** A hand-written `compress` function — `hashlib` has no hook for injecting an arbitrary starting state.  
**Extra:** This single capability gap is exactly what makes length-extension forgery require your own compression code, not a library call.
---
<!-- status: approved -->
**Q:** [Ch07 / Compression — Invariant] In your SHA-1 loop, what's the single most common silent-corruption bug source?  
**A:** Using a shift instead of a rotate, or forgetting `& M` after an addition.  
**Extra:** Both errors produce a *plausible-looking* wrong digest rather than a crash — nothing will tell you it's wrong except a failed test vector.
---
<!-- status: approved -->
**Q:** [Ch07 / Compression — Contrast] Single-block message vs. second block of a multi-block message: what's the "starting state" fed forward into compression?  
**A:** For a single block it's the standard IV; for any later block it's the *previous block's output* digest.  
**Extra:** This distinction is exactly what length extension exploits — the compression function can't tell "IV" from "someone else's leaked digest."
---
<!-- status: approved -->
**Q:** [Ch07 / Compression — Error Trap] Your `abc` test vector passes. Have you validated chaining?  
**A:** No — a single-block vector only proves the round function and schedule are correct for one block; it says nothing about whether feed-forward across blocks is implemented correctly.  
**Extra:** Multi-block vectors are mandatory before trusting the implementation with chained/forged state.
---
<!-- status: approved -->
**Q:** [Ch07 / Compression — Error Trap] Your digest is wrong but the structure of the output "looks almost right." What should you *not* conclude?  
**A:** Don't conclude you're close — a single flipped bit in SHA-1 flips roughly 79–95 output bits (avalanche effect), so "close" outputs don't exist for correct implementations.  
**Extra:** A wrong-but-structured output more likely means you've implemented a related algorithm (e.g. SHA-0) rather than a buggy SHA-1 — check round constants and schedule before blaming input.
---
<!-- status: approved -->
**Q:** [Ch07 / Length Extension — Decision] A tag equals `H(secret‖message)` with no further transform or truncation. What attack class applies?  
**A:** Length extension — reach for digest-to-state reload, never key recovery.  
**Extra:** The decision trigger is purely structural: raw final chaining state exposed as the tag is sufficient, regardless of key length or hash choice.
---
<!-- status: approved -->
**Q:** [Ch07 / Length Extension — Invariant] Why is a Merkle–Damgård digest itself the entire exploit surface for length extension?  
**A:** Because a digest *is* a chaining state, and the compression function has no way to distinguish a "genuinely derived" state from one an attacker simply reloaded.  
**Extra:** This is the single causal fact underlying every length-extension variant in this chapter.
---
<!-- status: approved -->
**Q:** [Ch07 / Length Extension — Error Trap] When forging a tag via length extension, which length must the final internal padding use?  
**A:** The adjusted *total* length — secret + original message + glue padding + extension — never just the extension's own length.  
**Extra:** Using the extension's length alone produces a tag that looks plausible but fails verification.
---
<!-- status: approved -->
**Q:** [Ch07 / Length Extension — Contrast] Glue padding vs. the final padding computed during forging — which one actually gets transmitted to the verifier?  
**A:** Only the glue padding is sent as part of the forged message bytes; the final padding is computed internally to drive the compression function and is never transmitted.  
**Extra:** Conflating these is a common off-by-structure bug when assembling the forged request body.
---
<!-- status: approved -->
**Q:** [Ch07 / Length Extension — Transfer] Your forged tag doesn't match despite logic that looks correct. First thing to re-check?  
**A:** Re-run ch07's compression test vectors — suspect `sha1_compress` itself before suspecting the length-extension math.  
**Extra:** Length-extension logic is simple arithmetic on lengths; most "it doesn't work" cases trace back to an unvalidated compression function.
---
<!-- status: approved -->
**Q:** [Ch07 / Unknown Secret Length — Decision] You have `tag = Hash(secret‖message)`, one captured pair, but no exact secret length. What's the attack shape?  
**A:** The known-length forgery from the previous unit, wrapped in a guess loop driven against a verification oracle — not a new primitive.  
**Extra:** This reframes "unknown length" as an engineering problem (search) layered on a cryptographic one (forgery), not a harder crypto problem.
---
<!-- status: approved -->
**Q:** [Ch07 / Unknown Secret Length — Invariant] In the length-guessing loop, what does glue padding depend on?  
**A:** The *guessed total* length (`secret_len_guess + len(message)`) — never the guess alone and never the message length alone.  
**Extra:** Getting this one substitution wrong breaks every iteration of the loop regardless of how correct the underlying hash code is.
---
<!-- status: approved -->
**Q:** [Ch07 / Unknown Secret Length — Error Trap] You send a guessed forgery and the oracle rejects it. What can you NOT conclude from one rejection?  
**A:** That the technique fails — a single rejected guess is expected; it only means that particular length guess was wrong.  
**Extra:** Run the two-probe cheapest falsifying test (a guess known to be too short vs. one known to work) before trusting the loop's overall silence as a verdict on the method.
---
<!-- status: approved -->
**Q:** [Ch07 / Unknown Secret Length — Mental Model] What did Duong and Rizzo's 2009 Flickr attack get "for free" that a guessing-loop attacker normally has to brute-force?  
**A:** The exact secret length — it was available from documentation, so no guess loop was needed in that specific case.  
**Extra:** Per their own advisory, most copycat-vulnerable services don't expose this for free — which is precisely when you build the guessing loop.
---
<!-- status: approved -->
**Q:** [Ch07 / Timing Leak — Decision] An oracle's response time correlates with how many guessed bytes are correct so far. First hypothesis?  
**A:** Early-exit (short-circuit) comparison in the tag-verification code.  
**Extra:** Confirm with the cheapest falsifying test — time a near-miss guess against a far-miss guess — before building the full recovery attack.
---
<!-- status: approved -->
**Q:** [Ch07 / Timing Leak — Invariant] Why is the worst-case query count for a timing-based byte-recovery attack exactly computable before you run anything?  
**A:** Digest length is fixed and public, and each byte position has a bounded search space (256 values), so total queries = position-count × 256 in the worst case.  
**Extra:** "Counting before computing" applies here literally — size the attack on paper before sending a single request.
---
<!-- status: approved -->
**Q:** [Ch07 / Timing Leak — Invariant] Under early-exit comparison, which bytes of your guess can possibly affect response timing?  
**A:** Only the bytes up to and including your current guess position — later bytes are never compared if an earlier byte already failed.  
**Extra:** This structural fact, not a heuristic, is exactly why prefix-by-prefix byte recovery works at all.
---
<!-- status: approved -->
**Q:** [Ch07 / Timing Leak — Error Trap] You take one timing sample per guess and get inconsistent results. What should have been in place from the start?  
**A:** Repeated measurement with a robust statistic (e.g. median) per guess — not a single sample, and not added only after noise showed up.  
**Extra:** Network/system jitter makes single-sample timing data unreliable by default, not just in edge cases.
---
<!-- status: approved -->
**Q:** [Ch07 / Timing Leak — Contrast] All your guesses now time identically flat. Is your attack script broken, or is the target immune?  
**A:** A flat timing profile is a data point, not a bug — it means the target likely uses constant-time comparison, so the timing-leak misuse class doesn't apply here.  
**Extra:** Re-run the falsifying test (known-correct vs. known-wrong guess) before spending time debugging your own measurement code.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Core] What is the single mechanical tell that a hash construction is vulnerable to length extension?  
**A:** The tag is the raw, unmodified final chaining state of a Merkle–Damgård hash over `secret‖message` — no further transform, truncation, or second hash call.  
**Extra:** If any of those three conditions is violated, length extension as described in this chapter does not apply.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Invariant] To forge a length-extension attack, does the attacker ever need the secret's actual contents?  
**A:** No — only `len(secret)`, which is brute-forceable (see Unknown Secret Length unit); the secret bytes themselves are never required.  
**Extra:** This is why length (not content) is the quantity worth guessing/searching for in practice.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Causal] Why is HMAC immune to length extension, structurally rather than incidentally?  
**A:** The verifier recomputes the *inner* hash over the attacker's claimed full message independently, so a chain resumed from only the *outer* hash's output can never match.  
**Extra:** "Incidental" would mean it just happens not to be exploitable yet; "causal" means the construction makes the attack mathematically impossible, not merely impractical.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Error Trap] A codebase calls a function named `hmac_tag`. Is that sufficient evidence the construction is safe?  
**A:** No — the Mac Hacking 150 case showed a hand-rolled reimplementation under an HMAC-sounding name reopened the length-extension attack; you must check the actual bytes flowing into the hash call.  
**Extra:** Names are documentation, not proof — always trace the construction, not the label.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Contrast] Truncated-output hashes (e.g. SHA-512/256) vs. sponge-based hashes (e.g. SHA-3): same resistance, different mechanism — how?  
**A:** Truncated-output hashes hide part of the real internal state by cutting the output short; sponge constructions never expose the full state because part of it (the capacity) is withheld by design.  
**Extra:** Both satisfy one shared invariant: the complete internal state is never exposed in the public output — that's the actual thing being checked, not the algorithm's name.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Refuted Misconception] True or false: "SHA-1 and SHA-256 are inherently length-extension-vulnerable algorithms."  
**A:** False — the algorithm family alone is not sufficient to classify the risk; it's the *composition* (raw digest as tag vs. HMAC/truncation/sponge wrapping) that determines vulnerability.  
**Extra:** SHA-256 used inside HMAC is just as immune as SHA-3 used raw with a sponge — same family split, different exposure.
---
<!-- status: approved -->
**Q:** [Ch07 / Detection Signature — Transfer] You've confirmed the target uses HMAC (or a sponge/truncated hash) AND a constant-time comparator. What's your next move within a time-boxed assessment?  
**A:** Stop — both the length-extension attack class and the timing-leak attack class are dead for this artifact; redirect remaining time elsewhere.  
**Extra:** This is the re-triage gate that closes out the whole chapter's attack surface for a given target — confirming both conditions is what licenses moving on.
