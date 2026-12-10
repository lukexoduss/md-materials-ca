---
deck: Tech::CA-CTF::ctf_02_cryptography
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868205 -->
<!-- anki-hash: b78844960a -->
<!-- anki-id: 1796868205780 -->
<!-- status: approved -->
Q: [Ch00 / Pinned Lab] A script fails with `ModuleNotFoundError`. Which artifact do you change first, and why?  
A: The lab recipe, not the script.  
Extra: The error means the environment lacks an ingredient, so patching the script hides a gap in the recipe.
---
<!-- anki-mod: 1796868205 -->
<!-- anki-hash: 2969695d8f -->
<!-- anki-id: 1796868205920 -->
<!-- status: approved -->
Q: [Ch00 / Pinned Lab] Why is a recipe without a version record not a complete lab?  
A: The recipe says how to build the environment, while the version record says what it should contain. Without the record, a rebuild can silently differ.  
Extra: The unit's invariant is that the two only work together.
---
<!-- anki-mod: 1796868206 -->
<!-- anki-hash: e891df9d33 -->
<!-- anki-id: 1796868206040 -->
<!-- status: approved -->
Q: [Ch00 / Pinned Lab] `FROM something:label` vs `FROM something@sha256:...`: which can change under you, and what do you do about it?  
A: The label can move to a different image. Pin the digest if it can.  
Extra: This is what separates "it ran once" from "it runs anywhere".
---
<!-- anki-mod: 1796868206 -->
<!-- anki-hash: 4207e12cb9 -->
<!-- anki-id: 1796868206202 -->
<!-- status: approved -->
Q: [Ch00 / Pinned Lab] You add a few extra packages "just in case". What does this do to the lab?  
A: It lengthens the version record and makes the lab less honest.  
Extra: Each unneeded dependency is something you must record but never exercised.
---
<!-- anki-mod: 1796868206 -->
<!-- anki-hash: 39f821f4b3 -->
<!-- anki-id: 1796868206348 -->
<!-- status: approved -->
Q: [Ch00 / Predict-Then-Run] You read the output first and then write a prediction that happens to match. Why does this defeat the practice?  
A: It is retro-fitting. A prediction only measures your model if it is written before the run.  
Extra: A retro-fit can never produce a surprise, and surprises are the learning signal.
---
<!-- anki-mod: 1796868206 -->
<!-- anki-hash: 8e292fef4c -->
<!-- anki-id: 1796868206526 -->
<!-- status: approved -->
Q: [Ch00 / Predict-Then-Run] A prediction fails. What are the two required actions before the next command?  
A: Mark it as a surprise, then write a one-sentence hypothesis for the miss.  
Extra: The hypothesis turns the miss into a testable claim, so the next command is a test rather than a guess.
---
<!-- anki-mod: 1796868207 -->
<!-- anki-hash: a60e0540f2 -->
<!-- anki-id: 1796868207436 -->
<!-- status: approved -->
Q: [Ch00 / Predict-Then-Run] Your transcript has an output row you have not run yet. What goes in it?  
A: Nothing. Leave it blank until you have observed the output.  
Extra: Pasting unobserved output breaks the observed-versus-predicted record the whole practice depends on.
---
<!-- anki-mod: 1796868207 -->
<!-- anki-hash: 7174c5eabd -->
<!-- anki-id: 1796868207607 -->
<!-- status: approved -->
Q: [Ch00 / Byte Loops] Given `b = b"AB"`, what do `b[0]` and `b[:1]` return, and why does it matter?  
A: `b[0]` is the `int` 65 and `b[:1]` is `b"A"`. Indexing gives `int` and slicing gives `bytes`.  
Extra: Mixing them up shows up as a `b'...'` vs `str`/`int` mismatch in your output.
---
<!-- anki-mod: 1796868207 -->
<!-- anki-hash: 22fbb88ae1 -->
<!-- anki-id: 1796868207793 -->
<!-- status: approved -->
Q: [Ch00 / Byte Loops] `xor_fixed(a, b)` is built with `zip`. What check must come before the loop, and why?  
A: Assert `len(a) == len(b)`.  
Extra: `zip` stops at the shorter input without any error, so a length mismatch gives a short output silently.
---
<!-- anki-mod: 1796868207 -->
<!-- anki-hash: e510801d14 -->
<!-- anki-id: 1796868207945 -->
<!-- status: approved -->
Q: [Ch00 / Byte Loops] Your accumulator loop returns `None` instead of a result. What is the most likely cause?  
A: A missing `return`.  
Extra: Name the accumulator, give it a starting value of the right type, and `return` it. Skipping the last step gives a silent `None`.
---
<!-- anki-mod: 1796868208 -->
<!-- anki-hash: 6b2c86860f -->
<!-- anki-id: 1796868208076 -->
<!-- status: approved -->
Q: [Ch00 / Byte Loops] A challenge gives two same-length hex strings. What is your first step, and what length relation can you check afterwards?  
A: Decode both to bytes, then combine them position by position. Hex length is exactly 2 × the byte count.  
Extra: Compare decoded bytes, not the encoded text.
---
<!-- anki-mod: 1796868208 -->
<!-- anki-hash: ae3e308f1d -->
<!-- anki-id: 1796868208266 -->
<!-- status: approved -->
Q: [Ch00 / Count, Score, Rank] The text says "one key byte". What is the search procedure, and why not just keep the printable candidates?  
A: Run all 256 keys, score each, and sort by score. Many candidates look printable, so printability does not choose among them.  
Extra: Read the top 3 every time, not only the top 1.
---
<!-- anki-mod: 1796868208 -->
<!-- anki-hash: 0a6458b89d -->
<!-- anki-id: 1796868208452 -->
<!-- status: approved -->
Q: [Ch00 / Count, Score, Rank] A wrong candidate scores high. What do you check, and what usually explains it?  
A: Count its spaces. The table's heaviest entry drives the score.  
Extra: Dropping the space from the frequency table is a named error trap.
---
<!-- anki-mod: 1796868208 -->
<!-- anki-hash: 2f9945c244 -->
<!-- anki-id: 1796868208631 -->
<!-- status: approved -->
Q: [Ch00 / Count, Score, Rank] Name two conditions that mean "stop and re-triage" in single-byte scoring.  
A: The top two scores are within about 10%, or the ciphertext is under about 10 bytes.  
Extra: Short ciphertexts give too little data for the score to separate candidates, so a wrong winner is expected.
---
<!-- anki-mod: 1796868208 -->
<!-- anki-hash: 55520197d9 -->
<!-- anki-id: 1796868208806 -->
<!-- status: approved -->
Q: [Ch00 / Wraparound Arithmetic] Why is a byte value always between 0 and 255 after `(value + shift) % N`, and what is N for letters?  
A: Only the remainder is kept, so results land in 0 to N−1. N = 256 for bytes and 26 for letters.  
Extra: Using the wrong N gives non-printable bytes, as with the `0x83` example.
---
<!-- anki-mod: 1796868208 -->
<!-- anki-hash: c717b55c83 -->
<!-- anki-id: 1796868208983 -->
<!-- status: approved -->
Q: [Ch00 / Wraparound Arithmetic] Contrast adding k mod 256 with multiplying by 2 mod 256: which can be undone, and why?  
A: Adding k can be undone because every output has exactly one input. Multiplying by 2 cannot, because two inputs share each output.  
Extra: Undoing the addition means adding the inverse, N − k.
---
<!-- anki-mod: 1796868209 -->
<!-- anki-hash: ee4cd13c39 -->
<!-- anki-id: 1796868209158 -->
<!-- status: approved -->
Q: [Ch00 / Wraparound Arithmetic] Seven known prefix letters `picoCTF{` are all shifted by one constant. What do you look for?  
A: All seven differences are equal mod 26, and a shift from 0 to 25 turns the ciphertext prefix into `picoCTF{`.  
Extra: Every known-plaintext pair gives the same difference under a constant shift. If the seven differences are not all equal, stop and re-triage.
---
<!-- anki-mod: 1796868209 -->
<!-- anki-hash: 75bdbdf196 -->
<!-- anki-id: 1796868209331 -->
<!-- status: approved -->
Q: [Ch00 / Wraparound Arithmetic] In a letter-shift ciphertext, digits, braces and underscores pass through unchanged. What does this tell you?  
A: It is a detection clue that the cipher is a letter-only shift.  
Extra: A shift mod 26 only acts on letters.
---
<!-- anki-mod: 1796868209 -->
<!-- anki-hash: a7730c9385 -->
<!-- anki-id: 1796868209509 -->
<!-- status: approved -->
Q: [Ch00 / XOR as an Equation] Given $P \oplus K = C$, how do you compute any one of the three from the other two?  
A: XOR both sides by one of the known operands, so $K = C \oplus P$ and $P = C \oplus K$.  
Extra: This works because $x \oplus x = 0$, $x \oplus 0 = x$, and XOR regroups freely.
---
<!-- anki-mod: 1796868209 -->
<!-- anki-hash: bf9baa80ea -->
<!-- anki-id: 1796868209681 -->
<!-- status: approved -->
Q: [Ch00 / XOR as an Equation] A repeating key of length 3 is used. What do you get from $C_i \oplus C_{i+3}$?  
A: $P_i \oplus P_{i+3}$, because the shared key byte cancels.  
Extra: Neighboring positions use different key bytes and do not cancel.
---
<!-- anki-mod: 1796868209 -->
<!-- anki-hash: 3b9c2c1f2d -->
<!-- anki-id: 1796868209873 -->
<!-- status: approved -->
Q: [Ch00 / XOR as an Equation] One known plaintext byte recovers a single-byte key. What does a key of length m need instead?  
A: A guess covering m aligned bytes.  
Extra: Each known byte only constrains the key byte at its own position.
---
<!-- anki-mod: 1796868210 -->
<!-- anki-hash: 14385240e7 -->
<!-- anki-id: 1796868210048 -->
<!-- status: approved -->
Q: [Ch00 / XOR as an Equation] A crib guess gives junk output after XOR. How should you treat it?  
A: As evidence: the guess or its alignment is wrong.  
Extra: A wrong guess producing junk is the method working, not failing.
---
<!-- anki-mod: 1796868210 -->
<!-- anki-hash: b2aa7c13cf -->
<!-- anki-id: 1796868210234 -->
<!-- status: approved -->
Q: [Ch00 / Bytes as One Large Number] `n.to_bytes(k, "big")` raises `OverflowError` for one length and silently pads for another. Which is which, and why?  
A: Too small a `k` raises `OverflowError`. Too large a `k` silently adds zero bytes on the left.  
Extra: A zero byte contributes $0 \cdot 256^j$, so the length must travel with the number.
---
<!-- anki-mod: 1796868210 -->
<!-- anki-hash: 229e676e9c -->
<!-- anki-id: 1796868210414 -->
<!-- status: approved -->
Q: [Ch00 / Bytes as One Large Number] How do you compute the number of bytes needed for an integer?  
A: Take its bit length and compute $\lceil \text{bits}/8 \rceil$.  
Extra: Bit length counts binary digits with no leading zeros.
---
<!-- anki-mod: 1796868210 -->
<!-- anki-hash: 21fe2daa27 -->
<!-- anki-id: 1796868210579 -->
<!-- status: approved -->
Q: [Ch00 / Bytes as One Large Number] Reading the same bytes as `"big"` vs `"little"`: what changes and what do you do if text does not appear?  
A: Which byte lands in the largest column changes, so you get a different but plausible-looking number. Try both orders and one length correction, then stop and re-read the artifact.  
Extra: After two byte orders and one length correction with no printable text, more conversions are unlikely to help.
---
<!-- anki-mod: 1796868210 -->
<!-- anki-hash: 1154e51e52 -->
<!-- anki-id: 1796868210719 -->
<!-- status: approved -->
Q: [Ch00 / Bytes as One Large Number] `N % 256**j` and `N // 256**j` on a byte-number: what does each keep?  
A: `%` keeps the last j bytes and `//` keeps the rest.  
Extra: This is the same remainder operation applied to byte columns.
---
<!-- anki-mod: 1796868210 -->
<!-- anki-hash: 768a03a77b -->
<!-- anki-id: 1796868210905 -->
<!-- status: approved -->
Q: [Ch00 / Bytes as One Large Number] Transfer: what does `pow(a, e, n)` compute, and in what order?  
A: $a^e \bmod n$: the power first, then the remainder.  
Extra: Python's three-argument form does this without building the full power first. That efficiency claim is from general knowledge, not from the unit.
---
<!-- anki-mod: 1796868211 -->
<!-- anki-hash: b9df82abfd -->
<!-- anki-id: 1796868211129 -->
<!-- status: approved -->
Q: [Ch00 / Counting Before Computing] Given a secret chosen from $N = 2^b$ possibilities, what is the expected number of trials, and how do you turn it into time?  
A: $(N+1)/2$ trials, and $t_{\text{avg}} \approx N/(2r)$ for a measured rate $r$.  
Extra: Compare $t_{\text{avg}}$ to your timebox. If it is larger, re-triage.
---
<!-- anki-mod: 1796868211 -->
<!-- anki-hash: ff7f7c6db7 -->
<!-- anki-id: 1796868211290 -->
<!-- status: approved -->
Q: [Ch00 / Counting Before Computing] "A 128-bit key can be brute forced if the loop is optimised." What refutes this?  
A: At the measured $r = 15{,}315{,}088$ per second, the average time is about $3.52 \times 10^{23}$ years.  
Extra: Optimising by 10× does not close a gap of that size.
---
<!-- anki-mod: 1796868211 -->
<!-- anki-hash: 3fb0d7a708 -->
<!-- anki-id: 1796868211416 -->
<!-- status: approved -->
Q: [Ch00 / Counting Before Computing] CVE-2008-0166 had long keys but was weak. What was the actual search space?  
A: A pool of 32,767.  
Extra: The key length was only a label. How the secret was chosen sets $N$.
---
<!-- anki-mod: 1796868211 -->
<!-- anki-hash: 72796769e3 -->
<!-- anki-id: 1796868211556 -->
<!-- status: approved -->
Q: [Ch00 / Counting Before Computing] Besides search time, what else does $N$ determine?  
A: How often repeats occur by luck: the expected number of matching pairs is about $n(n-1)/(2N)$.  
Extra: A repeat in a small space is not necessarily evidence of a flaw.
---
<!-- anki-mod: 1796868211 -->
<!-- anki-hash: 029b765e80 -->
<!-- anki-id: 1796868211779 -->
<!-- status: approved -->
Q: [Ch00 / Driving an Oracle] Why can't you assume one `recv` equals one reply?  
A: A stream has no message boundaries. Only a delimiter or a length prefix marks where a reply ends.  
Extra: The observed case returned 4 of 9 bytes, so loop until the end marker appears.
---
<!-- anki-mod: 1796868211 -->
<!-- anki-hash: 94114ff033 -->
<!-- anki-id: 1796868211971 -->
<!-- status: approved -->
Q: [Ch00 / Driving an Oracle] A single `recv` returns bytes past the delimiter. What do you do with them?  
A: Keep them in the buffer. They belong to the next reply.  
Extra: Throwing away the leftover buffer after a split corrupts the next response.
---
<!-- anki-mod: 1796868212 -->
<!-- anki-hash: 1db2b93e14 -->
<!-- anki-id: 1796868212160 -->
<!-- status: approved -->
Q: [Ch00 / Driving an Oracle] When is `\n` a bad choice of delimiter?  
A: When the reply is raw bytes that can themselves contain `\n`.  
Extra: A length prefix avoids this. Whether to use one depends on what the service documents.
---
<!-- anki-mod: 1796868212 -->
<!-- anki-hash: ec49b9faa6 -->
<!-- anki-id: 1796868212336 -->
<!-- status: approved -->
Q: [Ch00 / Driving an Oracle] Given `host port` and "send X, get Y", what do you build before any attack logic, and why?  
A: A client class and a local stub with the same `query` interface.  
Extra: The attack function then takes an oracle object and never knows whether it is local or remote. A stub with a secret you chose lets you assert the answer.
---
<!-- anki-mod: 1796868212 -->
<!-- anki-hash: ea53ff7109 -->
<!-- anki-id: 1796868212472 -->
<!-- status: approved -->
Q: [Ch00 / Driving an Oracle] Where should query counting live, and what limit should your client enforce?  
A: In one place, stopping at the service's documented limit.  
Extra: A client budget looser than the service's can overrun the limit unnoticed.
---
<!-- anki-mod: 1796868212 -->
<!-- anki-hash: 740cf667c5 -->
<!-- anki-id: 1796868212686 -->
<!-- status: approved -->
Q: [Ch00 / Driving an Oracle] Why does every socket read need a timeout?  
A: A framing mistake otherwise becomes an infinite hang.  
Extra: A timeout turns a silent stall into an error you can diagnose.

<!-- Reviewer note (uncertainty label): the source anchor for "Byte Loops" says uppercase hex raises `ValueError` unless lowercased. I could not verify that against a source, and as far as I know `bytes.fromhex` accepts uppercase hex, so I left that trap out of the cards. Please check it against your lab transcript before adding a card. -->
