---
deck: Tech::CA-CTF::ctf_02_cryptography
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868220 -->
<!-- anki-hash: c2e9040ad2 -->
<!-- anki-id: 1796868220820 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] Why can you decrypt a single-byte XOR ciphertext with the same operation that encrypted it?  
A: XOR is self-inverse: `c ^ k = p` and `p ^ k = c`.  
Extra: Any one of `c`, `p`, `k` is recoverable from the other two, which is also why trying keys can work at all.
---
<!-- anki-mod: 1796868221 -->
<!-- anki-hash: 4ac25a9fe4 -->
<!-- anki-id: 1796868221050 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] Why is "try every key" a sound method for a one-byte key, even over a 327-line file?  
A: The search space is 256 keys × 327 lines = 83,712 candidates, which is tiny.  
Extra: Exhaustion is only reasonable because the key space is 2^8, so the cost does not grow with message size.
---
<!-- anki-mod: 1796868221 -->
<!-- anki-hash: fdfbd76042 -->
<!-- anki-id: 1796868221248 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] You see a 327-line hex file with one XOR-encrypted target line. Why score every line under every key instead of eyeballing raw lines for the odd one out?  
A: Raw appearance misleads: in the exercise the true line ranked 327th of 327 for raw unusualness.  
Extra: The wrong hypothesis felt natural, so rank by decrypted-text score across all (line, key) pairs and compare best scores.
---
<!-- anki-mod: 1796868221 -->
<!-- anki-hash: 6ad9e98dc4 -->
<!-- anki-id: 1796868221440 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] The most frequent ciphertext byte is often the key XOR a space. Should this be your search method or your check?  
A: A sanity check on the winner of the scored search, never the method.  
Extra: Frequency heuristics fail on short or odd inputs, while the scored 256-key search does not depend on any one byte being typical.
---
<!-- anki-mod: 1796868221 -->
<!-- anki-hash: 07f81c49ba -->
<!-- anki-id: 1796868221595 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] Why does an "all bytes printable" filter reject the correct decryption on line 171?  
A: It does not allow `\n`, and the true plaintext contains one.  
Extra: Hard filters need to match the real plaintext alphabet. A soft score degrades gracefully where a hard filter silently drops the answer.
---
<!-- anki-mod: 1796868221 -->
<!-- anki-hash: 56c1ba8195 -->
<!-- anki-id: 1796868221779 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] Why compare per-line best scores only after normalising for length?  
A: Raw score sums grow with line length, so longer lines win regardless of quality.  
Extra: Cross-line comparison needs a length-independent measure such as score per byte.
---
<!-- anki-mod: 1796868221 -->
<!-- anki-hash: b49fc030b7 -->
<!-- anki-id: 1796868221933 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] Your best-score tracker starts at 0 and the search never reports a winner. What went wrong?  
A: Scores can be negative, so no candidate ever beat the initial 0.  
Extra: Initialise the best score to negative infinity or to the first candidate's score.
---
<!-- anki-mod: 1796868222 -->
<!-- anki-hash: 0d498f258b -->
<!-- anki-id: 1796868222139 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] A file with no trailing newline gives `wc -l` = 326, but it has 327 lines. Why?  
A: `wc -l` counts newline characters, so an unterminated last line is not counted.  
Extra: Checking the line count against your loop's count catches this off-by-one before it silently skips a line.
---
<!-- anki-mod: 1796868222 -->
<!-- anki-hash: 53b63702a1 -->
<!-- anki-id: 1796868222370 -->
<!-- status: approved -->
Q: [Ch2 / Single-Byte XOR] When should you refuse to trust the top-scoring key and re-triage?  
A: When its margin over the runner-up is thin, or the input is under about 10 bytes.  
Extra: Scoring is statistical, so on short or ambiguous input several keys score similarly and the winner is partly luck.
---
<!-- anki-mod: 1796868222 -->
<!-- anki-hash: 76c3eeb841 -->
<!-- anki-id: 1796868222525 -->
<!-- status: approved -->
Q: [Ch2 / Repeating-Key XOR] Why does a repeating-key XOR with key length k cost about k·256 trials instead of 256^k?  
A: Every byte in column j (`ct[j::k]`) was XORed with the same key byte, so each column is an independent single-byte problem.  
Extra: Independence lets you solve the columns separately and join the winners.
---
<!-- anki-mod: 1796868222 -->
<!-- anki-hash: c325012f8d -->
<!-- anki-id: 1796868222671 -->
<!-- status: approved -->
Q: [Ch2 / Repeating-Key XOR] You run a single-byte XOR search on a whole repeating-key ciphertext. What output do you expect, and why?  
A: Garbage with a regular pattern, because only every k-th position was encrypted with the guessed key byte.  
Extra: A regular pattern in the garbled output hints at a repeating key rather than a wrong cipher family.
---
<!-- anki-mod: 1796868222 -->
<!-- anki-hash: af5c02cc87 -->
<!-- anki-id: 1796868222800 -->
<!-- status: approved -->
Q: [Ch2 / Repeating-Key XOR] For a 3-byte key, which ciphertext indices belong to the column for key byte 1?  
A: Indices with `i mod 3 = 1`, i.e. `ct[1::3]`.  
Extra: Key position is `i mod k`, and this slice is the column you feed to the single-byte solver.
---
<!-- anki-mod: 1796868222 -->
<!-- anki-hash: f39f4a03fc -->
<!-- anki-id: 1796868222955 -->
<!-- status: approved -->
Q: [Ch2 / Repeating-Key XOR] In column splitting, what should you do when a column's top two scores are close?  
A: Treat that column as unresolved and re-triage it.  
Extra: The scoring weights are hand-picked and a column may be short, so a close top two means the data does not decide between those key bytes.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: f35c7cee02 -->
<!-- anki-id: 1796868223098 -->
<!-- status: approved -->
Q: [Ch2 / Finding Key Length] Why does normalised Hamming distance between blocks reveal the key length?  
A: When two compared positions share a key byte the key cancels, leaving `p1 ⊕ p2`, which has lower Hamming distance than random bytes.  
Extra: This holds when the guess is a multiple of the true length, so those guesses dip in the score table.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: c82caa89d7 -->
<!-- anki-id: 1796868223240 -->
<!-- status: approved -->
Q: [Ch2 / Finding Key Length] Why compare bits per byte rather than raw Hamming bit counts across candidate key sizes?  
A: Larger guesses compare more bytes, so raw counts rise with size and bias the ranking.  
Extra: Normalising by size makes candidate lengths comparable on the same scale.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: cb06954790 -->
<!-- anki-id: 1796868223377 -->
<!-- status: approved -->
Q: [Ch2 / Finding Key Length] Why average over all adjacent pairs instead of trusting one pair or the single lowest score?  
A: One pair is noisy and can dip by chance.  
Extra: Averaging many pairs needs enough ciphertext, so count your pairs before trusting the table.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: 2e1d3d9458 -->
<!-- anki-id: 1796868223529 -->
<!-- status: approved -->
Q: [Ch2 / Finding Key Length] The key-size table shows low scores at 5, 10, and 15. What is your best hypothesis?  
A: The true key length is 5, with 10 and 15 low because they are multiples.  
Extra: A shortlist entry is confirmed only by its multiples and then by its decrypted columns.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: 7a4a4d03f7 -->
<!-- anki-id: 1796868223666 -->
<!-- status: approved -->
Q: [Ch2 / Finding Key Length] The key-length scoring is run on the base64 text of the ciphertext. Why is that wrong?  
A: The XOR structure lives in the decoded bytes, not in the base64 characters.  
Extra: Decode first, since base64 re-encodes bits and destroys the byte alignment that Hamming distance relies on.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: 44be66ecbd -->
<!-- anki-id: 1796868223799 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] A one-byte fit scores about the same as the full repeating-key fit. What do you conclude?  
A: The key is actually one byte, so stop the repeating-key pipeline.  
Extra: Compare the one-byte hypothesis with the full fit before building a longer key than the data needs.
---
<!-- anki-mod: 1796868223 -->
<!-- anki-hash: 28285ae180 -->
<!-- anki-id: 1796868223920 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] After column solving, every column scores low and flat. Which stage do you return to?  
A: The key-length table (S1), because the key length guess is probably wrong.  
Extra: A wrong K mixes several key bytes into each column, so no single key byte fits any of them.
---
<!-- anki-mod: 1796868224 -->
<!-- anki-hash: c76ff999ab -->
<!-- anki-id: 1796868224077 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] Why does one wrong key byte k′ garble exactly one column?  
A: Every byte in that column becomes `p′ = p ⊕ (k ⊕ k′)`, so only positions at stride K are wrong.  
Extra: The plaintext column depends only on its own key byte, so the damage stays confined to that column.
---
<!-- anki-mod: 1796868224 -->
<!-- anki-hash: 573da4f5c9 -->
<!-- anki-id: 1796868224269 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] Why can a whole-file quality score stay near its healthy value while one column is wrong?  
A: Only one column in K is affected, so the average barely moves.  
Extra: Check quality per column, not just in aggregate.
---
<!-- anki-mod: 1796868224 -->
<!-- anki-hash: d56d1d10a5 -->
<!-- anki-id: 1796868224413 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] Your output is garbled at every K-th byte only. Is the method wrong?  
A: No. Repair the dipping column's key byte and keep the method.  
Extra: Reading "garbled" as "method wrong" throws away a correct pipeline over a single column error.
---
<!-- anki-mod: 1796868224 -->
<!-- anki-hash: 917372d3cc -->
<!-- anki-id: 1796868224595 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] A tempting automatic repair loop flips key bytes until the text looks right. What must you do after it runs?  
A: Recheck S4 (the assembled plaintext) to confirm the repair did not introduce a new error.  
Extra: Automated repair can fix one column while breaking another, and a whole-file score may not show it.
---
<!-- anki-mod: 1796868224 -->
<!-- anki-hash: 05b63abf1b -->
<!-- anki-id: 1796868224815 -->
<!-- status: approved -->
Q: [Ch2 / Assembling the Break] The recovered plaintext turns out to be copyrighted text. What do you report?  
A: Report numbers such as key length, key bytes and scores, not the reproduced plaintext.  
Extra: The break is demonstrated by the metrics, so reproducing the copyrighted text adds nothing to it.
---
<!-- anki-mod: 1796868224 -->
<!-- anki-hash: 486966f755 -->
<!-- anki-id: 1796868224977 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] How does a known plaintext fragment (a crib) give you key bytes directly?  
A: At each covered position, `k_{i mod K} = c_i ⊕ p_i`.  
Extra: This works because XOR is self-inverse, so one known pair `c_i, p_i` exposes the key byte at that position.
---
<!-- anki-mod: 1796868225 -->
<!-- anki-hash: 00e1b1612a -->
<!-- anki-id: 1796868225151 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] A crib starts at offset s in the plaintext. Where does its j-th implied key byte go?  
A: Key position `(s + j) mod K`.  
Extra: Ignoring the offset puts the implied bytes in the wrong key positions and the crib appears to fail even when the crib text is right.
---
<!-- anki-mod: 1796868225 -->
<!-- anki-hash: e61c8003eb -->
<!-- anki-id: 1796868225389 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] How does a crib let you check a key-length guess K?  
A: The implied key bytes repeat with period K only if both the crib and K are right.  
Extra: The key repeats, so the implied bytes repeat, and the repeat distance equals the key length.
---
<!-- anki-mod: 1796868225 -->
<!-- anki-hash: 0a6cb8d530 -->
<!-- anki-id: 1796868225553 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] A crib of length L against key length K. When do you recover the full key versus still searching?  
A: For L ≥ K you recover the whole key. For L < K you still search each uncovered column over 256 candidates.  
Extra: The crib covers only L key positions, and agreement becomes convincing at L ≥ 2K because the key then repeats within the crib.
---
<!-- anki-mod: 1796868225 -->
<!-- anki-hash: 3fef43352a -->
<!-- anki-id: 1796868225848 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] A crib guess gives mismatched implied bytes. What does the mismatch tell you, and what does agreement tell you?  
A: A mismatch kills that guess. Agreement only supports it.  
Extra: One contradiction is decisive, while agreement can happen by chance, so it must accumulate before it persuades.
---
<!-- anki-mod: 1796868225 -->
<!-- anki-hash: b910de4344 -->
<!-- anki-id: 1796868225980 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] What is the XOR detection signature for an ASCII key and ASCII text?  
A: Each column's top bit is constant at 0, with byte counts spread over up to K values, and the shift and Hamming hints are weak.  
Extra: ASCII has top bit 0, so XOR with an ASCII key leaves it 0. A key byte with the top bit set flips that column's top bit to a constant 1.
---
<!-- anki-mod: 1796868226 -->
<!-- anki-hash: 5d9fa4b3b9 -->
<!-- anki-id: 1796868226121 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] Why does a crib help most on a short ciphertext, such as 74 bytes?  
A: Frequency and Hamming statistics are marginal at that size, while a crib is an exact test.  
Extra: Statistics need volume, while a known-plaintext check needs only a predictable header or phrase.
---
<!-- anki-mod: 1796868226 -->
<!-- anki-hash: 9adca743b4 -->
<!-- anki-id: 1796868226237 -->
<!-- status: approved -->
Q: [Ch2 / Known Plaintext] How long should you spend on cribs versus the whole triage before moving on?  
A: 10 minutes for cribs and 45 minutes for the whole triage.  
Extra: A failed crib kills only that guess, so timeboxing stops one hopeful guess from eating the budget.
---
<!-- anki-mod: 1796868226 -->
<!-- anki-hash: ee800e3181 -->
<!-- anki-id: 1796868226361 -->
<!-- status: approved -->
Q: [Ch2 / Spiral Link] Which earlier method is the single-byte search an instance of, and what changes?  
A: Count, Score, Rank: you tally, score and rank candidates, here over keys instead of letters.  
Extra: The same loop applies whenever the candidate space is small enough to enumerate and a scoring function exists.
