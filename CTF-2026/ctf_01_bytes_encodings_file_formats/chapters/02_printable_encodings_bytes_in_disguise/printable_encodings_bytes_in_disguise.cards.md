---
deck: Tech::CA-CTF::ctf_01_bytes_encodings_file_formats
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868172 -->
<!-- anki-hash: 4482957242 -->
<!-- anki-id: 1796868172470 -->
<!-- status: approved -->
Q: [Ch02 / Hex] Why can a pair of hex characters represent any possible byte?  
A: Two hex digits give $16 \times 16 = 256$ combinations, one for each byte value.  
Extra: Each hex digit carries 4 bits, so $n$ bytes always become $2n$ characters.
---
<!-- anki-mod: 1796868172 -->
<!-- anki-hash: 8e11327ba8 -->
<!-- anki-id: 1796868172587 -->
<!-- status: approved -->
Q: [Ch02 / Hex triage] A string uses only `[0-9a-fA-F]` but has odd length. What should you do before decoding?  
A: Stop and re-triage it as possibly truncated or carrying a prefix.  
Extra: Complete hex has two characters per byte, so a bare hex string cannot have odd length.
---
<!-- anki-mod: 1796868172 -->
<!-- anki-hash: 02d50de31b -->
<!-- anki-id: 1796868172731 -->
<!-- status: approved -->
Q: [Ch02 / Hex vs Base64] Why can a base64 decoder accept hex text and still give you the wrong result?  
A: Every hex digit is also in the base64 alphabet, so the text can parse as 6-bit symbols instead of 4-bit digits.  
Extra: For an even-length, hex-only string, try hex first.
---
<!-- anki-mod: 1796868172 -->
<!-- anki-hash: baf3e9cddc -->
<!-- anki-id: 1796868172887 -->
<!-- status: approved -->
Q: [Ch02 / Percent-encoding] Why must a literal `%` be written as `%25`?  
A: `%` is the escape marker, so a literal one has to be escaped to avoid being read as the start of a sequence.  
Extra: `25` is the hex value of the `%` byte.
---
<!-- anki-mod: 1796868173 -->
<!-- anki-hash: 6116a7b493 -->
<!-- anki-id: 1796868173036 -->
<!-- status: approved -->
Q: [Ch02 / Percent-encoding] What is the result of percent-decoding `a%2541` exactly once?  
A: `a%41`  
Extra: A second pass would give `aA`, so decode once and re-inspect before deciding on another layer.
---
<!-- anki-mod: 1796868173 -->
<!-- anki-hash: 20e457cd3a -->
<!-- anki-id: 1796868173324 -->
<!-- status: approved -->
Q: [Ch02 / Decode verification] Why is "the decoder reported no error" insufficient evidence that you chose the right encoding?  
A: A string can be syntactically valid in several encodings, so the wrong decoder can succeed and return garbage.  
Extra: Verify by meaning, such as readable text or a known file header.
---
<!-- anki-mod: 1796868173 -->
<!-- anki-hash: e28a1c80d3 -->
<!-- anki-id: 1796868173622 -->
<!-- status: approved -->
Q: [Ch02 / Hand vs tool] Why does hand decoding tend to beat a tool only on short strings?  
A: Hand effort grows with every byte, while tool cost is mostly a fixed setup cost.  
Extra: A hand pass also helps you diagnose a failure that the tool does not explain.
---
<!-- anki-mod: 1796868173 -->
<!-- anki-hash: c918f4eb32 -->
<!-- anki-id: 1796868173804 -->
<!-- status: approved -->
Q: [Ch02 / Base64 regrouping] Why does base64 map groups of 3 bytes to 4 symbols?  
A: 24 bits is the least common multiple of 8 and 6: three 8-bit bytes equal four 6-bit indices.  
Extra: Each index selects one symbol from a public 64-character table.
---
<!-- anki-mod: 1796868173 -->
<!-- anki-hash: 062f0773ac -->
<!-- anki-id: 1796868173950 -->
<!-- status: approved -->
Q: [Ch02 / Base64 vs encryption] Why does base64's scrambled appearance provide no secrecy?  
A: It only regroups bits and maps them through a public table, with no secret key.  
Extra: Symbols straddle byte boundaries, which hides the original pattern visually but remains fully reversible.
---
<!-- anki-mod: 1796868174 -->
<!-- anki-hash: 6379229090 -->
<!-- anki-id: 1796868174143 -->
<!-- status: approved -->
Q: [Ch02 / Base64 length] You encode 10 bytes as padded base64. How many characters are output, including padding?  
A: 16  
Extra: Length is $4\lceil n/3 \rceil$, and here two of the 16 characters are `=`.
---
<!-- anki-mod: 1796868174 -->
<!-- anki-hash: a6e47fb9e9 -->
<!-- anki-id: 1796868174301 -->
<!-- status: approved -->
Q: [Ch02 / Base64 by hand] What text does `SGk=` decode to, using indices S=18, G=6, k=36?  
A: `Hi`  
Extra: The three symbols provide 18 bits: two full bytes plus 2 filler bits.
---
<!-- anki-mod: 1796868174 -->
<!-- anki-hash: 15d92b55f4 -->
<!-- anki-id: 1796868174447 -->
<!-- status: approved -->
Q: [Ch02 / Base64 truncation] Why is an unpadded base64 string with length $\equiv 1 \pmod 4$ invalid?  
A: The leftover symbol holds only 6 bits, too few to make a byte.  
Extra: Suspect truncation or a different encoding; adding `=` cannot recover missing data.
---
<!-- anki-mod: 1796868174 -->
<!-- anki-hash: a1c1dc72e2 -->
<!-- anki-id: 1796868174579 -->
<!-- status: approved -->
Q: [Ch02 / Base64 padding repair] A complete JWS segment has 22 unpadded characters. What padding should you restore for a strict decoder?  
A: `==`  
Extra: This brings the length to a multiple of 4; it is reliable only if no data characters were lost.
---
<!-- anki-mod: 1796868174 -->
<!-- anki-hash: 6dfaaca2d5 -->
<!-- anki-id: 1796868174718 -->
<!-- status: approved -->
Q: [Ch02 / Base64 variants] A base64-like token contains `-` and `_`. What must change before using a standard base64 decoder?  
A: Translate `-` to `+` and `_` to `/`.  
Extra: These are the URL-safe symbols for indices 62 and 63; also restore padding if the decoder requires it.
---
<!-- anki-mod: 1796868174 -->
<!-- anki-hash: f8af79916b -->
<!-- anki-id: 1796868174846 -->
<!-- status: approved -->
Q: [Ch02 / Decoder failure] Why should you check the exit status when `base64 -d` prints some output?  
A: The output may be only a partial decode made before the decoder hit invalid input.  
Extra: Output on screen does not show that the whole string was consumed successfully.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: 4191194633 -->
<!-- anki-id: 1796868175004 -->
<!-- status: approved -->
Q: [Ch02 / Base32 regrouping] Why is base32's full block 5 bytes to 8 characters?  
A: Each symbol carries 5 bits, and $\mathrm{lcm}(8,5)=40$ bits.  
Extra: The same LCM rule gives the block size for other $k$-bit encodings.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: 8c06997c5b -->
<!-- anki-id: 1796868175186 -->
<!-- status: approved -->
Q: [Ch02 / Base32 vs Base64] A candidate ends in exactly `======`. Which of base32 or standard base64 remains possible?  
A: Base32  
Extra: Base64 uses at most two `=`, while six is a legal base32 pad count; the alphabet still needs checking.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: 3d743b64ad -->
<!-- anki-id: 1796868175326 -->
<!-- status: approved -->
Q: [Ch02 / Encoding ambiguity] `MZXW6YTB` parses as both base32 and base64. What should you do with the fingerprint result?  
A: Stop and log both candidates before judging their decoded outputs.  
Extra: A silent tool success cannot break the tie.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: 32b88477fc -->
<!-- anki-id: 1796868175473 -->
<!-- status: approved -->
Q: [Ch02 / Hex ambiguity] An unlabelled, hex-only string has length divisible by 4. How should you handle its overlap with base64?  
A: Note both fits, test hex first, and accept it only if the output makes sense.  
Extra: "Hex first" is an order of testing, not proof of the encoding.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: d864c63bac -->
<!-- anki-id: 1796868175622 -->
<!-- status: approved -->
Q: [Ch02 / Fingerprint escalation] `W^Zp|VR8` fits none of the hex, base32 or base64 alphabets. What is the next move?  
A: Escalate to a free identification tool and label its result as tool-derived.  
Extra: First consider known variants such as URL-safe, lowercase or unpadded forms.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: b57d6b4492 -->
<!-- anki-id: 1796868175742 -->
<!-- status: approved -->
Q: [Ch02 / ROT13 vs XOR] What is the key-search difference between ROT13 and single-byte XOR?  
A: ROT13 is a fixed transform with no key to find; single-byte XOR has 256 candidate key values.  
Extra: Both are self-inverse, so applying the same operation again undoes it.
---
<!-- anki-mod: 1796868175 -->
<!-- anki-hash: 196b6e9383 -->
<!-- anki-id: 1796868175894 -->
<!-- status: approved -->
Q: [Ch02 / XOR entropy] Why does XOR with one fixed byte leave byte entropy unchanged?  
A: It relabels byte values one-to-one without changing their frequency counts.  
Extra: Unchanged entropy means entropy alone cannot identify the key.
---
<!-- anki-mod: 1796868176 -->
<!-- anki-hash: 74079b4d93 -->
<!-- anki-id: 1796868176187 -->
<!-- status: approved -->
Q: [Ch02 / XOR crib] A suspected single-byte-XORed PNG starts with ciphertext byte `0xDB`. If PNG starts with `0x89`, what is the candidate key?  
A: `0x52`  
Extra: $k=c\oplus p$; check the key against more header bytes because the file type is only a guess.
---
<!-- anki-mod: 1796868176 -->
<!-- anki-hash: 61a397e4b0 -->
<!-- anki-id: 1796868176476 -->
<!-- status: approved -->
Q: [Ch02 / XOR scoring] Why is a letters-plus-space ratio more useful than printable ratio for ranking English plaintext candidates?  
A: Many wrong keys can yield printable symbols, but fewer yield mostly letters and spaces.  
Extra: This score assumes natural-language text and is unsuitable as a test for arbitrary binary data.
---
<!-- anki-mod: 1796868176 -->
<!-- anki-hash: f1b300ff09 -->
<!-- anki-id: 1796868176625 -->
<!-- status: approved -->
Q: [Ch02 / XOR near misses] Why should you inspect several top-scoring XOR candidates?  
A: A key only one bit from the correct key can produce a plausible near-miss.  
Extra: For example, a key error of `0x20` flips the case of ASCII letters.
---
<!-- anki-mod: 1796868176 -->
<!-- anki-hash: ed53a249d6 -->
<!-- anki-id: 1796868176806 -->
<!-- status: approved -->
Q: [Ch02 / XOR stop rule] All 256 single-byte keys give unreadable results and you have no crib. What should you conclude?  
A: The current hypothesis is unsupported, so re-triage the data.  
Extra: It may involve another layer, a non-text plaintext or a longer key.
---
<!-- anki-mod: 1796868176 -->
<!-- anki-hash: a530da1be7 -->
<!-- anki-id: 1796868176980 -->
<!-- status: approved -->
Q: [Ch02 / Short-blob entropy] Why can even random-looking 8-byte data measure no more than 3 bits of entropy per byte?  
A: Eight observations can contain at most eight distinct values, giving $\log_2 8 = 3$ bits.  
Extra: Low empirical entropy on a very short blob may reflect sample size, not structure.
