---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch07]
status: draft
---

<!-- anki-mod: 1796868471 -->
<!-- anki-hash: a1c35db20d -->
<!-- anki-id: 1796868471142 -->
<!-- status: approved -->
Q: [Ch7 / Transform-Then-Compare] In a loop, `cmp` tests a computed byte against an indexed load from an address set by `lea reg,[rip+…]`. Where do you look for the transform?  
A: In the instructions that produce the computed byte, just before the `cmp`.  
Extra: The loaded array is the expected *output*, so reaching it requires working backwards through whatever produced the other operand.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: 47f0b55bcf -->
<!-- anki-id: 1796868471262 -->
<!-- status: approved -->
Q: [Ch7 / Transform-Then-Compare] Why can a pure per-byte check `f(input[i]) == E[i]` be solved one position at a time?  
A: Each equation contains only one unknown input byte.  
Extra: This stops holding directly if state carries between iterations or the read position is shuffled.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: f5982fb875 -->
<!-- anki-id: 1796868471384 -->
<!-- status: approved -->
Q: [Ch7 / Inversion] A byte transform is `c = (x + 0xE0) & 0xff`, and the expected byte is `0x21`. What is `x`?  
A: `(0x21 - 0xE0) & 0xff = 0x41` (`'A'`).  
Extra: Addition wraps modulo 256, so its inverse must wrap too.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: 7bf4fee49f -->
<!-- anki-id: 1796868471511 -->
<!-- status: approved -->
Q: [Ch7 / Inversion] The check computes `c = rol8(x ^ 0x5A, 3)`. What expression recovers `x`?  
A: `x = ror8(c, 3) ^ 0x5A`  
Extra: Undo operations in reverse order, because the last transform wraps all earlier ones.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: c73a71c732 -->
<!-- anki-id: 1796868471631 -->
<!-- status: approved -->
Q: [Ch7 / Inversion Pitfall] Why can an XOR-only crackme hide the fact that you never learned to invert a transform?  
A: XOR is its own inverse, so applying the forward operation to the expected byte still gives the right answer.  
Extra: The same habit fails on `add`, `sub` and rotates by amounts that are not self-inverse.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: 4477bb3d5e -->
<!-- anki-id: 1796868471772 -->
<!-- status: approved -->
Q: [Ch7 / Diagnosis] Your inverted password contains non-printable bytes, but the challenge expects typed text. What do you check first?  
A: The direction of the inverse and the constant used.  
Extra: This is a warning sign, not proof of error, since some checks accept arbitrary bytes.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: 228f88540f -->
<!-- anki-id: 1796868471912 -->
<!-- status: approved -->
Q: [Ch7 / Loop Bounds] A counter starts at 0 and increments by 1. The loop continues on `cmp counter,0x1f; jle body`. How many positions are checked?  
A: 32.  
Extra: `jle` includes equality, so the indices run from 0 through 31.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 1e62121598 -->
<!-- anki-id: 1796868472033 -->
<!-- status: approved -->
Q: [Ch7 / Data Boundaries] Why should the length of an expected-byte array not be taken from `strings` output?  
A: `strings` groups adjacent printable bytes, not program objects, so it can merge the array with neighbouring data or cut it short.  
Extra: Take the length from the code's loop bound and the bytes from the referenced address.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 52e989ec5b -->
<!-- anki-id: 1796868472158 -->
<!-- status: approved -->
Q: [Ch7 / State vs Scratch] In a loop body, what access order must a stack slot show before it can be carrying state from the previous iteration?  
A: It is read before it is written within the body.  
Extra: A leftover value visible in a trace is not enough if the body overwrites it before use. A loop counter also carries over, so identify its role separately.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 6bef88d171 -->
<!-- anki-id: 1796868472282 -->
<!-- status: approved -->
Q: [Ch7 / Permutation vs Accumulator] You change one input byte and exactly one output byte changes, but at another index. Which pattern does this indicate: permutation or accumulator?  
A: Permutation.  
Extra: Output-feedback accumulators typically spread the change into later outputs, while a permutation relocates it.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 3fbe349344 -->
<!-- anki-id: 1796868472409 -->
<!-- status: approved -->
Q: [Ch7 / Permutation] A check compares `input[src[i]]` with `target[i]`. With `src = [2,0,1]` and `target = "xyz"`, what input passes?  
A: `"yzx"`  
Extra: Assign `sol[src[i]] = target[i]`; `src` must contain each input index exactly once.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: b6a607ed80 -->
<!-- anki-id: 1796868472532 -->
<!-- status: approved -->
Q: [Ch7 / Output-Feedback Accumulator] A check computes `out[i] = in[i] ^ out[i-1]`, with `out[-1] = seed`. How do you recover `in[i]`?  
A: `in[i] = out[i] ^ out[i-1]`, using `seed` for the first byte.  
Extra: The expected array supplies prior outputs. If feedback used the previous *input*, you would need the previously recovered byte instead.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 3ef508827d -->
<!-- anki-id: 1796868472661 -->
<!-- status: approved -->
Q: [Ch7 / Position Dependence] A branch on `i & 1` selects one of two XOR keys. Why does a single-key inverse fail?  
A: The inverse depends on position, so it must select the same key as the forward code for each `i`.  
Extra: Look for the counter being used in arithmetic or branches, not only for indexing and loop control.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 666a8b933b -->
<!-- anki-id: 1796868472782 -->
<!-- status: approved -->
Q: [Ch7 / z3 Widths] Why is modelling one 32-bit add as four independent 8-bit adds wrong?  
A: It drops carries from lower bytes into higher bytes.  
Extra: A model with the wrong width can return a rejected candidate or `unsat`.
---
<!-- anki-mod: 1796868472 -->
<!-- anki-hash: 1e7277cbd2 -->
<!-- anki-id: 1796868472908 -->
<!-- status: approved -->
Q: [Ch7 / z3 Byte Order] Bytes `b0..b3` are loaded as a little-endian 32-bit word from increasing addresses. How do you build it in z3?  
A: `Concat(b3, b2, b1, b0)`  
Extra: `Concat` takes the most significant part first, while little-endian memory stores the least significant byte first.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 49984b9da9 -->
<!-- anki-id: 1796868473033 -->
<!-- status: approved -->
Q: [Ch7 / z3 Underconstraint] z3 returns `sat`, but the target rejects the model. What can a missing constraint explain?  
A: The solver found a value satisfying your weaker equations but not the program's full check.  
Extra: Also audit widths, operation order and input handling, because `sat` only speaks about the model you declared.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 3ef7478b7b -->
<!-- anki-id: 1796868473165 -->
<!-- status: approved -->
Q: [Ch7 / Solver Choice] Which is the better z3 target: a short chain of exact fixed-width operations, or recovering input from a cryptographic hash?  
A: The short fixed-width chain.  
Extra: Cryptographic hashes are built to resist inversion; if a solve stalls past the 5-minute budget, narrow the model or invert by hand.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 54225ee673 -->
<!-- anki-id: 1796868473287 -->
<!-- status: approved -->
Q: [Ch7 / Verification Boundary] A candidate makes a reconstructed target exit 0. What has this *not* established?  
A: That the original binary accepts it.  
Extra: The result proves behaviour only for the program actually run, and any reconstruction error carries into the conclusion.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 8570bd6c5e -->
<!-- anki-id: 1796868473409 -->
<!-- status: approved -->
Q: [Ch7 / Differential Testing] Why is matching the binary on one accepted input weak evidence that `validate()` is correct?  
A: It exercises one behaviour and may miss incorrect branches, boundaries or rejection logic.  
Extra: Compare verdicts on near-misses and edge cases as well as the accepted input.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 31afc0e209 -->
<!-- anki-id: 1796868473539 -->
<!-- status: approved -->
Q: [Ch7 / Test Design] Why are single-byte mutations of an accepted input more informative than mostly random strings?  
A: They stay close to the accept path and probe whether each condition is enforced correctly.  
Extra: Random strings usually fail early, so two substantially different models can still both reject them.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 0822ab9579 -->
<!-- anki-id: 1796868473659 -->
<!-- status: approved -->
Q: [Ch7 / Debugging Disagreement] The binary accepts an input that your model rejects. How do you localize the bug?  
A: Run that one input through both and find the first instruction after which their states differ.  
Extra: Later differences may only be consequences of the first one.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 3c13667ca6 -->
<!-- anki-id: 1796868473789 -->
<!-- status: approved -->
Q: [Ch7 / Extension Semantics] A check loads byte `0xC3` before doing wider arithmetic. How do `movzx` and `movsx` differ numerically?  
A: `movzx` gives 195; `movsx` represents -61.  
Extra: The difference appears when the byte's high bit is set, so ASCII-only tests can miss it.
---
<!-- anki-mod: 1796868473 -->
<!-- anki-hash: 4285850155 -->
<!-- anki-id: 1796868473917 -->
<!-- status: approved -->
Q: [Ch7 / Signedness] After `cmp al,1`, with `al = 0x80`, which branch is taken: `jb` or `jl`?  
A: `jl`.  
Extra: `jb` sees unsigned 128, while `jl` sees signed -128.
---
<!-- anki-mod: 1796868474 -->
<!-- anki-hash: f4107103d2 -->
<!-- anki-id: 1796868474034 -->
<!-- status: approved -->
Q: [Ch7 / Width Transfer] A Python model adds to a byte, but the binary stores only `al`. What must the model do before reusing the stored value?  
A: Mask the result with `& 0xff`.  
Extra: Python integers do not wrap at 8 bits automatically.
---
<!-- anki-mod: 1796868474 -->
<!-- anki-hash: 7695f9b897 -->
<!-- anki-id: 1796868474157 -->
<!-- status: approved -->
Q: [Ch7 / Input Front End] A program reads with `fgets`, trims the newline using `strcspn`, then checks `strlen`. If the input contains an embedded NUL, what length does the check see?  
A: Only the number of bytes before the first NUL.  
Extra: Reimplement input processing too; with a 64-byte `fgets` limit, at most 63 input bytes are stored before the terminator.
