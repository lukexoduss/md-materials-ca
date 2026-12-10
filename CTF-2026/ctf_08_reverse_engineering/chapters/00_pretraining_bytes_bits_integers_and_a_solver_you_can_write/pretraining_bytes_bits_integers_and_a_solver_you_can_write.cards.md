---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868444 -->
<!-- anki-hash: 188e06cb35 -->
<!-- anki-id: 1796868444415 -->
<!-- status: approved -->
Q: [Ch0 / Bytes, Hex and ASCII] A dump's right-hand column shows `.` at some positions. What is the safe interpretation, and how do you check it?  
A: The `.` is a placeholder for any byte outside `20`-`7e`, not necessarily a real `0x2e`. Check the hex column for the actual byte.  
Extra: Trusting the character column over the hex column is a listed error trap.
---
<!-- anki-mod: 1796868444 -->
<!-- anki-hash: bf4fd9ea36 -->
<!-- anki-id: 1796868444554 -->
<!-- status: approved -->
Q: [Ch0 / Bytes, Hex and ASCII] What is the fastest way to turn `A` (`0x41`) into `a` (`0x61`), and why does it work?  
A: Add `0x20`: lowercase letters are the capitals plus `0x20`, which sets one bit.  
Extra: This gives you a quick mental map: `0` is `30`, `A` is `41`, `a` is `61`.
---
<!-- anki-mod: 1796868444 -->
<!-- anki-hash: bd3f001d67 -->
<!-- anki-id: 1796868444706 -->
<!-- status: approved -->
Q: [Ch0 / Bytes, Hex and ASCII] `xxd -r -p` vs `xxd`: what does each do, and how are they related?  
A: `xxd` turns bytes into a hex dump and `xxd -r -p` turns plain hex digits back into bytes. They are exact inverses.  
Extra: Spacing in the dump is grouping only and is not data, so never count grouping spaces as bytes.
---
<!-- anki-mod: 1796868444 -->
<!-- anki-hash: 8a91a229cb -->
<!-- anki-id: 1796868444851 -->
<!-- status: approved -->
Q: [Ch0 / Bytes, Hex and ASCII] You paste `"\x41\x42"` into dash's `echo` and see garbage instead of `AB`. What went wrong and what is the boundary condition?  
A: The shell is dash, which does not interpret `\x` escapes the way bash does. Use `printf` with octal or switch to bash.  
Extra: Same text, different shell, different bytes. Check which shell you are in before trusting the output.
---
<!-- anki-mod: 1796868444 -->
<!-- anki-hash: 661d167966 -->
<!-- anki-id: 1796868444995 -->
<!-- status: approved -->
Q: [Ch0 / XOR] Why does XOR decode with the same operation and the same key as encode?  
A: `a ^ k ^ k == a`, because `k ^ k == 0` and `a ^ 0 == a`, so XOR is its own inverse.  
Extra: AND, OR and plain shifts lose information, so repeating them does not undo them.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: 9c3bb2038f -->
<!-- anki-id: 1796868445146 -->
<!-- status: approved -->
Q: [Ch0 / XOR] You have a ciphertext byte `c` and a known plaintext byte `a` that produced it under XOR. How do you get the key, and why?  
A: `k = c ^ a`. Since `c = a ^ k`, XORing with `a` cancels it and leaves `k`.  
Extra: This is why known plaintext breaks a repeating-key XOR in one line.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: 41d03cc1f6 -->
<!-- anki-id: 1796868445299 -->
<!-- status: approved -->
Q: [Ch0 / XOR] A challenge gives a short hex blob and a short key, and the flag format is known. What do you test first, and why?  
A: Test XOR first, then use the flag prefix as known plaintext to recover the key bytes.  
Extra: A short hex blob plus a short key, or `^` or `xor` next to flag bytes, is the recognition cue.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: 8007216219 -->
<!-- anki-id: 1796868445439 -->
<!-- status: approved -->
Q: [Ch0 / Shifts vs rotates] Why does replacing `rol` with a shift silently break a decoder, and what test catches it?  
A: A shift drops the bits that fall off the end, while a rotate keeps every bit and wraps it around. The round-trip test on `0x81` exposes the loss.  
Extra: `0x81` has bits at both ends, so a shift destroys one of them.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: ac767ba360 -->
<!-- anki-id: 1796868445573 -->
<!-- status: approved -->
Q: [Ch0 / Shifts] What do shift left by n and shift right by n do arithmetically on an unsigned value?  
A: Left multiplies by $2^n$, and right divides by $2^n$ and discards the remainder.  
Extra: Shifts are cheap multiplication and division by powers of two, and they are not reversible once bits fall off.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: 343554bc89 -->
<!-- anki-id: 1796868445687 -->
<!-- status: approved -->
Q: [Ch0 / XOR] You print a byte with `bin(x)` and get `0b111`. Why is this a trap, and what is the actual byte?  
A: `bin` drops leading zeros, so the byte is `00000111`. Use `format(x, '08b')` to keep all eight bits.  
Extra: Dropped zeros cause off-by-width errors when you compare bit patterns.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: 10236c4642 -->
<!-- anki-id: 1796868445814 -->
<!-- status: approved -->
Q: [Ch0 / XOR] A repeating-key XOR decode gives garbage from the first byte, but the key is right. What is a likely cause?  
A: The key started at the wrong offset, so it is out of phase with the data.  
Extra: Fix the starting index of the key stream before suspecting the key itself.
---
<!-- anki-mod: 1796868445 -->
<!-- anki-hash: 4e215c0106 -->
<!-- anki-id: 1796868445934 -->
<!-- status: approved -->
Q: [Ch0 / Fixed-width integers] What value does an $n$-bit unsigned box actually hold after an arithmetic result $x$, and why?  
A: It holds $x \bmod 2^n$, because the carry out of the top bit has no cell to live in and is dropped.  
Extra: The wrap is silent, so nothing raises an error.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: dcc373be29 -->
<!-- anki-id: 1796868446062 -->
<!-- status: approved -->
Q: [Ch0 / Fixed-width integers] How do you read an $n$-bit pattern as signed, and what does the same bit pattern mean unsigned?  
A: Unsigned is $u$. Signed is $u - 2^n$ when the top bit is 1, and $u$ otherwise.  
Extra: One adder serves both readings, so the bits carry no sign. The code decides how to read them.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: a01e47441b -->
<!-- anki-id: 1796868446183 -->
<!-- status: approved -->
Q: [Ch0 / Little-endian] The dump shows `78 56 34 12` for a 32-bit integer. What is the value, and what is the procedure that prevents mistakes?  
A: `0x12345678`. Split into byte pairs first, then reverse the pairs.  
Extra: Reversing hex digits instead of byte pairs gives the wrong value.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: d86ca29156 -->
<!-- anki-id: 1796868446310 -->
<!-- status: approved -->
Q: [Ch0 / Little-endian] Which `xxd` option should you use to see true memory order, and which is a trap?  
A: `xxd -g1` shows bytes in memory order. `xxd -e` is the trap because it reorders words and hides the real layout.  
Extra: Refuted belief: memory order equals written order.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: dc58584578 -->
<!-- anki-id: 1796868446438 -->
<!-- status: approved -->
Q: [Ch0 / Little-endian] Little-endian vs big-endian: where does the least significant byte sit in each?  
A: Little-endian puts it at the lowest address, and big-endian puts it at the highest.  
Extra: A value that looks reversed in a dump points at little-endian.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: 00520d8f17 -->
<!-- anki-id: 1796868446564 -->
<!-- status: approved -->
Q: [Ch0 / Fixed-width integers] A spec says a system fails after $248$ days of uptime. What does this recognition cue suggest, and why?  
A: A power-of-two counter overflowing, such as a signed 32-bit tick counter wrapping.  
Extra: A time limit that does not match any round number is the fingerprint of a $2^n$ boundary.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: dc431602de -->
<!-- anki-id: 1796868446687 -->
<!-- status: approved -->
Q: [Ch0 / Fixed-width integers] Your test claims "overflow raises an error" for bash, `ctypes` or hardware arithmetic. Why is this belief wrong?  
A: These all wrap silently modulo $2^n$.  
Extra: Only checked arithmetic or language-level traps raise errors, and C does not by default.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: 5b8e1f34c3 -->
<!-- anki-id: 1796868446813 -->
<!-- status: approved -->
Q: [Ch0 / C strings] A C string `"hello"` occupies how many bytes of storage, and why?  
A: Six, since storage is length plus one for the terminating `0x00`.  
Extra: No length is stored, so the terminator is how the end is found.
---
<!-- anki-mod: 1796868446 -->
<!-- anki-hash: 8dd59ed0cf -->
<!-- anki-id: 1796868446937 -->
<!-- status: approved -->
Q: [Ch0 / C strings] Setting `s[3] = 0` on a 7-character string changes `strlen` from 7 to 3. What does this show, and does the allocation change?  
A: A C string does not know its length. `strlen` walks until the first `0x00`, so it stops at 3. The storage stays the same size.  
Extra: The length is a result of scanning, not a stored property.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: 5f2c8adf23 -->
<!-- anki-id: 1796868447063 -->
<!-- status: approved -->
Q: [Ch0 / C pointers] Why does a pointer `p` print as a different number each run while `*p` stays the same?  
A: `p` holds an address, which can change between runs, and `*p` is the byte at that address, which stays the same.  
Extra: A pointer is a number, not the text itself.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: e8d1807bd1 -->
<!-- anki-id: 1796868447190 -->
<!-- status: approved -->
Q: [Ch0 / C pointers] What does `p[i]` mean in terms of pointer arithmetic?  
A: It means `*(p+i)`, the byte `i` positions past the address in `p`.  
Extra: Indexing is just an offset plus a dereference.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: 10d59cac2e -->
<!-- anki-id: 1796868447318 -->
<!-- status: approved -->
Q: [Ch0 / argv] Why does `./check hello world` versus `./check "hello world"` give different `argc`?  
A: The shell splits words before the program runs, and quotes decide what counts as one word.  
Extra: The first gives `argc == 3` and the second gives `argc == 2`.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: d9c5e67a9c -->
<!-- anki-id: 1796868447433 -->
<!-- status: approved -->
Q: [Ch0 / Reading C] You meet unseen checker code. In what order do you trace it, and why not guess blindly?  
A: Trace input, then lengths, then the byte-by-byte compare, then the verdict. A blind search over 7 printable characters is about $95^7 \approx 7.0 \times 10^{13}$.  
Extra: Structure narrows the problem to something solvable by reading.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: eb8f797d51 -->
<!-- anki-id: 1796868447602 -->
<!-- status: approved -->
Q: [Ch0 / Solver] You see a per-byte loop and a constant target list. What is the move, and what must you do before trusting the output?  
A: Write the inverse function, then verify with the forward function so that `f(inv(t)) == t` for every target byte.  
Extra: The forward check catches off-by-one and ordering mistakes cheaply.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: 77656b82e0 -->
<!-- anki-id: 1796868447786 -->
<!-- status: approved -->
Q: [Ch0 / Solver] Python integers never wrap, so how do you reproduce an 8-bit program's arithmetic?  
A: Apply an explicit `& 0xFF` wherever the program would wrap.  
Extra: Forgetting this makes your Python diverge from the program once a value exceeds 255.
---
<!-- anki-mod: 1796868447 -->
<!-- anki-hash: b8f8c4df19 -->
<!-- anki-id: 1796868447914 -->
<!-- status: approved -->
Q: [Ch0 / Solver] When inverting a multi-step byte transform, in what order do you undo the steps, and what must you remember about subtraction?  
A: Undo in reverse order of the program, and wrap with `& 0xFF` after each subtraction.  
Extra: Order matters because each step consumed the output of the previous one.
---
<!-- anki-mod: 1796868448 -->
<!-- anki-hash: 021ec1b1f4 -->
<!-- anki-id: 1796868448078 -->
<!-- status: approved -->
Q: [Ch0 / Solver] A one-byte hidden constant: what is the approach, and what do you write first?  
A: Brute-force all 256 values, and write the predicate that recognizes success first.  
Extra: A weak predicate such as "printable only" passed 52 of 256 keys, so a weak predicate returns false positives.
---
<!-- anki-mod: 1796868448 -->
<!-- anki-hash: d9aab1d740 -->
<!-- anki-id: 1796868448240 -->
<!-- status: approved -->
Q: [Ch0 / Solver] Why can `chr()` hide an overflow bug in your solver?  
A: It accepts any value up to `0x10FFFF`, so an unwrapped value does not raise an error. It returns a wrong character instead.  
Extra: Mask with `& 0xFF` first, or assert the range.
---
<!-- anki-mod: 1796868448 -->
<!-- anki-hash: ed7d5bc28e -->
<!-- anki-id: 1796868448396 -->
<!-- status: approved -->
Q: [Ch0 / Solver] Your Python output disagrees with the real program. What is the first move, and what should you avoid?  
A: Print a single intermediate value and compare it with the program's value. Do not edit code before locating the divergence.  
Extra: One printed value turns guessing into localization.
---
<!-- anki-mod: 1796868448 -->
<!-- anki-hash: c69a4f35a9 -->
<!-- anki-id: 1796868448522 -->
<!-- status: approved -->
Q: [Ch0 / Solver] You read a solver and feel sure you could write it. Why is that feeling unreliable, and what do you do instead?  
A: Recognition is not recall. Write it blank from the problem statement to test whether you can really produce it.  
Extra: This is why the unit demands an unaided solver.
---
<!-- anki-mod: 1796868448 -->
<!-- anki-hash: 5f6cc206d6 -->
<!-- anki-id: 1796868448647 -->
<!-- status: approved -->
Q: [Ch0 / Solver] What are the two time-box triggers for re-triaging while writing a solver?  
A: No running solver at minute 25, so show yourself only `def inv(t):`, or no match at minute 40.  
Extra: The time-box stops sunk cost from locking you into a failing approach.
