---
deck: Tech::CA-CTF::ASCII-Bitwise
tags: [ctf, ascii, bitwise, endianness]
status: approved
---

<!-- anki-mod: 1796871501 -->
<!-- anki-hash: a97da94fa3 -->
<!-- anki-id: 1796871501565 -->
Q: [T1 Landmarks] What is the ASCII hex value, decimal value, and name of the C-string terminator?
A: `0x00` (decimal 0), `NUL` (`\0`).
Extra: Binary `00000000`. CTF reflex: `strcpy`/`strlen` stop at `0x00`, so shellcode must avoid null bytes (badchars), whereas `0x00` is your best friend for truncating strings in buffer overflows or path-traversal bypasses.
---
<!-- anki-mod: 1796871501 -->
<!-- anki-hash: 21d943b97c -->
<!-- anki-id: 1796871501691 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for Horizontal Tab (`\t`)?
A: `0x09` (decimal 9), `TAB`.
Extra: Binary `00001001`. Frequently used in SQLi/WAF bypasses (`SELECT%09*`) as a whitespace substitute when spaces (`0x20`) are filtered.
---
<!-- anki-mod: 1796871501 -->
<!-- anki-hash: 7906ed2c39 -->
<!-- anki-id: 1796871501812 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for Line Feed (`\n`)?
A: `0x0A` (decimal 10), `LF`.
Extra: Binary `00001010`. Standard Unix/Linux newline. CTF trap: `fgets()` and `gets()` stop reading at `0x0A`, making `0x0A` a classic badchar in pwn payloads.
---
<!-- anki-mod: 1796871501 -->
<!-- anki-hash: 50449c7502 -->
<!-- anki-id: 1796871501938 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for Carriage Return (`\r`)?
A: `0x0D` (decimal 13), `CR`.
Extra: Binary `00001101`. Paired with LF as `0d 0a` (`\r\n`, CRLF) in Windows line endings and HTTP headers (`0d 0a 0d 0a` marks the end of HTTP headers—key for CRLF injection and HTTP request smuggling).
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: ac3769aa9a -->
<!-- anki-id: 1796871502071 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for Space (`' '`)?
A: `0x20` (decimal 32), `SP`.
Extra: Binary `00100000` (a single set bit at position 5, $2^5$). Marks the start of printable ASCII and is the exact bit mask used to flip uppercase and lowercase letters (`^ 0x20`).
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: 6095f663f3 -->
<!-- anki-id: 1796871502194 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for `'0'`, and what is the full range for `'0'`–`'9'`?
A: `'0'` = `0x30` (decimal 48); `'0'`–`'9'` = `0x30`–`0x39` (48–57).
Extra: Binary `0011xxxx`. The low nibble is literally the digit's numeric value (`'7'` = `0x37`). Instant mental decoding: drop the leading `3` from `0x30`–`0x39`.
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: 04f5bbae09 -->
<!-- anki-id: 1796871502317 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for `'A'`, and what is the full range for `'A'`–`'Z'`?
A: `'A'` = `0x41` (decimal 65); `'A'`–`'Z'` = `0x41`–`0x5A` (65–90).
Extra: Binary `01000001`. Mnemonic: `0x41` = `'A'` is the most famous byte in pwn (`"AAAA..."` -> `0x41414141` in EIP/RIP). Note that `'A'` is 1-indexed from `0x40` (`@`), so the $k$-th letter is `0x40 + k`.
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: 3f8abefd13 -->
<!-- anki-id: 1796871502445 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for `'a'`, and what is the full range for `'a'`–`'z'`?
A: `'a'` = `0x61` (decimal 97); `'a'`–`'z'` = `0x61`–`0x7A` (97–122).
Extra: Binary `01100001`. Exactly `0x20` (+32) above `'A'` (`0x41`). Just like uppercase, the $k$-th lowercase letter is `0x60 + k` (e.g., `'f'` is 6th -> `0x66`).
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: b5cdf57e60 -->
<!-- anki-id: 1796871502564 -->
Q: [T1 Landmarks] What are the ASCII hex and decimal values for `DEL`?
A: `0x7F` (decimal 127), `DEL`.
Extra: Binary `01111111` (all 7 ASCII bits set). Historical origin: punching all 7 holes in paper tape erased a character. Immediately follows the last printable character (`'~'` = `0x7E`).
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: 47a86c2f6c -->
<!-- anki-id: 1796871502691 -->
Q: [T1 Landmarks] What is the exact hex and decimal range of printable ASCII characters?
A: `0x20`–`0x7E` (decimal 32–126), from Space (`' '`) to Tilde (`'~'`).
Extra: Every printable ASCII byte has its MSB (bit 7) equal to `0` and its high nibble in `2`–`7`. In hex dumps, spotting bytes strictly inside `20`–`7e` is the fastest visual cue for embedded ASCII text.
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: 3f47970a7e -->
<!-- anki-id: 1796871502836 -->
Q: [T1 Landmarks] Recall the powers of 2 from $2^4$ through $2^8$.
A: $2^4 = 16$, $2^5 = 32$, $2^6 = 64$, $2^7 = 128$, $2^8 = 256$.
Extra: Core byte landmarks: $2^7 = 128$ (`0x80`, signed 8-bit boundary); $2^8 = 256$ (total values in 1 byte, `0x00`–`0xFF`).
---
<!-- anki-mod: 1796871502 -->
<!-- anki-hash: 058b605c4d -->
<!-- anki-id: 1796871502972 -->
Q: [T1 Landmarks] Recall the powers of 2 for $2^{10}$, $2^{12}$, and $2^{16}$ along with their systems meanings.
A: $2^{10} = 1{,}024$ (1 KiB), $2^{12} = 4{,}096$ (`0x1000`, standard memory page size), $2^{16} = 65{,}536$ (`0x10000`, 16-bit space / TCP & UDP port count).
Extra: Pwn reflex: ASLR randomizes memory at page granularity (`0x1000`), so the last 3 hex digits (12 bits) of any function address NEVER change across runs—enabling partial overwrites.
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 1c57521a86 -->
<!-- anki-id: 1796871503090 -->
Q: [T1 Landmarks] Recall the approximate/exact values and meanings of $2^{20}$, $2^{32}$, and $2^{64}$.
A: $2^{20} = 1{,}048{,}576$ (1 MiB), $2^{32} \approx 4.29 \times 10^9$ (4 GiB, 32-bit address space), $2^{64} \approx 1.84 \times 10^{19}$ (64-bit space).
Extra: Quick approximation rule: $2^{10} \approx 10^3$, so $2^{20} \approx 10^6$, $2^{30} \approx 10^9$ (1 GiB), $2^{32} = 4 \times 2^{30} \approx 4.29 \times 10^9$.
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 60ad58fc8b -->
<!-- anki-id: 1796871503215 -->
Q: [T1 Landmarks] Recall the decimal and 4-bit binary values for hex nibbles `0xA` through `0xF`.
A: `A`=10 (`1010`), `B`=11 (`1011`), `C`=12 (`1100`), `D`=13 (`1101`), `E`=14 (`1110`), `F`=15 (`1111`).
Extra: Mnemonic: `A` is `1010` (ten-ten), `C` is `1100` (12 = 8+4), `F` is all 1s (`1111`). Every nibble $\ge 8$ starts with bit `1`.
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 1298aa5e49 -->
<!-- anki-id: 1796871503348 -->
Q: [T1 Landmarks] What are the 8-bit binary patterns for `0x55` and `0xAA`?
A: `0x55` = `01010101`; `0xAA` = `10101010`.
Extra: Bitwise complements of each other (`~0x55 & 0xFF == 0xAA`). Commonly used as alternating bitmasks, memory-test patterns, and MBR boot signature (`55 aa` at offset `0x1FE`).
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 8c70947255 -->
<!-- anki-id: 1796871503494 -->
Q: [T1 Landmarks] What are the ASCII hex values for `{`, `}`, and `_` (common CTF flag delimiters)?
A: `'{'` = `0x7B` (123), `'}'` = `0x7D` (125), `'_'` = `0x5F` (95).
Extra: Notice `7b` and `7d` sit right near the top of printable ASCII (`7e` is `'~'`), and `7c` is `'|'`. Spotting `7b ... 7d` in a hex dump or packet capture often pinpoints a flag immediately.
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 92325aa41a -->
<!-- anki-id: 1796871503616 -->
Q: [T2 Tricks & Traps] Why does `c ^ 0x20` flip the case of any ASCII letter (`'A'` $\leftrightarrow$ `'a'`)?
A: Uppercase (`0x41`–`0x5A`) and lowercase (`0x61`–`0x7A`) differ ONLY in bit 5 (`0x20` = `00100000`).
Extra: Example: `'A'` (`01000001`) `^ 0x20` (`00100000`) = `'a'` (`01100001`). Related tricks: `c | 0x20` forces lowercase; `c & ~0x20` (or `c & 0xDF`) forces uppercase. Trap: only safe on letters—applying `^ 0x20` to digits/symbols corrupts them.
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: d03500e7a6 -->
<!-- anki-id: 1796871503739 -->
Q: [T2 Tricks & Traps] How do you convert between an ASCII digit (`'0'`–`'9'`) and its integer value (`0`–`9`) using bitwise operations?
A: Digit to int: `c & 0x0F` (or `c ^ 0x30`); int to digit: `n | 0x30` (or `n ^ 0x30`).
Extra: Because `'0'`–`'9'` is `00110000`–`00111001`, the upper nibble is always `0x3` and the lower nibble is the exact integer. Frequently seen in hand-written assembly (`and al, 0xf` or `xor al, 0x30`).
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 0b4c36f6e1 -->
<!-- anki-id: 1796871503866 -->
Q: [T2 Tricks & Traps] State the three core XOR algebraic laws used in CTF crypto and reverse engineering.
A: Involution: `a ^ b ^ b = a`; Self-inverse: `a ^ a = 0`; Identity: `a ^ 0 = a`.
Extra: Because XOR is its own inverse, encryption and decryption are identical (`C = P ^ K` $\implies$ `P = C ^ K`, and `K = P ^ C`). Known-plaintext attack: XORing the first bytes of ciphertext with `"flag{"` immediately recovers the XOR key.
---
<!-- anki-mod: 1796871503 -->
<!-- anki-hash: 6cfefe8e7d -->
<!-- anki-id: 1796871503988 -->
Q: [T2 Tricks & Traps] What are the unsigned vs signed 8-bit decimal values of `0xFF` and `0x80`?
A: `0xFF` = `255` (unsigned) vs `-1` (signed); `0x80` = `128` (unsigned) vs `-128` (signed).
Extra: In signed two's complement, the MSB (bit 7 = `0x80`) has weight $-128$. CTF trap: integer overflow bugs often pass a negative signed value (like `-1` = `0xFFFFFFFF`) into a function expecting an unsigned `size_t`, turning it into a massive positive length.
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: 3c31e3cbe1 -->
<!-- anki-id: 1796871504117 -->
Q: [T2 Tricks & Traps] How do you compute the two's complement negation (`-x`) of a binary/hex number, and what is `0xFFFFFFFF` as a signed 32-bit int?
A: Invert all bits and add 1 (`-x = ~x + 1`); `0xFFFFFFFF` = `-1` (signed) or `4,294,967,295` (unsigned).
Extra: Quick hex shortcut for `-x` in 8 bits: subtract from `0x100` (e.g., `-0x05` = `0x100 - 0x05 = 0xFB`). In 32 bits, subtract from `0x100000000`.
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: cacfbb1dc8 -->
<!-- anki-id: 1796871504234 -->
Q: [T2 Tricks & Traps] How is the 32-bit integer `0xdeadbeef` stored in memory under Little-Endian vs Big-Endian?
A: Little-Endian: `ef be ad de` (LSB at lowest address); Big-Endian: `de ad be ef` (MSB at lowest address).
Extra: Mnemonic: "Little-Endian puts the **L**ittle (least significant) byte at the **L**owest address." x86, x86-64, and standard ARM are little-endian. CTF trap: endianness reverses **bytes**, NEVER bits within a byte (`0xef` stays `0xef`, not `0xfe`).
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: 2813a4acf5 -->
<!-- anki-id: 1796871504360 -->
Q: [T2 Tricks & Traps] Why is "network byte order" Big-Endian, and what happens if you forget to convert on x86?
A: RFC 1700 standardized Big-Endian for TCP/IP headers so heterogeneous machines agree on wire order; forgetting `htons`/`htonl` swaps bytes (e.g., port `80` = `0x0050` becomes `0x5000` = `20480`).
Extra: In Wireshark/PCAPs, multi-byte IP/TCP fields read left-to-right naturally (Big-Endian), whereas raw x86 stack/heap dumps in GDB read right-to-left (Little-Endian).
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: 6873a6d674 -->
<!-- anki-id: 1796871504499 -->
Q: [T2 Tricks & Traps] What do the bitmask idioms `1 << n`, `x | (1 << n)`, and `x & ~(1 << n)` do?
A: `1 << n` creates a mask with only bit $n$ set; `x | (1 << n)` sets bit $n$; `x & ~(1 << n)` clears bit $n$.
Extra: Bonus: `x ^ (1 << n)` toggles bit $n$. Remember bits are 0-indexed from the right (LSB is bit 0, `1 << 0 == 1`).
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: 9ed7a2f1ce -->
<!-- anki-id: 1796871504643 -->
Q: [T2 Tricks & Traps] What does the bitmask idiom `(x >> n) & 1` do?
A: Extracts bit $n$ (0-indexed from LSB) as a clean `0` or `1`.
Extra: Shifting right by $n$ moves bit $n$ into the LSB position, and `& 1` masks off all higher bits. Essential in LSB steganography and LFSR/bitstream reversing.
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: 53bf0024ed -->
<!-- anki-id: 1796871504793 -->
Q: [T2 Tricks & Traps] What does `x & (x - 1)` do, and what is its classic one-line check?
A: Clears the lowest set (`1`) bit of `x`; `(x & (x - 1)) == 0` (for `x > 0`) checks if `x` is a power of 2.
Extra: Example: `x = 0b10100` (20), `x - 1 = 0b10011` (19), `x & (x - 1) = 0b10000` (16). Used in Brian Kernighan's popcount loop and often seen in optimized C/assembly reverse-engineering challenges.
---
<!-- anki-mod: 1796871504 -->
<!-- anki-hash: 2a184d17c3 -->
<!-- anki-id: 1796871504921 -->
Q: [T2 Tricks & Traps] How does logical right shift (`SHR`) differ from arithmetic right shift (`SAR`)?
A: Logical right shift (`SHR`, unsigned) shifts `0`s into the MSB; arithmetic right shift (`SAR`, signed) copies the sign bit (MSB) to preserve negative numbers.
Extra: Example on 8-bit `0x80` (`10000000`, -128): `SHR 1` gives `0x40` (`01000000`, 64), whereas `SAR 1` gives `0xC0` (`11000000`, -64). CTF trap: Python's `>>` is arithmetic on negative ints; mask with `& 0xFFFFFFFF` first when emulating 32-bit unsigned `SHR`.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: 63b2a6f814 -->
<!-- anki-id: 1796871505044 -->
Q: [T2 Tricks & Traps] What arithmetic operations do `x << k` and `x >> k` perform, and what is the Python vs C trap with `<<`?
A: `x << k` multiplies by $2^k$; `x >> k` divides by $2^k$ (floor division). Trap: C truncates to fixed width (8/32/64 bits), while Python integers grow infinitely unless explicitly masked (e.g., `& 0xFF`).
Extra: When porting a C crypto/hash routine (like CRC32, RC4, or MurmurHash) to Python, ALWAYS apply `& 0xFF`, `& 0xFFFFFFFF`, or `& 0xFFFFFFFFFFFFFFFF` after every left shift or addition.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: 537e464292 -->
<!-- anki-id: 1796871505177 -->
Q: [T3 Production] Mentally decode the hex bytes `43 54 46 7b` to ASCII.
A: `CTF{`
Extra: `0x43` = `'A'`+2 = `'C'`; `0x54` = `0x40`+20 = `'T'`; `0x46` = `'A'`+5 = `'F'`; `0x7b` = `'{'`.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: 39cf6c6ace -->
<!-- anki-id: 1796871505321 -->
Q: [T3 Production] Mentally decode the hex bytes `66 6c 61 67` to ASCII.
A: `flag`
Extra: `0x66` = `0x60`+6 = `'f'`; `0x6c` = `0x60`+12 = `'l'`; `0x61` = `0x60`+1 = `'a'`; `0x67` = `0x60`+7 = `'g'`. High nibble `6` immediately signals lowercase `a`–`o`.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: 481893c899 -->
<!-- anki-id: 1796871505443 -->
Q: [T3 Production] Convert the 32-bit integer `0x41424344` into Little-Endian memory bytes and the resulting 4-char ASCII string.
A: Bytes: `44 43 42 41` -> ASCII string: `"DCBA"`.
Extra: LSB `0x44` (`'D'`) goes to the lowest address first, followed by `0x43` (`'C'`), `0x42` (`'B'`), `0x41` (`'A'`). Classic x86 GDB trap: `mov eax, 0x41424344` pushes `"DCBA"`, not `"ABCD"`.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: ab4c2c434e -->
<!-- anki-id: 1796871505567 -->
Q: [T3 Production] Extract bit 3 (0-indexed from LSB) of `0x29`.
A: `1`.
Extra: Convert nibbles to binary: `0x2` = `0010`, `0x9` = `1001` -> `0010 1001`. Counting from right (bit 0 = `1`, bit 1 = `0`, bit 2 = `0`, bit 3 = `1`), bit 3 is `1`. Equivalently: `(0x29 >> 3) & 1 == 5 & 1 == 1`.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: ba8ab3c65a -->
<!-- anki-id: 1796871505704 -->
Q: [T3 Production] Compute `(0x81 << 1) & 0xFF` in hex.
A: `0x02`.
Extra: `0x81` = `1000 0001`. Shifting left by 1 gives `1 0000 0010` (`0x102`). Masking with `& 0xFF` drops the overflow bit (`0x100`), leaving `0x02`.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: 7211779b94 -->
<!-- anki-id: 1796871505834 -->
Q: [T3 Production] Using bitwise math, convert `'G'` (`0x47`) to lowercase `'g'` in hex.
A: `0x67` (`0x47 ^ 0x20` or `0x47 | 0x20`).
Extra: Flipping bit 5 adds `0x20` to the high nibble (`4` -> `6`) while leaving the low nibble (`7`) untouched.
---
<!-- anki-mod: 1796871505 -->
<!-- anki-hash: ed26e8c4f5 -->
<!-- anki-id: 1796871505956 -->
Q: [T3 Production] Compute the 8-bit two's complement representation of `-5` (`-0x05`) in hex.
A: `0xFB`.
Extra: Method 1 (shortcut): `0x100 - 0x05 = 0xFB`. Method 2 (bitwise): `0x05` = `0000 0101` -> invert `1111 1010` (`0xFA`) -> add 1 = `1111 1011` (`0xFB`).
---
<!-- anki-mod: 1796871506 -->
<!-- anki-hash: dfa1d29bc9 -->
<!-- anki-id: 1796871506103 -->
Q: [T3 Production] Convert the 16-bit Big-Endian network port `0x01BB` to decimal.
A: `443` (HTTPS).
Extra: `0x0100` = 256; `0xB0` = $11 \times 16 = 176$; `0x0B` = 11. Total: $256 + 176 + 11 = 443$. Other handy ports in hex: `0x0050` = 80 (HTTP), `0x0016` = 22 (SSH), `0x0035` = 53 (DNS).
