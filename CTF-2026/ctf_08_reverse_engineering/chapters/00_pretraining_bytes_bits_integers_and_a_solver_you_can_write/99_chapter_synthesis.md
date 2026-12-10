## Chapter 0 Synthesis: Pretraining: Bytes, Bits, Integers and a Solver You Can Write

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    B["Byte: 8 bits, value 0 to 255"]
    H["Two hex digits"]
    A["ASCII character"]
    X["Bit operations: XOR, shift, rotate"]
    K["XOR involution and key recovery"]
    W["Fixed width: keep x mod 2^n"]
    S["Signed or unsigned reading"]
    L["Little-endian multi-byte layout"]
    C["C string: bytes plus 0x00"]
    P["Pointers, argv, argc"]
    R["Checker: input, length, per-byte transform, compare"]
    I["Python solver: invert steps in reverse order"]
    V["Verify: f(inv(t)) == t"]

    B -->|"is written as"| H
    B -->|"may be read as"| A
    B -->|"is transformed by"| X
    X -->|"a ^ k ^ k == a"| K
    B -->|"has a fixed size, so"| W
    W -->|"bits carry no sign, so code chooses"| S
    W -->|"several bytes need an order"| L
    B -->|"stored in sequence"| C
    C -->|"is reached through an address"| P
    P -->|"delivers the input to"| R
    X -->|"supplies the transforms in"| R
    W -->|"makes arithmetic wrap in"| R
    L -->|"decides target byte order in"| R
    K -->|"undoes the XOR step in"| I
    R -->|"is inverted by"| I
    W -->|"requires & 0xFF in"| I
    I -->|"is proved by"| V
    V -->|"printable result is read as"| A
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode |
| --- | --- | --- | --- |
| Hex `31` vs decimal 31 | **A: hex.** The digits come from a dump or follow `0x`. Value is 49. | **B: decimal.** The source says it is a decimal number. Value is 31. | Every later byte decodes wrongly. |
| Character `'1'` vs number 1 | **A: `0x31`.** The data is typed text. | **B: `0x01`.** The data is a raw integer. | A comparison or XOR uses the wrong byte. |
| Rotate vs shift | **A: rotate.** Bits leaving one end re-enter at the other. | **B: shift.** Bits leaving the end are discarded. | Undoing a rotate with a shift loses bits. |
| XOR vs AND / OR | **A: XOR.** Apply the same key again to undo it. | **B: AND / OR.** Information may be destroyed, so reason about all candidate inputs. | Treating a mask as reversible. |
| Undo XOR vs undo ADD | **A: XOR** with the same value. | **B: subtract**, then `& 0xFF`. | Using XOR to undo an addition, or forgetting the wrap. |
| Unsigned vs signed reading | **A: unsigned.** Value is $u$. | **B: signed.** Value is $u - 2^n$ if the top bit is 1. | `0xFF` is 255 in one reading and $-1$ in the other. |
| Written integer vs memory order | **A: written order** for a constant in source or decompiler output. | **B: little-endian order** for the bytes in memory. | Reversing hex digits instead of byte pairs. |
| `strlen` vs storage size | **A: `strlen`** counts bytes before the first `0x00`. | **B: storage** counts every reserved byte, including the terminator. | An embedded zero hides the rest of the data. |
| Pointer `p` vs `*p` | **A: `p`** is the address. | **B: `*p`** is the byte stored there. | Expecting a stable address, or reading it as text. |
| `argc` vs `strlen(argv[1])` | **A: `argc`** counts arguments, including the program name. | **B: `strlen`** counts bytes in one argument. | Unquoted spaces split one input into several. |
| Python integer vs `uint8_t` | **A: Python** grows without limit. | **B: `uint8_t`** keeps $x \bmod 256$. | The solver and the program disagree after an overflow. |
| Invert vs brute-force | **A: invert** when each step can be undone and the constants are known. | **B: brute-force** when the unknown is small, such as a one-byte key. | A weak predicate leaves many false candidates. |

### Interleaved Practice Set

> [!question] Problem 1: The dump that looks like text  
> A file holds a 4-byte unsigned little-endian length, followed by that many bytes XORed with a one-byte key. You know the first plaintext character is `s`.
>
> 
>
```plaintext
00000000: 05 00 00 00 38 3f 2a 28 20                       ....8?*(
```
>
> Find the length, the key and the plaintext. Explain why the right-hand column does not give you the answer.

> [!check]- Answer & Why
>
> - **Length:** the bytes `05 00 00 00` are `0x00000005`, which is 5. Reading them in written order gives `0x05000000`, far larger than the file.
> - **Key:** $k = c \oplus p$, so `0x38 ^ 0x73 = 0x4B`.
> - **Plaintext:** XOR `38 3f 2a 28 20` with `0x4B` to get `73 74 61 63 6b`, which is `stack`.
>
> 
>
```python
import struct
data = bytes.fromhex("05000000383f2a2820")
n = struct.unpack("<I", data[:4])[0]
body = data[4:4 + n]
key = body[0] ^ ord("s")
print(n, hex(key), bytes(b ^ key for b in body))
# 5 0x4b b'stack'
```
>
> **Why:** the character column only shows how each stored byte looks as ASCII. Printable bytes can still be encoded. The final `20` is a real data byte (a space in that column), not padding.

> [!question] Problem 2: Four bytes through a rotate
>
> 
>
```c
#include <stdio.h>
#include <string.h>
#include <stdint.h>

int main(int argc, char **argv) {
    uint8_t want[4] = {0x23, 0x11, 0x33, 0x51};
    if (argc != 2 || strlen(argv[1]) != 4) return 1;
    for (int i = 0; i < 4; i++) {
        uint8_t c = argv[1][i];
        c = (uint8_t)((c << 3) | (c >> 5));
        c = (uint8_t)(c + 0x90);
        if (c != want[i]) return 1;
    }
    puts("ok");
    return 0;
}
```
>
> Find the accepted input. Then say what goes wrong if your inverse uses only `>> 3`.

> [!check]- Answer & Why  
> The program rotates left by 3, then adds `0x90`. Undo in reverse order: subtract `0x90` with a wrap, then rotate right by 3.
>
> 
>
```python
want = [0x23, 0x11, 0x33, 0x51]

def fwd(c):
    c = ((c << 3) | (c >> 5)) & 0xFF
    return (c + 0x90) & 0xFF

def inv(t):
    t = (t - 0x90) & 0xFF
    return ((t >> 3) | (t << 5)) & 0xFF

plain = [inv(t) for t in want]
assert [fwd(c) for c in plain] == want
print(bytes(plain).decode())  # r0t8
```
>
> For the first byte, `(0x23 - 0x90) & 0xFF = 0x93`, and rotating `10010011` right by 3 gives `01110010 = 0x72 = 'r'`.
>
> **Why the shift fails:** `0x93 >> 3` is `0x12`. The three low bits `011` are discarded instead of moving to the top.

> [!question] Problem 3: A four-character rule
>
> 
>
```c
#include <stdio.h>
#include <string.h>
#include <stdint.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    uint8_t n = strlen(argv[1]);
    if (n != 4) { puts("bad length"); return 1; }
    puts("length ok");
    return 0;
}
```
>
> What happens for inputs of length 4, 5 and 260? What happens for `./chk ab cd`? Which one line would you change?

> [!check]- Answer & Why
>
| Run | Result | Reason |
| --- | --- | --- |
| Length 4 | `length ok` | $4 \bmod 256 = 4$ |
| Length 5 | `bad length` | $5 \bmod 256 = 5$ |
| Length 260 | `length ok` | $260 \bmod 256 = 4$ |
| `./chk ab cd` | No output, exit status 2 | The shell passes two arguments, so `argc` is 3 |
>
> Every length of the form $4 + 256m$ passes. Change the declaration to `size_t n = strlen(argv[1]);`.
>
> **Why:** `strlen` counts correctly, but storing its result in 8 bits silently drops the higher bits. This program only misjudges the length. It copies nothing, so this code alone does not corrupt memory.

> [!question] Problem 4: The string that shrank
>
> 
>
```c
#include <stdio.h>
#include <string.h>

int main(void) {
    char s[] = "CTF{A}";
    for (int i = 0; i < 6; i++) s[i] ^= 0x41;
    printf("%zu %zu\n", strlen(s), sizeof s);
    for (size_t i = 0; i < strlen(s); i++) s[i] ^= 0x41;
    printf("%s %zu\n", s, strlen(s));
}
```
>
> Predict both output lines. The key is the same in both loops, so why is the original not restored?

> [!check]- Answer & Why
>
> 
>
```plaintext
4 7
CTF{ 4
```
>
> After the first loop the storage is `02 15 07 3a 00 3c 00`. The character `A` is `0x41`, so `0x41 ^ 0x41 = 0x00`. That zero now acts as a terminator.
>
> - `strlen(s)` is 4, while `sizeof s` is still 7.
> - The second loop decodes only indexes 0 to 3 and stops at the embedded zero.
>
> **Why:** the XOR involution still holds, but the loop never applies it to the last two bytes. Use the known data length, `i < 6`, for binary data. `strlen` is only meaningful when `0x00` marks the end.

### Novel Transfer Challenge

> [!question] The chained lock  
> A toy challenge binary models a door lock. Unlike the earlier checkers, each output byte feeds into the next one, and the target is shown as two 32-bit integers. It runs on a little-endian machine.
>
> 
>
```c
#include <stdio.h>
#include <string.h>
#include <stdint.h>

int main(int argc, char **argv) {
    uint32_t want[2] = {0xa2ae98ff, 0x7e0394d0};
    uint8_t out[8];
    uint8_t prev = 0x9c;
    if (argc != 2 || strlen(argv[1]) != 8) return 1;
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)(((uint8_t)argv[1][i] ^ prev) + i);
        prev = out[i];
    }
    if (memcmp(out, want, 8) != 0) return 1;
    puts("unlocked");
    return 0;
}
```
>
> Write a solver from a blank file and recover the input. State the target bytes in memory order, what `prev` is at each step of the inverse, and how you prove the answer.

> [!check]- Answer & Why  
> **1. Lay out the target.** Split each integer into byte pairs and reverse the pairs:
>
> 
>
```plaintext
ff 98 ae a2 d0 94 03 7e
```
>
> **2. Read the forward step.**
>
> $$
> out_i = ((in_i \oplus prev_i) + i) \bmod 256
> $$
>
> Here $prev_0 = \texttt{0x9c}$ and $prev_i = out_{i-1}$.
>
> **3. Invert it.** Subtract first, then XOR:
>
> $$
> in_i = ((out_i - i) \bmod 256) \oplus prev_i
> $$
>
> `prev` is the previous **target** byte, not the previous recovered character. All target bytes are already known, so no guessing is needed.
>
> **4. Solve and verify.**
>
> 
>
```python
import struct

target = struct.pack("<II", 0xa2ae98ff, 0x7e0394d0)

def fwd(text):
    prev, out = 0x9C, []
    for i, c in enumerate(text):
        prev = ((c ^ prev) + i) & 0xFF
        out.append(prev)
    return bytes(out)

def inv(t):
    prev, out = 0x9C, []
    for i, b in enumerate(t):
        out.append(((b - i) & 0xFF) ^ prev)
        prev = b
    return bytes(out)

answer = inv(target)
assert fwd(answer) == target
print(target.hex(" "))   # ff 98 ae a2 d0 94 03 7e
print(answer.decode())   # ch41n_it
```
>
> **Check the wrap by hand at index 6:** the input is `i` (`0x69`) and `prev` is `0x94`. Then `0x69 ^ 0x94 = 0xFD`, and `0xFD + 6 = 0x103`, which is stored as `0x03`. The inverse computes `(0x03 - 6) & 0xFF = 0xFD`, then `0xFD ^ 0x94 = 0x69`.
>
> **Synthesis across units:**
>
> - **Hex and ASCII:** turns recovered bytes into the input.
> - **XOR:** the same `prev` cancels itself.
> - **Fixed width and little-endian:** explain the wrap and the target order.
> - **C strings and `argv`:** fix the input at exactly 8 bytes in one argument.
> - **Solver:** reverses the operation order and checks the result with the forward function.
>
> **If your answer is garbage:** print the first target byte. It must be `ff`. If it is `a2`, you kept the written order. If only the first character is right, check which value you assign to `prev`. Brute force over $95^8$ inputs is unnecessary.
