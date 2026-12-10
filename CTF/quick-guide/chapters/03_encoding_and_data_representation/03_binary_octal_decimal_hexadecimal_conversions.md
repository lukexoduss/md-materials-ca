## Binary, Octal, Decimal, Hexadecimal Conversions

### The Concept: Positional Numeral Systems

All positional numeral systems share the same underlying structure. A number written in base $N$ represents a sum of powers of $N$, where each digit $d_i$ is in the range $[0, N-1]$:

$$V = \sum_{i=0}^{n-1} d_i \cdot N^i$$

The four systems used in computing differ only in $N$:

| System | Base | Digits | Bits per digit |
|---|---|---|---|
| Binary | 2 | `0–1` | 1 |
| Octal | 8 | `0–7` | 3 |
| Decimal | 10 | `0–9` | ~3.32 |
| Hexadecimal | 16 | `0–9, A–F` | 4 |

Binary, octal, and hexadecimal are **power-of-2 bases** ($2^1$, $2^3$, $2^4$). This makes conversion between them purely mechanical — no arithmetic required, only digit grouping. Decimal is not a power of 2, so conversions to/from decimal require actual division or multiplication.

---

### Why These Four Systems Exist in Computing

**Binary** is the native language of digital hardware. A transistor is either on (1) or off (0). All computation, memory, and storage operates in binary at the physical level.

**Octal** maps cleanly onto 3-bit groups. It was dominant in PDP-era systems (Unix permissions survive as its most visible legacy). Each octal digit is exactly 3 bits.

**Hexadecimal** maps onto 4-bit groups (nibbles). One byte = exactly 2 hex digits. This makes hex the universal human-readable representation of binary data — memory dumps, machine code, file headers, color values, and network addresses are all displayed in hex.

**Decimal** is the human counting system. CPUs contain dedicated instructions (BCD — Binary-Coded Decimal) to handle it, because converting for human output is otherwise expensive.

---

### Bit Grouping: The Core Insight

Because $8 = 2^3$ and $16 = 2^4$, converting between binary and octal/hex requires only grouping bits — no arithmetic whatsoever.

**Binary ↔ Hex:** Group bits in fours from the right.

```
Binary:  1010 1111 0011 0001
Hex:      A    F    3    1
→ 0xAF31
```

**Binary ↔ Octal:** Group bits in threes from the right.

```
Binary:  001 010 111 100 110 001
Octal:    1   2   7   4   6   1
→ 0o127461
```

Padding with leading zeros to complete the leftmost group is valid and necessary.

---

### Conversion Reference Table

Memorizing 0–15 in all four bases is a genuine CTF skill. Hex digit recognition becomes instant pattern-matching during reversing.

| Decimal | Binary | Octal | Hex |
| ------- | ------ | ----- | --- |
| 0       | 0000   | 0     | 0   |
| 1       | 0001   | 1     | 1   |
| 2       | 0010   | 2     | 2   |
| 3       | 0011   | 3     | 3   |
| 4       | 0100   | 4     | 4   |
| 5       | 0101   | 5     | 5   |
| 6       | 0110   | 6     | 6   |
| 7       | 0111   | 7     | 7   |
| 8       | 1000   | 10    | 8   |
| 9       | 1001   | 11    | 9   |
| 10      | 1010   | 12    | A   |
| 11      | 1011   | 13    | B   |
| 12      | 1100   | 14    | C   |
| 13      | 1101   | 15    | D   |
| 14      | 1110   | 16    | E   |
| 15      | 1111   | 17    | F   |

---

### Decimal → Any Base: Repeated Division

To convert a decimal integer to base $N$: divide by $N$ repeatedly, collect remainders in reverse order.

**Example: 233 → Binary**

$$233 \div 2 = 116 \text{ R } 1$$
$$116 \div 2 = 58 \text{ R } 0$$
$$58 \div 2 = 29 \text{ R } 0$$
$$29 \div 2 = 14 \text{ R } 1$$
$$14 \div 2 = 7 \text{ R } 0$$
$$7 \div 2 = 3 \text{ R } 1$$
$$3 \div 2 = 1 \text{ R } 1$$
$$1 \div 2 = 0 \text{ R } 1$$

Read remainders bottom to top: $11101001_2$ = `0xE9` = `0o351`

**Example: 233 → Hex**

$$233 \div 16 = 14 \text{ R } 9$$
$$14 \div 16 = 0 \text{ R } 14 \text{ (= E)}$$

Read bottom to top: `E9` → `0xE9` ✓

---

### Any Base → Decimal: Positional Expansion

Multiply each digit by its positional power and sum.

**Example: Binary $11101001_2$ → Decimal**

$$1 \cdot 2^7 + 1 \cdot 2^6 + 1 \cdot 2^5 + 0 \cdot 2^4 + 1 \cdot 2^3 + 0 \cdot 2^2 + 0 \cdot 2^1 + 1 \cdot 2^0$$
$$= 128 + 64 + 32 + 0 + 8 + 0 + 0 + 1 = 233$$

**Example: Hex `3F8` → Decimal**

$$3 \cdot 16^2 + 15 \cdot 16^1 + 8 \cdot 16^0 = 768 + 240 + 8 = 1016$$

---

### Direct Binary ↔ Hex (No Decimal Step)

This is the fastest path and the one used mentally during CTF reversing. Each hex digit maps to exactly 4 bits. Work right to left, group in fours.

**Binary → Hex:**

```
10111100 11010001
1011 1100 1101 0001
 B    C    D    1
→ 0xBCD1
```

**Hex → Binary:**

```
0x5A9F
5    A    9    F
0101 1010 1001 1111
→ 0101101010011111
```

No intermediate decimal. No arithmetic. This should become reflex.

---

### Direct Binary ↔ Octal

Same principle, group in threes.

**Binary → Octal:**

```
10 111 100 110 100 01
(pad left to complete groups)
010 111 100 110 100 001
 2   7   4   6   4   1
→ 0o274641
```

**Octal → Binary:**

```
0o357
3   5   7
011 101 111
→ 011101111
```

---

### Hex ↔ Octal (Via Binary)

There is no clean direct mapping between hex and octal because $3$ and $4$ share no common factor other than 1. The practical path is always: hex → binary → octal (or reverse).

**Example: `0xAC` → Octal**

```
0xAC
A    C
1010 1100   ← binary
010 101 100  ← regroup in threes (pad left)
 2   5   4
→ 0o254
```

Verify: $2 \cdot 64 + 5 \cdot 8 + 4 = 128 + 40 + 4 = 172 = 0xAC$ ✓

---

### Signed Integers: Two's Complement

CTF reversing and binary exploitation require understanding how negative numbers are represented. Two's complement is the universal standard on modern architectures.

For an $n$-bit signed integer, the value of a bit pattern $b$ is:

$$V = -b_{n-1} \cdot 2^{n-1} + \sum_{i=0}^{n-2} b_i \cdot 2^i$$

The most significant bit is the **sign bit** — it contributes its value as negative.

**Example: `0xFF` as unsigned vs signed (8-bit)**

- Unsigned: $255$
- Signed: $-1$ (the bit pattern `11111111`)

Computing two's complement of a value $x$: flip all bits, add 1.

```
x  = 00000101  (5)
~x = 11111010
+1 = 11111011  (-5 in two's complement)
```

**Why this matters in CTF:**

- Integer overflow bugs: `0x7FFFFFFF + 1 = 0x80000000` — jumps from max positive to min negative
- Type confusion: a value treated as unsigned `0xFF` = 255, as signed = -1
- Comparison bypasses: `if (len < MAX)` where `len` is signed and attacker supplies -1

---

### Floating Point: Brief Orientation

IEEE 754 single-precision (32-bit) layout:

```
[S][EEEEEEEE][FFFFFFFFFFFFFFFFFFFFFFF]
 1     8                23
```

$$V = (-1)^S \times 1.F \times 2^{E - 127}$$

**CTF relevance:** Floating-point bit patterns appear in reversing challenges where values are stored as floats but compared bitwise, or where NaN/Inf values are used as sentinels. Recognizing the hex `0x7F800000` (infinity) or `0x3F800000` (1.0) is useful.

```python
import struct
# Hex pattern → float
struct.unpack('f', bytes.fromhex('3f800000'))
# → (1.0,)

# Float → hex
struct.pack('f', 1.0).hex()
# → '3f800000'
```

---

### Python: All Conversions in Practice

Python's integer type natively handles arbitrary-precision integers in any base. This is the fastest environment for CTF conversion work.

```python
# Literal notation
x = 0b11101001   # binary literal
y = 0o351        # octal literal
z = 0xE9         # hex literal
# All three equal 233

# int() with base argument
int('11101001', 2)   # binary string → int: 233
int('351', 8)        # octal string → int: 233
int('E9', 16)        # hex string → int: 233
int('E9', 0)         # auto-detect base from prefix (0x/0o/0b)

# int → string representations
bin(233)    # '0b11101001'
oct(233)    # '0o351'
hex(233)    # '0xe9'

# Strip prefix
bin(233)[2:]   # '11101001'
hex(233)[2:]   # 'e9'

# Zero-padded to fixed width
format(233, '08b')   # '11101001'   (8-bit binary)
format(233, '04x')   # '00e9'       (4-digit hex, lowercase)
format(233, '04X')   # '00E9'       (uppercase)
f'{233:08b}'         # f-string equivalent

# Bytes ↔ int
int.from_bytes(b'\xE9', 'big')         # 233
(233).to_bytes(1, 'big')               # b'\xe9'

# Multi-byte big-endian
int.from_bytes(b'\xDE\xAD\xBE\xEF', 'big')    # 3735928559
int.from_bytes(b'\xDE\xAD\xBE\xEF', 'little') # 4022250974
```

---

### Shell: Conversion One-Liners

```bash
# Decimal → hex
printf '%x\n' 233
# e9

# Decimal → octal
printf '%o\n' 233
# 351

# Decimal → binary (no printf native; use Python or bc)
python3 -c "print(bin(233)[2:])"
# 11101001

# Hex → decimal
printf '%d\n' 0xE9
# 233

# Using bc (arbitrary base arithmetic)
echo "obase=2; 233" | bc       # decimal → binary
echo "obase=16; 233" | bc      # decimal → hex (uppercase output)
echo "ibase=16; E9" | bc       # hex → decimal (input MUST be uppercase)
echo "ibase=2; obase=16; 11101001" | bc  # binary → hex

# ibase and obase must both be set when converting between non-decimal bases
# Set ibase last when both differ, or use the order: obase first, then ibase
echo "obase=8; ibase=16; E9" | bc   # hex → octal: 351
```

**Important:** In `bc`, when setting both `ibase` and `obase`, always set `obase` first. If `ibase` is set first, subsequent numeric literals (including the `obase` assignment) are interpreted in the new `ibase`.

---

### CTF Recognition Patterns

**Identifying the base of an unknown string:**

```
Only 0 and 1                    → binary (or Base2 encoding)
Only 0–7                        → octal
Only 0–9                        → decimal
0–9 and A–F (or a–f)            → hexadecimal
Prefixed 0x                     → hex
Prefixed 0o or 0 (in C/Python)  → octal
Prefixed 0b                     → binary
```

**Common hex patterns in CTF:**

```
7f 45 4c 46  → ELF header (Linux executable)
ff d8 ff     → JPEG
89 50 4e 47  → PNG
50 4b 03 04  → ZIP
25 50 44 46  → PDF
```

**Powers of 2 worth memorizing:**

| $2^n$ | Value | Hex |
|---|---|---|
| 8 | 256 | 0x100 |
| 16 | 65536 | 0x10000 |
| 31 | 2147483648 | 0x80000000 |
| 32 | 4294967296 | 0x100000000 |
| 63 | 9223372036854775808 | 0x8000000000000000 |
| 64 | 18446744073709551616 | 0x10000000000000000 |

$2^{31}$ and $2^{63}$ are critical: they are the minimum values of signed 32-bit and 64-bit integers respectively, and overflow targets in binary exploitation.

---

### Worked CTF Examples

**Example 1 — Obfuscated decimal array:**

Challenge provides: `102 108 97 103 123 98 97 115 101 115 125`

```python
print(''.join(chr(x) for x in [102,108,97,103,123,98,97,115,101,115,125]))
# flag{bases}
```

These are ASCII decimal values. Decimal arrays of plausible ASCII range (32–126) are a reliable pattern.

**Example 2 — Binary string:**

Challenge: `01100110 01101100 01100001 01100111 01111011 01100010 00110010 01111101`

```python
s = "01100110 01101100 01100001 01100111 01111011 01100010 00110010 01111101"
print(''.join(chr(int(b, 2)) for b in s.split()))
# flag{b2}
```

**Example 3 — Hex with endianness:**

Disassembler shows: `mov eax, 0x7b67616c` (little-endian 32-bit push)

```python
import struct
val = 0x7b67616c
print(struct.pack('<I', val))   # little-endian unpack
# b'lag{'
# The actual string is stored reversed: 0x6c 0x61 0x67 0x7b = 'lag{'
# Full value needs more bytes; this is partial flag recognition
```

**Example 4 — Unix file permissions:**

Permission string: `rwxr-xr--` appears in a forensics challenge asking for the octal value.

```
rwx r-x r--
111 101 100
 7   5   4
→ 0754
```

---

### Endianness and Base Representation

Endianness affects how multi-byte values are stored in memory, not how individual bytes are represented in hex — a distinction CTF challenges frequently exploit.

```
Value: 0xDEADBEEF (32-bit)

Big-endian (network order):    DE AD BE EF  ← most significant byte first
Little-endian (x86):           EF BE AD DE  ← least significant byte first
```

When reading a memory dump or packet capture, the byte order determines how you reconstruct the integer value. `struct.unpack` with `>` (big) or `<` (little) handles this:

```python
import struct
data = bytes.fromhex('EFBEADDE')
struct.unpack('<I', data)   # little-endian: (0xDEADBEEF,) = 3735928559
struct.unpack('>I', data)   # big-endian:    (0xEFBEADDE,) = 4022250974
```

---

**Related Topics**

- ASCII and Unicode code points — decimal/hex values of characters, Latin-1 range, UTF-8 encoding
- Bitwise operations (AND, OR, XOR, shifts) — arithmetic in binary, masking, flag extraction
- Two's complement arithmetic and integer overflow — signed/unsigned confusion in exploit development
- IEEE 754 floating point — reversing challenges involving float bit manipulation
- Endianness in binary exploitation — struct packing, network byte order, ELF/PE field parsing
- BCD (Binary-Coded Decimal) — digit-by-digit decimal storage in legacy/embedded CTF challenges
- Python `struct` module — packing and unpacking multi-byte integer fields from binary data
- CRC and checksum arithmetic — modular arithmetic over binary representations