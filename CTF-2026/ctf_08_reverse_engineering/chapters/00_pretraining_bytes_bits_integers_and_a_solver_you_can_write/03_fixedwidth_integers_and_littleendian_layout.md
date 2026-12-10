## Fixed-Width Integers and Little-Endian Layout

### Advance Organizer

Every number you will meet in this course is a **fixed-width integer**: a value stored in a box that holds exactly $n$ bits, with $n$ = 8, 16, 32 or 64. That includes values in a debugger's registers, bytes in a hex dump, and numbers in a decompiler listing. Two facts decide whether you read them correctly:

1. What happens when arithmetic produces a result that does not fit in the box (**wraparound**).
2. What a bit pattern *means* (**unsigned vs signed**) and in what order a multi-byte value's bytes are laid into memory (**little-endian**).

Refresher from earlier units: a byte is 8 bits written as two hex digits (it01), and AND/OR/XOR act bytewise (it02).

Three terms, taught once:

- **Register:** a small named box inside the CPU that holds one fixed-width value.
- **Memory:** a long row of one-byte slots. Each slot has a number, its **address**, and the lowest address comes first.
- **Shorthand:** `u32` means unsigned 32-bit, `i32` means signed 32-bit, and likewise `u8` and `i8`.

**Real artifacts used here** (all retired and public):

| Artifact | Used for |
| --- | --- |
| FAA Airworthiness Directive 2015-09-07 (80 FR 24789, 1 May 2015, since superseded by AD 2018-20-15) | Wraparound and sign flip |
| picoCTF 2024 General Skills, `endianness` (retired into picoGym) | Byte order in practice |
| picoCTF 2024 Forensics, `endianness-v2` | Exit Check transfer |

No decompiler output appears in this unit. Later units show you decompiler listings only after you have traced the same event by hand, and this unit is that hand-trace skill.

**Timebox (novice): 45 min.** Spend about 10 on the organizer and prediction, 15 on the worked examples, 10 on misconceptions and contrasting cases, and 10 on the Exit Check. **Stop and re-triage if** you are still *guessing* byte order after 3 examples. Switch to the mechanical recipe in Worked Example 2 instead of trying more guesses.

**Lab setup.** Base image `debian:12` (bookworm), packages `python3` (bookworm ships 3.11.x) and `xxd`.

```bash
docker run --rm -it debian:12 bash
apt-get update && apt-get install -y python3 xxd
python3 --version; xxd -v
```

Record your own versions. Outputs in this unit were reproduced in a Linux sandbox (Ubuntu 24.04, Python 3.12.3, `xxd 2023-10-25`), not on bookworm itself. They are fixed by the format definitions, so yours should match byte for byte. If they do not, stop and find out why before going on.

> [!question] Entry Prediction  
> Commit to answers before reading on; guessing is the point.  
> (a) The 32-bit value `0xDEADBEEF` is stored in memory. Write its four bytes in memory order, lowest address first.  
> (b) In a 32-bit box, what does `0xFFFFFFFF + 1` become?  
> (c) The 32-bit pattern `0xFFFFFFFE` is read as a *signed* number. What is it?

> [!check]- Answer & Why  
> (a) `ef be ad de`. The least significant byte (`EF`, the rightmost pair) goes at the lowest address. (b) `0x00000000`. The true sum `0x100000000` needs 33 bits, and the box silently keeps only the low 32. (c) `-2`. The top bit is 1, so you subtract $2^{32}$: $4294967294 - 4294967296 = -2$. If you got any wrong, that is expected. The rest of the unit derives each answer so you stop guessing.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the odometer.** A 5-digit car odometer showing `99999` rolls to `00000` on the next kilometre. It does not raise an error and it does not grow a sixth digit. A byte is an odometer with 8 binary digits: `0xFF + 1` rolls to `0x00`.

**Representational: all 8-bit patterns that matter.**

| Hex | Bits | Unsigned (`u8`) | Signed (`i8`) |
| --- | --- | --- | --- |
| `00` | `0000 0000` | 0 | 0 |
| `7F` | `0111 1111` | 127 | 127 |
| `80` | `1000 0000` | 128 | -128 |
| `FE` | `1111 1110` | 254 | -2 |
| `FF` | `1111 1111` | 255 | -1 |

Reading down the table: the bit patterns never change, only the *reading* does. Patterns starting with a 1 bit are read as negative in the signed column.

**Abstract: the two rules.** For an $n$-bit box holding true result $x$:

$$
\text{stored} = x \bmod 2^{n}
$$

Equivalently, AND with the mask $2^{n}-1$, which is the bitwise operation you already know. For a stored pattern with unsigned value $u$, the signed reading $s$ is:

$$
s = \begin{cases} u & \text{top bit is } 0 \\ u - 2^{n} & \text{top bit is } 1 \end{cases}
$$

This gives the range $-2^{n-1} \le s \le 2^{n-1}-1$. For $n=32$ that is $-2147483648$ to $2147483647$.

**Why that signed rule and not another?** Because $-2$ must be the pattern that adds to $2$ and gives $0$. Check: `0xFFFFFFFE + 2 = 0x100000000`, and the wrap rule drops the 33rd bit, leaving `0`. So "negative" is simply "the pattern that wraps back to zero".

### Worked Example 1: The Counter That Overflowed (FAA AD 2015-09-07)

**Artifact and trigger.** The directive says a Boeing 787's generator control units contain a software counter that overflows after 248 days of continuous power, and the generators then enter failsafe mode. The trigger is a **suspiciously specific time limit**. A limit like that usually means a counter hit a power of two.

**Decision: which counter?** The FAA text gives only "248 days". It states neither width nor tick rate.

- Try 100 ticks per second and a 32-bit signed box: $2^{31}/100/86400 \approx 248.55$ days. That matches.
- Rejected: unsigned 32-bit at 100 ticks per second, which would last $\approx 497.10$ days, double what the directive says.
- Not separable from the days alone: unsigned 32-bit at 200 ticks per second gives 248.55 days too. [Inference] The 32-bit signed, 100 Hz reading is a plausible match, not a documented fact.

**Hand trace of a 32-bit signed counter.** Computed by hand, no tool run yet.

| Line | Operation | Register after | Carry out of bit 32? | Unsigned | Signed |
| --- | --- | --- | --- | --- | --- |
| 1 | counter holds | `7FFFFFFE` | – | 2147483646 | 2147483646 |
| 2 | counter ← counter + 1 | `7FFFFFFF` | no | 2147483647 | 2147483647 |
| 3 | counter ← counter + 1 | `80000000` | no | 2147483648 | -2147483648 |

Line-by-line annotation:

1. The top hex digit is `7` (`0111`), so the top bit is 0 and both readings agree.
2. `7FFFFFFF` is the largest positive `i32`, $2^{31}-1$. It still fits and the readings still agree.
3. The sum is `0x80000000`, which still fits in 32 bits, so **no bits were dropped**. The top bit became 1, and the signed rule gives $2147483648 - 4294967296 = -2147483648$. The "overflow" here is a sign flip of the reading, not lost bits. The unsigned wrap happens later, at `0xFFFFFFFF + 1`.

**Verify.** Base `debian:12`, `python3`:

```bash
python3 -c "import ctypes; print(ctypes.c_int32(0x7FFFFFFE + 2).value); print(2**31/100/86400)"
```

Observed:

```
-2147483648
248.55134814814815
```

(`ctypes.c_int32(n).value` is what a C-style signed 32-bit box holds after storing `n`; it truncates silently.)

**Stop and re-triage if** your day count is not near 248.55. The usual slip is dividing by 1000 ticks per second, which gives 24.855 days.

### Worked Example 2: Byte Order on a Real Challenge (picoCTF 2024 `endianness`)

**Artifact and trigger.** The challenge asks for the "little endian" and "big endian" representation of a word served over `nc`. The trigger is the word *endian*. A public writeup shows an instance with the word `qlqvt`; the live service picked a random word per connection.

**Mechanical recipe** (the rule is width-independent, so it works for 5 bytes as well as 4):

1. Convert each character to its ASCII byte: `q`=`71`, `l`=`6c`, `q`=`71`, `v`=`76`, `t`=`74`.
2. Writing the bytes in reading order gives the number `0x716c717674`. That reading order is **big-endian**: most significant byte first.
3. **Little-endian** puts the least significant byte (the rightmost pair) at the lowest address, so reverse the *pairs*: `74 76 71 6c 71`.

```mermaid
flowchart TB
  subgraph W["Number as a human writes it (most significant first)"]
    direction LR
    d4["71"] --- d3["6c"] --- d2["71"] --- d1["76"] --- d0["74"]
  end
  subgraph M["Memory row, lowest address on the left (little-endian)"]
    direction LR
    m0["+0: 74"] --- m1["+1: 76"] --- m2["+2: 71"] --- m3["+3: 6c"] --- m4["+4: 71"]
  end
  d0 -->|"least significant goes to lowest address"| m0
  d1 --> m1
  d2 --> m2
  d3 --> m3
  d4 -->|"most significant goes to highest address"| m4
```

**Verify.** Base `debian:12`, packages `python3` and `xxd`, run under `bash` (not `sh`, which would print the `\x` escapes literally):

```bash
printf 'qlqvt' | xxd -g1
python3 -c "print((0x716c717674).to_bytes(5,'little'), (0x716c717674).to_bytes(5,'big'))"
printf '\x74\x76\x71\x6c\x71' | xxd -g1
```

(`.to_bytes(5,'little')` turns an integer into 5 bytes, least significant first.) Observed:

```
00000000: 71 6c 71 76 74                                   qlqvt
b'tvqlq' b'qlqvt'
00000000: 74 76 71 6c 71                                   tvqlq
```

**Alternatives rejected.**

- Scripting the remote service with pwntools: setup costs more than one word needs.
- Reversing by hand with an ASCII table: fine as a cross-check, but one slip fails the answer.

**Time and trigger to stop.** Budget about 10 minutes. **Stop and re-triage if** your two answers are not exact pair-reversals of each other. That means you reversed hex *digits* instead of *bytes*.

### Faded Examples

> [!question] Faded Example A: layout  
> Value `0x00C0FFEE`, 32-bit, little-endian. Step 1 (given): the bytes in written order are `00 C0 FF EE`. Step 2: which byte is least significant? Step 3: write the four bytes in memory order.

> [!check]- Answer & Why  
> Step 2: `EE`, the rightmost pair. Step 3: `ee ff c0 00`, which is the written order reversed pair by pair. Verified with `struct.pack('<I', 0x00C0FFEE)`, which gives `b'\xee\xff\xc0\x00'`. The leading `00` byte is part of the value, so it lands last in memory.

> [!question] Faded Example B: wrap and sign  
> In an 8-bit box, add `0x90 + 0x90`. Step 1 (given): the true sum is `0x120`, which needs 9 bits. Step 2: what is stored? Step 3: read the stored pattern as `u8`, then as `i8`.

> [!check]- Answer & Why  
> Step 2: drop the 9th bit and keep `0x20`. Step 3: `u8` reads 32, and `i8` also reads 32. Notice that as unsigned the sum was $144+144=288$, and as signed it was $-112+(-112)=-224$. Both wrap to the same 32 because $288-256=32$ and $-224+256=32$. The same adder circuit serves both readings. Only the reading differs, which is why two's complement is used.

### First-Principles Mechanism & Misconceptions

**Wraparound.** An $n$-bit register has $n$ storage cells. The addition circuit produces an $(n+1)$th carry bit, but there is no cell for it. The result is $x \bmod 2^n$ because the dropped bit is the $2^n$ place. Nothing in the hardware stores "an error happened".

**Signedness is not stored.** The bits carry no sign flag. The code that *uses* the value decides whether to read it as `u32` or `i32`, and a dump cannot tell you which.

**Endianness.** Byte order is a convention fixed by the processor family. x86-64 and ARM in its usual Linux configuration are little-endian. Network protocols use big-endian ("network byte order"). One consequence you can verify: `01 00 00 00` read as 1 byte gives 1, and read as 4 bytes also gives 1, because the low byte sits first.

**Boundary conditions.**

- Byte order applies only to values made of several bytes. A single byte has none.
- Bits *inside* a byte are not reversed. `0xEF` stays `EF`, never `FE`.
- Four ASCII bytes are not an integer unless something *treats* them as one. The picoCTF challenge treats the word's bytes as one big number.

**Misconception 1: memory shows bytes in the order a human writes the number.**

> [!question] Predict  
> Python packs `0xDEADBEEF` with `struct.pack('<I', 0xDEADBEEF)` and you view it with `xxd -g1`. What byte order do you expect?

> [!check]- Answer & Why (Refute)  
> If you expected `de ad be ef`, run it. Observed on `debian:12` with `python3` and `xxd`:
>
> 
>
```
$ printf '\xef\xbe\xad\xde' | xxd -g1
00000000: ef be ad de                                      ....
```
>
> Python gives `b'\xef\xbe\xad\xde'` for the little-endian pack and `b'\xde\xad\xbe\xef'` for the big-endian (`'>I'`) pack. The little-endian pack is the one a typical x86 program stores.

**Repair.** In memory order, the *least* significant byte comes first. Always split into byte pairs first, then reverse the pairs.

**Failed path: the named wrong hypothesis.** *Hypothesis H1: "Overflow is loud. The program raises an error, or the number just gets bigger, as Python ints do."* The evidence that kills it comes from three tools in `debian:12` (bash as shipped in bookworm, `python3`):

```bash
bash -c 'echo $((0x7FFFFFFFFFFFFFFF + 1))'
python3 -c "import ctypes; print(0xFFFFFFFF + 1, ctypes.c_uint32(0xFFFFFFFF + 1).value)"
python3 -c "import struct; struct.pack('<I', 2**32)"
```

Observed (last line of the traceback for the third):

```
-9223372036854775808
4294967296 0
struct.error: 'I' format requires 0 <= number <= 4294967295
```

Four tools, four behaviours: bash wraps silently at 64 bits, `ctypes` wraps at the declared width, a plain Python `int` grows, and `struct` refuses. Whether you get an error is a property of the *tool*, not of the arithmetic. The CPU's add does none of those loud things. A compiled C program will confirm this later in the course.

### Contrasting Cases

| Case | Width | Written value | Bytes in memory order | Unsigned | Signed |
| --- | --- | --- | --- | --- | --- |
| A | 32 | `0xDEADBEEF` | `ef be ad de` | 3735928559 | -559038737 |
| B | 32 | `0xFFFFFFFE` | `fe ff ff ff` | 4294967294 | -2 |
| C | 16 | `0x1234` | `34 12` | 4660 | 4660 |
| **Non-example** | 4 ASCII bytes `pico` | n/a | `70 69 63 6f` (not reversed) | as a `u32` it would read 1868786032 | n/a |

The non-example is four separate text bytes, so nothing is reversed. If you *ask* for a little-endian `u32` from those bytes, you get `0x6f636970`. Observed: `struct.unpack('<I', b'pico')` gives `(1868786032,)`.

**The same four bytes through three `xxd` views** (verified):

| Command | Output | Reorders bytes? |
| --- | --- | --- |
| `printf '\xef\xbe\xad\xde' | xxd` | `efbe adde` | No (pairs) |
| `... | xxd -g1` | `ef be ad de` | No |
| `... | xxd -e` | `deadbeef` | **Yes** |

**Decision.** Use `xxd -g1` as the default because it never reorders. `xxd -e` displays the value as the little-endian integer it holds, so reading `deadbeef` there does *not* mean memory holds `de ad be ef`.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Write `0x0A0B0C0D` as four bytes in memory order (little-endian).

> [!check]- Answer & Why  
> `0d 0c 0b 0a`. Split into pairs `0A 0B 0C 0D`, then reverse the pairs so the least significant byte is first. Verified: `struct.pack('<I', 0x0A0B0C0D)` is `b'\r\x0c\x0b\n'`.

> [!question] 2. Discrimination  
> A `-g1` dump shows `ff ff ff 7f` for a little-endian `u32` counter. (a) What is its value? (b) The counter ticks once. What bytes appear now, and what do `u32` and `i32` read?

> [!check]- Answer & Why  
> (a) Reverse the pairs: `0x7FFFFFFF`, the largest positive `i32`. (b) `0x80000000` is stored as `00 00 00 80`. As `u32` it is 2147483648, as `i32` it is -2147483648. The bytes did not wrap, but the signed reading flipped, as in the counter trace.

> [!question] 3. Novel transfer  
> Write `0x0102030405060708` as 8 bytes in memory order. Then explain what `bash -c 'echo $((0x7FFFFFFFFFFFFFFF + 1))'` printing `-9223372036854775808` tells you about bash's integers.

> [!check]- Answer & Why  
> `08 07 06 05 04 03 02 01` (verified with `struct.pack('<Q', ...)`). The bash result is the 64-bit sign flip: $2^{63}$ read as `i64` is $-2^{63}$. Bash arithmetic here behaves like a 64-bit signed box.

> [!question] 4. Real-artifact transfer (picoCTF 2024 `endianness-v2`)  
> A public writeup shows the damaged file's first four bytes as `e0 ff d8 ff`, because every 4-byte group was reversed. What 4-byte group do you write to undo it, and what `u32` value is that?

> [!check]- Answer & Why  
> Undo it by reversing the group: `ff d8 ff e0`. Read as a little-endian `u32`, the damaged bytes `e0 ff d8 ff` give `0xFFD8FFE0` (verified). A later chapter explains why that particular value matters; here the point is the byte reversal.

> [!question] 5. Spiral link (it01 and it02)  
> Take ASCII `A` = `0x41`, XOR it with the key `0xFF`, and read the result as `i8`. Then XOR again with `0xFF`. What do you get at each step?

> [!check]- Answer & Why  
> `0x41 ^ 0xFF = 0xBE`. The top bit is 1, so $190 - 256 = -66$ as `i8`. XOR again with `0xFF` gives `0x41` back, because XOR is its own inverse. Notice also that $-66 = -65 - 1$: XOR with `0xFF` flips all 8 bits, and in two's complement that is the same as $-x-1$.

### Retention Anchors

- **Primitive:** an $n$-bit box keeps $x \bmod 2^n$. Signed reading is $u - 2^n$ when the top bit is 1.
- **Primitive:** little-endian means the least significant byte sits at the lowest address. Split into byte pairs first, then reverse the pairs, never the hex digits.
- **Causal edge:** the carry has no cell, so the result wraps silently and nothing raises an error.
- **Causal edge:** one adder serves both readings of a pattern, so the bits carry no sign and the code decides how to read them.
- **Refuted:** "memory order equals written order." Check with `xxd -g1`, never `xxd -e`.
- **Refuted:** "overflow is loud." bash, `ctypes` and the hardware wrap silently.
- **Recognition cue:** a spec that gives a time limit ($248$ days) points at a power-of-two counter; a value that appears reversed in a dump points at little-endian.
