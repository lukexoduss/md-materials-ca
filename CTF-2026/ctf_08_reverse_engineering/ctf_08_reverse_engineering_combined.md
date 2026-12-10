# CTF 08 — Reverse Engineering

## Syllabus

### Pretraining: Bytes, Bits, Integers and a Solver You Can Write
- Bytes, Hex and ASCII by Hand
- Bitwise Operations and the XOR Involution
- Fixed-Width Integers and Little-Endian Layout
- Reading a Small C Program: Strings, Pointers, argv
- Writing a Byte-Level Solver in Python, Unaided

### First Contact: Identify, Interrogate, Triage
- Build-Your-Own Target: gcc, ELF and Exit Status
- Artifact Identification: file, hashes and the Triage Fork
- strings, ltrace and strace: Black-Box Interrogation
- Sections, Symbols and Where Constants Live

### The Debugger as Microscope: Operating the Machine
- gdb Mechanics: Break, Run, Step, Inspect
- Examining Memory: x/ Formats, Endianness and the Load Base
- An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup

### Reading x86-64 as State Transitions
- Data Movement: mov, movzx, lea and Memory Operands
- Arithmetic, Bitwise Instructions and the Flags They Set
- Compare, Branch and the Loop Back-Edge

### Stack, Calls and Calling Convention — Derived from a Live Trace
- push, pop, call, ret: Watching the Return Address Move
- Frames: Prologue, Epilogue and Locals at Negative Offsets
- System V AMD64 Calling Convention: Who Holds the Arguments
- Tracing a Complete Flag Check from Input to Verdict

### Static Analysis: The Disassembler and Decompiler as Accelerators
- Ghidra Orientation: Import, Analyse, Navigate
- Finding main in a Stripped Binary
- Backward Slicing from the Failure String
- Decompiler as Hypothesis Generator: Where It Lies

### Dynamic Analysis Toolkit: Watch, Patch, Script
- Targeted Breakpoints and Watchpoints
- Bypass vs Understanding: Patching and Hooking
- Scripted Debugging and the Instruction-Count Oracle
- Anti-Debugging Encounters: ptrace Self-Checks and Timing

### Recovering Check Logic and Reimplementing It
- Transform-Then-Compare Checks: Invert the Per-Byte Transform
- Position-Dependent Transforms, Accumulators and Permutations
- Constraint Solving with z3: Declare, Don't Derive
- Reimplement and Differential-Test the Check

### Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs
- Packed Binaries: Recognise, Unpack, Dump
- Runtime-Decoded Secrets: Break After the Decode
- Bytecode Targets: Python, Java and .NET Under the Same Triage
- Control-Flow Obfuscation and a Toy Custom VM

### Capstone: The Unseen Binary Under a Clock
- The RE Triage Protocol and Timebox Rules
- Guided Capstone: Full Pipeline on a Retired Binary
- Unaided Cold-Start on an Unseen Binary
- Spiral Audit: Re-Derive the Stack and Calling Convention Unaided

---

# Pretraining: Bytes, Bits, Integers and a Solver You Can Write

## Bytes, Hex and ASCII by Hand

## Bytes, Hex and ASCII by Hand

### Advance Organizer

**Goal.** Turn one line of a hex dump into characters, and characters back into a hex dump line, in your head. You also need to know what the notation means. Every reverse-engineering tool prints bytes this way.

**Prerequisites.** Only the shell fluency from CTF 01: running a command in your container and using a pipe (`|`).

**This procedure applies when** an artifact shows pairs of characters from `0-9a-f` (such as `70 69 63`), when a prompt says "hex" or "ASCII", or when you see a `0x` prefix.

**Timebox.** 40 minutes for a novice. **Stop and re-triage if** you are still converting by hand after 10 minutes. Switch to `xxd -r -p` or Python, finish the task, and come back to hand conversion later.

**About the trace in this unit.** Registers and stack traces come in later chapters. The first thing you annotate line by line here is one `xxd` dump line. You will read assembly the same way later.

**Environment.** The spec image is Debian 12, which I did not run:

```bash
# Spec image: debian:12   [Unverified: not run on Debian 12 by the author]
docker run --rm -it debian:12 bash
apt-get update && apt-get install -y vim-common python3   # xxd is expected in vim-common on bookworm [Unverified here]
```

Every output below was **observed** on Ubuntu 24.04.5 with the `xxd` package 2:9.1.0016-1ubuntu7.20 (banner `xxd 2023-10-25`), Python 3.12.3 and bash 5.2.21. `[Inference]` For these commands I expect Debian 12 (Python 3.11) to print the same thing. If yours differs, trust your terminal and note the difference.

> [!question] Entry Prediction  
> The retired challenge picoCTF 2019 "Lets Warm Up" (General Skills) says a word starts with the byte written `0x70` and asks which ASCII letter that is. Before computing anything, predict what `printf 'p' | xxd` shows: `70`, `0x70`, or `112`? Is that `70` the number seventy?

> [!check]- Answer & Why  
> It shows `70`: `00000000: 70 p` (observed). `xxd` prints every byte as exactly two hex digits with no prefix. `0x` is a programming-language notation meaning "the digits that follow are base 16", and it is not part of the data.
>
> If you answered "seventy, so look up 70", you were reading hex digits as decimal. Decimal 70 is the byte `46`, which is the letter `F` (4×16 + 6 = 70; observed: `printf '46' | xxd -r -p` prints `F`). Digits in a dump are always hex.

### Conceptual Why + Worked Example

**A byte is 8 bits.** A bit is one on/off value, written 0 or 1. Eight bits give 256 different patterns, numbered 0 to 255. One hex digit (0–9, then a–f for ten to fifteen) names one of 16 patterns, which is 4 bits. Two hex digits name 16 × 16 = 256 patterns. So every byte is exactly two hex digits, from `00` to `ff`. For `0x70`, `7` is 0111 and `0` is 0000, so the byte is 0111 0000. The left digit counts sixteens: 7 × 16 + 0 = 112.

**Hex is a notation, not a kind of data.** The same byte can be spelled `0x70`, `70` (in a dump), `112` (decimal) or `01110000` (binary). None of these is "more real" than the others. Whether a byte is text, a number or something else depends on how a program, or you, read it.

**ASCII is an agreed lookup** from byte values to characters. Values `0x20` to `0x7e` (95 of them) are printable. Anchors, all observed with `xxd`: space is `20`, `0` is `30`, `9` is `39`, `A` is `41`, `a` is `61`, `~` is `7e`. Letter number *n* of the alphabet is the anchor plus (*n* − 1).

```mermaid
flowchart LR
    V(("one byte<br/>8 bits: 01110000"))
    V -->|"xxd prints"| H["hex view: 70"]
    V -->|"ASCII lookup"| C["character view: p"]
    V -->|"Python .hex()"| Y["Python view: b'p' and 70"]
    V -->|"printf escape"| P["printf view: backslash x70"]
    H -->|"xxd -r -p"| V
```

#### Worked Example A: picoCTF 2019, "Lets Warm Up"

**Artifact.** The 50-point General Skills challenge asks which ASCII letter a word starting with hex byte 0x70 begins with, and the accepted answer is p, submitted as picoCTF{p}. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)[github](https://tcode2k16.github.io/blog/posts/picoctf-2019-writeup/general-skills)

**Trigger.** The prompt has `0x` plus two hex digits and the word "ASCII", so this is one byte to convert.

| Option | Verdict | Why |
| --- | --- | --- |
| Paste into a web hex-to-ASCII converter | Rejected for now | Fine for one byte, but useless offline in a CTF container and no help with a 20-byte dump |
| Python one-liner | Rejected as the first move | Correct, but you would be typing something you cannot yet read |
| By hand with anchors | **Chosen** | Builds the recognition you need to read dumps |

**Steps, with the reason for each:**

1. **Strip the `0x`.** This leaves `70`. Two hex digits means one byte, and the prefix is only notation.
2. **Get the value.** 7 × 16 + 0 = 112. The left digit counts sixteens.
3. **Anchor to a letter.** `a` is `0x61`, and `p` is the 16th letter, which is 15 after `a`. In hex, 15 is `f`, so `0x61 + 0xf`. Add the right digits: 1 + 15 = 16, so write `0` and carry 1. Then 6 + 1 = 7, giving `0x70`.
4. **Confirm.** Print the alphabet and check that the last byte is `70`.

```bash
# Ubuntu 24.04.5 (observed) | xxd 2023-10-25 | bash 5.2.21
printf 'abcdefghijklmnop' | xxd
```

```text
00000000: 6162 6364 6566 6768 696a 6b6c 6d6e 6f70  abcdefghijklmnop
```

5. **Submit** `picoCTF{p}`.

**Three views of the same byte** (observed):

```bash
# Ubuntu 24.04.5 (observed) | xxd 2023-10-25 | python3 3.12.3 | bash 5.2.21
printf 'p' | xxd                       # view 1: xxd
bash -c "printf '\x70'; echo"          # view 2: printf escape (bash, see Boundary Conditions)
python3 -c "print(b'\x70')"            # view 3: Python bytes
python3 -c "print(b'p'.hex())"         # Python, hex spelling
```

```text
00000000: 70                                       p
p
b'p'
70
```

**Annotating one dump line.** This is the whole flag as the bytes the challenge accepts:

```bash
# Ubuntu 24.04.5 (observed) | xxd 2023-10-25
printf 'picoCTF{p}' | xxd
```

```text
00000000: 7069 636f 4354 467b 707d                 picoCTF{p}
```

| Piece | What it is |
| --- | --- |
| `00000000:` | Offset: how many bytes come before this line, in hex. This is the first line, so zero. |
| `7069 636f 4354 467b 707d` | The hex column. Ten bytes, shown two per group. The spaces are layout, not data. |
| the gap | `xxd` pads short lines so the character column lines up |
| `picoCTF{p}` | The character column: each byte shown as its ASCII character if printable, otherwise `.` |

Now decode byte by byte, without a table:

| Byte | Reasoning | Char |
| --- | --- | --- |
| `70` | `0x61` + 15 | `p` |
| `69` | `0x61` + 8 (9th letter) | `i` |
| `63` | `0x61` + 2 | `c` |
| `6f` | `0x61` + 14 | `o` |
| `43` | `0x41` + 2 | `C` |
| `54` | `0x41` + 19 (20th letter) | `T` |
| `46` | `0x41` + 5 | `F` |
| `7b` | one past `0x7a`, which is `z` (`0x61` + 25) | `{` |
| `70` | as above | `p` |
| `7d` | two past `{` (`7c` sits between them) | `}` |

Note that `63` is `c` and `43` is `C`. Lowercase is always the capital plus `0x20`.

#### Worked Example B: the failed path (picoCTF 2019, "2Warm")

**Artifact.** The challenge asks for 42 (base 10) in binary, and the flag is picoCTF{101010}. [github](https://tcode2k16.github.io/blog/posts/picoctf-2019-writeup/general-skills)

**Wrong hypothesis.** "In the dump of this flag, `3130 3130 3130` are numbers: thirty-one, thirty, thirty-one…" In general, this is reading `0x31` as the number 31 instead of the character `1`.

**Evidence that kills it** (observed):

```bash
# Ubuntu 24.04.5 (observed) | xxd 2023-10-25
printf '1' | xxd
printf '31' | xxd -r -p; echo
printf '7069 636f 4354 467b 3130 3130 3130 7d' | xxd -r -p; echo
```

```text
00000000: 31                                       1
1
picoCTF{101010}
```

The character `1` **is** the byte `31`. Going the other way, `xxd -r -p` turns the hex spelling back into those same bytes, and they display as `picoCTF{101010}`. The same bytes, written two ways, are one thing. The digit character *d* is `0x30` + *d*, from the anchor `0` = `30`. The text `101010` is six bytes. The number forty-two, as one byte, would be 2 × 16 + 10 = `0x2a`.

**Misconception corrected:** hex is not a different kind of data from text. It is a way of writing the same bytes.

### Faded Example

> [!question] Fill in the missing steps  
> Predict the exact output of `printf 'picoCT' | xxd`. This string is the first six characters of the picoCTF flag format.
>
> **Step 1, anchors.** `p` is `70` (given). `i` is `0x61` + 8 = `69` (given). `c` = `0x61` + ___ = ___. `o` = `0x61` + ___ = ___. `C` = `0x41` + ___ = ___. `T` = `0x41` + ___ = ___.
>
> **Step 2, grouping.** How does `xxd` group these six bytes?
>
> **Step 3, character column.** What goes at the right end of the line?

> [!check]- Answer & Why  
> Step 1: `c` is `0x61` + 2 = `63`. `o` is `0x61` + 14 = `6f`, because 14 is `e` in hex and `0x61` + `0xe` = `0x6f`. `C` is `0x41` + 2 = `43`. `T` is `0x41` + 19 = `54`, because 19 is `0x13`.
>
> Step 2: two bytes per group, so `7069 636f 4354`.
>
> Step 3: the characters `picoCT`.
>
> Observed:
>
> 
>
```text
00000000: 7069 636f 4354                           picoCT
```
>
> Why this works: each pair is independent. Nothing about `p` changes what `i` is, so you can decode a dump left to right one byte at a time.

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| A `.` in the character column | `xxd` prints `.` for every non-printable byte, and also for a real period. Observed: `1f`, `7f` and `2e` all show `.` | Never decode from the character column when you see `.`. Trust the hex column. |
| `printf '\x1f' | xxd` shows `5c78 3166` | `\x` escapes work in bash but not in dash (observed). The four bytes are the literal characters backslash, `x`, `1` and `f`. | Use `bash -c "…"` or a `#!/bin/bash` script. `[Inference]` Debian's `/bin/sh` is also dash, so the same trap should apply there. |
| A dump with spaces won't paste into a tool | The spaces are layout only | `xxd -r -p` ignores them. Observed: `printf '70 69' | xxd -r -p` gives `pi`. |
| Bytes `80` to `ff` | ASCII only defines `00` to `7f`. What these bytes mean depends on the file or program. | Out of scope here. Treat them as "not text" until a later unit gives you a reading. |

**Stop and re-triage if** you are still converting by hand after 10 minutes, or a dump has more than 20 non-printable bytes. Switch to `xxd -r -p` and Python.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part 1: unassisted (about 8 minutes)  
> Without running anything, write the exact hex column of `printf 'picoCTF{101010}' | xxd`, using only the anchors and the `picoCTF{p}` dump from Worked Example A. How many bytes is it, and what are the last two groups?

> [!check]- Answer & Why  
> The prefix `picoCTF{` is the same eight bytes as before: `70 69 63 6f 43 54 46 7b`. Then six digit characters: `1` is `0x30` + 1 = `31` and `0` is `30`, giving `31 30 31 30 31 30`. Then `}` = `7d`. That is 15 bytes. The last two groups are `3130` and `7d`.
>
> Observed:
>
> 
>
```text
00000000: 7069 636f 4354 467b 3130 3130 3130 7d    picoCTF{101010}
```
>
> The last group holds one byte because 15 is odd, and `xxd` pads the gap. If you wrote `0x31` as "thirty-one", you reintroduced the failed path.

> [!question] Part 2: transfer (novel case)  
> Two writeups attribute this task to picoCTF 2019 "Warmed Up": "What is 0x3D (base 16) in decimal (base 10)?" `[Unverified]` Other writeups attach that title to different tasks, so which one is canonical is uncertain. The arithmetic does not depend on it. Answer three questions:  
> (a) What number is `0x3D`?  
> (b) If a file holds the single byte `3d`, what does the character column show?  
> (c) If the flag text were the two characters `61`, what hex would `xxd` print?

> [!check]- Answer & Why  
> (a) 3 × 16 + 13 = **61**. Observed: `python3 -c "print(0x3d)"` prints `61`. Two writeups give 61 as the flag for that task, submitted as picoCTF{61}.  
> [github](https://tcode2k16.github.io/blog/posts/picoctf-2019-writeup/general-skills)[secplicity](https://www.secplicity.org/?p=17231)  
> (b) **`=`**. Observed: `printf '3d' | xxd -r -p` prints `=`, and `printf '=' | xxd` shows `3d`.
>
> (c) **`3631`**, because the text `61` is the bytes `36` and `31` (observed).
>
> One written value, `3D`, is a number, a byte, and a letter-or-symbol, depending on how you read it. That is the same "hex is notation, not a kind of data" lesson, now in a case you did not see worked.

### Retention Anchors

- **Decision triggers.**
  - Pairs of `0-9a-f` in a dump mean bytes, read left to right.
  - `0x` means "hex follows".
  - When the right-hand column looks like text and every byte is in `20` to `7e`, expect ASCII.
- **Invariants.**
  - One byte is always exactly two hex digits.
  - Digits in a dump are always hex.
  - `xxd -r -p` and `xxd` are exact opposites.
  - `0` is `30`, `A` is `41`, `a` is `61`, and lowercase is the capital plus `0x20`.
- **Error traps.**
  - Reading `31` as thirty-one (the failed path above).
  - Trusting the `.` in the character column.
  - Using `\x` in dash.
  - Counting grouping spaces as data.
- **Next:** ch00.it02 opens up the byte itself, the eight bits inside the two hex digits.

**Verification log.** The challenge facts (which task, what answer) come from the writeups cited above. Every command output is from my own run on Ubuntu 24.04.5. `[Unverified]` I did not run any of this on Debian 12. `[Unverified]` The title "Warmed Up" is attached to different tasks in different writeups.

## Bitwise Operations and the XOR Involution

## Bitwise Operations and the XOR Involution

### Advance Organizer

**Goal.** By the end you can do three things on paper and then confirm them in Python:

1. Compute `0x41 ^ 0x20`, `0xF0 >> 4` and an 8-bit rotate.
2. State how to recover a plaintext byte from a ciphertext byte and a key.
3. Write a one-line Python function that XOR-decodes a byte string with a repeating key.

**Refresher (ch00.it01).** A byte is 8 bits written as two hex digits. `xxd`, `printf` and a Python `bytes` literal are three views of the same value. Here you also look at the 8 bits underneath those two hex digits.

**When this applies.** You use it whenever a challenge hands you a short hex blob next to a short key. You also use it whenever disassembly shows `xor`, `rol`, `ror`, `shl` or `shr` working on a byte that came from the flag.

**Timebox (novice): 45 minutes.** Budget roughly 10 for reading, 10 for the worked example, 10 for the faded example and 15 for the exit check.

**Stop and re-triage if** the production check fails twice. Go back to the bit-column table below, XOR three bytes by hand, and retry once. If it still fails, skip ahead to ch00.it03 and return later.

**Environment for every command in this unit.** All outputs were captured on Ubuntu 24.04.5 with `python3` 3.12.3, GNU binutils 2.42 (`as`, `objdump`) and `xxd` 2023-10-25. No licensed tools are involved. On Debian 12 or Kali you install them with `apt-get install -y python3 binutils xxd`. [Inference] The Python integer results are plain arithmetic and should match on bookworm and Kali. Re-run each block in your own container and compare. Also compare the `objdump` bytes, since an assembler is the one place a version difference could show up.

> [!question] Entry Prediction  
> A binary stores the string `A` as the byte `0x41` and combines every byte of it with `0x20` using XOR (`^`). You see only the result.
>
> 1. What byte does `0x41 ^ 0x20` produce?
> 2. To get `0x41` back, do you need a separate "decode" routine, or can you do something simpler? Commit to a guess before opening the answer.

> [!check]- Answer & Why  
> `0x41 ^ 0x20 = 0x61`, which is ASCII `a`. XOR with `0x20` flipped the one bit that separates upper case from lower case.
>
> No separate decode routine is needed. Applying `^ 0x20` to `0x61` gives `0x41` again. The same operation is its own undo, and the rest of this unit explains why.
>
> The common wrong guess is that something called "encryption" must be hard to reverse. That depends on the operation and the key. For XOR with a known key it is one more XOR.

### Conceptual Why + Worked Example

#### Concrete: one bit at a time

A **bitwise** operation acts on each bit position independently. Position 0 of one input only meets position 0 of the other, and so on. The three operations you need differ only in their rule per position:

| a | b | `a & b` (AND: both are 1) | `a | b` (OR: at least one is 1) | `a ^ b` (XOR: they differ) |
| --- | --- | --- | --- | --- |
| 0 | 0 | 0 | 0 | 0 |
| 0 | 1 | 0 | 1 | 1 |
| 1 | 0 | 0 | 1 | 1 |
| 1 | 1 | 1 | 1 | 0 |

A byte is eight such positions. Write each hex digit as four bits (`0x4` = `0100`, `0x1` = `0001`) and run the table down each column. Here is `0x41 ^ 0x20`:

|  | bit 7 | 6 | 5 | 4 | 3 | 2 | 1 | 0 | hex |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `0x41` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 41 |
| `0x20` (the key) | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 20 |
| XOR | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 61 |

Read XOR as **"flip the bit wherever the key has a 1"**. The key has a 1 only in bit 5, so only bit 5 flipped.

```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "print(hex(0x41 ^ 0x20), hex(0xF0 >> 4), hex(0x81 << 1), hex((0x81 << 1) & 0xFF))"
0x61 0xf 0x102 0x2
```

#### Abstract: why XOR undoes itself

Flipping a bit twice puts it back. So for any byte `a` and any key `k`:

$$
a \oplus k \oplus k = a \oplus (k \oplus k) = a \oplus 0 = a
$$

Two facts carry the whole argument. `k ^ k` is always `0`, because every column is either 0,0 or 1,1. `a ^ 0` is always `a`, because a key of all zeros flips nothing. Such an operation, which is its own inverse, is called an **involution**.

```mermaid
flowchart LR
    A["byte a = 0x41"] -->|"XOR key k = 0x20"| C["byte c = 0x61"]
    C -->|"XOR the SAME key k = 0x20"| B["byte a = 0x41"]
```

The diagram has two arrows and one key. There is no separate inverse step. That is why a binary that hides a string with XOR often ships the same few instructions for hiding and for revealing.

#### Shifts and rotates: multiply, divide, and wrap

A **shift** slides every bit left or right by *n* places:

- Shifting left by *n* multiplies by $2^n$. For example `0x05 << 3` is 40.
- Shifting right by *n* divides by $2^n$ and drops the remainder. For example `0xF0 >> 4` is `0x0F`, and `0x35 >> 1` is 26 (53 divided by 2 is 26 remainder 1).
- Bits pushed past the end are lost, and zeros fill the gap.

Python does not cut a number off at one byte on its own. `0x81 << 1` is `0x102`, which needs nine bits. To keep only the low eight bits you AND with the mask `0xFF` (`11111111`), which passes every bit of the low byte and clears the rest.

A **rotate** is a shift where the bits that fall off one end re-enter at the other end, so nothing is lost:

| operation on `0x81` = `10000001` | result bits | hex |
| --- | --- | --- |
| shift left 1, keep low byte | `00000010` | `0x02` (the leading 1 is gone) |
| rotate left 1 | `00000011` | `0x03` (the leading 1 came round to the right) |

> **Worked example, part 1: a real artifact (Cryptopals Set 1, Challenge 3, "Single-byte XOR cipher").** This is a publicly archived exercise set, not an active competition. Its 34-byte input is:
>
> `1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736`
>
> **Decision 1: why XOR is the hypothesis.** The challenge statement says the data was XOR'd against a single byte, so the key here is one byte, not a repeating word. Even without that statement, the bytes tell you something. Turn the hex into raw bytes and look at them:
>
> 
>
```console
# Ubuntu 24.04.5 | xxd 2023-10-25
$ echo 1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736 | xxd -r -p | head -c 8 | xxd
00000000: 1b37 3733 3136 3f78                      .77316?x
```
>
> **Alternatives rejected.** Plain hex-decoding is rejected because the text column is `.77316?x`, not words, so the data is still scrambled. A shift-by-a-fixed-amount (Caesar-style) cipher is rejected because it adds to letters and leaves non-letters alone. Here the bytes are scattered across `0x15`–`0x7f` with no such pattern. XOR with one byte is the simplest transform left that fits.
>
> **Decision 2: the key.** The key is `0x58` (ASCII `X`). How you would find it without being told is a later unit. Take it as given here.
>
> **Step by step, first byte by hand.** `0x1b` is `0001 1011` and `0x58` is `0101 1000`. XOR column by column gives `0100 0011`, which is `0x43`, ASCII `C`.
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c 'ct = b"\x1b\x37\x37\x33"; print(bytes(c ^ 0x58 for c in ct))'
b'Cook'
```
>
> In `bytes(c ^ 0x58 for c in ct)`, looping over a `bytes` object hands you each byte as a plain number, so you can XOR it. `bytes(...)` packs the numbers back into bytes. The paper result `C` matches the program's `Cook`.

> **Worked example, part 2: reading the same operations as assembly.** This is a four-line teaching snippet written for this unit. It is not from a challenge. A **register** is a tiny named slot inside the CPU that holds a number, and `al` is the one-byte register used here. I assembled it with `as` and listed it with `objdump`.
>
> 
>
```console
# Ubuntu 24.04.5 | binutils 2.42
$ as --64 t.s -o t.o && objdump -d -M intel t.o
   0:	b0 81                	mov    al,0x81
   2:	d0 c0                	rol    al,1
   4:	34 20                	xor    al,0x20
   6:	c0 e8 04             	shr    al,0x4
```
>
> Read it line by line, tracking `al`. The first byte or two on each line choose the instruction, and the trailing bytes carry the constant (`81`, `20`, `04`).
>
| line | instruction | `al` before | `al` after (bits) | hex |
| --- | --- | --- | --- | --- |
| 0 | `mov al,0x81` | (unset) | `10000001` | `0x81` |
| 2 | `rol al,1` | `10000001` | `00000011` (the leading 1 re-entered at the right) | `0x03` |
| 4 | `xor al,0x20` | `00000011` | `00100011` (bit 5 flipped) | `0x23` |
| 6 | `shr al,0x4` | `00100011` | `00000010` (low four bits `0011` fell off) | `0x02` |
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "a=0x81; print(hex(a)); a=((a<<1)|(a>>7))&0xFF; print(hex(a)); a^=0x20; print(hex(a)); a>>=4; print(hex(a))"
```
>
> The hand trace predicts `0x81`, `0x3`, `0x23`, `0x2`, one per line. When you reach decompiler output later in the course, it will compress these four lines into one line of arithmetic. You will already know what that line means.

### Faded Example

Same artifact, next byte and then the repeating-key form.

> [!question]  
> **Part A.** The ninth byte of the Challenge 3 input is `0x15`. Fill the blanks:
>
|  | high nibble | low nibble |
| --- | --- | --- |
| `0x15` | `____` | `____` |
| `0x58` | `0101` | `1000` |
| XOR | `____` | `____` |
>
> Convert the XOR row to hex, then look the byte up in the ASCII table. Which character is it?
>
> **Part B.** A key that is one byte long is a special case. When the key is a word like `ICE`, key byte 0 meets data byte 0, key byte 1 meets data byte 1, and the key then starts again from the front. Python has a tool that repeats a sequence endlessly, and `zip` pairs items from two sequences until the shorter one runs out. Fill in the blank:
>
> `xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, ____(key)))`
>
> Put `from itertools import cycle` on the line above it.

> [!check]- Answer & Why  
> **Part A.** `0x15` is `0001 0101`. XOR with `0101 1000` gives `0100 1101`, which is `0x4D`, ASCII `M`. The method is identical to the first byte, and that is the point. The decode is the same per-byte routine with no new idea.
>
> **Part B.** The blank is `cycle`. `cycle(key)` repeats `b"ICE"` as `I`, `C`, `E`, `I`, `C`, `E`, and so on, so `zip` always has a key byte ready. With a one-byte key, `cycle(b"X")` is just `X` forever, and you recover Part 1's behaviour.
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c 'from itertools import cycle; xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, cycle(key))); print(xdec(b"\x1b\x37\x37\x33", b"X"))'
b'Cook'
```

### Boundary Conditions & Failure Modes

**Failed path 1: "XOR encrypts, so reversing it must be hard."** The evidence that kills this is the entry prediction. `0x41 ^ 0x20` gave `0x61`, and `0x61 ^ 0x20` gave `0x41`. If you know the key, decoding is one pass of the same operation. The hard part of a challenge is finding the key, not running XOR backwards.

**Failed path 2: "A rotate is just a shift."** Run the round-trip test on `0x81`:

```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "
rol8 = lambda x, n: ((x << n) | (x >> (8 - n))) & 0xFF
ror8 = lambda x, n: ((x >> n) | (x << (8 - n))) & 0xFF
print(hex(rol8(0x81, 1)), hex(ror8(rol8(0x81, 1), 1)))
sh = (0x81 << 1) & 0xFF
print(hex(sh), hex(sh >> 1))
"
0x3 0x81
0x2 0x1
```

The rotate came back to `0x81`. The shift went `0x81`, then `0x02`, then `0x01`, so the high bit was destroyed. If you replace a rotate with a shift while reimplementing a flag check, your decoder will be wrong on every byte whose edge bits were set.

| Situation | What you see | Why it breaks | Action |
| --- | --- | --- | --- |
| Output isn't printable after your key | Garbage bytes | Wrong key, or the transform isn't plain XOR | Re-triage after 10 minutes on this hypothesis |
| `& 0x0F`, `| 0xB0`, or a shift appears in the check | Different inputs give the same output | These lose bits and cannot be undone by repeating them | Don't try to "run it again". Note it for later units |
| Key shorter than the data | First bytes decode, then garbage | You restarted the key at the wrong offset | Align key byte 0 with data byte 0 |
| Key byte is `0x00` | Data already readable | XOR with zero flips nothing | Check for it, then move on |

Here is the information loss in AND:

```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c "print(hex(0xB7 & 0x0F), hex(0x37 & 0x0F), hex(0x07 & 0x0F))"
0x7 0x7 0x7
```

Three different inputs give one output. Nothing can tell you which one you started with.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> Close this page's worked examples and answer from scratch.
>
> **1. On paper.**
>
> - A ciphertext byte is `0x2F` and the key byte is `0x49`. What is the plaintext byte, as hex and as an ASCII character?
> - Rotate `0xC5` left by 3 bits, then rotate the result right by 3. What do you get? Then do `(0xC5 << 3) & 0xFF` followed by `>> 3`. What do you get, and what does the difference tell you?
>
> **2. Production check (no scrolling up).** Write a one-line Python function `xdec(ct, key)` that XOR-decodes the bytes `ct` with a repeating `key`. Verify it in your container before you look at the answer.
>
> **3. Transfer.** The ciphertext below is a harmless demonstration string made for this unit, not a challenge flag. You are told only that it was XOR'd with a repeating key of length 3, and that the plaintext starts with `fla`. Recover the key, then decode the whole string.
>
> `ct = b"\x2f\x2f\x24\x2e\x33\x2a\x25\x26"`

> [!check]- Answer & Why  
> **1.** `0x2F ^ 0x49 = 0x66`, which is ASCII `f`. For the rotate, `0xC5` (`11000101`) rotated left by 3 is `00101110` = `0x2E`, and rotated right by 3 it returns to `0xC5`. The shift version gives `(0xC5 << 3) & 0xFF = 0x28`, then `>> 3` gives `0x05`. The `110` that left the top is gone, so a shift lost information that the rotate kept.
>
> **2.**
>
> 
>
```python
from itertools import cycle
xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, cycle(key)))
```
>
> `zip` pairs each data byte with the next key byte, `cycle` makes the key repeat, and `c ^ k` is the involution.
>
> **3.** XOR is its own inverse, so it also gives you the key. If $c = a \oplus k$ then $k = c \oplus a$. XOR the first three ciphertext bytes with the known prefix:
>
> 
>
```console
# Ubuntu 24.04.5 | python3 3.12.3
$ python3 -c 'print(bytes(a ^ b for a, b in zip(b"\x2f\x2f\x24", b"fla")))'
b'ICE'
$ python3 -c 'from itertools import cycle; xdec = lambda ct, key: bytes(c ^ k for c, k in zip(ct, cycle(key))); print(xdec(b"\x2f\x2f\x24\x2e\x33\x2a\x25\x26", b"ICE"))'
b'flagpole'
```
>
> The key is `ICE`, which is the same key word the Cryptopals Challenge 5 statement uses. Notice what happened. The flag-format habit from CTF 01 (flags start with a known prefix) turned a "secret key" into a one-line calculation. A check that merely XORs against a constant gives away that constant to anyone who knows the start of the output.

### Retention Anchors

**Decision triggers**

- A short hex blob plus a short key, or `^`, `xor`, `rol`, `ror`, `shl` or `shr` next to flag bytes: test the XOR hypothesis first.
- XOR is the one in this unit that undoes itself. For XOR, "decode" is the same operation again with the same key.
- If the check uses AND, OR or a plain shift, you cannot simply repeat it to undo it.

**Invariants**

- `a ^ k ^ k == a`, because `k ^ k == 0` and `a ^ 0 == a`.
- `c ^ a == k`: ciphertext XOR known plaintext gives the key.
- Shift left by n multiplies by $2^n$, and shift right by n divides by $2^n$ and drops the remainder. A rotate keeps every bit, and a shift does not.

**Error traps**

- Replacing a rotate with a shift. The round-trip test on `0x81` catches it.
- Letting the key start at the wrong offset.
- Printing `bin(x)`, which drops leading zeros. `0b111` is the byte `00000111`.
- Believing a long key is automatically safe. Known plaintext breaks the repeating-key case in one line.

Next unit: Fixed-Width Integers and Little-Endian Layout (ch00.it03).

## Fixed-Width Integers and Little-Endian Layout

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

## Reading a Small C Program: Strings, Pointers, argv

## Reading a Small C Program: Strings, Pointers, argv

**Timebox: 60 minutes for a novice.** Stop and re-triage if pointer arithmetic (`p[i]`) is still opaque after you have drawn two memory diagrams. The re-triage procedure is in the Intuition section.

> [!note] Provenance and environment  
> `check.c` is a toy program written for this course as a **ground-truth oracle**: we know every byte of its behaviour, so later traces can be checked against it. It is *not* a challenge artifact. Retired-challenge worked examples start once you have tools for examining unknown binaries.
>
> Every output below was observed on **Ubuntu 24.04.5, gcc 13.3.0 (package `gcc 4:13.2.0-7ubuntu1`), `xxd 2023-10-25` (package `2:9.1.0016-1ubuntu7.20`), Python 3.12.3, x86-64**. That was the environment available when this unit was written. The course image is Debian 12 with gcc 12.2. All text lines are deterministic, so they should be identical there [Inference — not run on Debian 12]. The two address lines in `ptr.c` differ on every run anyway.
>
> 
>
```bash
# Host: any machine with Docker.  Base image: debian:bookworm (Debian 12)
docker run --rm -it -v "$PWD":/w -w /w debian:bookworm bash
# inside the container:
apt-get update && apt-get install -y gcc xxd
gcc --version | head -1     # expect a 12.2.x line [Unverified: exact build string]
```
>
> No hardware or licensed tools are needed.

### Advance Organizer

**Where this fits.** In `ch00.it01` you learned that a byte is 8 bits written as two hex digits, and that ASCII maps a byte like `0x68` to the letter `h`. In `ch00.it03` you learned that a multi-byte number is stored with its *least significant byte at the lowest address*. This unit moves one level up. It reads the *source code* of a small program that checks a guess.

**The problem it solves.** Almost every flag checker, whatever it is written in, does the same three things:

1. It takes bytes from outside (your guess).
2. It compares them against bytes hidden inside.
3. It prints a verdict.

Later units give you only a compiled file with no source. You will then need an answer key for what those three things *look like*. This unit builds that key from three ideas:

| New idea | One-line meaning |
| --- | --- |
| String as a char array ending in a NUL | A run of bytes whose end is marked by the byte `0x00` |
| Pointer | A number that is the *address* of a byte; `p[i]` means "the byte at address `p + i`" |
| `argc` / `argv` | How the program receives the words you typed after its name |

**Time budget (60 min):** read and predict, 10; build and run, 10; two memory diagrams, 15; traces, 15; exit check, 10.

### Entry Prediction

Read this program once. It is 21 lines.

```c
 1  #include <stdio.h>
 2  #include <string.h>
 3
 4  int main(int argc, char **argv) {
 5      const char *secret = "hunter2";
 6      if (argc < 2) {
 7          printf("usage: %s <guess>\n", argv[0]);
 8          return 0;
 9      }
10      const char *guess = argv[1];
11      size_t n = strlen(secret);
12      printf("strlen(secret)=%zu strlen(guess)=%zu\n", n, strlen(guess));
13      int same = (strlen(guess) == n);
14      for (size_t i = 0; i < n && same; i++) {
15          if (guess[i] != secret[i]) {
16              same = 0;
17          }
18      }
19      puts(same ? "ACCEPT" : "REJECT");
20      return 0;
21  }
```

**Reading key** (these terms are not defined anywhere else, so read them now):

| Written | Means |
| --- | --- |
| `char` | one byte, treated as a character |
| `const char *x` | `x` holds an *address* of a char; `const` promises not to change the bytes there (explained below) |
| `size_t` | an unsigned whole number used for lengths and counts |
| `strlen(x)` | count the bytes starting at address `x` up to, but not including, the first `0x00` byte |
| `%s`, `%zu` | `printf` placeholders: `%s` is filled with text, `%zu` with a `size_t` number |
| `&&` | "and" |
| `c ? a : b` | `a` if `c` is non-zero, otherwise `b` |
| `return 0;` | finish `main` (the returned number is not used in this unit) |

You build it with `gcc -Wall -o check check.c`, which printed no warnings here.

> [!question] Entry Prediction  
> Commit to answers on paper before opening the check.  
> (a) What does `./check hunter2` print? What about `./check hunter` and `./check "hunter2 x"`?  
> (b) The text `hunter2` has seven letters. How many *bytes* does it occupy in memory?
>
> > [!check]- Answer & Why  
> > Observed output, one run per command:
> >
> > 
> >
> > ```
> > $ ./check hunter2        $ ./check hunter       $ ./check "hunter2 x"
> > strlen(secret)=7 strlen(guess)=7   strlen(secret)=7 strlen(guess)=6   strlen(secret)=7 strlen(guess)=9
> > ACCEPT                   REJECT                 REJECT
> > ```
> >
> > (The three runs are shown side by side for space; each printed its own two lines.)
> >
> > (b) is **8**, not 7. A string stores one extra byte, `0x00`, after the last letter. Most people predict 7. That extra byte is the whole idea of the next section.

### Intuition to Formalism (Concreteness Fading)

#### A. The bytes of a string

**Concrete.** Here are the real bytes. In `printf`, the escape `\0` writes the byte `0x00`.

```bash
# Debian 12 / Kali, package xxd; observed on Ubuntu 24.04, xxd 2023-10-25
$ printf 'hunter2'   | xxd
00000000: 6875 6e74 6572 32                        hunter2
$ printf 'hunter2\0' | xxd
00000000: 6875 6e74 6572 3200                      hunter2.
```

The first command shows 7 bytes. The second shows 8, and `xxd` draws the last one as `.` because `0x00` is not a printable character.

**Representational.** The picture below is what the program's `secret` refers to. The variable `secret` is *not* inside the row of boxes. It is a separate box that holds the address of box 0.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 650 200" role="img" font-family="monospace" font-size="14">  
<title>(svg_diagram) Byte layout of "hunter2": a pointer variable holding the address of byte 0, eight byte cells, strlen counting the seven bytes before the NUL</title>  
<rect x="6" y="70" width="96" height="44" fill="none" stroke="currentColor" />  
<text x="54" y="89" text-anchor="middle" fill="currentColor">secret</text>  
<text x="54" y="106" text-anchor="middle" fill="currentColor" font-size="11">(an address)</text>  
<line x1="102" y1="92" x2="136" y2="92" stroke="currentColor" />  
<polygon points="138,92 130,88 130,96" fill="currentColor" />  
<g fill="none" stroke="currentColor">  
<rect x="140" y="70" width="58" height="44" /><rect x="202" y="70" width="58" height="44" />  
<rect x="264" y="70" width="58" height="44" /><rect x="326" y="70" width="58" height="44" />  
<rect x="388" y="70" width="58" height="44" /><rect x="450" y="70" width="58" height="44" />  
<rect x="512" y="70" width="58" height="44" /><rect x="574" y="70" width="58" height="44" stroke-dasharray="4 3" />  
</g>  
<g fill="currentColor" text-anchor="middle">  
<text x="169" y="62">[0]</text><text x="231" y="62">[1]</text><text x="293" y="62">[2]</text><text x="355" y="62">[3]</text>  
<text x="417" y="62">[4]</text><text x="479" y="62">[5]</text><text x="541" y="62">[6]</text><text x="603" y="62">[7]</text>  
<text x="169" y="89">68</text><text x="231" y="89">75</text><text x="293" y="89">6e</text><text x="355" y="89">74</text>  
<text x="417" y="89">65</text><text x="479" y="89">72</text><text x="541" y="89">32</text><text x="603" y="89">00</text>  
<text x="169" y="106">h</text><text x="231" y="106">u</text><text x="293" y="106">n</text><text x="355" y="106">t</text>  
<text x="417" y="106">e</text><text x="479" y="106">r</text><text x="541" y="106">2</text><text x="603" y="106">NUL</text>  
<text x="169" y="134">p+0</text><text x="231" y="134">p+1</text><text x="293" y="134">p+2</text><text x="355" y="134">p+3</text>  
<text x="417" y="134">p+4</text><text x="479" y="134">p+5</text><text x="541" y="134">p+6</text><text x="603" y="134">p+7</text>  
<text x="355" y="178">strlen = 7: bytes before the first 0x00</text>  
<text x="603" y="178">stop</text>  
</g>  
<line x1="140" y1="154" x2="570" y2="154" stroke="currentColor" />  
<line x1="574" y1="154" x2="632" y2="154" stroke="currentColor" stroke-dasharray="4 3" />  
</svg>

**Abstract rules** (these are the invariants to carry forward):

1. **String.** A C string is consecutive bytes ending at the first `0x00`. Its length is the number of bytes *before* that byte. Its storage is length + 1.
2. **Pointer.** A pointer is a number: the address of one byte. `p[i]` means "read the byte at address `p + i`", and `*p` is the same as `p[0]`. For `char`, adding 1 to the address moves one byte.

#### B. argc and argv

**Concrete.** This program prints what the operating system handed it:

```c
#include <stdio.h>

int main(int argc, char **argv) {
    printf("argc = %d\n", argc);
    for (int i = 0; i < argc; i++) {
        printf("argv[%d] = \"%s\"\n", i, argv[i]);
    }
    printf("argv[argc] is %s\n", argv[argc] == NULL ? "NULL" : "not NULL");
    return 0;
}
```

```
$ ./argv hunter2                      $ ./argv "hunter2 x" b
argc = 2                              argc = 3
argv[0] = "./argv"                    argv[0] = "./argv"
argv[1] = "hunter2"                   argv[1] = "hunter2 x"
argv[argc] is NULL                    argv[2] = "b"
                                      argv[argc] is NULL
```

Quotes make the shell hand over `hunter2 x` as *one* word.

**Representational.**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 190" role="img" font-family="monospace" font-size="14">  
<title>(svg_diagram) argv for "./check hunter2": three pointer slots, two pointing at NUL-terminated words, the last slot NULL</title>  
<g fill="none" stroke="currentColor">  
<rect x="20" y="30" width="110" height="36" /><rect x="20" y="70" width="110" height="36" /><rect x="20" y="110" width="110" height="36" />  
<rect x="300" y="30" width="200" height="36" /><rect x="300" y="70" width="200" height="36" />  
</g>  
<g fill="currentColor">  
<text x="30" y="53">argv[0]</text><text x="30" y="93">argv[1]</text><text x="30" y="133">argv[2] = NULL</text>  
<text x="310" y="53">"./check" 00</text><text x="310" y="93">"hunter2" 00</text>  
<text x="20" y="20" font-size="12">argc = 2 (slots 0..1 are real words)</text>  
<text x="150" y="165" font-size="12">each slot holds an address; the words are separate NUL-terminated strings</text>  
</g>  
<g stroke="currentColor">  
<line x1="130" y1="48" x2="296" y2="48" /><line x1="130" y1="88" x2="296" y2="88" />  
</g>  
<g fill="currentColor"><polygon points="298,48 290,44 290,52" /><polygon points="298,88 290,84 290,92" /></g>  
</svg>

3. **argv.** `argv` is a list of pointers, one per word. `argc` counts the words, including `argv[0]`, which is the program name *as you typed it*. `argv[1]` is the first word you supplied. The list ends with a `NULL` slot.

> [!tip] Diagram drill, and the re-triage condition  
> Draw these two diagrams by hand: (1) the eight boxes for `hunter2` with `p+0 … p+7` under them, and (2) the `argv` slots for `./check hunter3`.  
> **Stop and re-triage if** `p[i]` is still unclear after both. Re-triage means switching view: run `bytes.c` (next section), which prints each index next to its hex byte, and pair every `p[i]` with one printed row until the mapping is mechanical. If it is still opaque after 15 more minutes, write down the question and move on. `ch00.it05` is a Python solver and does not need pointers, but ch02–ch04 do, so come back before then.

### First-Principles Mechanism & Misconceptions

**Why strings work this way.** C has no "string" object. Memory is only bytes. "String" is a *convention*: whoever creates one writes the letters and then a `0x00`, and whoever consumes one (`strlen`, `puts`, `printf("%s")`) walks forward from the address until it meets `0x00`. Consequences:

- Length is not stored anywhere. It is *computed* by walking, so it costs time proportional to the length (the brute-force-cost intuition from CTF 01). That is why line 11 saves `n` once.
- The compiler does not check bounds. Reading `p[i]` past the `0x00` just reads whatever byte comes next. While authoring this unit I read one byte beyond the end of a two-letter argument and got an unrelated character (`I`), not an error. That value is meaningless and not repeatable.

#### Misconception 1: "A C string knows its own length"

**Predict.** Study this program, then commit to what `strlen` returns after `s[3] = 0` and whether the storage shrinks.

```c
#include <stdio.h>
#include <string.h>

int main(void) {
    char s[] = "hunter2";
    printf("strlen=%zu storage=%zu\n", strlen(s), sizeof s);
    for (size_t i = 0; i < sizeof s; i++) {
        printf("s[%zu] = 0x%02x\n", i, (unsigned char)s[i]);
    }
    s[3] = 0;
    printf("after s[3]=0: strlen=%zu text=%s\n", strlen(s), s);
    return 0;
}
```

> [!question] Predict  
> After `s[3] = 0;`, what does `strlen(s)` return, and what does `%s` print?
>
> > [!check]- Answer & Why (the refutation)  
> > Observed:
> >
> > 
> >
> > ```
> > strlen=7 storage=8
> > s[0] = 0x68   s[1] = 0x75   s[2] = 0x6e   s[3] = 0x74
> > s[4] = 0x65   s[5] = 0x72   s[6] = 0x32   s[7] = 0x00
> > after s[3]=0: strlen=3 text=hun
> > ```
> >
> > (The eight `s[i]` lines are shown two-per-row; the program printed one per line.)
> >
> > **Refute.** If the string "knew" its length, overwriting one byte could not change it from 7 to 3. The storage did not shrink: it is still 8 bytes, and bytes 4–7 (`e r 2 NUL`) are still there. The walk now simply stops sooner.  
> > **Repair.** `strlen` means "the distance from here to the first `0x00`".

#### Misconception 2 (the failed path): "`secret` holds the text `hunter2`"

**The wrong hypothesis.** A variable named `secret` that "contains" the password would print as letters and would not change between runs. **The evidence that kills it:**

```c
#include <stdio.h>

int main(void) {
    const char *p = "hunter2";
    printf("p      = %p\n", (const void *)p);
    printf("p + 1  = %p\n", (const void *)(p + 1));
    printf("*p     = %c (0x%02x)\n", *p, (unsigned char)*p);
    printf("p[1]   = %c\n", p[1]);
    printf("*(p+1) = %c\n", *(p + 1));
    return 0;
}
```

```
# run 1                       # run 2 (same binary, immediately after)
p      = 0x5604e3571004       p      = 0x557833145004
p + 1  = 0x5604e3571005       p + 1  = 0x557833145005
*p     = h (0x68)             *p     = h (0x68)
p[1]   = u                    p[1]   = u
*(p+1) = u                    *(p+1) = u
```

Four observations:

- `p` prints as a long hex *number*, not letters.
- That number is different on each run: the leading digits changed, the last three stayed `004`. The system chooses where to place the program each run; why is a later topic.
- `p + 1` is exactly one more than `p`.
- `*p` is a single byte, `0x68` (`h`), and `p[1]` and `*(p+1)` give the same byte.

**Repair.** `p` stores an *address*. `*p` follows the address to one byte. The text lives at the other end of the address, and the address, not the text, varies between runs.

### Contrasting Cases

**What does a "walk to the first 0x00" see?**

| # | Case | Bytes in memory (hex) | Walk result | Observed |
| --- | --- | --- | --- | --- |
| 1 | `char s[] = "hunter2"` | `68 75 6e 74 65 72 32 00` | 7 | `strlen=7 storage=8` |
| 2 | same storage after `s[3] = 0` | `68 75 6e 00 65 72 32 00` | 3 | `strlen=3 text=hun` |
| 3 | argv word `"hunter2 x"` (quoted) | `68 75 6e 74 65 72 32 20 78 00` | 9 | `strlen(guess)=9` |
| 4 | **Non-example:** Python `bytes` | `68 75 6e 00 65 72 32 00` | `len` = 8 | `8 68 75 6e 00 65 72 32 00 3` (see below) |

For row 4, the command was `b=b"hun\x00er2\x00"; print(len(b), b.hex(" "), b.index(0))`. Python's `len` counts every stored byte and has no walk. Only `.index(0)`, the position of the first zero, equals the C answer, `3`. The same eight bytes give two different "lengths" depending on the convention.

**Non-example (not a valid C string).** `printf 'hunter2' | xxd` showed seven bytes with no `0x00` after them. A walker has no signal to stop there, which is why the terminator is part of the string.

**Four pointer expressions on `p = "hunter2"`:**

| Expression | Is a… | Value (from `ptr.c`) |
| --- | --- | --- |
| `p` | address | a long hex number that varies by run |
| `p + 1` | address | `p` plus 1 |
| `*p`, `p[0]` | byte | `h` (`0x68`) |
| `p[1]`, `*(p+1)` | byte | `u` |

For `char`, one step is one byte. For wider element types the step scales, which is deferred.

### Worked Example: reading the program like a machine

**Decision first.** The trigger is unseen source containing `argv[1]`, `strlen` and a `[i]` loop. Three approaches were considered:

- **Guess by running.** Rejected. Seven printable characters give about $95^7 \approx 7.0 \times 10^{13}$ candidates, and even at an optimistic million runs per second that is over two years.
- **Read only the last line.** Rejected. `puts(same ? …)` tells you the verdict channel but not the rule.
- **Trace the program top-down.** Chosen: input, then lengths, then the per-byte compare, then output.

Now trace `./check hunter3`.

| Step | Line | What happens | Why |
| --- | --- | --- | --- |
| 1 | — | The shell splits the command into 2 words: `argc = 2`, `argv[0] = "./check"`, `argv[1] = "hunter3"` | argv is the input channel |
| 2 | 5 | `secret` = address of `68 75 6e 74 65 72 32 00` | a pointer, not the bytes |
| 3 | 6 | `2 < 2` is false, skip the usage message | enough arguments |
| 4 | 10 | `guess` = a copy of the *address* in `argv[1]` | nothing is copied but a number |
| 5 | 11 | `strlen(secret)` walks `68…32`, meets `00` at index 7, returns 7 | length = distance to first zero |
| 6 | 12 | prints `strlen(secret)=7 strlen(guess)=7` | matches the observed output |
| 7 | 13 | `same = (7 == 7)` = 1 | lengths equal, so compare bytes |
| 8 | 14–18 | loop, rows below | stops at the first mismatch |
| 9 | 19 | `same` is 0, so `REJECT` |  |

| i | `guess[i]` | `secret[i]` | equal? |
| --- | --- | --- | --- |
| 0–5 | `h u n t e r` (`68 75 6e 74 65 72`) | same six bytes | yes, `same` stays 1 |
| 6 | `3` (`0x33`) | `2` (`0x32`) | **no**, so `same = 0`; the loop test `i < n && same` fails |

Observed: `strlen(secret)=7 strlen(guess)=7`, then `REJECT`. The mismatch is the byte `0x33` against `0x32`, an ASCII lookup from `ch00.it01`.

**Faded practice.** Trace each case yourself, then open the answer.

> [!question] Faded 1: `./check` (no argument)  
> What is `argc`, which line fires, and what does `argv[0]` contribute?
>
> > [!check]- Answer & Why  
> > `argc = 1`, so line 6 (`1 < 2`) is true. Line 7 prints the usage message with `argv[0]` filled in. Observed: `usage: ./check <guess>`. The program stops before it ever reads `argv[1]`, which is why the check on `argc` comes first. Reading a missing argument would be reading the `NULL` slot.

> [!question] Faded 2: `./check hunter`  
> What is `same` after line 13? Does the loop body ever run? What prints?
>
> > [!check]- Answer & Why  
> > `strlen(guess) = 6`, so `same = (6 == 7) = 0`. The loop test `i < n && same` is false immediately, so the body never runs. Observed: `strlen(secret)=7 strlen(guess)=6`, then `REJECT`. The length test acts as a cheap first filter.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> From memory, draw the 8 bytes of `"hunter2"` in memory. Say what `strlen` returns and exactly how it decides where to stop.
>
> > [!check]- Answer & Why  
> > Bytes `68 75 6e 74 65 72 32 00`. `strlen` returns 7. It starts at the address, advances one byte at a time, and stops at the first `0x00`, counting only the bytes before it. Nothing records the length; it is computed by the walk.

> [!question] 2. Discrimination  
> For `./argv "hunter2 x" b`, classify each: `argc`, `argv[1]`, `argv[1][0]`, `strlen(argv[1])`.
>
> > [!check]- Answer & Why  
> > `argc` is a count (3). `argv[1]` is an address (of the first byte of `hunter2 x`). `argv[1][0]` is a byte (`h`, `0x68`). `strlen(argv[1])` is a count (9, excluding the NUL). The quotes made the shell pass one word, which is why `argc` is 3 and not 4.

> [!question] 3. Novel transfer  
> Predict the output of `./tail_demo hunter2` before reading the answer. (Line 8 uses `+ 2`.)
>
> 
>
```c
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        return 0;
    }
    const char *q = argv[1] + 2;
    printf("%s %zu %c\n", q, strlen(q), q[1]);
    return 0;
}
```
>
> > [!check]- Answer & Why  
> > Observed: `nter2 5 t`. `argv[1] + 2` is the address of byte 2 (`n`), so `q` is a *new pointer into the middle of the same bytes*, not a copy. From there the walk reads `n t e r 2` and stops at the original NUL: 5 bytes. `q[1]` is `argv[1][3]`, which is `t`.

> [!question] 4. Failed-path discrimination  
> Two runs of `ptr` print `p = 0x5604e3571004` and `p = 0x557833145004`. A colleague says "the string changed, so the program is not deterministic". Which printed lines refute that, and why?
>
> > [!check]- Answer & Why  
> > `*p` is `h (0x68)` and `p[1]` is `u` in both runs: the *content* is identical. Only the *address* differs. The difference `p + 1` minus `p` is 1 in both runs, so the layout relative to `p` is stable. A pointer is a location, and locations can move without the bytes changing.

> [!question] 5. Spiral link (`ch00.it01`, `ch00.it03`)  
> The pointer value `0x0000557833145004` is stored as an 8-byte little-endian number. List its bytes in increasing address order. Then say whether `"hunter2"` is reversed in memory in the same way.
>
> > [!check]- Answer & Why  
> > Little-endian puts the least significant byte at the lowest address, so the order is `04 50 14 33 78 55 00 00`. The string is *not* reversed: each character is a one-byte value, so there is no byte order inside it. Characters sit in increasing-address order, `p+0 = h`, `p+1 = u`, and so on. Endianness only concerns the order *within* a multi-byte number.

### Retention Anchors

- **Primitives.** A string is bytes plus a terminating `0x00`; storage = length + 1. A pointer is a number holding an address. `p[i]` is `*(p+i)`. `argv` is a list of pointers, `argc` is how many.
- **Causal edges.** The terminator exists because no length is stored. `strlen` must walk to find the end, so its cost grows with length. A pointer holds an address, so the address can change between runs while the bytes do not. The shell splits words, so quotes decide `argc`.
- **Refuted.** *A C string knows its length*: setting `s[3] = 0` changed `strlen` from 7 to 3 while the storage stayed 8 bytes. *A pointer holds the text*: `p` printed as a varying number while `*p` stayed `h`.
- **Method.** When you meet unseen checker code, trace input, then lengths, then the byte-by-byte compare, then the verdict. Do not guess blindly: $95^7 \approx 7.0 \times 10^{13}$.
- **Next.** `ch00.it05` writes a byte-level solver in Python, unaided.

## Writing a Byte-Level Solver in Python, Unaided

## Writing a Byte-Level Solver in Python, Unaided

> **Provenance, stated plainly.** This unit's target is a toy program written for this course, not a retired CTF challenge. I used it to isolate one skill, writing the inverse of a per-byte transform. The flags (`flag{...}`) are synthetic and belong to no competition. Every output below was produced by running the code. The sandbox was **Ubuntu 24.04.5, Python 3.12.3, gcc 13.3.0**, not Debian 12. On Debian 12 you should get the same bytes, because this arithmetic is deterministic, but I did not observe that [Inference]. The oracle programs ship prebuilt in your challenge directory. How binaries get built is ch01.it01's job, so here they are just given. There is **no assembly** in this unit: the tools that produce it come later. The trace you annotate line by line here is a Python traceback.

### Advance Organizer

**Goal.** You are given a short program that transforms each input byte, and a list of output bytes. You write, from a blank file, a Python program that recovers the input. Then you write the brute-force fallback and compare the two.

**Refreshers (one line each).**

- *ch00.it02:* XOR is its own inverse, so `a ^ k ^ k == a`.
- *ch00.it03:* a byte lives mod 2⁸, so arithmetic that overflows wraps around.
- *ch00.it04:* in C, `*p` is the byte at address `p`, and a string ends at the NUL byte (value 0).

**Introduced here (three).**

1. Iterating bytes with `ord`, `chr` and `bytes.fromhex`.
2. Inverting a per-byte transform by writing the inverse function.
3. Brute force over a 1-byte keyspace with a validity predicate (a yes/no test on a candidate answer).

**Use this procedure when** the artifact shows a short loop that changes each byte independently (no byte depends on its neighbour), and the result is compared with a constant list of bytes.

**Timebox: 60 minutes total.**

| Phase | Minutes | Stop and re-triage if... |
| --- | --- | --- |
| Blank-file attempt at the inverse | 0–25 | no running solver at minute 25 |
| Brute-force version and comparison | 25–40 | still no match at minute 40 |
| Faded example | 40–50 |  |
| Exit check | 50–60 |  |

If you are stuck at minute 25, re-triage by reading only the signature `def inv(t):`, not the body. Then restart the clock for 10 minutes. This is a production unit, so close this page and try the blank file before reading Step 3.

Run it in a throwaway container (the mounting workflow is from CTF 01):

```bash
# Host. Base image: debian:12 (bookworm). Package: python3.
# Expected 3.11.x [Unverified: I observed 3.12.3 on Ubuntu 24.04.5]
docker run --rm -it -v "$PWD/ch00-it05:/work" -w /work debian:12 bash
# Inside the container:
apt-get update && apt-get install -y python3
```

> [!question] Entry Prediction  
> The transform is $f(b) = ((b \oplus \texttt{0x5A}) + \texttt{0xC7}) \bmod 256$. The first target byte is `0x03`. A first-attempt inverse is `chr((t - 0xC7) ^ 0x5A)`. Before reading on, predict what Python does for `t = 0x03`: does it return a character, return the wrong character, or fail? Why?

> [!check]- Answer & Why  
> It fails. `0x03 - 0xC7` is `-196` in Python, because Python integers never wrap. The XOR leaves the negative sign in place, so `chr()` receives a negative number and raises `ValueError`. By hand, the low byte of the result is `0x66`, which is `'f'` and is correct. Only the stray high bits are wrong. In C the same subtraction would have wrapped at 8 bits for free. In Python you must ask for that wrap yourself with `& 0xFF`. The misconception behind this attempt is "Python's `+` and `-` behave like a byte register's".

### Conceptual Why + Worked Example

#### Step 1. Read the source and note the three decisions

This is the artifact (`oracle.c`, given). Reading C is already established.

```c
#include <stdio.h>
#define K 0x5A
#define C 0xC7
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    for (unsigned char *p = (unsigned char *)argv[1]; *p; p++) {
        unsigned char out = (unsigned char)((*p ^ K) + C);
        printf("%02x", out);
    }
    printf("\n");
    return 0;
}
```

Three decisions fall out of it:

- **Order.** XOR happens first, then add. The inverse must undo them in the reverse order.
- **Width.** `unsigned char out` keeps only 8 bits, so the add wraps mod 256.
- **Locality.** Each output byte depends on exactly one input byte. That is what makes a per-byte inverse possible at all.

Observed with the prebuilt `./oracle`:

```text
$ ./oracle flag
03fd0204
$ ./oracle 'flag{xor_add_ok}'
03fd0204e8e9fcefcc020505ccfcf8ee
```

The second line is your target.

#### Step 2. The failed path: assume Python ints behave like bytes

The tempting hypothesis is that `(b ^ K) + C` in Python gives the same answer as in C. The evidence kills it. Run on `b"flag"`:

```text
['0x103', '0xfd', '0x102', '0x104']   <- naive: (b ^ K) + C
03fd0204                              <- same with & 0xFF, and what ./oracle printed
```

Three of the four values carry a `0x100` that does not exist in one byte. This applies to the output side, so it also applies to the inverse. The inverse must also be wrapped, or you get this traceback (the variant that builds a `bytes` object):

```text
Traceback (most recent call last):
  File "/home/claude/ctf/bad2.py", line 3, in <module>
    print(bytes((t - C) ^ K for t in raw))
          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
ValueError: bytes must be in range(0, 256)
```

Read it bottom-up, one line at a time:

1. `ValueError: bytes must be in range(0, 256)` names the exception type and message. Some value fed to `bytes()` was outside 0–255. It does not say which value.
2. The caret line marks the failing expression. It is the whole `bytes(...)` call consuming the generator, not the arithmetic inside.
3. The `print(...)` line is your source text on line 3, so the bug is in your code, not in Python's.
4. The `File ... line 3, in <module>` line is the location. `<module>` means top level, with no function involved.
5. `Traceback (most recent call last):` is a header saying the newest call is last.

Because the message cannot name the bad value, print one value first. Here `print(raw[0], raw[0] - C)` gave `3 -196`.

The `chr()` variant also fails (`ValueError: chr() arg not in range(0x110000)`). But `chr` accepts anything up to `0x10FFFF`, so an overflow such as `0x104` would pass silently as a wrong character. `bytes()` is the stricter check, so prefer it when you build output.

#### Step 3. Peel the transform in reverse and write the solver

The forward chain and the inverse are mirror images:

```mermaid
flowchart LR
  subgraph FWD["Forward f (what the program does)"]
    direction LR
    b["input byte b"] -->|"XOR K"| x["x"] -->|"+ C"| y["y (may exceed 255)"] -->|"& 0xFF"| t["target byte t"]
  end
  subgraph INV["Inverse (what you write)"]
    direction LR
    t2["target byte t"] -->|"- C"| u["u (may be negative)"] -->|"& 0xFF"| x2["x"] -->|"XOR K"| b2["input byte b"]
  end
```

Why each step is valid:

- XOR is its own inverse, so `^ K` undoes `^ K`.
- Subtraction undoes addition only mod 256. In Python, `& 0xFF` on a negative number behaves as if the number were written in infinite two's complement, so `(-196) & 0xFF` is `0x3C`, the correct wrapped value.
- The 256 possible inputs produced 256 distinct outputs, which I checked by running it. So the transform is one-to-one and a unique inverse exists.

Now the solver (`solve.py`):

```python
K, C = 0x5A, 0xC7
TARGET = "03fd0204e8e9fcefcc020505ccfcf8ee"

def inv(t):
    return ((t - C) & 0xFF) ^ K

raw = bytes.fromhex(TARGET)        # hex text -> bytes; iterating gives ints 0..255
print(bytes(inv(t) for t in raw))
print("".join(chr(inv(t)) for t in raw))
```

```text
$ python3 solve.py
b'flag{xor_add_ok}'
flag{xor_add_ok}
```

**Verify with the forward function before you trust it.** The check `bytes(f(b) for b in recovered) == raw` printed `True`. A solver that only looks plausible has proven nothing.

Alternatives rejected, with the reason:

- **XOR the target with `0x5A` only.** This gave `b'Y\xa7X^\xb2\xb3'` for the first six bytes, which is garbage. The add step matters.
- **Build a dictionary mapping each of the 256 forward outputs back to its input.** This works because the transform is one-to-one. Keep it as a fallback when you cannot work out the order of the steps. It only needs a forward function you have already tested against the oracle.

#### Step 4. The brute-force fallback and the comparison

Suppose you could read `C` but `K` is hidden. There are only 256 candidate keys. The validity predicate is what makes each candidate testable. Here it is "starts with `flag{`, ends with `}`, every byte printable".

```python
C = 0xC7
raw = bytes.fromhex("03fd0204e8e9fcefcc020505ccfcf8ee")

def decode(k):
    return bytes(((t - C) & 0xFF) ^ k for t in raw)

def valid(pt):
    return pt.startswith(b"flag{") and pt.endswith(b"}") and all(0x20 <= b < 0x7F for b in pt)

hits = [(k, decode(k)) for k in range(256) if valid(decode(k))]
for k, pt in hits:
    print(hex(k), pt)
print(len(hits), "hit(s) out of 256 keys")
```

```text
0x5a b'flag{xor_add_ok}'
1 hit(s) out of 256 keys
```

The predicate carries the weight. With "printable only" and nothing else, **52 of 256 keys** pass, and you could not tell the answer from the noise.

|  | Inverse function | Brute force |
| --- | --- | --- |
| Needs `K` | yes, read from source | no, it searches for it |
| Needs a predicate | no (verify with forward) | yes, and it must be strong |
| Cost | 1 pass over the bytes | 256 passes (2⁸ keys), still instant |
| Dies when | you get the step order or the mask wrong | the predicate is too weak or too strict |

### Faded Example

Second instance, same shape, different constants. Source (`oracle_b.c`, given): `K = 0x3C`, `C = 0x91`, same loop and same cast as before. Target:

`ebe1eeecd8ebeee9eae9f4e0d9eaddd2`

> [!question]  
> **(a)** Fill the blanks in the inverse using the constants from the source:
>
> 
>
```python
C = 0x91
raw = bytes.fromhex("ebe1eeecd8ebeee9eae9f4e0d9eaddd2")
def inv(t, k):
    return ((t - ____) & ____) ^ ____
```
>
> **(b)** Now treat `K` as unknown. Complete the predicate for the brute-force loop over `k in range(256)`, and predict how many keys pass.

> [!check]- Answer & Why  
> **(a)** `((t - C) & 0xFF) ^ k`, called with `k = 0x3C`. This is the same chain as before with new constants. The `& 0xFF` goes right after the subtraction, before the XOR, because the wrap belongs to the subtraction. The recovered text is `flag{faded_step}`.
>
> **(b)** The predicate is `pt.startswith(b"flag{") and pt.endswith(b"}") and all(0x20 <= b < 0x7F for b in pt)`. Observed: exactly one hit, `0x3c`, giving `flag{faded_step}`. A prefix-plus-suffix-plus-printable predicate is strong enough here. The prefix test alone would already have narrowed it. The "printable only" test alone would not have, as the earlier run showed (52 survivors).

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Evidence to look for |
| --- | --- | --- |
| `ValueError: bytes must be in range(0, 256)` | missing `& 0xFF` after a subtraction | print one raw intermediate value; a negative or ≥256 number confirms it |
| Output is the right length but garbage | wrong step order in the inverse | forward-check `f(inv(t)) == t` fails |
| Many brute-force hits | predicate too weak | tighten it with a known prefix or suffix |
| Zero brute-force hits | predicate too strict, or the key space is bigger than you assumed | loosen the predicate; re-read the source |
| Works on your forward model, not the program | your model disagrees with the oracle | compare byte by byte with the provided program |

Brute force also breaks when the transform is not per-byte. If byte *i* depends on byte *i−1*, a 256-key loop is no longer the right search. You would have to carry state through the loop. That is out of scope here, but spot it early by checking whether each output byte changes when you change only a different input byte.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (blank file, no template, 10 minutes).** Source (`oracle_c.c`, given):
>
> 
>
```c
#define K 0xD2
#define C 0x2B
/* ... same loop ... */
unsigned char out = (unsigned char)((unsigned char)(*p + C) ^ K);
```
>
> Target: `43455e4074484f5d424f584a5e4d4d424f4c7a`. Recover the input.
>
> **Transfer.** Go back to the first target (`03fd0204...`) and assume *both* `K` and `C` are hidden. That is 256 × 256 = 65,536 pairs. Using the same predicate, predict: 0 hits, 1 hit, or several? If several, is that a problem?

> [!check]- Answer & Why  
> **Problem.** Here the order is reversed: add first, then XOR. So the inverse undoes XOR first, then subtracts: `((t ^ K) - C) & 0xFF`. This recovers `flag{order_matters}`. Applying the earlier inverse instead (subtract, then XOR) gave bytes starting `\xca\xc8\xe1...`, not text. That is the signature of the right operations in the wrong order. Always read the order from the source, and always run the forward check.
>
> **Transfer.** Observed: **4 hits**, all decoding to `flag{xor_add_ok}`. The pairs were `(0x1a, 0x87)`, `(0x5a, 0xc7)`, `(0x9a, 0x07)` and `(0xda, 0x47)`. [Inference] They differ only in the top two bits of `K`, with compensating offsets in `C`, and for this particular plaintext they decode identically. I did not derive a general rule. The practical lesson is that the predicate tests the plaintext, not the key. Inspect every hit rather than taking the first one, and do not assume the key you found is the key the program uses.

### Retention Anchors

**Decision triggers**

- A per-byte loop plus a constant target list: write the inverse, then verify it with the forward function.
- Hidden constant of one byte: brute-force it, and write the predicate first.
- Mismatch between your Python and the program: print one value before touching the code.

**Invariants**

- Python integers never wrap. Every wrap you need is an explicit `& 0xFF`.
- Undo steps in the reverse order of the program, and wrap after each subtraction.
- `f(inv(t)) == t` must hold for every target byte before you trust the answer.

**Error traps**

- Reading a solver and feeling sure you could write it. Recognition is not recall, so write it blank.
- Letting `chr()` hide an overflow. It accepts anything up to `0x10FFFF`.
- Trusting a weak predicate: "printable only" passed 52 of 256 keys.

**Stop and re-triage if:** no running solver at minute 25 (show yourself only `def inv(t):`), or no match at minute 40.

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


# First Contact: Identify, Interrogate, Triage

## Build-Your-Own Target: gcc, ELF and Exit Status

## Build-Your-Own Target: gcc, ELF and Exit Status

### Advance Organizer

**Goal.** Build a 15-line flag-checker yourself, run it with right and wrong input, and record every observable result: printed text and exit status. This is your **ground-truth rig**. Later you will meet binaries whose source you cannot see, and every technique you learn (reading traces, decompiler output) gets checked against behaviour you already know for certain.

**Refresher (ch00.it04).** In C, `argv` is an array of `char *` pointers where `argv[0]` is the program's own name and `argv[1]` is the first user argument. `strcmp(a, b)` returns `0` exactly when two NUL-terminated strings match.

**Three new ideas** (jargon is explained where it first appears):

| Idea | One-line meaning |
| --- | --- |
| Compile-and-link pipeline | Source text becomes an *object file*, then the *linker* joins it with library pieces into an *ELF executable* (ELF is Linux's executable file format) |
| Exit status | A small number (0-255) every process hands back when it ends; `echo $?` shows it |
| Input channels | The three doors input can come through: `argv`, *stdin* (the standard input stream, what pipes feed), or a file |

**Apply this procedure when** you need a trustworthy reference target before attacking an unfamiliar one. **Timebox:** 30 min for a novice. **Stop and re-triage if** gcc errors persist after 10 min: switch to the Dockerfile in Step 0.

**Provenance (declared exception).** This unit's target is a self-authored teaching scaffold, not a retired challenge, and its flag `CTF{placeholder}` is a placeholder. The retired challenge it pairs with arrives in the next unit. Everything below that is run output is deterministic from the C source; confirm it in your own container. **This unit contains no assembly on purpose.** Its output is the ground truth that later assembly traces are checked against.

> [!question] Entry Prediction  
> You compiled with `gcc -c check.c -o check.o`, then run (a) `./check.o`. Separately, you have a working checker and run (b) `./check 'CTF{placeholder}' > /dev/null`. The terminal prints nothing for (b). Predict: what happens in (a)? In (b), did the check pass or fail, and what single command tells you?
>
> > [!check]- Answer & Why  
> > (a) The shell refuses: `bash: ./check.o: Permission denied`. A `.o` file is an *object file*, one half-finished piece. The compiler does not mark it executable and it has no complete entry path, so it is not a runnable program yet.  
> > (b) Silence tells you nothing. `/dev/null` threw away the text, but the process still ended with a status. Run `echo $?` immediately afterwards. Here it prints `0`, meaning pass. Wrong input would print `1`, and would also be silent under this redirect.

### Conceptual Why + Worked Example

**Why the steps work.** A *source file* is text a human wrote. The *compiler* translates it into *machine code* (raw CPU instructions stored as bytes) inside an object file. The *linker* then stitches in the standard C library pieces your code calls (`puts`, `strcmp`, `fprintf`) and produces the ELF executable. The binary is therefore **one compiled rendering of the program, not the program itself**. Change a compiler flag and you get different bytes with the same behaviour. That distinction matters later, when you must reason about behaviour rather than bytes.

```mermaid
flowchart LR
  A["check.c<br/>source text"] -->|"gcc -c: compile"| B["check.o<br/>object file, not runnable"]
  B -->|"link with C library pieces"| C["check<br/>ELF executable"]
  C -->|"run with input"| D["stdout/stderr text<br/>+ exit status"]
```

**Exit status** is the OS-level pass/fail channel. By shell convention `0` means success and non-zero means failure. Printed text is just whatever the author chose to write, so the two channels can disagree.

#### Step 0: Environment (about 8 min)

Decision: use a container, not your host gcc. Host compilers differ in version and defaults, so your results would not match this unit. Base image: **Debian 12 (bookworm)**, package `gcc` (12.2.x) plus `libc6-dev` (C headers such as `stdio.h`).

```bash
# on your host
mkdir -p ~/ctf08 && cd ~/ctf08
docker run --rm -it -v "$PWD":/work -w /work debian:12 bash
# inside the container
apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
gcc --version | head -n1
```

Expected last line: `gcc (Debian 12.2.0-…) 12.2.0`. **[Unverified]** The exact Debian revision text can differ with security updates; `12.2.0` is what matters.

**Fallback (use if apt or gcc errors persist past 10 min).** The `debian:12` tag moves over time. For stricter reproducibility, pin the digest shown by `docker images --digests`.

```dockerfile
FROM debian:12
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
```

```bash
docker build -t ctf08-gcc . && docker run --rm -it -v "$PWD":/work ctf08-gcc bash
```

#### Step 1: Write the target (about 3 min)

```bash
cat > check.c <<'EOF'
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <flag>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "CTF{placeholder}") == 0) {
        puts("Correct!");
        return 0;
    }
    puts("Wrong.");
    return 1;
}
EOF
```

It has three outcomes, so you have three exit statuses to observe:

| Condition | Text (channel) | Exit status |
| --- | --- | --- |
| wrong number of arguments | usage line (stderr) | `2` |
| `argv[1]` equals the flag | `Correct!` (stdout) | `0` |
| anything else | `Wrong.` (stdout) | `1` |

*stdout* and *stderr* are the two output streams; both appear on your terminal, but they can be redirected separately.

#### Step 2: Compile in stages (about 4 min)

```bash
gcc -O0 -g -c check.c -o check.o   # source -> object
./check.o                          # observe: refusal
gcc check.o -o check               # object -> ELF executable (the link)
ls -l check                        # now has the x (execute) permission bits
```

Decision on flags:

- `-O0` means "do no optimizing". gcc already defaults to this, but writing it documents intent. The optimizer rewrites code so it no longer follows your source order, which would make early traces harder to read. We reject `-O2` for now.
- `-g` embeds a lookup from machine code back to source line numbers. Nothing here uses it; later units do.
- `-c` stops after the object file. Normally you skip this and run `gcc -O0 -g check.c -o check` in one step. We split it once to make the pipeline visible.

Expected: gcc prints nothing on success, and `./check.o` prints `bash: ./check.o: Permission denied`. Typing `check` instead of `./check` prints `bash: check: command not found`, because the current directory is not on the shell's search path.

#### Step 3: Observe all three outcomes (about 5 min)

Always single-quote the flag so the shell cannot reinterpret `{ } $ ; |`.

```bash
./check;                    echo $?   # usage: ./check <flag>    then 2
./check 'CTF{wrong}';       echo $?   # Wrong.                   then 1
./check 'CTF{placeholder}'; echo $?   # Correct!                 then 0
```

Run `echo $?` *immediately*: every command overwrites `$?`, including a stray `ls`.

#### Step 4: The failed path, killing "silence means failure" (about 3 min)

**Wrong hypothesis:** "If it prints nothing, the check failed." Evidence:

```bash
./check 'CTF{placeholder}' > /dev/null; echo $?   # prints 0 (pass, silent)
./check 'CTF{wrong}'       > /dev/null; echo $?   # prints 1 (fail, equally silent)
```

Both runs look identical on screen, yet one passed and one failed. Silence carries no information. The exit status does.

#### Step 5: The binary is not the program (about 3 min)

```bash
gcc -O2 -g check.c -o check_O2
cmp -s check check_O2; echo $?        # expect 1: the files differ
./check_O2 'CTF{placeholder}'; echo $?   # Correct!  then 0
```

**[Inference]** The `1` is near-certain, because the optimizer changes the generated code. Same source and same behaviour, but different bytes.

### Faded Example

Now the same procedure on a variant that reads **stdin** instead of `argv`. This tests the other two input channels. It uses `fgets(buf, sizeof buf, stdin)`, which reads one line into the 64-byte char array `buf` and *keeps the trailing newline byte if one was typed*.

```bash
cat > check2.c <<'EOF'
#include <stdio.h>
#include <string.h>

int main(void) {
    char buf[64];
    if (fgets(buf, sizeof buf, stdin) == NULL) {
        return 2;
    }
    if (strcmp(buf, "CTF{placeholder}") == 0) {
        puts("Correct!");
        return 0;
    }
    puts("Wrong.");
    return 1;
}
EOF
gcc -O0 -g check2.c -o check2          # given: compile
echo 'CTF{placeholder}' | ./check2; echo $?        # (A) text and status: ____
printf 'CTF{placeholder}' | ./check2; echo $?      # (B) text and status: ____
echo 'CTF{placeholder}' > flag.txt
./check2 < flag.txt; echo $?                       # (C) text and status: ____
# (D) write one command that makes flag.txt work with ./check2: ____
```

> [!question] Fill in (A)-(D), with a reason for each.
>
> > [!check]- Answer & Why  
> > **(A)** `Wrong.` then `1`. `echo` appends a newline, so `buf` holds `CTF{placeholder}\n`. That is 17 bytes against the 16-byte string, and `strcmp` finds them different.  
> > **(B)** `Correct!` then `0`. `printf` with no `\n` sends exactly 16 bytes, so `buf` matches.  
> > **(C)** `Wrong.` then `1`. The `<` redirection feeds the file's bytes to stdin, and `echo` wrote a trailing newline into `flag.txt`. A file is the same channel as a pipe once redirected.  
> > **(D)** `printf 'CTF{placeholder}' > flag.txt` (or `echo -n …`). Then `./check2 < flag.txt` prints `Correct!` with status `0`.

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| `bash: gcc: command not found` | not installed | `apt-get update && apt-get install -y gcc libc6-dev` |
| `E: Unable to locate package gcc` | package lists empty | run `apt-get update` first; needs network |
| `fatal error: stdio.h: No such file or directory` | `libc6-dev` missing | install it |
| `./check 'CTF{placeholder}' | cat; echo $?` prints `0` | `$?` reports the **last** command in a pipeline (`cat`) | use `${PIPESTATUS[0]}` for the first command |
| Unquoted `./check CTF{a,b}` prints usage, status `2` | the shell expands braces into two arguments | single-quote flags |
| `./check2 'CTF{placeholder}' </dev/null` is silent, status `2` | argument sent on the wrong channel; the program only reads stdin | identify the channel before guessing flags |

- **Exit status is 8 bits.** Only values 0-255 survive (mod 256, as in your wraparound work), so `return 256;` reads back as `0`.
- **Text can lie; status can lie too.** A program may print `Correct!` and exit `1`. Neither channel is automatically the grader. Record both.
- **Your rig has the source; real targets do not.** The rig validates your readings of a binary but does not replace reading it.
- **Time:** if the rig is not working at the 30-minute mark, finish Step 3 only and carry the rest into the next unit.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Copy `check.c` to `check42.c` and change it so a wrong flag prints nothing and exits `42`, while the right flag still prints `Correct!` and exits `0`. Compile with `-O0 -g`. Predict the three outputs of `echo $?` for: no argument, `'CTF{wrong}'`, the right flag. Then predict what `./check42 'CTF{wrong}' | cat; echo $?` prints, and why.
>
> > [!check]- Answer & Why  
> > Change the final lines to `return 42;` and delete the `puts("Wrong.");` line. Statuses are `2`, `42`, `0` (the no-argument case still hits the usage branch). The piped version prints `0`: the pipeline's status is `cat`'s, not `check42`'s. Use `${PIPESTATUS[0]}` to see `42`.

> [!question] Novel case  
> A teammate's `flag.txt` makes a stdin-reading checker answer `Wrong.`. They swear the text is exactly `CTF{placeholder}`. Which single command from your toolbox exposes the real difference, and what do you expect to see?
>
> > [!check]- Answer & Why  
> > `xxd flag.txt`. Expect `4354 467b 706c 6163 6568 6f6c 6465 727d` for the 16 visible characters, plus a final byte `0a` on a second line. That is the newline an editor or `echo` added, invisible on screen but present for `strcmp`. The fix is to regenerate the file with `printf` (or `echo -n`).

### Retention Anchors

**Decision triggers**

- Unknown input channel and silent output → check `echo $?` first, then try argv, stdin and file in turn.
- A result looks wrong → rerun with `> /dev/null; echo $?` to separate text from status.
- Need a reference to validate a technique → rebuild it with `gcc -O0 -g` in the Debian 12 container.

**Invariants**

- Binary = one compiled rendering of the program; same source, different flags, different bytes, same behaviour.
- Exit status is the OS pass/fail channel: `0` = success, 0-255 only.
- `$?` is overwritten by every command and reports the last command of a pipeline.

**Error traps**

- Shell vs C: in the shell `0` means success; in a C `if`, `0` means false (`strcmp(...) == 0` means *equal*).
- `echo` appends `\n`; `printf` does not. `fgets` keeps the newline.
- Unquoted `{ } $ ; |` in a flag get interpreted by the shell.

## Artifact Identification: file, hashes and the Triage Fork

## Artifact Identification: file, hashes and the Triage Fork

### Advance Organizer

**Goal.** Given a file you have never seen, spend about 10 minutes and two commands (`file`, `sha256sum`) deciding which family of tools you will use next. Write down why you rejected the others.

**Prerequisite refresher.** In ch01.it01 you built a program with `gcc` and saw it become an ELF executable whose exit status reports pass or fail. Here the files are ones you did not build.

**Four new ideas:** magic bytes and the `file` command, stripped vs not stripped, statically vs dynamically linked, and the triage fork.

**Timebox.** 20 minutes for the five-artifact sheet. **Stop and re-triage if** you still cannot say what a `file` line means after 10 minutes. Re-read the decoder table below rather than trying more tools.

**Scope.** Nothing in this unit is run or taken apart, only identified. The annotated machine-level traces start in later units, once the vocabulary for reading them exists.

> [!question] Entry Prediction  
> You copy a compiled program to a new name: `cp prog notes.txt`. Then you run `file notes.txt` and `sha256sum prog notes.txt`.
>
> 1. Does `file` say (a) `ASCII text`, (b) `ELF 64-bit …`, or (c) an error because `.txt` is not an executable name?
> 2. Are the two hashes the same or different?
>
> Commit to both before opening the answer.

> [!check]- Answer & Why  
> (b), and the hashes are the same. `file` judges the bytes inside the file. The name is stored in the directory, not in the file, so renaming changes nothing `file` or `sha256sum` can see. The worked example shows this on real output.

### Conceptual Why + Worked Example

**Why identification works.** Most file formats begin with a short fixed signature called **magic bytes**. The `file` command reads the first bytes plus a few header fields, matches them against a rulebook, and prints a verdict. The name never enters the check.

A **hash** (`sha256sum`) is a 64-hex-digit fingerprint of every byte. The same bytes always give the same fingerprint, whatever the file is called. Record it in your notes the moment you download an artifact, so you can later tell whether you are holding the same file.

| Family | Bytes at offset 0 | Next toolchain | Evidence status |
| --- | --- | --- | --- |
| ELF (Linux native program) | `7f 45 4c 46` (".ELF") | Native-code tools, from ch01.it03 on | Observed below |
| Script | `23 21` ("#!") plus an interpreter path | Plain text: read it | Observed below |
| Python `.pyc` | 4 version-dependent bytes (observed `cb 0d 0d 0a` for CPython 3.12) | Python bytecode tools | Observed below |
| Java `.class` | `ca fe ba be` | JVM bytecode tools | Format fact, not run here |
| Windows PE | `4d 5a` ("MZ") | Static reading only | Format fact, not run here |

**Bytecode** means instructions for a software machine (Python's or Java's) instead of for the CPU. That is why it needs a different toolchain from ELF.

**Observed on:** Ubuntu 24.04.5 container, `file` 5.45, coreutils 9.4, gcc 13.3.0, Python 3.12.3. This is not the course's Debian 12 image. `[Unverified]` On Debian 12 expect `file` 5.44, so the wording of some lines may differ slightly. Check with `file --version`.

**Authoring note.** These five files are locally built stand-ins, the free equivalent, so every output below is real. Your hashes will differ from mine because a different compiler build produces different bytes. The comparisons between hashes are what matter.

**Step 1: enter a throwaway container.** The files are only read in this unit, but the habit starts now.

```bash
# host: any machine with Docker. Image: debian:12
docker run --rm -it -v "$PWD":/chal:ro debian:12 bash
# inside (network on, setup only):
apt-get update && apt-get install -y file xxd
```

Not run in the authoring sandbox. Expect a `root@<id>:/#` prompt.

**Step 2: make a stand-in ELF.**

```c
/* t.c */
#include <stdio.h>
#include <string.h>
int main(int argc,char**argv){ if(argc>1 && strcmp(argv[1],"open")==0){puts("ok");return 0;} puts("no"); return 1; }
```

```bash
gcc t.c -o t_plain      # observed output: none (silence = success)
file t_plain
```

```text
t_plain: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=d859063d6b53fa5af4d26e7c1c5d7a81a1e77a09, for GNU/Linux 3.2.0, not stripped
```

| Fragment | Meaning for you now |
| --- | --- |
| `ELF 64-bit LSB` | Linux program, 64-bit, little-endian (LSB = least significant byte first). |
| `x86-64` | The CPU family it targets. |
| `dynamically linked` | It borrows shared library code from the system when it starts (see Step 3). |
| `interpreter /lib64/ld-linux…` | The path of the program that sets up a dynamic binary at launch. It is not a Python-style interpreter. |
| `not stripped` | See Step 4. |
| `pie`, `BuildID`, `for GNU/Linux 3.2.0` | Build details. Ignore them for now. |

**Step 3: statically vs dynamically linked.** In a static build the library code is copied into the file. In a dynamic build it is borrowed at start-up. The sizes show the difference.

```bash
gcc -static t.c -o t_static
file t_static
ls -l t_plain t_static | awk '{print $5, $9}'
```

```text
t_static: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux), statically linked, BuildID[sha1]=5cb1c3dad91341b38e144fd8e68fbe73c03ef89d, for GNU/Linux 3.2.0, not stripped
16000 t_plain
785328 t_static
```

The same 3-line program is about 49 times larger when static. In a static binary the author's few lines are a small island inside a large block of library code. Later units teach how to find that island.

**Step 4: stripped vs not stripped.** Build tools can remove the human-readable function names the author's build left behind. `file` reports whether that happened.

```bash
cp t_plain t_stripped && strip t_stripped
file t_stripped | grep -o 'stripped$'
ls -l t_stripped | awk '{print $5}'
sha256sum t_plain t_stripped
```

```text
stripped
14472
0a5939151ed0d82d6020ad1edf82a076fa2267e43f99000e8c3e60f3e7fba7a5  t_plain
8454fd29dbc139c41da4ee3925cb412de1e773a94ae9d19374b24c8b9bd1d0bf  t_stripped
```

Stripping removed bytes (16000 → 14472) and changed the hash. The BuildID shown by `file` was identical for both files in my run, so it is not a substitute for the hash. You will feel the cost of "stripped" in later units. For now it is a note on your sheet.

**Step 5: kill the wrong hypothesis, "the extension tells you the type".**

```bash
cp t_plain looks_like_notes.txt
file looks_like_notes.txt | cut -c1-60
sha256sum looks_like_notes.txt
xxd t_plain | head -1
```

```text
looks_like_notes.txt: ELF 64-bit LSB pie executable, x86-64
0a5939151ed0d82d6020ad1edf82a076fa2267e43f99000e8c3e60f3e7fba7a5  looks_like_notes.txt
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
```

The `.txt` file is an ELF, and its hash equals `t_plain`'s. The evidence is the first four bytes, `7f 45 4c 46`.

**Step 6: the other two observed families.**

```bash
file t.sh t.pyc
xxd t.sh | head -1; xxd t.pyc | head -1
```

```text
t.sh: POSIX shell script, ASCII text executable
t.pyc: Byte-compiled Python module for CPython 3.12 or newer, timestamp-based, .py timestamp: Sat Dec  5 11:42:47 2026 UTC, .py size: 59 bytes
00000000: 2321 2f62 696e 2f73 680a 6563 686f 2068  #!/bin/sh.echo h
00000000: cb0d 0d0a 0000 0000 b7f8 136b 3b00 0000  ...........k;...
```

A `.pyc` is tied to a Python version, so write that version in your notes. A script is plain text, so you read it rather than analyse it.

**The fork.**

```mermaid
flowchart TD
  A["Unknown file in /chal"] --> B["sha256sum: record the fingerprint"]
  B --> C["file: read the magic bytes"]
  C --> D{"Which family?"}
  D -->|"ELF 7f 45 4c 46"| E["Native route"]
  D -->|"Python .pyc header"| F["Python bytecode route"]
  D -->|"ca fe ba be"| G["Java bytecode route"]
  D -->|"MZ"| H["Windows PE route"]
  D -->|"#! or ASCII text"| I["Plain text: read it"]
  D -->|"data, or contradicts the name"| J["Re-triage: hex head, then reconsider"]
  E --> K["Note on sheet: stripped? static or dynamic?"]
```

**The five-artifact sheet.** Each slot must be pinned and verified in the archive at build time.

| Slot | Artifact | `file` says | Next tool | Alternatives rejected, and why |
| --- | --- | --- | --- | --- |
| 1 | Candidate: picoCTF 2022 "Bbbbloat" (retired). sha256: `<pin at build>` | `[Unverified]` ELF, dynamically linked, not stripped. Check at pin time. | Native route | Reading it as text: it is binary. Running it on the host: unknown author code, and the verdict tells you nothing about intent. |
| 2 | Stand-in `t_stripped` | ELF, dynamically linked, **stripped** | Native route, noting that names are gone | Treating it as a new family: it has the same magic as slot 1. |
| 3 | Stand-in `t.pyc` | Byte-compiled Python, CPython 3.12+ | Python bytecode tools (stdlib `dis`, a decompiler) | Native tools: the bytes are not CPU instructions. |
| 4 | Slot `[pin at build]` | `[Unverified]` compiled Java class data | JVM tools (`javap` ships with a JDK) | Native tools: wrong machine. Running it unsandboxed: unknown code. |
| 5 | Slot `[pin at build]` | `[Unverified]` PE32/PE32+ executable for MS Windows | Static reading only | Running it: it is Windows code and will not start as an ordinary Linux program. A compatibility layer such as Wine is a free option, but `[Unverified]` it suffices for any given challenge. |

### Faded Example

> [!question] Complete the row for `t_stripped`  
> Facts: `file` ends in `, stripped`. Size is 14,472 bytes against `t_plain`'s 16,000. Hashes start `8454fd29…` and `0a593915…`.
>
> 1. Family: **ELF** (given).
> 2. Linking: ___
> 3. Same file as `t_plain`? ___ (name the evidence)
> 4. Next toolchain, plus one alternative rejected and why: ___
> 5. Stop-and-re-triage condition: ___

> [!check]- Answer & Why  
> 2. **Dynamically linked.** `file` prints that phrase, and the small size agrees with it.  
> 3. **No.** The hashes differ and the sizes differ. The matching BuildID is not evidence of identity, because it survived stripping unchanged.  
> 4. **Native route**, with "names removed" noted on the sheet. Rejected: Python bytecode tools, because the first bytes are `7f 45 4c 46`, not a `.pyc` header.  
> 5. If you still cannot read the `file` line after 10 minutes, stop using tools and re-read the decoder table.

### Boundary Conditions & Failure Modes

**Failed path: "just run it on the host to see what it does."**

- **Evidence against:** `file` tells you the format, not the behaviour.
- **Risk:** running it executes unknown author code with your account's rights. Sandbox policy kills this path.
- **Rule:** the container comes first, every time.

| Failure | Signal | Response |
| --- | --- | --- |
| Magic collision | `ca fe ba be` is also used by another format family, so the first four bytes alone can mislead. | Let `file` use the following bytes, and read its full line. |
| `file` says `data` | No rule matched. It may be corrupt, truncated, or tampered with. | Re-triage with `xxd | head`. Do not guess a toolchain. |
| Name and `file` disagree | Like `looks_like_notes.txt`. | Trust the bytes. |
| Hash found online | Someone has seen the file. | That says nothing about safety, so it is not permission to run it. |
| Not understood after 10 min | Timebox breached. | Stop and re-triage. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (about 6 minutes)  
> Three files arrive. All lines are real output from this unit's stand-ins, with the BuildID truncated:
>
> - `a: POSIX shell script, ASCII text executable`
> - `b: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux), statically linked, BuildID[sha1]=5cb1c3da…, not stripped`, 785,328 bytes
> - `c: ELF 64-bit LSB pie executable, x86-64, …, dynamically linked, …, stripped`, 14,472 bytes
>
> For each, give the family, the next tool, one rejected alternative, and one note for your sheet. Then say what you conclude if `sha256sum` prints the same hash for `a` and a fourth file named `a.bak`.

> [!check]- Answer & Why
>
> - **a:** plain text. Read it with `cat`. Rejected: native tools, since there is no machine code.
> - **b:** ELF, static. Native route. The large size is mostly copied library code. Rejected: Python tools, because the magic is not a `.pyc` header.
> - **c:** ELF, dynamic, stripped. Native route, noting that names are gone. Rejected: treating it as unrelated to `b`, since they share a family and differ only in notes.
> - **Same hash:** the two files are byte-identical, whatever their names. Analyse one and skip the other.

> [!question] Novel transfer (about 5 minutes)  
> A file `crackme.jar` is reported by `file` as `Zip archive data` (exact wording may vary by version). It is not on your decoder table. What is your hypothesis, how do you test it without running anything, and what would kill it?

> [!check]- Answer & Why  
> **Hypothesis:** a Java archive. These are zip containers that hold `.class` files, so the JVM route applies. **Test:** list the contents, for example `unzip -l crackme.jar`, which reads the archive without executing it. Look for `.class` entries and a `META-INF/` folder. **Kills it:** no `.class` entries means it is just a zip, so go back to identification on the extracted files. The decision pattern is the same as before: read the bytes, form a hypothesis, and test it with a safe read-only command before choosing a toolchain.

### Retention Anchors

**Decision triggers**

- New file → `sha256sum`, then `file`, then the fork. Never the extension first.
- `7f 45 4c 46` → native route. `ca fe ba be` → JVM route. `4d 5a` → Windows static route. `#!` or ASCII → just read it. `.pyc` header → Python route plus a version note.

**Invariants**

- `file` and `sha256sum` read bytes, never names.
- Same hash means same bytes. A different hash means different bytes, even for a stripped copy.

**Error traps**

- Trusting the extension. Running before a container. Treating BuildID as a hash.
- Reading "stripped" or "static" as a verdict. They are notes on your sheet, not a family.
- Pushing past 10 minutes without understanding the `file` line.

**Next Steps:** ch01.it03 (strings, ltrace and strace: Black-Box Interrogation) picks up the native route from here.

## strings, ltrace and strace: Black-Box Interrogation

## strings, ltrace and strace: Black-Box Interrogation

### Advance Organizer

**Goal.** You are handed a program you did not write. Without reading its internals, you will ask it three cheap questions and learn whether its password check can be read straight off:

- `strings` asks what text is stored inside the file.
- `ltrace` asks what library functions it calls, with their arguments.
- `strace` asks what requests it makes to the operating system.

**Refresher (ch01.it02).** `file` told you whether an artifact was ELF, whether it was "dynamically linked" or "statically linked", and whether it was "stripped". Those words decide which of today's tools has anything to look at.

**When this applies.** The artifact is a Linux ELF executable you can run in your container. It prompts for or accepts a password, or sets an exit status you care about.

**Timebox for a novice: 30 minutes.**

| Slot | Minutes |
| --- | --- |
| Container and tools setup | 5 |
| `strings` | 5 |
| `ltrace` | 5 |
| `strace` | 5 |
| Writing up what you saw | 10 |

> [!warning] Stop and re-triage if  
> You have run all three tools and none of them shows you a plain compare of your input against something you could not already see. Then the check is not a plain library compare. Stop, write down that fact, and move on to the next unit instead of re-running the same tools.

**Artifacts used.** Real, retired challenges first; two small constructed binaries are labelled as constructed.

| Label | Artifact | Provenance |
| --- | --- | --- |
| A | IOLI `crackme0x00` | The IOLI crackmes were designed by Pau Oliva Fora as a graded set of reverse-engineering exercises. The x86-64 port used here (BinaryResearch/IOLI64) rebuilds the original 32-bit Linux binaries from approximated source, built with GCC 9.3.0 on Ubuntu, and the repository was archived read-only in March 2026. |
| C | IOLI `crackme0x01` | Same repository. |
| B | `decoy` ("Vault v1") | **Constructed for this unit.** Source in the build recipe below. |
| D | `tracecheck` | **Constructed for this unit.** Source in the build recipe below. [rada](https://book.rada.re/crackmes/ioli/intro.html)[github](https://github.com/BinaryResearch/IOLI64) |

The labels are not in alphabetical order on purpose: A, B, C are the three binaries of the lab, and D appears later.

**Environment.**

```bash
# Base image: debian:12 (bookworm)
# Packages:   binutils (strings), ltrace, strace, file, gcc, git
docker run --rm -it --cap-add=SYS_PTRACE -v "$PWD":/lab -w /lab debian:12 bash
# inside the container:
apt-get update && apt-get install -y binutils ltrace strace file gcc git
git clone --depth 1 https://github.com/BinaryResearch/IOLI64
cd IOLI64/binaries && sha256sum crackme0x00 crackme0x01
```

Observed output of the last command:

```text
7e510c06da2895fd6846d1c5bc78e550b94f72bcf17a45d4804f4c959e624b49  crackme0x00
575b6ad1beaed1bee0d78d0bb7f0c32329266622f3cd761803a32a3715f86689  crackme0x01
```

If `strace` or `ltrace` answers "Operation not permitted" on every run, your container is missing the `--cap-add=SYS_PTRACE` flag shown above.

> [!warning] Verification note  
> Every output in this unit was observed in the authoring sandbox: Ubuntu 24.04.5, binutils 2.42, ltrace 0.7.3-6.4ubuntu3, strace 6.8, gcc 13.3.0. The Debian 12 image was not available there. Expect the same line shapes on Debian 12 (binutils 2.40). Hex addresses will differ, and so may exact numbers such as the `strcmp` return value. **[Unverified]** that every line matches character for character.

> [!example]- Build recipe for B and D (contains both answers; open only to build, then close)  
> Save as `decoy.c`:
>
> 
>
```c
#include <stdio.h>
#include <string.h>
int main(void)
{
    char key[9];
    char guess[64];
    key[0] = 'l'; key[1] = 'a'; key[2] = 'n'; key[3] = 't';
    key[4] = 'e'; key[5] = 'r'; key[6] = 'n'; key[7] = '7';
    key[8] = '\0';
    puts("Vault v1");
    puts("Hint: the password is admin123");
    printf("Password: ");
    if (scanf("%63s", guess) != 1) return 2;
    if (strcmp(guess, key) == 0) { puts("Access granted"); return 0; }
    puts("Access denied");
    return 1;
}
```
>
> Save as `tracecheck.c`:
>
> 
>
```c
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
int main(void)
{
    char guess[64];
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) { puts("Nothing to see here"); return 3; }
    printf("Password: ");
    if (scanf("%63s", guess) != 1) return 2;
    if (strcmp(guess, "mosaic42") == 0) { puts("Access granted"); return 0; }
    puts("Access denied");
    return 1;
}
```
>
> Build with `gcc -O0 -o decoy decoy.c && gcc -O0 -o tracecheck tracecheck.c`. Keep `-O0`: the compiler is then not asked to optimise, and `decoy`'s key stays assembled character by character.

**Lab log.** Keep one row per binary and fill the cells as you go.

| Binary | Your prediction | `strings` saw | `ltrace` saw | `strace` saw | Verdict |
| --- | --- | --- | --- | --- | --- |
| A |  |  |  |  |  |
| B |  |  |  |  |  |
| C |  |  |  |  |  |

---

### Entry Prediction

Here is what each binary does, described from its source code. In the real lab you will not have this description; it is given now so you can reason about what each tool is able to see.

- **A** compares the typed text with a fixed piece of text using the library function `strcmp`.
- **B** prints a hint line, then compares the typed text with a key the program builds one character at a time while it runs.
- **C** converts the typed text to a whole number and compares that number with a constant number.

> [!question] Entry Prediction  
> For each of A, B and C, say whether `strings`, `ltrace` and `strace` will show the expected password. Write a yes or no per tool, and a one-line reason for any "yes". Then name the one binary where you expect a trap.
>
> > [!check]- Answer & Why
> >
> > |  | `strings` | `ltrace` | `strace` |
> > | --- | --- | --- | --- |
> > | A | Yes, as a candidate: the text sits in the file | Yes: `strcmp` arguments are printed | No |
> > | B | **No.** It shows only the hint, and the hint is wrong | Yes | No |
> > | C | No: the number is not text | No: no library compare happens | No |
> >
> > The trap is **B**. `strings` reads bytes stored in the file, and B's key is never stored as text because it is assembled while running. The only password-looking text in the file is the decoy hint. `ltrace` records the arguments that actually reach `strcmp` at run time, so it sees the real key. C defeats all three tools, which is exactly the "re-triage" case from the Advance Organizer.

---

### Conceptual Why + Worked Example

#### Why three tools: three boundaries

A program touches three layers, and each tool listens at one of them.

- **`strings`** reads the file at rest, runs nothing, and prints every run of at least *n* printable ASCII characters (default 4).
- **`ltrace`** runs the program and prints each call it makes into **libc**. libc is the C standard library: a shared file of ready-made functions such as `strcmp`, `puts` and `scanf`.
- **`strace`** runs the program and prints each **system call**: a request to the **kernel**, the core of the operating system, for something the program cannot do itself, such as reading input, writing output or opening a file.

```mermaid
flowchart LR
  F["ELF file on disk"] -. "strings: reads bytes, runs nothing" .-> T["printable text"]
  F -- "execute" --> P["running program"]
  P -- "library calls: strcmp, scanf, puts (ltrace sees these)" --> L["libc shared library"]
  L -- "system calls: read, write, openat, ptrace (strace sees these)" --> K["kernel"]
```

Two consequences follow from the diagram:

1. `ltrace` and `strace` **execute** the program. Only run an unseen binary inside the container, as in CTF 01.
2. They see only the path your input takes. A wrong password shows you the wrong-password path.

#### Worked example: IOLI crackme0x00 (artifact A)

**Step 1: `file`.** The decision is whether `ltrace` has anything to attach to.

```bash
file crackme0x00 | sed 's/BuildID.*for GNU/[...] for GNU/'
```

```text
crackme0x00: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, [...] for GNU/Linux 3.2.0, not stripped
```

"Dynamically linked" means the program borrows functions from libc at run time, so a library-call boundary exists. All three tools are usable.

**Step 2: `strings`.** The decision is to filter, because the default output is long.

```bash
strings -n 6 crackme0x00 | grep -n -E "Crackme|Password|250382|Invalid|strcmp|scanf"
```

```text
3:__isoc99_scanf
5:strcmp
11:IOLI Crackme Level 0x00
12:Password: 
13:250382
14:Password OK :)
15:Invalid password!
37:strcmp@@GLIBC_2.2.5
44:__isoc99_scanf@@GLIBC_2.7
```

- Lines 3 and 5 are the names of library functions the program asks libc for. `strcmp` being on the list is a first cue that `ltrace` will be worth running.
- Lines 37 and 44 are the same names with version tags; ignore them until ch01.it04.
- Line 13, `250382`, sits between the prompt and the success message. That is suggestive, but only a **hypothesis**.

**Step 3: `ltrace` with a deliberately wrong input.** The decision is to test the hypothesis against what the program really compares. `2>&1 >/dev/null` keeps only the trace.

```bash
ltrace ./crackme0x00 <<< ABC 2>&1 >/dev/null
```

```text
puts("IOLI Crackme Level 0x00")                  = 24
printf("Password: ")                             = 10
__isoc99_scanf(0x402027, 0x7fff5e4d29c0, 0, 0)   = 1
strcmp("ABC", "250382")                          = 15
puts("Invalid password!")                        = 18
+++ exited (status 0) +++
```

Each line reads `function(arguments) = return value`:

| Line | What it means |
| --- | --- |
| `puts(...) = 24` | Printed the banner (23 characters plus a newline) |
| `printf(...) = 10` | Printed the 10-character prompt |
| `__isoc99_scanf(...) = 1` | Read your input; the return value 1 means one item was parsed. The two hex numbers are addresses that change every run; ignore them |
| `strcmp("ABC", "250382") = 15` | **The check.** Argument 1 is what you typed. Argument 2 is what the program expects. A return of 0 would mean equal. On this system the non-zero result is 15, but only "zero or non-zero" is portable |
| `puts("Invalid password!") = 18` | The wrong-path message |

**Step 4: test.**

```bash
./crackme0x00 <<< 250382; echo "exit=$?"
```

```text
IOLI Crackme Level 0x00
Password: Password OK :)
exit=0
```

Running `ltrace` with `250382` shows `strcmp("250382", "250382") = 0` followed by `puts("Password OK :)")`. The hypothesis is confirmed by the program's own behaviour, not by text proximity. Public write-ups of this level report the same password. One such write-up lists it as the password for level 0. [github](https://hkopp.github.io/2017/02/the-ioli-crackmes)

**Step 5: `strace`, for completeness.** The decision here is to learn whether the program also depends on any file or network. `-o` writes the trace to a file so it does not mix with program output, and `-e trace=...` keeps only three call types.

```bash
strace -o /tmp/t.txt -e trace=openat,read,write ./crackme0x00 <<< ABC >/dev/null; cat /tmp/t.txt
```

```text
openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
read(3, "\177ELF\2\1\1\3\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\220\243\2\0\0\0\0\0"..., 832) = 832
read(0, "ABC\n", 4096)                  = 4
write(1, "IOLI Crackme Level 0x00\nPassword"..., 52) = 52
+++ exited with 0 +++
```

- **Lines 1 to 3** are the system loading libc. The `3` after `=` is a file descriptor, a small number the kernel hands back as a handle to the opened file. This is loader noise.
- **Line 4**: `read(0, "ABC\n", 4096) = 4`. Descriptor 0 is standard input, the stdin channel from CTF 01. The program asked for up to 4096 bytes and got 4: `A`, `B`, `C` and a newline.
- **Line 5**: `write(1, ..., 52) = 52`. Descriptor 1 is standard output. Cross-check against `ltrace`: 24 + 10 + 18 = 52. The output was sent in one write because it was not going to a terminal.
- **What is absent**: no `openat` of any data file after startup. The expected password is not read from a file; it lives inside the program, which agrees with `strcmp`.

**Alternatives rejected.** Reading the program's instructions directly would work, but costs far more than a minute per tool and is taught in later chapters. Guessing passwords by brute force has no basis here: nothing told us the search space.

---

### Faded Example

**Artifact B: `decoy`, constructed.** This is where the wrong hypothesis is named and killed.

> **Wrong hypothesis for this unit:** "The text sitting next to the prompt is the secret."

Given: `strings` output for B, and the hint it printed when run.

```bash
strings -n 6 decoy | grep -n -E "Vault|Hint|Password|Access|lantern"
```

```text
16:Vault v1
17:Hint: the password is admin123
18:Password: 
19:Access granted
20:Access denied
```

> [!question] Faded step 1  
> Which of these lines would you treat as a candidate password, and what would you try next? Name the single command that tests the candidate against what the program really compares.
>
> > [!check]- Answer & Why  
> > The candidate is `admin123`, from line 17. The right next step is `ltrace ./decoy <<< admin123 2>&1 >/dev/null`. Typing the candidate into the program only tells you it fails. A trace tells you what it was compared with, which tells you what to try instead.

> [!question] Faded step 2  
> Here is the `ltrace` result:
>
> 
>
```text
puts("Vault v1")                                 = 9
puts("Hint: the password is admin123")           = 31
printf("Password: ")                             = 10
__isoc99_scanf(0x55a1dda2a042, 0x7ffce63489f0, 0, 0) = 1
strcmp("admin123", "lantern7")                   = -11
puts("Access denied")                            = 14
```
>
> State the password, the evidence that kills the hypothesis, and why `strings` could not find the key.
>
> > [!check]- Answer & Why  
> > The password is `lantern7`: it is `strcmp`'s second argument, and the first is your typed `admin123`. A non-zero result, here -11, means mismatch. The hint line in the file is a decoy, so your hypothesis is dead. `strings` reports only text stored in the file as printable runs. The key is assembled one character at a time while the program runs, so the file never holds it as text. The check: `./decoy <<< lantern7` printed `Access granted` with exit status 0.

> [!question] Faded step 3  
> Predict whether `strace -e trace=openat,read,write ./decoy` will show `lantern7`. Then say what it does show.
>
> > [!check]- Answer & Why  
> > It will not. The comparison happens inside the program and never reaches the kernel. The observed trace ended with `read(0, "admin123\n", 4096) = 9` and `write(1, "Vault v1\nHint: the password is a"..., 64) = 64`. `strace` can show what you typed and what was printed, never what was compared in memory.

---

### Boundary Conditions & Failure Modes

| Situation | Evidence | Why | Action |
| --- | --- | --- | --- |
| `-n` set too high | `strings -n 7 crackme0x00 | grep -c 250382` printed `0`; with `-n 6` it printed `1` | `250382` has 6 characters, so a threshold of 7 drops it | Start at the default of 4 and filter with `grep`; never conclude "no string" from one `-n` |
| Compare is not a library call (artifact C) | `ltrace` of `crackme0x01` with `ABC` shows `__isoc99_scanf(...) = 0` and then straight to `puts("Invalid Password!")`; `strace` shows only `read(0, "ABC\n", 4096) = 4`; `strings` has no number | The program turns your text into a number and compares inline, so no function call carries the expected value | **Re-triage trigger fired.** Record "none of the three shows the check" and move to the next unit |
| Statically linked binary | `ltrace` on a static build of `decoy` printed `Couldn't find .dynsym or .dynstr in "/proc/464/exe"` and no calls; `strace` still showed `read` and `write` | `ltrace` listens at the boundary with shared libraries, and a static binary has none. The PID in that message will differ for you | Check `file` first; use `strings` and `strace` |
| The program notices being traced (artifact D) | See below | `ltrace` and `strace` both take over the program's one tracing slot | Name the call with `strace`, then neutralise it |

#### The tracer-detection case

```bash
ltrace ./tracecheck <<< abc 2>&1 >/dev/null
```

```text
ptrace(0, 0, 0, 0)                               = -1
puts("Nothing to see here")                      = 20
+++ exited (status 3) +++
```

```bash
strace -o /tmp/p.txt -e trace=ptrace,read,write ./tracecheck <<< abc >/dev/null; tail -n 4 /tmp/p.txt
```

```text
read(3, "\177ELF\2\1\1\3\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\220\243\2\0\0\0\0\0"..., 832) = 832
ptrace(PTRACE_TRACEME)                  = -1 EPERM (Operation not permitted)
write(1, "Nothing to see here\n", 20)   = 20
+++ exited with 3 +++
```

- **`ltrace`** shows `ptrace(0, 0, 0, 0) = -1`: the first argument is a bare 0, with no name.
- **`strace`** decodes the same call as `PTRACE_TRACEME`, returning `EPERM`.
- **The program** refuses to continue and exits with status 3 (`echo $?` would show it).
- **Neutralising it.** `strace` can force a return value:

```bash
strace -o /tmp/q.txt -e trace=ptrace -e inject=ptrace:retval=0 ./tracecheck <<< abc >/dev/null; cat /tmp/q.txt
```

```text
ptrace(PTRACE_TRACEME)                  = 0 (INJECTED)
+++ exited with 1 +++
```

The program now proceeds to its normal wrong-password path (exit 1). `inject` ships with strace 6.8, which was observed here. **[Unverified]** for Debian 12's strace; check `strace --version` and `man strace`.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Build `tracecheck` from the recipe and do not open its source again. Make it print `Access granted` and record exit status 0. In your lab log, write which tool gave you each piece of information. Timebox: 15 minutes. Stop and re-triage if none of the three tools shows you a candidate within 15 minutes.
>
> > [!check]- Answer & Why  
> > `strings -n 6 tracecheck | grep -n -E "Nothing|Password|Access|mosaic"` printed `17:Nothing to see here`, `18:Password:` , `19:mosaic42`, `20:Access granted` and `21:Access denied`. Run it plainly with `./tracecheck <<< mosaic42; echo "exit=$?"`, which prints `Password: Access granted` and `exit=0`.
> >
> > The decisions:
> >
> > - `ltrace` is blind here: it only ever shows the `ptrace` refusal and exit 3.
> > - `strace` names that refusal.
> > - `strings` is the winning tool this time.
> >
> > The lesson is that the right tool depends on the artifact. Under tracing, this program never reaches the compare, so a trace would have told you nothing about the password. Test the `strings` candidate by running the program untraced.

> [!question] Transfer  
> `file` tells you a different binary is **statically linked** and **not stripped**. Which of the three tools do you run first, which do you expect to fail, and how would that failure look?
>
> > [!check]- Answer & Why  
> > Run `strings` and `strace` first. Expect `ltrace` to fail: the observed message on a static build was `Couldn't find .dynsym or .dynstr in "/proc/<pid>/exe"`, followed by no call lines. The reason is structural: a static binary has no shared-library boundary to listen at. Do not read the error as "the program makes no calls".

---

### Retention Anchors

**Decision triggers.**

| If the artifact shows… | Do this | Because |
| --- | --- | --- |
| Dynamically linked, readable prompt text | `strings -n 4`, filtered, then `ltrace` | Cheap and fast; `ltrace` confirms the real compare |
| `strcmp` or `strncmp` among the names in `strings` | `ltrace` with a wrong input | The expected value may appear as the second argument |
| Statically linked | `strings`, `strace` | `ltrace` has no boundary to hook |
| Program exits early under a tracer | `strace`, then `inject` | `strace` names `ptrace`; the call can be forced to succeed |
| No library compare after all three tools | Stop, note it, move to ch01.it04 | The check is inline, so these tools cannot see it |

**Invariants.**

- `strings` shows what is stored. `ltrace` and `strace` show what one run did.
- `strcmp(a, b) = 0` means equal. Only zero versus non-zero is portable.
- A candidate is a hypothesis until the program's own behaviour accepts it.

**Common error traps.**

- Treating text adjacent to the prompt as the secret (killed by `ltrace` on B).
- Setting `-n` above the length of the string you are hunting.
- Forgetting `2>&1 >/dev/null`, so the program's output mixes into the trace.
- Running an unseen binary outside the container.
- Trusting a trace from a program that detects tracing.

**Looking ahead.** C stays unsolved here. The next unit, ch01.it04 (Sections, Symbols and Where Constants Live), explains where in the file constants such as `5274` are stored and how to find one without running anything.

## Sections, Symbols and Where Constants Live

## Sections, Symbols and Where Constants Live

> [!note] Run provenance (read once)  
> The lab binaries below (`chk`, `chk2`) are **author-built teaching binaries**, not retired challenges. Every output block was produced by running the command on **Ubuntu 24.04, binutils 2.42, gcc 13.3.0**. Your target environment is Debian 12 with binutils 2.40. The flags used here (`-S`, `-s`, `-h`, `-W`, `-j`) exist in 2.40. Column layout should match, but section numbers and addresses may differ with gcc 12.2 [Inference]. Compare the *shape* of the output, not the exact numbers. A retired-challenge pointer for extra practice is at the end of the Contrasting Cases section.

### Advance Organizer

**Where this fits.** Unit ch01.it02 told you what kind of file you hold (ELF, stripped or not). Unit ch01.it03 let you interrogate it by running it (`strings`, `ltrace`, `strace`). This unit covers what to do when the interrogation comes back empty and the flag check is still somewhere in the file.

**The problem it solves.** `strings` found nothing, `ltrace` showed no `strcmp` with the answer, and you still need to find the hard-coded bytes the program compares against. That means knowing *where in the file* constants live and how to dump them.

**Four terms, pre-trained:**

- **Section**: a named, labelled byte range inside the single ELF file. It is a label on a range, not a separate file.
- **`.text`**: the machine instructions (code).
- **`.rodata`**: read-only data, i.e. constants the program may read but never change.
- **`.data` / `.bss`**: `.data` holds variables that start with a non-zero value. `.bss` holds variables that start as all zeros, and the file stores only its size, not its bytes.

You will also meet two tools: `readelf -S` (the section list) and `objdump -s` (a hex dump of a section).

**Why no register trace here.** Your course rule is that assembly is read from worked traces. Registers and instruction decoding begin in ch02. The line-by-line annotated trace in this unit is therefore a trace of *bytes in a dump*, which is the same reading habit applied one layer down.

### Entry Prediction

The next block is the source of the lab program. It stores the 8-character flag in a table where **each character occupies 4 bytes** (a 32-bit integer per character). Only the text `CTF{lab}` is the "secret".

```c
// chk.c — author-built lab, NOT a retired challenge
#include <stdio.h>
#include <string.h>
#include <stdint.h>
static const uint32_t table[] = {                 /* const -> read-only data */
    0x00000043, 0x00000054, 0x00000046, 0x0000007b,
    0x0000006c, 0x00000061, 0x00000062, 0x0000007d, 0x00000000 };
int  attempts = 3;      /* non-const, starts non-zero -> .data */
char scratch[64];       /* starts all zero            -> .bss  */
int check(const char *s) {
    size_t i;
    for (i = 0; table[i] != 0; i++)
        if ((uint32_t)(unsigned char)s[i] != table[i]) return 0;
    return s[i] == 0;
}
int main(int argc, char **argv) {
    if (argc < 2) { puts("usage: chk <flag>"); return 2; }
    if (check(argv[1])) { puts("ok"); return 0; }
    puts("no"); return 1;
}
```

> [!question] Predict before you read on  
> `strings -n 4 chk` is run on the compiled binary (`-n 4` means "print runs of at least 4 printable characters"). (a) Will `CTF{lab}` appear? (b) In which section's bytes do you expect the table to sit: `.text`, `.rodata`, `.data` or `.bss`? Commit to both answers.
>
> > [!check]- Answer & Why  
> > (a) **No.** Observed: `strings -n 4 chk | grep -n -i -E 'CTF|lab'` printed nothing and exited with status 1 (no match). Each character is stored as `43 00 00 00`, so the longest printable run is 1 character, below the 4-character minimum. (b) **`.rodata`**. The table is `const`, so the compiler places it in read-only data. If you picked `.data`, the reasoning was close but missed `const`. A non-const initialised variable goes in `.data`, and `attempts` is the one that does.

### Intuition to Formalism (Concreteness Fading)

#### Step 1. Concrete: a floor plan of one building

Think of the ELF file as one building with a floor plan. The plan lists rooms by name with a start position and a size. `.text` is the machine room, `.rodata` the locked archive, `.data` the whiteboard room (it has writing on it, and you may rewrite it), and `.bss` an *empty* room marked on the plan but never furnished. It is one building, and the plan is how you walk to a room.

#### Step 2. Representational: the real plan

```bash
# base: ubuntu:24.04 (author run) | binutils 2.42 | cmd: readelf -SW chk | grep -E ...
readelf -SW chk | grep -E 'Nr|\.text|\.rodata|\.data|\.bss|\.symtab'
```

```text
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [16] .text             PROGBITS        0000000000001060 001060 0001da 00  AX  0   0 16
  [18] .rodata           PROGBITS        0000000000002000 002000 00005c 00   A  0   0 32
  [25] .data             PROGBITS        0000000000004000 003000 000014 00  WA  0   0  8
  [26] .bss              NOBITS          0000000000004020 003014 000060 00  WA  0   0 32
  [28] .symtab           SYMTAB          0000000000000000 003048 0003c0 18     29  19  8
```

| Column | Meaning (everything is hexadecimal) |
| --- | --- |
| **Address** | Where the section is placed in the program's own numbering. |
| **Off** | Byte position of the section **inside the file on disk**. |
| **Size** | Length of the section in bytes. |
| **Flg** | `A` = loaded when the program runs, `W` = writable, `X` = executable. |

Three things to read from this table:

- `.rodata` has flags `A` only, so it is not writable or executable. That fits constants.
- `.data` has `WA`, so it is writable.
- `.bss` has type `NOBITS` and **Off `003014`, the same Off as the next section `.comment`**. It consumes zero bytes of file, which is why you can never dump `.bss` content from disk.

```mermaid
graph TD
  F["ELF file on disk: 16088 bytes, ONE file"] --> H["Header: entry point 0x1060 + section list"]
  F --> T[".text AX: code"]
  F --> R[".rodata A: read-only constants - the table lives here"]
  F --> D[".data WA: initialised variables - attempts lives here"]
  F --> B[".bss WA NOBITS: size only, zero bytes in the file"]
  F --> S[".symtab + .strtab: names. strip deletes these two"]
  T -. "labels on ranges, not separate files" .- R
```

#### Step 3. Abstract: the rule

$$
\text{file offset of an address} = \text{Off} + (\text{address} - \text{Addr})
$$

with `Off` and `Addr` taken from the section that contains the address.

For `.rodata`, `Off = Addr = 0x2000`, so address and file offset coincide. For `.data`, `Addr = 0x4000` but `Off = 0x3000`, so they differ by `0x1000`. Do not assume they match. Compute the offset whenever you pull bytes out with a tool that works on file offsets (like `xxd -s`).

### Worked Example: reading the dump line by line

**Trigger artifact:** `strings` was silent, yet the program prints `ok` for the right input. The constant must be in the file in a form `strings` can't see.

**Alternatives rejected, and why:**

- `strings -n 1`: observed 467 non-empty lines, mostly noise. Keep it for a last resort.
- `ltrace`: the source shows `check` makes no library call that carries the answer, so the library-call oracle has nothing to show. (`ltrace` is also not installed in the author sandbox.)
- A debugger: not yet introduced (ch02), and not needed.
- **Chosen:** read the section list, then dump the one section that should hold constants.

```bash
# base: ubuntu:24.04 (author run) | binutils 2.42 | cmd: objdump -s -j .rodata chk
objdump -s -j .rodata chk
```

```text
Contents of section .rodata:
 2000 01000200 00000000 00000000 00000000  ................
 2010 00000000 00000000 00000000 00000000  ................
 2020 43000000 54000000 46000000 7b000000  C...T...F...{...
 2030 6c000000 61000000 62000000 7d000000  l...a...b...}...
 2040 00000000 75736167 653a2063 686b203c  ....usage: chk <
 2050 666c6167 3e006f6b 006e6f00           flag>.ok.no.
```

**Annotated trace of line `2020`:**

| Piece | Reading | Why |
| --- | --- | --- |
| `2020` | Address of the first byte on this line. | In `.rodata`, `Off = Addr`, so this is also file offset `0x2020`. |
| `43000000` | Four bytes in **address order**: `43`, `00`, `00`, `00`. | The lowest address is printed first. |
| (value) | Little-endian: least significant byte first, so the value is `0x00000043`. | Re-read bytes right-to-left to get the number. |
| `0x43` | ASCII `C`. | ASCII table lookup. |
| `54000000`, `46000000`, `7b000000` | `0x54`=`T`, `0x46`=`F`, `0x7b`=`{`. | Same pattern. |
| `C...T...F...{...` | The right-hand ASCII column, where `.` stands for any non-printable byte. | This is exactly what `strings` sees: one letter, three dots, one letter. |

`objdump` splits each line into 4-byte groups purely for display. That grouping does **not** tell you the array's element width. You find the element width by noticing the repeating stride (`43 00 00 00 | 54 00 00 00`).

The first `0x20` bytes of `.rodata` are not ours, so start reading where the ASCII column first shows a flag-like letter. The row `2040` shows `00000000` (the terminator word) and then ordinary text (`usage: chk <flag>`), which `strings` *did* see.

**Extract and decode** (reading Python at audit level, running it as given):

```bash
# base: ubuntu:24.04 (author run) | python3 (system) | reads file offset 0x2020, 9 words
python3 - <<'EOF'
d=open('chk','rb').read()
base=0x2020
words=[int.from_bytes(d[base+4*i:base+4*i+4],'little') for i in range(9)]
print(words)
print(''.join(chr(w) for w in words if w))
EOF
```

```text
[67, 84, 70, 123, 108, 97, 98, 125, 0]
CTF{lab}
```

The `'little'` argument is the little-endian step. Reading the same bytes as big-endian would give `0x43000000`, a number far outside the ASCII range, which is a fast sanity check that you chose the right order. Verify with the program itself:

```bash
./chk 'CTF{lab}'; echo "exit=$?"; ./chk 'CTF{lac}'; echo "exit=$?"
```

```text
ok
exit=0
no
exit=1
```

**Stop and re-triage if** you have not found a candidate array in `.rodata` or `.data` within **15 minutes**. Suspect the bytes are *built at runtime* (ch08.it02) and switch to the dynamic tools in ch02. Total novice timebox: **40 minutes** (about 10 to read the section list, 15 to locate, 10 to decode, 5 to verify).

### First-Principles Mechanism & Misconceptions

**Why the layout exists.** The compiler sorts every item by what the program may do with it. Instructions are executed, so they go in an executable range. Constants are never written, so they go in a range the loader can mark read-only. Initialised variables need their starting value stored in the file, so they go in a writable range that carries bytes. Zero-initialised variables need no stored bytes, so `.bss` keeps only a size. This sorting is why a constant array is *findable*: it sits in a predictable range with a predictable name.

**Boundary condition.** If the check builds its answer in code (computes it or assembles it byte by byte), no array exists in any section. That is the 15-minute re-triage signal above.

#### Misconception 1: code and data are separate files

> [!question] Predict → Refute  
> Your belief: "The program's constants are stored apart from its code." Use only `readelf -SW` and the `Section to Segment mapping` below to decide. Do `.text` and `.rodata` sit in the same file? What would you expect to see if they were in two files?
>
> > [!check]- Answer & Why  
> > **Refuted.** The `Off` column places `.text` at `0x1060` and `.rodata` at `0x2000` in the same 16088-byte file (`ls -l`: `chk` is 16088 bytes). The mapping below also lists both in one loadable layout, with different permissions:
> >
> > 
> >
> > ```text
> > # base: ubuntu:24.04 (author) | binutils 2.42 | cmd: readelf -lW chk (tail)
> >    03     .init .plt .plt.got .plt.sec .text .fini      (flags R E)
> >    04     .rodata .eh_frame_hdr .eh_frame               (flags R)
> >    05     .init_array .fini_array .dynamic .got .data .bss   (flags RW)
> > ```
> >
> > **Repair:** "code" and "data" are *labels with permissions* on byte ranges of one file. If they were separate files you would need an `Off` for each file, and there would be no single section table.

#### Misconception 2 (the failed path): a stripped binary has no function boundaries

**Wrong hypothesis:** "`strip` removes everything useful, so a stripped binary is one undifferentiated blob of bytes and I can't tell where anything starts."

> [!question] Predict → Refute  
> You hold `chk_s` (made with `cp chk chk_s && strip chk_s`). Name two independent things in the file that still point at code locations, then run the evidence below and check your list.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > # base: ubuntu:24.04 (author run) | binutils 2.42
> > nm chk_s; readelf -h chk_s | grep Entry
> > objdump -d --no-show-raw-insn chk_s | grep -E 'call +[0-9a-f]+ '
> > readelf -sW chk | grep -E '0000000000001149|0000000000001090'
> > ```
> >
> > 
> >
> > ```text
> > nm: chk_s: no symbols
> >   Entry point address:               0x1060
> >     1122:	call   1040 <__cxa_finalize@plt>
> >     1127:	call   1090 <puts@plt+0x40>
> >     11eb:	call   1050 <puts@plt>
> >     1205:	call   1149 <puts@plt+0xf9>
> >     1218:	call   1050 <puts@plt>
> >     122e:	call   1050 <puts@plt>
> >      4: 0000000000001090     0 FUNC    LOCAL  DEFAULT   16 deregister_tm_clones
> >     35: 0000000000001149   127 FUNC    GLOBAL DEFAULT   16 check
> > ```
> >
> > 1. **The header's entry point**, `0x1060`, equals the start of `.text` in the section table. The program's start is stored in the header, not in the symbol table.
> > 2. **Call targets.** In this check, read the hex number after `call` only as "code at the left address hands control to this address" (what `call` does mechanically is ch02 to ch04). Target `1149` is called from `1205`, and the *unstripped* symbol table says `1149` is `check`, 127 bytes long. So the function start is recoverable even though its name is gone.
> >
> > **Caveats.** The `<puts@plt+0xf9>` label is objdump's "nearest known name plus offset", so it is misleading. Trust the number, not the label. Names that the dynamic linker needs (`puts`, `__libc_start_main`) survive in `.dynsym`. Not every function appears as a direct target: `main` at `0x11c8` is handed to `__libc_start_main` from the entry code through an indirect call, so it never shows as a bare number [Inference]. **Repair:** `strip` deletes `.symtab` and `.strtab` (names and sizes); it does not touch layout, entry point or call targets.

### Contrasting Cases

| Case | What the dump shows | Why `strings -n 4` fails or works | Decision it triggers |
| --- | --- | --- | --- |
| **A. 32-bit-per-character array** (`chk`, `.rodata` at `0x2020`) | `43 00 00 00 54 00 00 00 ...` | Fails: NULs interleave, longest run is 1. | Stride-4 pattern → read as little-endian 32-bit words. |
| **B. XOR-encoded bytes** (`chk2`, stripped; real dump below) | `19 0e 1c 21 22 35 28 27` | Fails: mostly non-printable (`0x19`, `0x0e`, `0x1c`), `!` is printable but one char alone. Observed: `strings -n 4 chk2 | grep -c -E 'CTF|xor'` printed `0`. | Not a text run → suspect a per-byte transform; test the known `CTF{` prefix (XOR is its own inverse). |
| **C. Initialised variable** (`attempts` in `.data`) | `03 00 00 00` | n/a (not text) | Writable range, value stored in the file → read it directly. |
| **Non-example: `.bss`** (`scratch`) | Nothing: type `NOBITS`, Off `0x3014` equals the next section's Off. | Nothing to see. | Don't hunt for bytes here; it's zeros created at load time. |

A side route for Case A only: `strings -e L chk` (32-bit little-endian character mode) did print `CTF{lab}` in the author run. Rejected as the *primary* method because it only works when the layout is exactly 4 bytes per character. Dumping the section works for any layout, including Case B.

```bash
# base: ubuntu:24.04 (author run) | binutils 2.42 | chk2 built from chk2.c, then strip chk2
readelf -SW chk2 | grep -E '\.text|\.rodata|\.data|\.bss'
objdump -s -j .rodata chk2
```

```text
  [16] .text             PROGBITS        0000000000001080 001080 000185 00  AX  0   0 16
  [18] .rodata           PROGBITS        0000000000002000 002000 000010 00   A  0   0  8
  [25] .data             PROGBITS        0000000000004000 003000 000010 00  WA  0   0  8
  [26] .bss              NOBITS          0000000000004010 003010 000008 00  WA  0   0  1
Contents of section .rodata:
 2000 01000200 00000000 190e1c21 22352827  ...........!"5('
```

**Extra practice (retired material; verify before relying).** A public writeup on CTFtime describes a challenge named "Hidden Strings" whose binary shows almost nothing useful under `strings`, with the flag logic driven by a table in `.rodata`. The event name and whether the binary is still archived are not stated in the excerpt I saw [Unverified]. Check CTFtime's writeup page (`https://ctftime.org/writeup/40403`) before planning around it. Apply the 15-minute rule there too. [ctftime](https://ctftime.org/writeup/40403)

### Faded Example

Locate `attempts` (declared `int attempts = 3;`) using the Off formula. The symbol table says it sits at address `0x4010` in `.data` (`readelf -sW chk`, `attempts` is `OBJECT`, size 4, section index 25).

> [!question] Fill in the steps
>
> 1. Which section holds `0x4010`, and what are its `Addr` and `Off`?
> 2. Compute the file offset.
> 3. The 4 bytes at that offset are `03 00 00 00`. What is the value, and which concept from ch00.it03 did you use?
>
> > [!check]- Answer & Why
> >
> > 1. `.data`: `Addr = 0x4000`, `Off = 0x3000`.
> > 2. $0x3000 + (0x4010 - 0x4000) = 0x3010$. Observed: `xxd -s 0x3010 -l 4 chk` printed `00003010: 0300 0000`.
> > 3. Little-endian: the least significant byte comes first, so `03 00 00 00` is the 32-bit value $3$. Using the raw address `0x4010` as the file offset would have read the wrong bytes (or none), which is the mistake the formula prevents.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: name the four sections in this unit, say what each holds, and state which one has no bytes in the file.
>
> > [!check]- Answer & Why  
> > `.text` = code; `.rodata` = read-only constants; `.data` = initialised writable variables; `.bss` = zero-initialised variables. `.bss` has no bytes in the file because its contents are all zeros, so storing only the size (type `NOBITS`) is enough. The loader creates the zeros.

> [!question] 2. Discrimination  
> You dump `.rodata` and see `70 69 63 6f 43 54 46 7b` as one contiguous run, then later see `19 0e 1c 21`. Which of the two would `strings -n 4` have shown, and what does each pattern make you do next?
>
> > [!check]- Answer & Why  
> > The first (`pico` then `CTF{`, all printable ASCII, 8 in a row) is shown; read it directly. The second is not shown: most bytes are non-printable, and the printable `!` is one lone character. Run the prefix test: XOR the first bytes with the known `CTF{` and see whether one key fits all four.

> [!question] 3. Novel transfer (real run)  
> `chk2` is stripped and `strings` finds nothing. Using only the `.rodata` dump in the Contrasting Cases section, recover the flag. The first `0x8` bytes of `.rodata` are not ours. The flag has 8 characters.
>
> > [!check]- Answer & Why  
> > The array starts at `0x2008`: `19 0e 1c 21 22 35 28 27`. The known plaintext starts `CTF{`, so $0x19 \oplus 0x43 = 0x5a$. Check against the other three: $0x0e \oplus 0x54 = 0x5a$, $0x1c \oplus 0x46 = 0x5a$, $0x21 \oplus 0x7b = 0x5a$, so the key is the one byte `0x5a`. Because XOR is its own inverse, applying `0x5a` to every byte decodes it. Result: `CTF{xor}`. The real run `./chk2 'CTF{xor}'; echo $?` printed `0`, which confirms it. If one key had *not* fit all four, the next step would be a brute force over the 256 possible keys, with printable ASCII as the validity predicate.

> [!question] 4. Spiral link  
> (a) From ch00.it03: in `.rodata`, would `0x0000007b` stored as a 32-bit little-endian integer appear in the dump as `7b000000` or `0000007b`? (b) From ch01.it03: give one reason `strings` is a poor way to confirm the flag is *absent* from a binary.
>
> > [!check]- Answer & Why  
> > (a) `7b000000`: the least significant byte is stored at the lowest address, so it is printed first. (b) `strings` only reports runs of printable characters of at least the minimum length, so interleaved NULs (Case A) and non-printable encodings (Case B) hide a flag from it. Silence means "no long printable run", not "no flag".

### Retention Anchors

**Primitives**

- A section is a labelled byte range in one ELF file. `readelf -SW` lists them; `objdump -s -j NAME` dumps one.
- `.text` code (`AX`), `.rodata` read-only constants (`A`), `.data` initialised variables (`WA`), `.bss` size-only zeros (`NOBITS`, `WA`).
- File offset = `Off` + (address − `Addr`).
- A symbol table (`.symtab`) is an index of names; `strip` deletes the index, not the data or the code.

**Causal edges**

- Interleaved NULs or non-printable bytes → no long printable run → `strings` silent → dump the section instead.
- Constant array → stride pattern in the dump → read bytes in little-endian order → decode.
- No array in any section after 15 minutes → bytes are built at runtime → re-triage to ch08.it02 / ch02 tools.

**Refuted misconceptions**

- "Code and data are separate files" → refuted: sections are labelled ranges of one file (`Off` column, one file size).
- "A stripped binary has no function boundaries" → refuted: entry point in the header and call targets survive; only names and sizes go.

## Chapter 1 Synthesis: First Contact: Identify, Interrogate, Triage

### Cross-Unit Mental Model Map

The chapter is one pipeline: **identify the bytes, interrogate behaviour cheaply, then locate where the data lives**. Each stage hands off to the next only when the previous one runs out of evidence. The build-your-own target is the reference rig that lets you check every technique against a known answer.

```mermaid
flowchart TD
    A["New file arrives<br/>(name and extension untrusted)"] --> B["sha256sum<br/>same hash = same bytes"]
    B --> C["file<br/>reads magic bytes, not names"]
    C --> D{"Triage fork"}
    D -->|"7f 45 4c 46"| E["Native ELF route"]
    D -->|"ca fe ba be"| F["JVM route"]
    D -->|"4d 5a"| G["Windows static route"]
    D -->|"#! or ASCII"| H["Just read it"]
    D -->|".pyc header"| I["Python route + version note"]
    E --> J["Run only inside the Debian 12 container"]
    J --> K["echo $? : exit status is the pass/fail channel"]
    K --> L["Find the input channel: argv, stdin, file"]
    L --> M["strings -n 4, filtered"]
    M --> N{"Dynamically linked?"}
    N -->|yes| O["ltrace with a wrong input<br/>look for strcmp / strncmp args"]
    N -->|no, static| P["strace only<br/>ltrace has no boundary to hook"]
    O --> Q{"Candidate found?"}
    P --> Q
    Q -->|"yes"| R["Hypothesis: test it<br/>accepted only when the program's own behaviour says so"]
    Q -->|"no library compare"| S["Check is inline: stop, note it"]
    S --> T["readelf -SW : list sections"]
    T --> U["objdump -s -j .rodata / .data"]
    U --> V["Stride pattern, little-endian decode"]
    V --> R
    U -->|"15 min, no array found"| W["Bytes built at runtime:<br/>re-triage to ch08.it02 / ch02 tools"]
    X["Build-your-own target<br/>gcc -O0 -g in the container"] -.->|"reference to validate each technique"| K
    X -.-> O
    X -.-> U
    O -->|"program exits early under tracer"| Y["strace shows ptrace<br/>inject can force it to succeed"]
    Y --> R
    R --> K
```

**How to read the map**

- **Stage 1 (hash, `file`, fork):** it reads bytes only, so it cannot be fooled by a name. The output is a route plus notes such as "stripped" or "static". Those notes are not verdicts.
- **Stage 2 (`strings`, `ltrace`, `strace`):** it shows what is stored and what one run did. It ends either with a candidate to test or with "no library compare", which means the check is inline.
- **Stage 3 (sections and symbols):** it answers *where in the file* a constant lives. `strip` removes the name index, not the data.
- **The exit status loop:** the exit status is the only verdict the OS gives you. Every candidate from any stage goes back through `echo $?`.

### Side-by-Side Discrimination Table

| Pair | Use A when | Use B when | Failure mode if you confuse them |
| --- | --- | --- | --- |
| `file` vs the extension | Always, as the first read of an unknown artifact | Never as evidence; it is only a label someone typed | A renamed ELF gets the wrong route, or you run an unseen binary outside the container |
| `sha256sum` vs BuildID | You need "same bytes?" (identity, sharing, integrity) | You only need a hint of which build produced the file | A BuildID match is treated as proof of identical bytes; a stripped copy has different bytes and a different hash |
| `strings` vs `ltrace` | You want what is *stored* (prompts, names, candidate text) | You want what one run *compared* (`strcmp` arguments on a wrong input) | Text next to the prompt is mistaken for the secret; only `ltrace` shows the real compare |
| `ltrace` vs `strace` | The binary is dynamically linked and you want library calls | The binary is static, or you want syscalls (`ptrace`, `open`, `read`) | `ltrace` on a static binary shows nothing, which is misread as "no check exists" |
| `strings` vs `objdump -s -j .rodata` | The data is a printable run of 4+ characters | The data is non-printable or interleaved with NULs (arrays, UTF-16, integers) | `strings` is silent, so you conclude there is no data. The data was there, just not printable |
| `.text` vs `.rodata` vs `.data` vs `.bss` | Code (`AX`); read-only constants (`A`); initialised variables (`WA`); size-only zeros (`NOBITS`) | Match the flags and type to what you expect to find | Looking for a constant table in `.bss`, which has no bytes in the file at all |
| Stripped vs static | "Stripped" means names and sizes were removed; entry point and call targets survive | "Static" means libraries are linked in, so `ltrace` has no boundary to hook | Treating either word as a family or a verdict, rather than a note on your sheet |
| Shell `0` vs C `0` | In the shell, `0` is success | In a C `if`, `0` is false. `strcmp(...) == 0` means *equal* | Reading a non-zero `strcmp` result as "success", or a `0` exit as "failure" |
| `echo` vs `printf` (and `fgets`) | `echo` appends `\n`; `fgets` keeps the newline | `printf` does not append a newline | A correct candidate is rejected because of one extra byte |
| `$?` of a command vs of a pipeline | `$?` straight after one command | In a pipeline `$?` is only the *last* command's status | `prog x | head; echo $?` reports `head`'s success, not the program's |
| Hypothesis vs result | A candidate from `strings`, `ltrace` or a decode | Only the program's own accepted behaviour (exit status, output) confirms it | Declaring "solved" on a plausible string |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The wrong label.**  
> A teammate sends `invoice_viewer.png` and says "it's just an image, ignore it." You are about to open it. `sha256sum` gives you a hash, and `file` reports: *ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped*.  
> (a) What was wrong with trusting the name, and what should have happened before `file`?  
> (b) Which route do you take, and what exactly does "stripped" change about your plan?  
> (c) Name the first two interrogation commands you run, and where you run them.

> [!check]- Answer & Why  
> (a) `file` and `sha256sum` read bytes, never names, so the `.png` extension carries no evidence. The correct order is `sha256sum`, then `file`, then the fork. You record the hash first so you can later show you analysed the original bytes.  
> (b) `7f 45 4c 46` leads to the **native ELF route**. "Stripped" is only a note on your sheet. Names and sizes are gone, but the data and code remain, and the entry point and call targets survive, so you still have function boundaries. It also does not stop `strings` or `ltrace`, because dynamic symbol names for library calls are kept.  
> (c) `strings -n 4` filtered to the interesting lines, then `ltrace` with a wrong input. Both run **inside the Debian 12 container**, because an unseen binary must never run outside it. If you have not understood the `file` line within about 10 minutes, stop and re-read it rather than pushing on.

> [!question]  
> **Problem 2: A verdict from the wrong place.**  
> You rebuilt a reference checker with `gcc -O0 -g` and test the target with:  
> `./check guess 2>&1 | head -n 5; echo $?`  
> It prints `0`, and `ltrace` on the same run shows a `strcmp` call that returns a non-zero value. Your colleague says "exit 0 means success, so `guess` is right, and the `strcmp` result is non-zero so that's also success."  
> (a) Find both mistakes. (b) Give the command that separates text from status correctly. (c) What does the reference build let you do here?

> [!check]- Answer & Why  
> (a) *Mistake 1:* in a pipeline `$?` reports the **last command**, here `head`, which succeeded. The status of `./check` was lost. *Mistake 2:* this mixes up shell and C meanings. In the shell `0` means success, but in C a `strcmp` result of `0` means the strings are **equal**, so a non-zero return means "different". A non-zero `strcmp` therefore points to a *rejected* guess. A `strcmp` result of `0` and an exit status of `0` would be the combination that suggests acceptance.  
> (b) Run it alone: `./check guess > /dev/null; echo $?`. That discards the text and reads the status of the program itself. (`$?` is overwritten by every command, so read it immediately.)  
> (c) Compile a tiny known-good program the same way (`gcc -O0 -g`) with a known exit status, and check that your method reports it correctly before trusting it on the unknown binary. Same source with different flags gives different bytes but the same behaviour, so the reference validates the technique, not the bytes.

> [!question]  
> **Problem 3: The tool that sees nothing.**  
> A new binary is **statically linked** and prints a prompt such as `Enter code:`. `ltrace ./target` prints nothing useful, and `strings -n 4` shows the prompt but no plausible secret. `readelf -SW` lists `.rodata` with `Addr` `0x402000` and `Off` `0x2000`. An `objdump -s -j .rodata` dump shows the bytes `9a 14 00 00` repeated in a 4-byte stride, with a different value each time.  
> (a) Why did `ltrace` fail, and what do you use instead? (b) Why was `strings` silent about those values? (c) Decode `9a 14 00 00` as a little-endian 32-bit value. (d) If a value of interest sits at address `0x402040`, at what file offset do you read it? (e) What if you find no array in any section after 15 minutes?

> [!check]- Answer & Why  
> (a) A static binary has no dynamic-library boundary for `ltrace` to hook. Use `strace` (syscalls) and `strings`, and move to sections if no compare appears.  
> (b) Those bytes contain NULs and non-printable values. There is no long printable run, so `strings` stays silent. You dump the section instead.  
> (c) Little-endian means the least significant byte comes first, so the value is `0x0000149a`. In decimal that is 1×4096 + 4×256 + 9×16 + 10 = **5274**.  
> (d) File offset = `Off` + (address − `Addr`) = `0x2000` + (`0x402040` − `0x402000`) = `0x2000` + `0x40` = **`0x2040`**.  
> (e) The bytes are probably built at runtime. Note it on your sheet and re-triage using the later tools (ch08.it02 / ch02), instead of searching further. Remember that a decoded value is still a hypothesis until the program's own behaviour accepts it.

> [!question]  
> **Problem 4: The program that notices you.**  
> Running `./guard` directly exits with status `0` after printing an access message. Under `ltrace ./guard` it exits at once with status `1` and prints nothing. `strace ./guard` shows `ptrace(PTRACE_TRACEME, ...)` returning an error. Meanwhile a colleague hands you a "fixed" copy and says "same BuildID, so it's the same file."  
> (a) What do you conclude about the traces you have collected? (b) What do you do next, and with which tool? (c) How do you settle the colleague's claim, and what is the trap?

> [!check]- Answer & Why  
> (a) The program detects tracing, so a trace from this run is untrustworthy. The behaviour you saw under the tracer differs from the real one. The difference in exit status between traced and untraced runs is itself evidence.  
> (b) `strace` names the `ptrace` call, and you can use its `inject` option to force that call to succeed, so the program continues as if untraced. Then compare the exit statuses again.  
> (c) Compare `sha256sum` of the two files. Same hash means same bytes, and a different hash means different bytes, even for a stripped copy of the same program. The trap is treating the BuildID as a hash: it is a label embedded in the file and tells you only where the build came from. Keep the original, hashed copy untouched.

### Novel Transfer Challenge

> [!question]  
> You are given `sync_tool`, a dynamically linked, **non-stripped** ELF that runs silently, with no prompt and no output at all. You have never seen this program. Hash and `file` are done and agree it is native ELF. Write your plan for the next 30 minutes as an ordered list of steps. For each, state the observation that triggers it and the observation that would make you stop or switch strategy. Include how you decide whether any candidate you find is *correct*.

> [!check]- Answer & Why
>
> 1. **Container first.** Run only inside the Debian 12 container, because the binary is unseen. *Why:* an unknown binary might do anything.
> 2. **Check the silent channel with `echo $?`.** The program prints nothing, so the exit status is the only signal. Use `./sync_tool > /dev/null; echo $?` so the status of the program itself is read, not that of a pipeline. *Trigger:* unknown input channel plus silent output.
> 3. **Find the input channel.** Try argv, then stdin, then a file, in turn, and note whether the status changes. *Stop signal:* a different status means you have found the channel.
> 4. **`strings -n 4`, filtered.** Look for file names, option flags, and library function names such as `strcmp`, `strncmp` or `memcmp`. Do not set `-n` above the length of what you are hunting.
> 5. **`ltrace` with a wrong input.** If a library compare is present, its arguments may reveal the expected value, and `strace` shows syscalls such as `open` and `read` to confirm which file or channel is used. Redirect with `2>&1 >/dev/null` so the program's own output does not mix into the trace.
> 6. **If the program exits early under tracing,** check `strace` for `ptrace` and consider `inject`. Do not trust that trace otherwise.
> 7. **If there is no library compare after all three tools,** stop and note it: the check is inline. Move to sections: `readelf -SW`, then `objdump -s -j .rodata` (and `.data`), looking for a stride pattern, and decode in little-endian order. Use the `Off` + (address − `Addr`) rule to find file offsets.
> 8. **Time box.** If no array turns up in any section after about 15 minutes, record that the bytes are probably built at runtime and move on to the later chapters' tools.
> 9. **Validate.** Any candidate is only a hypothesis. It counts as correct when the program's own behaviour accepts it, meaning the expected exit status (`0` in the shell sense) on a clean `echo $?`, or the expected output. A candidate text must also be fed with the right newline handling, since `echo` appends `\n`, `printf` does not, and `fgets` keeps the newline.
> 10. **Reference build.** If any technique gives a surprising result, rebuild a small known program with `gcc -O0 -g` in the container and run the same method on it.
>
> *Why this works:* it combines the triage order from the identification unit, the exit-status discipline from the build unit, the tool selection from the interrogation unit, and the section and offset reasoning from the final unit. Each step has a stop condition, so no single tool, and no single "stripped" or "static" label, decides the outcome.


# The Debugger as Microscope: Operating the Machine

## gdb Mechanics: Break, Run, Step, Inspect

## gdb Mechanics: Break, Run, Step, Inspect

### Advance Organizer

**Goal.** By the end you will:

- freeze a running program at a place you choose,
- advance it one machine instruction at a time,
- read the CPU's named storage boxes (registers) before and after,
- say exactly which boxes changed.

This is the base skill under every later reverse-engineering unit.

**Prerequisites (one-line refreshers).**

- *ch01.it01:* `gcc` turns `toy.c` into an ELF executable, and the program's exit status (`echo $?`) is its pass/fail channel.
- *ch01.it04:* A stripped binary has had its symbol table removed, so names like `main` are gone. Which names exist decides which gdb commands work.

**When to use this.** Any time `strings`, `ltrace` and `strace` have told you what a binary *touches* but not what it *decides*, and you need to watch it decide.

**Timebox: 60 min for a novice.**

- **Stop and re-triage if** you have been stuck on gdb *syntax* (not on understanding) for 20 minutes. Use the cheat transcript at the end of this unit and carry on.

**Environment and honesty label.**

- Target environment: `debian:12`, package `gdb` (13.1).
- **Every output block below was observed by me on Ubuntu 24.04, gdb 15.1, gcc 13.3.0.** I could not run Debian 12 here. [Unverified on Debian 12]
- Your addresses will differ, because a different `gcc` lays out code differently, and the gdb banner text may differ. **Compare the shape of the output, not the digits.** Where a number matters, I tell you how to read it off your own machine.
- Plain gdb is all you need. pwndbg and GEF are **optional** free add-ons that decorate the same commands. Nothing here requires them.

**Set up (runnable).**

```bash
# host: any machine with Docker
docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/w -w /w debian:12 bash

# inside the container (debian:12)
apt-get update && apt-get install -y gdb gcc binutils procps file
```

- Why the two flags: Docker's default settings can stop gdb from controlling a process. A common symptom is a warning about disabling address-space randomization. [Unverified here: my sandbox did not need the flags.]

**The toy target** (`toy.c`, 13 lines; same program as the earlier build-your-own-target unit in spirit, but I wrote this exact file, so build it yourself):

```c
#include <stdio.h>
#include <string.h>

int check(const char *s) {
    return strcmp(s, "hunter2") == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int ok = check(argv[1]);
    puts(ok ? "yes" : "no");
    return ok ? 0 : 1;
}
```

```bash
# debian:12, gcc from apt. Observed on Ubuntu 24.04 / gcc 13.3.0:
gcc -O0 -g -no-pie -fno-pie toy.c -o toy
cp toy toy_stripped && strip toy_stripped
./toy hunter2; echo $?      # observed: yes, then 0
./toy wrong;   echo $?      # observed: no, then 1
```

- `-g` asks gcc to record which source line each machine instruction came from. `-no-pie` keeps the code at fixed addresses so a trace stays readable. Why addresses can differ at all comes in a later unit.
- `toy_stripped` is the same program with its names removed.

**Four words, pre-trained.**

- **Instruction**: one tiny command the CPU executes, such as "copy this number" or "add these two". One C line becomes several instructions.
- **Register**: a named, fixed-size storage box inside the CPU. On this machine each box is 64 bits, which is 16 hex digits. Names here: `rax`, `rbx`, `rcx`, `rdx`, `rsi`, `rdi`, `rsp`, `rip`.
- **Breakpoint**: a place where you told gdb "freeze the program here."
- **Inferior**: gdb's word for the program it is controlling.

### Entry Prediction

> [!question] Entry Prediction  
> You run `gdb -q ./toy_stripped` (the stripped copy) and type `break main`. Predict gdb's response, and say which earlier unit explains it.

> [!check]- Answer & Why  
> Observed output:
>
> 
>
```text
Function "main" not defined.
Make breakpoint pending on future shared library load? (y or [n]) [answered N; input not from terminal]
```
>
> **Why:** `break main` is a *name* lookup, and the name lives in the symbol table (ch01.it04). `strip` deleted that table, so there is nothing to look up. gdb answers honestly instead of guessing. The consequence is practical: if you then typed `run` with no breakpoint set, the program would simply run to completion and you would learn nothing. So the first skill on a stripped target is to freeze it at an *address* instead of a name. The worked example below shows the named case first, and the failure section returns to this one.

### Conceptual Why + Worked Example

**Why these commands work (and the "simulation" misconception).**

A common belief is that a debugger runs your program in a pretend sandbox that imitates it. That is false.

- gdb starts the *real* program as an ordinary operating-system process.
- gdb then asks the kernel to pause it and let gdb read its registers.
- Each `stepi` asks the kernel to let the process run exactly one instruction and pause again.

Here is the evidence. The next block was taken while the program was frozen at a breakpoint, using gdb's `shell` command to run `ps` on the side:

```text
(gdb) info inferiors
  Num  Description       Connection           Executable        
* 1    process 447       1 (native)           /tmp/w/toy        
(gdb) shell ps -o pid,stat,comm -C toy
  PID STAT COMMAND
  447 t    toy
```

- The inferior is a numbered operating-system process (447 here).
- `ps` shows it in state `t`. On Linux that letter means "stopped by a debugger."
- A simulation would have no process for `ps` to find. This process is real and sitting paused.

```mermaid
stateDiagram-v2
    [*] --> Stopped: run (halts at your breakpoint)
    Stopped --> Running: continue
    Running --> Stopped: breakpoint is reached
    Stopped --> Stopped: stepi / nexti (one instruction)
    Stopped --> Stopped: finish (until this function returns)
    Running --> Exited: program ends (exit status)
    Exited --> [*]
```

*Reading the diagram:* the program is in exactly one state at a time. Every inspection command (`info registers`) only works in `Stopped`. The stepping commands move you between "frozen" positions without ever letting it free-run.

**Worked example: break, run, step three, diff the registers.**

Artifact trigger: a binary we can run and want to watch decide. We have source here and symbols, so we choose `break main` (a name). The alternative, `break *ADDR`, needs an address we would have to dig out first; we use it later when the name is missing.

*Step 1: set the breakpoint, start the program with an argument.*

```text
(gdb) break main
Breakpoint 1 at 0x401194: file toy.c, line 9.
(gdb) run hunter2
Breakpoint 1, main (argc=2, argv=0x7fffffffe998) at toy.c:9
9	    if (argc < 2) return 2;
```

- `run hunter2` supplies `argv[1]`, the input channel from ch01.
- gdb froze the program *before* line 9 executed.
- The breakpoint's address `0x401194` is a little past the very start of `main`. gdb skips the function's opening sequence on purpose; why comes later. Do not worry about it now.

*Step 2: read the "before" registers.* We name the registers we want, so gdb does not print its full list. A bare `info registers` prints extra rows (flag and segment registers) that this unit does not interpret.

```text
(gdb) info registers rax rbx rcx rdx rsi rdi rsp rip
rax            0x401181            4198785
rbx            0x7fffffffe998      140737488349592
rcx            0x403e00            4210176
rdx            0x7fffffffe9b0      140737488349616
rsi            0x7fffffffe998      140737488349592
rdi            0x2                 2
rsp            0x7fffffffe850      0x7fffffffe850
rip            0x401194            0x401194 <main+19>
```

Read each row left to right: **box name | contents in hex | the same contents in decimal (or as a symbolic address)**. For example, `rdi` holds `0x2`, which is the `argc=2` gdb printed in the banner.

*Step 3: take three single steps.*

```text
(gdb) stepi
0x0000000000401198	9	    if (argc < 2) return 2;
(gdb) stepi
10	    int ok = check(argv[1]);
(gdb) stepi
0x00000000004011a5	10	    int ok = check(argv[1]);
```

- Each reply says "now stopped here." A leading address with a source line means we are in the middle of that line. A line number alone means we landed exactly at the start of a line.
- Line 9 took one instruction; we have already moved to line 10 after two. **A source line is not one instruction.**

*Step 4: read the "after" registers and diff.*

```text
(gdb) info registers rax rbx rcx rdx rsi rdi rsp rip
rax            0x7fffffffe998      140737488349592
rbx            0x7fffffffe998      140737488349592
rcx            0x403e00            4210176
rdx            0x7fffffffe9b0      140737488349616
rsi            0x7fffffffe998      140737488349592
rdi            0x2                 2
rsp            0x7fffffffe850      0x7fffffffe850
rip            0x4011a5            0x4011a5 <main+36>
```

**The diff (this is the deliverable):**

| Box | Before | After | Changed? |
| --- | --- | --- | --- |
| rax | 0x401181 | 0x7fffffffe998 | **yes** |
| rbx | 0x7fffffffe998 | 0x7fffffffe998 | no |
| rcx | 0x403e00 | 0x403e00 | no |
| rdx | 0x7fffffffe9b0 | 0x7fffffffe9b0 | no |
| rsi | 0x7fffffffe998 | 0x7fffffffe998 | no |
| rdi | 0x2 | 0x2 | no |
| rsp | 0x7fffffffe850 | 0x7fffffffe850 | no |
| rip | 0x401194 | 0x4011a5 | **yes** |

*Reading the trace line by line:*

1. **`rax` changed** from `0x401181` to `0x7fffffffe998`. That new value equals the `argv=0x7fffffffe998` in the breakpoint banner, and it also equals `rbx` and `rsi`. All we may claim is the observation: *after three steps, `rax` holds the same number that gdb labelled `argv`.* What the instructions did to cause it is the job of later units.
2. **`rip` changed** every time we stepped (`0x401194`, then `0x401198`, `0x4011a5` in the stops above). We record it, but we do not interpret it yet. Its meaning is introduced in ch02.it02.
3. **Everything else held still.** "No change" is a result too. In three steps, five of the eight boxes you chose were untouched.

Your numbers will differ on Debian 12. That is fine. What you must reproduce is the *form*: before table, three steps, after table, and a short list of which boxes changed.

**The three step commands, compared on a real call.** Same starting breakpoint, seven steps each, only the command differs:

| Step # | `stepi` x7 landed at | `nexti` x7 landed at |
| --- | --- | --- |
| 1 | `0x401198` (line 9) | `0x401198` (line 9) |
| 2 | line 10 start | line 10 start |
| 3 | `0x4011a5` | `0x4011a5` |
| 4 | line 10 | line 10 |
| 5 | `0x4011ac` | `0x4011ac` |
| 6 | `0x4011af` | `0x4011af` |
| 7 | `check (s=0x0) at toy.c:4` | `0x4011b4` (still in `main`, line 10) |

- `stepi` at step 7 *went inside* `check`. `nexti` at step 7 *went past it*: the whole of `check` ran, and we were frozen again in `main`.
- The `s=0x0` printed on the first instruction of `check` is not a real value; gdb read it too early. Do not trust argument values on a function's very first instruction. Why comes later.
- `finish` is the third option: "keep running until the function I am in returns." Observed from a breakpoint in `check`:

```text
(gdb) break check
Breakpoint 1 at 0x401166: file toy.c, line 5.
(gdb) run hunter2
Breakpoint 1, check (s=0x7fffffffec45 "hunter2") at toy.c:5
5	    return strcmp(s, "hunter2") == 0;
(gdb) finish
0x00000000004011b4 in main (argc=2, argv=0x7fffffffe998) at toy.c:10
10	    int ok = check(argv[1]);
Value returned is $1 = 1
(gdb) continue
yes
[Inferior 1 (process 468) exited normally]
```

- `finish` stopped at `0x4011b4`, **the same address `nexti` stopped at after stepping over the call.** Two routes, one place.
- `Value returned is $1 = 1`: `check` answered "match."
- `continue` let the real program finish. It printed `yes`, and gdb reported it "exited normally", which is exit status 0 (the same channel as `echo $?` in ch01.it01). The debugger changed nothing about the program's behaviour.

### Faded Example

Same procedure, but on the **stripped** copy, where there is no `main` to name. Part of the solution is given; you finish it.

```bash
# debian:12 (or any shell where you built toy_stripped)
readelf -h toy_stripped | grep -i entry
```

Observed on my build: `Entry point address: 0x401070`. **On yours the number will differ. Use yours.** The "entry point" is the address of the very first instruction the program runs. You can read it with a tool from ch01.it04's toolbox, with no symbol table needed.

Given (my build's numbers):

```text
(gdb) break *0x401070
Breakpoint 1 at 0x401070
(gdb) run hunter2
Breakpoint 1, 0x0000000000401070 in ?? ()
(gdb) info registers rax rdx rsp rip
rax            0x38                56
rdx            0x7ffff7fca380      140737353917312
rsp            0x7fffffffe980      0x7fffffffe980
rip            0x401070            0x401070
```

> [!question] Faded Example  
> You now run `stepi` three times and run the same `info registers rax rdx rsp rip` again. Fill in the blanks, using only what you have been taught:
>
> 1. Which of the four boxes do you expect to change, and which not? Commit to a guess before opening the answer.
> 2. After step 3, what does `rip` read, and by how much does it move per step?
> 3. gdb prints `in ?? ()` on every line. What is gdb telling you, and does it block `stepi`?

> [!check]- Answer & Why  
> Observed on my build, after three `stepi`:
>
> 
>
```text
0x0000000000401074 in ?? ()
0x0000000000401076 in ?? ()
0x0000000000401079 in ?? ()
rax            0x38                56
rdx            0x7ffff7fca380      140737353917312
rsp            0x7fffffffe980      0x7fffffffe980
rip            0x401079            0x401079
```
>
> 1. **Only `rip` changed** (`0x401070` to `0x401079`). `rax`, `rdx` and `rsp` are identical. If you guessed "something else changes too," that is a normal first guess and it was wrong here, which is the point. *A stretch of single steps can touch none of the boxes you happen to be watching.* Watching a different box (for example `rcx`) may show a change. "No change" is a valid, recordable result, not a failed step.
> 2. `rip` read `0x401079`. It moved by 4, then 2, then 3 across the three steps. The steps are **not equal-sized**, so you must never predict the next `rip` by adding a constant. Why they differ is exactly what ch02.it02 will teach, so do not try to explain it yet.
> 3. `?? ()` means "gdb has no name for this address," because the symbol table was stripped. It does **not** block `stepi`, which needs only an address and no names. It does block name-based commands (`break main`, `finish` from a named function) and line-based commands (`next`, `step`), as the next section shows.

### Boundary Conditions & Failure Modes

**The failed path (the one wrong hypothesis for this unit).**

> *Hypothesis:* "I'll use `next` on the stripped binary, like I do on source code. It steps one line, and lines are the natural unit."

Here is the evidence that kills it. Observed on `toy_stripped`, stopped at the entry point:

```text
(gdb) next
Cannot find bounds of current function
```

- `next` and `step` are **source-level** commands: they advance "to the next line of C." They need a table that maps instructions to source lines. `-g` produced that table, and `strip` deleted it. (On a *non-stripped* program that was compiled without `-g`, the symbol names may exist while line information does not. [Inference] Check with your own build; `stepi` works in both cases.)
- With nothing to count lines by, gdb refuses. In another stripped-binary run I also saw the softer variant: `Single stepping until exit from function puts@plt, which has no line number information.` That means gdb *ran ahead a whole stretch* instead of one step.
- **The fix is `stepi` (or `nexti`).** They count machine instructions, which exist in every binary. This is why the decision rule is: *line commands need line information; instruction commands need nothing.*

**Other ways this procedure breaks:**

| Symptom | Cause | Response |
| --- | --- | --- |
| `Function "main" not defined.` | Stripped, so no name | `readelf -h` for the entry address; `break *ADDR` |
| `run` ends immediately, "exited normally" | No breakpoint was set (or it was set after the program ended) | Set the breakpoint **before** `run` |
| Program exits when you wanted a pause, and you see exit code `01` | The program really failed its own check | Normal; check your input (`run wrong` exits with code 01 in the toy) |
| Warning about disabling address-space randomization inside Docker | Container restrictions [Unverified here] | Re-launch the container with the two flags in the set-up block |
| You stepped past the interesting instruction | `stepi` only moves forward | Re-`run`; do not try to reverse. Cheaper than it sounds, because your breakpoint is already set. |

**Stop and re-triage if:** you have spent 20 minutes on command syntax rather than on the registers. Switch to the cheat transcript below.

**Retired-challenge artifact (pin and verify).** The candidate is picoCTF 2019 **GDB Test Drive** (Reverse Engineering category), shipped as a file called `gdbme`. It is retired and publicly archived.

- **I could not download it** (my sandbox's network is restricted to package hosts), so I show **no output for it**. Do not trust any number I might have implied.
- Public write-ups agree that `file gdbme` reports a 64-bit ELF that is **not stripped**, and that `ltrace` shows it calling `sleep`. [Unverified by me; confirm on your own copy.]
- **Pin:** record `sha256sum gdbme` in your notes and confirm the file name and category on the archive page before relying on any of this.
- Solving it end to end uses commands later units introduce. **In this unit your only job on `gdbme` is the stepping record in the Exit Check.**

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check  
> **Problem A (unassisted, about 10 min).** Using only your own `toy` built in the Debian 12 container:
>
> 1. Set a breakpoint on `check`, run with the argument `wrong`, and use `finish`.
> 2. Report the `Value returned`, then `continue` and report the exact line gdb prints when the process ends.
> 3. Explain in one sentence why this exit differs from the earlier `hunter2` run, and name the channel that carries the difference.
>
> **Problem B (transfer, about 20 min).** Obtain `gdbme` (see the pinned-artifact note above; if you cannot, repeat this on `toy_stripped` with your own entry address).
>
> 1. Run `file gdbme` and note whether it is stripped. That tells you whether `break main` can work.
> 2. Pick the right breakpoint type, run, and take **exactly three** `stepi`.
> 3. Produce a before/after table for `rax rbx rcx rdx rsi rdi rsp rip` and list **which boxes changed**.
> 4. State, with evidence from your own screen, one reason the process is not a simulation.

> [!check]- Answer & Why  
> **Problem A.** Observed on my build:
>
> 
>
```text
(gdb) break check
Breakpoint 1 at 0x401166: file toy.c, line 5.
(gdb) run wrong
Breakpoint 1, check (s=0x7fffffffec47 "wrong") at toy.c:5
(gdb) finish
0x00000000004011b4 in main (argc=2, argv=0x7fffffffe998) at toy.c:10
Value returned is $1 = 0
(gdb) continue
no
[Inferior 1 (process 513) exited with code 01]
```
>
> - `Value returned is $1 = 0` (the strings differ, so `check` says "no match"). Your return address may differ from `0x4011b4`; the *value* 0 should not.
> - The final line is `exited with code 01`, against `exited normally` for `hunter2`. **The difference travels through the exit status**, the same pass/fail channel as `echo $?`. A plain `./toy wrong; echo $?` prints 1, which agrees with gdb. The debugger reports the status; it does not invent it.
> - If you wrote "the program crashed", re-read: code 01 is a deliberate return value, not a crash.
>
> **Problem B.** I cannot supply `gdbme`'s numbers, because I did not obtain the file. Here is how to check *your* answer is sound:
>
> - **Breakpoint choice.** If `file` says "not stripped", `break main` should work. If it says "stripped", it will fail as in the Entry Prediction, and you need `readelf -h` and `break *ADDR`. Either way, your table must be filled from your own run, never copied from mine.
> - **Table sanity.** `rip` must differ between before and after; if it does not, you took zero steps (typically `stepi` was typed before `run` finished stopping). Expect a small handful of changed boxes at most, and expect that some boxes you chose do not change at all. "None except `rip`" is a legitimate result, as the Faded Example showed.
> - **Not-a-simulation evidence.** Any of these is acceptable: `info inferiors` shows a numbered `process`; `shell ps -o pid,stat,comm -C gdbme` shows state `t`; or `continue` makes the program really run, print and exit with a status.
> - **Why this matters:** the skill being checked is not the commands themselves but the *diff discipline*: take a before snapshot, take a precisely counted number of steps, take an after snapshot, and write down only what changed, without explaining it. Later units will give each change a meaning, and they depend on you having recorded it first.

### Retention Anchors

**Decision triggers:**

- Source and `-g` available, or `file` says "not stripped" with names present: `break main` (name).
- `break main` says "not defined": stripped. `readelf -h` for the entry address, then `break *ADDR`.
- Want to see what one line does: `stepi` repeatedly (a line is several instructions).
- Want to skip a whole function call but stay in the caller: `nexti`.
- Already inside a function and want its result: `finish` (look for `Value returned`).
- Want the program to proceed to the next breakpoint or to the end: `continue`.

**Invariants:**

- The program under gdb is a real, paused process. `ps` shows state `t`.
- You can only inspect while it is frozen.
- `stepi` needs only an address; `next` and `step` need line information.
- `finish` and `nexti` over the same call land at the same address.
- A register is a named 64-bit box: 16 hex digits.

**Common error traps:**

- Typing `next` on a stripped binary and concluding "gdb is broken." (Use `stepi`.)
- Setting the breakpoint *after* `run`, so the program has already ended.
- Reading `s=0x0` on a function's first instruction as a real argument. (Not trustworthy yet.)
- Predicting the next `rip` as "current plus a constant." (Steps are different sizes.)
- Copying my digits instead of reading yours. (Your compiler differs; compare shapes.)
- Reporting a diff you did not measure. (If you cannot show both tables, you have no result.)

**Cheat transcript (command crib for the 20-minute rule).**

```text
gdb -q ./target            open the program (nothing is running yet)
break main                 freeze at a named function (symbols needed)
break *0x401070            freeze at a raw address (star = address, not name)
run ARG1                   start it with an argument; stops at the breakpoint
info registers rax rip     print only the boxes you name
stepi                      one instruction, going into calls
nexti                      one instruction, stepping over calls
finish                     run until the current function returns
continue                   resume until the next stop or the end
info inferiors             show the process number gdb is controlling
quit                       leave (kills the controlled process)
```

**Next:** ch02.it02, *Examining Memory: x/ Formats, Endianness and the Load Base*.

## Examining Memory: x/ Formats, Endianness and the Load Base

## Examining Memory: x/ Formats, Endianness and the Load Base

### Advance Organizer

**Where you are.** Chapter 2 gave you gdb as a microscope: break, run, step, inspect (ch02.it01). This unit teaches you to *read memory* with it. You already know from ch00.it03 that a 32-bit integer is stored with its least significant byte at the lowest address. Now you will watch that happen in a live process, and meet the problem that stops most beginners' first scripts: **the address you see in one run is not the address you will see in the next.**

**Problem solved.** You have an unseen binary and you want to read a constant, such as a key table or an expected-flag buffer. You need (a) a way to look at the same bytes three ways, and (b) a way to turn "where the file says it is" into "where it is right now."

**Artifact and honesty note.**

- **Artifact:** `lens.c`, a 7-line program I wrote and compiled for this unit. It is not a retired CTF binary. I chose this deliberately: addresses under ASLR are machine- and run-specific, so no archived challenge's printed addresses would reproduce on your machine, and I will not invent output for one. The *method* below applies unchanged to any retired PIE crackme you pick from an archive.
- **Environment I actually ran:** Ubuntu 24.04.5, gcc 13.3.0, gdb 15.1. **[Unverified]** The packet specifies Debian 12 with gdb 13.1. I did not run that image, so your exact addresses and gdb banner lines may differ. The command syntax used here is long-standing gdb behaviour **[Inference]**.
- **Your base image:** `debian:12`, then `apt install gdb gcc binutils file`. All tools are free; nothing needs hardware. **[Unverified]** If gdb prints a warning about being unable to disable address space randomization inside Docker, re-run the container with `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`. I did not test Docker here.
- **Timebox:** 50 minutes for a novice. **Stop and re-triage if** your base arithmetic disagrees with gdb twice: recheck the PIE flag with `readelf -h BINARY | grep Type` before doing anything else.

New words, defined once:

- **Load base** is the address at which the loader placed the start of your executable in the process's memory this time.
- **PIE** (position-independent executable) is a binary built so it can be placed at any base. `file` calls it `pie executable`; `readelf -h` calls it `DYN`.
- **ASLR** (address space layout randomization) is the OS feature that picks a different base on each run.

> [!question] Entry Prediction  
> `readelf -s lens` says the symbol `blob` is at `0x2010`. Inside gdb, stopped at `main`, you type `x/4xb 0x2010`. **Predict:** does gdb show the four bytes `4b 45 59 3a`, show different bytes, or refuse? Then say in one sentence what number you would have to type instead.
>
> > [!check]- Answer & Why  
> > It **refuses**: `Cannot access memory at address 0x2010` (observed, see below). The `0x2010` in the file is not an address in the running process. It is a distance from wherever the loader put the file's first byte. The address to type is **load base + 0x2010**. In my gdb run the base was `0x555555554000`, so `0x555555554000+0x2010` = `0x555555556010`, and that address did show `4b 45 59 3a`.

---

### Concrete-to-Abstract Model

**Concrete case.** Here is the whole artifact. Compile it as a PIE (the default on Debian and Ubuntu) and keep symbols:

```c
/* lens.c */
#include <stdio.h>
const unsigned char blob[16] = {'K','E','Y',':', 0x78,0x56,0x34,0x12,
                                0xef,0xbe,0xad,0xde, 'o','k',0x00,0x00};
int main(void) {
    printf("blob lives at %p\n", (const void *)blob);
    return 0;
}
```

```bash
# Debian 12 / Kali. Packages: gcc, binutils (readelf), file, gdb
gcc -O0 -g0 -pie -fPIE -o lens lens.c
```

**Step 1: static facts (no process running).** Observed on my machine:

```text
$ readelf -h lens | grep Type
  Type:                              DYN (Position-Independent Executable file)
$ readelf -S -W lens | grep -E '\.rodata|\.data'
  [18] .rodata  PROGBITS  0000000000002000 002000 000032 ...
  [25] .data    PROGBITS  0000000000004000 003000 000010 ...
$ readelf -s -W lens | grep ' blob'
    21: 0000000000002010    16 OBJECT  GLOBAL DEFAULT   18 blob
```

Reading this the way an operator does: `DYN` means PIE, so every address in the file is relative. `blob` is in section 18, `.rodata` (read-only data, from ch01.it04), at `0x2010`. Because `blob` is `const`, the compiler put it there instead of `.data`.

**Step 2: three lenses on the same 16 bytes.** `x/NFU ADDRESS` means: show **N** units, in format **F**, of size **U**. Formats: `x` hex, `s` string. Sizes: `b` byte (1), `w` word (4), `g` giant (8). Observed in gdb 15.1 at the `main` breakpoint:

```text
(gdb) x/16xb &blob
0x555555556010 <blob>:   0x4b 0x45 0x59 0x3a 0x78 0x56 0x34 0x12
0x555555556018 <blob+8>: 0xef 0xbe 0xad 0xde 0x6f 0x6b 0x00 0x00
(gdb) x/4xw &blob
0x555555556010 <blob>:   0x3a59454b  0x12345678  0xdeadbeef  0x00006b6f
(gdb) x/2xg &blob
0x555555556010 <blob>:   0x123456783a59454b  0x00006b6fdeadbeef
(gdb) x/s &blob
0x555555556010 <blob>:   "KEY:xV4\022\357\276\255\336ok"
```

(`x/4gx` would print 4 × 8 = 32 bytes, running past `blob` into its neighbour. Always compute N × size to match the span you mean.)

<svg xmlns="http://www.w3.org/2000/svg" width="100%" viewBox="0 0 680 300" role="img">  
<title>(svg_diagram) The same 16 bytes at 0x...6010 read as bytes, 4-byte words, 8-byte giants</title>  
<g font-family="monospace" font-size="12" fill="currentColor" stroke="currentColor" stroke-width="1">  
<text x="4" y="20">address</text>  
<text x="80" y="20">+0</text><text x="120" y="20">+1</text><text x="160" y="20">+2</text><text x="200" y="20">+3</text>  
<text x="240" y="20">+4</text><text x="280" y="20">+5</text><text x="320" y="20">+6</text><text x="360" y="20">+7</text>  
<text x="400" y="20">+8</text><text x="440" y="20">+9</text><text x="480" y="20">+a</text><text x="520" y="20">+b</text>  
<text x="560" y="20">+c</text><text x="600" y="20">+d</text><text x="640" y="20">+e/f</text>  
<text x="4" y="52">x/16xb</text>  
<text x="80" y="52">4b</text><text x="120" y="52">45</text><text x="160" y="52">59</text><text x="200" y="52">3a</text>  
<text x="240" y="52">78</text><text x="280" y="52">56</text><text x="320" y="52">34</text><text x="360" y="52">12</text>  
<text x="400" y="52">ef</text><text x="440" y="52">be</text><text x="480" y="52">ad</text><text x="520" y="52">de</text>  
<text x="560" y="52">6f</text><text x="600" y="52">6b</text><text x="640" y="52">00 00</text>  
<text x="4" y="82">ASCII</text>  
<text x="80" y="82">K</text><text x="120" y="82">E</text><text x="160" y="82">Y</text><text x="200" y="82">:</text>  
<text x="240" y="82">x</text><text x="280" y="82">V</text><text x="320" y="82">4</text><text x="360" y="82">.</text>  
<text x="560" y="82">o</text><text x="600" y="82">k</text>  
<rect x="74" y="100" width="164" height="30" fill="none" />  
<rect x="238" y="100" width="164" height="30" fill="none" />  
<rect x="402" y="100" width="164" height="30" fill="none" />  
<rect x="566" y="100" width="104" height="30" fill="none" />  
<text x="4" y="120">x/4xw</text>  
<text x="90" y="120">0x3a59454b</text><text x="254" y="120">0x12345678</text><text x="418" y="120">0xdeadbeef</text><text x="582" y="120">0x00006b6f</text>  
<rect x="74" y="150" width="328" height="30" fill="none" />  
<rect x="402" y="150" width="268" height="30" fill="none" />  
<text x="4" y="170">x/2xg</text>  
<text x="90" y="170">0x123456783a59454b</text><text x="418" y="170">0x00006b6fdeadbeef</text>  
<text x="4" y="210">Rule: a word/giant is printed most-significant byte FIRST,</text>  
<text x="4" y="228">but the byte at the LOWEST address is its LEAST significant byte.</text>  
<text x="4" y="246">So 4b 45 59 3a (low to high address) prints as 0x3a59454b.</text>  
<text x="4" y="276">x/s stops at the first 00 byte (after "ok"); \022 etc. are non-printable bytes in octal.</text>  
</g>  
</svg>

**Invariant (the one thing to keep):**

$$
\text{runtime address} = \text{load base} + \text{link-time address}
$$

where the link-time address is what `readelf -s` shows for a PIE, and the load base is the start of the first mapping of your binary in `info proc mappings`.

> [!warning] Correction to a common shorthand  
> "Base plus *file offset*" is only right when the section's address equals its file offset. Here `.rodata` has address `0x2000` and file offset `0x2000`, so they match. But `.data` has address `0x4000` and file offset `0x3000` (observed above). In gdb's mapping the data page sits at `0x555555558000` with offset `0x3000`: base + `0x4000` = `0x555555558000` ✓, base + `0x3000` = `0x555555557000` ✗. **Use the symbol or section *address*, not the file offset**, in the formula.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: find the base, compute the address, confirm it twice

**Step A: get the base from the live process.** Break at `main`, then list mappings. Observed (trimmed to the first rows):

```text
(gdb) break main
(gdb) run
(gdb) info proc mappings
      Start Addr           End Addr       Size     Offset  Perms  objfile
      0x555555554000     0x555555555000     0x1000        0x0  r--p   /tmp/w/lens
      0x555555555000     0x555555556000     0x1000     0x1000  r-xp   /tmp/w/lens
      0x555555556000     0x555555557000     0x1000     0x2000  r--p   /tmp/w/lens
```

*Why this step:* the loader maps the file in page-sized (`0x1000`) pieces. The first row has file offset `0x0`, so its Start Addr is where the file begins in memory: that is the load base, `0x555555554000`. The third row (offset `0x2000`, read-only) is where `.rodata` landed.

**Step B: do the arithmetic.**

| Quantity | Value | Source |
| --- | --- | --- |
| load base | `0x555555554000` | first mapping row |
| link-time address of `blob` | `0x2010` | `readelf -s` |
| sum | `0x555555556010` | base + `0x2010` |
| gdb's own answer | `0x555555556010` | `print &blob` |

They agree. Note `0x555555556010` is inside the third mapping row (`0x555555556000`–`0x555555557000`), which is a second consistency check.

**Step C: why gdb always showed the same base.** gdb turns ASLR **off** by default for the program it starts. Observed, two separate gdb sessions: both `0x555555556010`. And a native run with ASLR off (`setarch x86_64 -R ./lens`, two runs): both `0x555555556010`. So gdb's default matches a no-ASLR native run, and nothing else.

**Step D: turn ASLR on in gdb and re-check the arithmetic.** Observed, three runs with `set disable-randomization off`; the second column is `&blob` minus `0x2010`:

| Run | `&blob` | `&blob − 0x2010` (the base) |
| --- | --- | --- |
| 1 | `0x555df166c010` | `0x555df166a000` |
| 2 | `0x563cd2048010` | `0x563cd2046000` |
| 3 | `0x556db309b010` | `0x556db3099000` |

Three bases, but the **low 12 bits (`0x010`) never change** and the base always ends in `000`. That is the invariant at work: the base moves in whole pages, the offset inside the binary does not.

**Step E: native run, ASLR default** (the `printf` in `lens.c` exists for exactly this). Observed:

```text
$ ./lens
blob lives at 0x5564a62ab010
$ ./lens
blob lives at 0x55cf44049010
```

#### Decision record

| Artifact | Decision | Alternatives rejected, and why |
| --- | --- | --- |
| `readelf -h` shows `DYN`; `file` says `pie executable` | Treat every static address as base-relative | Reading `0x2010` as absolute: gdb refuses it (observed) |
| Need the base *now* | `info proc mappings`, first row with offset `0x0` | Guessing `0x555555554000`: true only when ASLR is off |
| Need a script to run natively | Have the target leak a pointer (here `printf`), or compute from a live base | Hard-coding gdb's address: see the failed path below |

#### Faded step

> [!question] Your turn  
> Using the `.data` row from `readelf -S` above (address `0x4000`, file offset `0x3000`), suppose a different variable `tbl` sits **`0x20` bytes into `.data`**, and the load base in some run is `0x555555554000`. Compute `tbl`'s runtime address. Which of the two section numbers did you use, and why would the other give a wrong answer?
>
> > [!check]- Answer & Why  
> > Link-time address of `tbl` = `0x4000 + 0x20 = 0x4020`. Runtime = `0x555555554000 + 0x4020 = 0x555555558020`. You must use the section **address** (`0x4000`), because the formula adds the base to a link-time *address*. Using the file offset (`0x3000`) gives `0x555555557020`, which lands in the previous (read-only) page, `0x555555557000`–`0x555555558000`, in the mappings above. You would read the wrong bytes, or none. If your number disagrees with gdb on a second attempt, re-triage as the timebox rule says: recheck the PIE flag first.

#### Misconception repair

**Wrong hypothesis (the failed path).** "The address `readelf` printed for `blob` (`0x2010`), or the address gdb printed for it (`0x555555556010`), is where `blob` is every time it runs."

**Evidence that kills it:**

1. `x/4xb 0x2010` in a live process: `Cannot access memory at address 0x2010`. The static number is not a runtime address.
2. A script that hard-codes `0x555555556010` (copied from gdb's default run) would hit the target only under a no-ASLR run. Native runs, observed above: `0x5564a62ab010`, then `0x55cf44049010`. Different on every run; the hard-coded value is wrong almost every time.
3. **Contrast** (observed): the same source built with `-no-pie` has `readelf -h` Type `EXEC`, `blob` at `0x402010`, and two native runs both print `0x402010`. In a non-PIE, static addresses *are* runtime addresses, which is why the misconception is easy to pick up: it is true for some binaries. The triage question is always "is it `DYN` or `EXEC`?"

**Corrected model.** A disassembler or symbol listing shows link-time addresses. For a PIE, a runtime address needs a load base, and the base is only knowable from the running process.

---

### Exit Check (Production & Transfer)

> [!question] Explain  
> In your own words: why do `x/4xw` and `x/16xb` show the same memory as `0x3a59454b` and `4b 45 59 3a`, and which of the two has the byte `0x3a` at the lowest address?
>
> > [!check]- Answer & Why  
> > Both show the same four bytes. The byte at the **lowest address** is `4b` in both; `0x3a` is at the highest of the four. A word is a number, and numbers are written most-significant digit first, while little-endian storage puts the *least* significant byte at the lowest address. `x/16xb` prints in address order; `x/4xw` assembles the four bytes into one number before printing, so the order appears reversed. This is the ch00.it03 rule, now observed live.

> [!question] Transfer  
> You are given an unknown PIE binary. `readelf -s` shows a symbol `expected` at `0x3040` in a read-only section. You break at `main` in gdb (default settings) and want its 16 bytes as hex bytes, then as a string. The first mapping row of the binary starts at `0x5555555dc000` with offset `0x0`. (a) Write the two `x/` commands. (b) A teammate runs the binary natively and gets a different `expected` address. Is that a contradiction? What single thing do they need?
>
> > [!check]- Answer & Why  
> > (a) Runtime address = `0x5555555dc000 + 0x3040` = `0x5555555df040`. Commands: `x/16xb 0x5555555df040` and `x/s 0x5555555df040` (or `x/16xb &expected` if the symbol is present; stripped binaries have no name, which is why the arithmetic matters). (b) Not a contradiction: their ASLR is on, so their load base differs; `expected` is still base + `0x3040`. They need **their** run's base (from the first mapping, or from a leaked pointer minus its link-time address). This is the recognition skill: if one number moves and the low 12 bits stay `040`, you are looking at a base shift.

---

### Retention Anchors

- **Primitives:** `x/NFU addr` (count, format `x`/`s`, size `b`/`w`/`g`); load base; link-time address; PIE (`DYN`) vs non-PIE (`EXEC`); ASLR.
- **Causal edges:** little-endian storage → word views print byte-reversed relative to byte views; PIE → addresses in `readelf` are offsets from a base; ASLR on → base differs per run, in whole pages (low 12 bits fixed); gdb defaults ASLR off → gdb's addresses match a `setarch -R` native run, not a normal native run.
- **Boundary conditions:** the formula uses section/symbol *addresses*, not file offsets (they differ for `.data` here); `-no-pie` (`EXEC`) binaries keep fixed addresses; `x/s` stops at the first `00`; `N × size` sets how many bytes you read.
- **Spiral links:** ch00.it03 (endianness, now observed); ch01.it04 (`blob` in `.rodata`, section addresses vs offsets).
- **Re-triage rule:** if the arithmetic disagrees with gdb twice, check `readelf -h` Type and the first mapping row before anything else.

## An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup

## An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup

### Advance Organizer

**Where this fits.** In ch02.it01 you learned to stop a program (`break`, `run`, `stepi`) and in ch02.it02 you learned to read memory with the `x/` lenses. This unit joins the two. The register **rip** (the "instruction pointer", a 64-bit number) holds the address of the next instruction the CPU will execute. The code at that address is only bytes, the same kind of bytes `x/8xb` printed for data. The chapter's goal is to reconstruct what an unseen binary does, and that depends on turning those bytes into instructions correctly.

**The problem it solves.** The file stores bytes and nothing else. It does not store where one instruction ends and the next begins. Whoever reads the file (the CPU, `objdump`, gdb, later a decompiler) has to recover those boundaries by decoding from a known starting point. If you start at the wrong byte, you get a plausible-looking wrong answer.

**What this unit deliberately does not do.** The instructions here (`endbr64`, `pause`, `hlt`) were chosen because they take no operands. You will treat each mnemonic as a label for a byte pattern. What the labels *do* is ch03's job. Today you only measure **length** and **position**. There is no decompiler in this unit. A decompiler starts from the boundaries you will learn to verify, so it cannot be the knowledge itself.

> [!info] Environment, timebox, stop condition
>
> - **Image:** `debian:bookworm` (Debian 12). Packages: `binutils` (objdump 2.40 per the unit spec), `gdb` (13.1 per the unit spec), `xxd`, `file`. No compiler is needed, because `as` and `ld` ship in `binutils`.
> - **Provenance of the outputs below:** every `objdump`, `xxd`, `readelf`, `file` and `nm` output in this unit was captured by actually running the commands (binutils **2.42**, Ubuntu 24.04). The authoring sandbox had no gdb and no Debian 12 image. [Inference] binutils 2.40 prints these three mnemonics identically. If yours differs, trust yours. Every gdb value below is labelled **prediction key**, because I derive it from the objdump addresses instead of pasting a transcript I did not observe.
> - **Timebox (novice):** 45 min. Setup 10, build and read objdump 10, gdb stepping 10, misaligned decode 5, faded exercises 10.
> - **Stop and re-triage if:** after three instructions you still cannot predict each length, stop guessing. Use `objdump -d` as the answer key, then retry on a *new* function (`probe2` below). If gdb cannot attach (ptrace blocked), spend at most 10 minutes on it, then finish the objdump-only half and report the gdb half as blocked.

```bash
# On the host (any Linux/macOS/WSL shell with Docker):
mkdir -p ~/ch02it03 && cd ~/ch02it03
docker run --rm -it -v "$PWD":/work -w /work debian:bookworm bash
# Inside the container:
apt-get update && apt-get install -y binutils gdb xxd file
objdump --version | head -1     # expect 2.40 on bookworm
gdb --version | head -1         # expect 13.1 on bookworm
# If gdb later complains it cannot ptrace, re-launch the container with:
#   docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD":/work -w /work debian:bookworm bash
# A warning about "disabling address space randomization" is harmless here: the binary is not PIE.
```

> [!question] Entry Prediction  
> You will build a 7-byte program whose code is `f3 0f 1e fa f3 90 f4`. It contains exactly three instructions. Stopped before the first instruction, `rip` is `0x401000`. You run one `stepi`. **Predict the new value of `rip`:** `0x401001`, `0x401002`, `0x401004`, or something else? Write your guess and your reason before reading on.

> [!check]- Answer & Why  
> It is `0x401004`. The first instruction is four bytes long (`f3 0f 1e fa`), and `rip` moves by the *length of the instruction just executed*. If you guessed `0x401001`, you applied the stride of the byte lens (`x/8xb`, which steps one byte at a time) to `rip`. `rip` is a byte address, but an instruction can span several bytes. The sections below show why, and how to check it.

### Intuition to Formalism (Concreteness Fading)

**Stage 1: Concrete (do it).** You cannot cite a retired challenge binary here without inventing its disassembly, so the worked example uses a 7-byte binary you build yourself. The retired picoGym challenge arrives later as your transfer task.

```bash
# Image: debian:bookworm, package: binutils (as, ld), xxd, file, readelf
cat > probe.s <<'EOF'
        .globl  _start
        .text
_start:
        endbr64
        pause
        hlt
EOF
as probe.s -o probe.o && ld -static -o probe probe.o
file probe
```

Observed:

```
probe: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped
```

This is a non-PIE static ELF. Addresses are fixed, so you can ignore the load base from ch02.it02 today. Next, locate the code and look at it *as bytes only*:

```bash
readelf -S probe | grep -A1 '\.text'
xxd -s 0x1000 -l 7 probe
```

Observed:

```
  [ 1] .text             PROGBITS         0000000000401000  00001000
       0000000000000007  0000000000000000  AX       0     0     1
00001000: f30f 1efa f390 f4                        .......
```

`.text` is 7 bytes long. It sits at file offset `0x1000` and is loaded at address `0x401000` (established: `readelf -S`). The `xxd` line is the same seven bytes as in the entry prediction. Nothing in it marks an instruction boundary.

Now ask the decoder:

```bash
objdump -d probe
```

Observed (header lines trimmed):

```
0000000000401000 <_start>:
  401000:	f3 0f 1e fa          	endbr64
  401004:	f3 90                	pause
  401006:	f4                   	hlt
```

**Stage 2: Representational (the trace, line by line).** This is the annotated trace the decompiler would otherwise hide.

| Address | Bytes | Length | Mnemonic (label only) | `rip` after it runs |
| --- | --- | --- | --- | --- |
| `0x401000` | `f3 0f 1e fa` | 4 | `endbr64` | `0x401000 + 4 = 0x401004` |
| `0x401004` | `f3 90` | 2 | `pause` | `0x401004 + 2 = 0x401006` |
| `0x401006` | `f4` | 1 | `hlt` | (never executed in this unit) |

Read the table as causal lines. Line 1: the decoder reads `f3`, then `0f 1e fa`, and concludes that these four bytes form one instruction, so the next one starts at `0x401004`. Line 2: the decoder reads `f3` again, then `90`, and concludes that two bytes form one instruction, so the next one starts at `0x401006`. Line 3: `f4` is a single byte.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 222" role="img" font-family="monospace" font-size="12" style="max-width:100%;height:auto">  
<title>(svg_diagram) Seven code bytes, the instruction boundaries recovered by decoding from 0x401000, rip positions, and a misaligned decode starting at 0x401002</title>  
<g fill="currentColor" text-anchor="middle">  
<text x="80" y="14" fill="`#2563eb`">rip = 0x401000</text>  
<text x="400" y="14" fill="`#2563eb`">rip = 0x401004 (+4)</text>  
<text x="560" y="14" fill="`#2563eb`">rip = 0x401006 (+2)</text>  
<text x="80" y="56">401000</text><text x="160" y="56">401001</text><text x="240" y="56">401002</text><text x="320" y="56">401003</text><text x="400" y="56">401004</text><text x="480" y="56">401005</text><text x="560" y="56">401006</text>  
<text x="80" y="84">f3</text><text x="160" y="84">0f</text><text x="240" y="84">1e</text><text x="320" y="84">fa</text><text x="400" y="84">f3</text><text x="480" y="84">90</text><text x="560" y="84">f4</text>  
<text x="200" y="132">endbr64 (4 bytes)</text><text x="440" y="132">pause (2 bytes)</text><text x="560" y="132">hlt (1)</text>  
<text x="120" y="174" font-size="11" opacity="0.7">bytes before the start are never read</text>  
<text x="240" y="196" fill="`#dc2626`">(bad)</text><text x="320" y="196" fill="`#dc2626`">cli</text>  
<text x="330" y="216" font-size="11" opacity="0.8">same bytes, decoder started at 0x401002: wrong boundaries until it re-synchronises at 0x401004</text>  
</g>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="40" y="62" width="80" height="34" /><rect x="120" y="62" width="80" height="34" /><rect x="200" y="62" width="80" height="34" /><rect x="280" y="62" width="80" height="34" /><rect x="360" y="62" width="80" height="34" /><rect x="440" y="62" width="80" height="34" /><rect x="520" y="62" width="80" height="34" />  
<path d="M44 106 v8 H356 v-8" /><path d="M364 106 v8 H516 v-8" /><path d="M524 106 v8 H596 v-8" />  
</g>  
<g fill="none" stroke="`#2563eb`" stroke-width="1.5"><path d="M80 18 v18 m-4 -5 l4 5 l4 -5" /><path d="M400 18 v18 m-4 -5 l4 5 l4 -5" /><path d="M560 18 v18 m-4 -5 l4 5 l4 -5" /></g>  
<g fill="none" stroke="`#dc2626`" stroke-width="1.5"><path d="M204 150 v8 H276 v-8" transform="translate(0 0)" /><path d="M284 150 v8 H356 v-8" /></g>  
</svg>

**Stage 3: Abstract (the invariant).**

$$
\texttt{rip}_{\text{next}} = \texttt{rip} + \text{len}\big(\text{instruction decoded at } \texttt{rip}\big)
$$

The length is not stored anywhere. It is *computed by decoding from `rip` forward*. A decoder is therefore a **lookup**: the first byte or bytes select a row in a table, and the row says how many more bytes belong to this instruction. On x86-64 an instruction is 1 to 15 bytes long.

> [!question]  
> Fill in the next step yourself. In the table above, suppose the program were *extended* by one more instruction, a one-byte `hlt` placed right after the existing `hlt` at `0x401006`. At what address would it start, and why not `0x401007` "by default"?

> [!check]- Answer & Why  
> It would start at `0x401007`, the address right after the byte at `0x401006`. That is the same rule: `0x401006 + len(hlt) = 0x401006 + 1`. It is not "by default". It lands there because `hlt` happens to be 1 byte. The same arithmetic gave `+4` and `+2` for the first two instructions. The only reason `+1` ever shows up is a 1-byte instruction.

**Stage 4: The gdb view (prediction key, not a pasted transcript).**

```bash
# Image: debian:bookworm, package: gdb 13.1
gdb -q ./probe
```

```
(gdb) starti            # stop at the first instruction, before anything runs
(gdb) x/7xb $rip        # lens 1: seven raw bytes
(gdb) x/3i  $rip        # lens 2: three decoded instructions
(gdb) stepi
(gdb) p/x $rip
(gdb) stepi
(gdb) p/x $rip
(gdb) kill              # stop here; do not step into hlt
```

**Prediction key (derived from the objdump addresses above; check your gdb against it):**

- `starti` stops at the ELF entry point. `readelf -h probe | grep Entry` printed `Entry point address: 0x401000`, so `rip = 0x401000`.
- `x/7xb $rip` must show the bytes `f3 0f 1e fa f3 90 f4`, the same seven bytes `xxd` showed, because gdb reads the loaded copy of the same `.text`.
- `x/3i $rip` must decode to `endbr64`, `pause`, `hlt` in that order. Its `=>` marker sits on the line for the current `rip`.
- After the first `stepi`, `p/x $rip` gives `0x401004`. After the second, it gives `0x401006`.
- If your gdb disagrees on a byte or an address, that is a finding to investigate, not a typo to ignore.

The counts also differ. `x/6xb` counts **bytes**, so it covers 6 bytes, which happens to be exactly `endbr64` plus `pause` and not `hlt`. `x/3i` counts **instructions**, so it covers all 7 bytes.

> [!question]  
> Before running it, predict: what bytes would `x/6xb $rip` print at `starti`, and which instructions do they cover completely?

> [!check]- Answer & Why  
> `f3 0f 1e fa f3 90`. The first four bytes are all of `endbr64` and the last two are all of `pause`, so two whole instructions fit exactly in six bytes. The `x/` count and format letters choose the unit (bytes vs instructions) and are independent of instruction length. That independence is why the byte lens cannot tell you where instructions start.

### First-Principles Mechanism & Misconceptions

**Why lengths vary.** A byte's meaning depends on the bytes around it. In `probe`, both `endbr64` and `pause` begin with the same byte `f3`. What follows `f3` decides the instruction: `0f 1e fa` makes the 4-byte `endbr64`, and `90` makes the 2-byte `pause`. That is why a decoder cannot label a byte in isolation. It must be told *where an instruction begins* and read forward from there.

**Why `objdump` can be wrong.** `objdump -d` is a *linear sweep*. It starts at the section start (or at the `--start-address` you give) and assumes each instruction ends exactly where the next begins. It has no way to know that you began mid-instruction. gdb's `x/i` works the same way from whatever address you hand it.

**Misconception 1: "rip goes up by one each step."**

*Predict.* A learner who believes this expects `p/x $rip` to show `0x401001` after the first `stepi`.

*Refute.* The prediction key says `0x401004`, and the objdump table says `0x401000 + 4`. The belief fails the first time you measure it. Where does it come from? Your `x/8xb` experience steps one byte at a time, and `p[i]` on a `char` array stepped one unit. Those are strides of the *lens* or the *element size*, not of an instruction.

*Repair.* `rip` is a byte address. Its stride is the length of the decoded instruction, so `+1` appears only for a 1-byte instruction.

**Misconception 2 (the failed path): "A disassembly listing is true wherever it starts."**

*The wrong hypothesis.* "My listing starts at `0x401002`, and objdump printed instructions, so those are the program's instructions."

*The evidence that kills it.* Re-run the decoder from different starts on the same file (each command stops at the end of `.text`):

```bash
for a in 0x401001 0x401002 0x401003 0x401005; do
  echo "---- start $a"
  objdump -d --start-address=$a --stop-address=0x401007 probe | sed -n '/^ *4/p'
done
```

Observed:

```
---- start 0x401001
  401001:	0f 1e fa             	nop    %edx
  401004:	f3 90                	pause
  401006:	f4                   	hlt
---- start 0x401002
  401002:	1e                   	(bad)
  401003:	fa                   	cli
  401004:	f3 90                	pause
  401006:	f4                   	hlt
---- start 0x401003
  401003:	fa                   	cli
  401004:	f3 90                	pause
  401006:	f4                   	hlt
---- start 0x401005
  401005:	90                   	nop
  401006:	f4                   	hlt
```

Two lessons follow.

- **Loud failure.** Start `0x401002` prints `(bad)`. The decoder is telling you it found a byte that is not a valid instruction start.
- **Silent failure.** Start `0x401001` prints `nop %edx`, an instruction that exists but is not in the program. You read the tail of `endbr64` without its `f3` prefix and got a different, valid instruction. Nothing flags it. Do not worry about the operand `%edx` yet, since ch03 reads operands.
- **Resynchronisation.** Every wrong start rejoins the true boundaries at `0x401004`. x86 decoding often does this, but it is not guaranteed. [Inference] In longer code, a wrong start can stay wrong for much longer.

*Repair.* Start decoding at a **known boundary**: a symbol (`<_start>`), the ELF entry point from `readelf -h`, or the section start. Stripping removes the symbol, not the boundary. `strip` leaves the section label in its place:

```
0000000000401000 <.text>:
  401000:	f3 0f 1e fa          	endbr64
```

**Decision record.** The trigger is any address you must treat as code. The alternatives I rejected: reading raw bytes (the byte lens cannot show boundaries), and trusting a listing from an arbitrary start (shown above to be unreliable). For this unit, `objdump -d` from a symbol or entry point is the answer key, and gdb is the check you run against it.

### Contrasting Cases

| Case | Start | What the decoder returns | Verdict | Why |
| --- | --- | --- | --- | --- |
| A: aligned, `probe` | `0x401000` | `endbr64`, `pause`, `hlt` | Correct | Start is a real boundary; lengths 4, 2, 1 chain forward |
| B: misaligned, silent, `probe` | `0x401001` | `nop %edx`, `pause`, `hlt` | **Wrong without warning** | Starts inside `endbr64`; a valid but nonexistent instruction appears |
| C: misaligned, loud, `probe` | `0x401002` | `(bad)`, `cli`, `pause`, `hlt` | Wrong, flagged by `(bad)` | `1e` cannot start an instruction in 64-bit mode here |
| Non-example: byte lens | `x/6xb $rip` | `f3 0f 1e fa f3 90` | Not a decode at all | It never claims boundaries, so it cannot be misaligned; the error enters only at the decode step |

Now watch lengths vary inside one function, `probe2`, whose lengths are 1, 2, 4, 2, 1:

```bash
# Image: debian:bookworm, package: binutils
cat > probe2.s <<'EOF'
        .globl  _start
        .text
_start:
        nop
        pause
        endbr64
        pause
        hlt
EOF
as probe2.s -o probe2.o && ld -static -o probe2 probe2.o && objdump -d probe2 | tail -n 5
xxd -s 0x1000 -l 10 probe2
```

Observed:

```
  401000:	90                   	nop
  401001:	f3 90                	pause
  401003:	f3 0f 1e fa          	endbr64
  401007:	f3 90                	pause
  401009:	f4                   	hlt
00001000: 90f3 90f3 0f1e faf3 90f4                 ..........
```

Here `rip` goes `0x401000 → 0x401001 → 0x401003 → 0x401007 → 0x401009`, which is `+1, +2, +4, +2`. The only `+1` is the real 1-byte `nop`.

> [!question]  
> **Faded step (first row done for you).** In `probe2`, the instruction at `0x401001` has bytes `f3 90`, length 2, so `rip` after it is `0x401003`. Now do the next one: the bytes at `0x401003`. What is the length, and what is `rip` afterwards?

> [!check]- Answer & Why  
> The bytes are `f3 0f 1e fa`, length 4, so `rip` afterwards is `0x401003 + 4 = 0x401007`. The decoder recognises the four bytes as `endbr64`, the same pattern as in `probe`. The `f3` that begins this instruction is the same byte that begins `pause` two lines above. Only the following bytes tell them apart.

> [!question]  
> **Faded step (less support).** Predict the decode if you start `objdump` at `0x401004` in `probe2` (the second byte of `endbr64`). Will there be a `(bad)`? Where will the listing rejoin the true one?

> [!check]- Answer & Why  
> Observed with `--start-address=0x401004`: `401004: 0f 1e fa nop %edx`, then `401007: f3 90 pause`, then `401009: f4 hlt`. There is no `(bad)`, so this is another silent failure. The decode rejoins the true boundaries at `0x401007`. The three bytes `0f 1e fa` decode as a different instruction once the `f3` prefix is missing. Starting at `0x401005` instead gives `(bad)` and `cli` first, then rejoins at `0x401007`.

### Exit Check (Unassisted Production)

> [!question]  
> **Mechanism recall.** State, in one line, how `rip` advances after a straight-line instruction. Then say what the file does *not* store that makes this rule necessary.

> [!check]- Answer & Why  
> `rip` becomes `rip + len(instruction at rip)`. The file stores only bytes. It does not store instruction boundaries, so lengths must be recovered by decoding forward from a known start. Without that, a stride of "one" is just the byte lens's stride misapplied.

> [!question]  
> **Discrimination.** A teammate pastes `objdump -d --start-address=0x401004` output for `probe2` that begins with `nop %edx` and contains no `(bad)`. They say "no errors, so it's right." Is that sound? What one check would settle it?

> [!check]- Answer & Why  
> It is not sound. `(bad)` is not the only failure signal, and Case B shows a silent wrong decode. Settle it by re-running `objdump -d probe2` from the symbol `<_start>`. The aligned boundaries are `0x401000, 0x401001, 0x401003, 0x401007, 0x401009`. `0x401004` is not among them, so the listing began mid-instruction.

> [!question]  
> **Novel transfer.** A new function `probe3` has the bytes `f3 90 90 f3 0f 1e fa f4` at `0x401000`. Using only the byte-to-instruction pairs you have seen (`f3 90`, `90`, `f3 0f 1e fa`, `f4`), predict the boundaries and the `rip` values after the first three `stepi`s from `0x401000`. Then say what `objdump -d --start-address=0x401001` would show.

> [!check]- Answer & Why  
> Boundaries: `pause` at `0x401000` (2 bytes), `nop` at `0x401002`, `endbr64` at `0x401003` (4 bytes), `hlt` at `0x401007`. So `rip` goes `0x401002`, `0x401003`, `0x401007`. Observed from objdump: exactly these addresses. Starting at `0x401001` gives `nop` at `0x401001`, `nop` at `0x401002`, then `endbr64` and `hlt`: a silent wrong decode, because the lone `90` is a valid `nop`. Starting at `0x401004` gives `nop %edx`, then `hlt` at `0x401007`.

> [!question]  
> **Spiral link (ch02.it01 and ch02.it02) on a real retired challenge.** The picoGym challenge *GDB Test Drive* ships a binary `gdbme`. The binary is a PIE that is not stripped, and a public write-up solves it by breaking at main+99 and jumping to main+104 to skip a sleep call. (Ignore that write-up's `set disassembly-flavour intel` step for now; it uses syntax you have not met.) Using this unit's rule, explain why the two offsets differ by 5, and why people write `*(main+99)` instead of an absolute address. Do not try to recover the flag; this is a reading exercise. [infosecwriteups](https://infosecwriteups.com/picoctf-crack-gdb-test-drive-challenge-in-practice-stackzero-a461e408d52f)

> [!check]- Answer & Why  
> `break *ADDR` and `jump *ADDR` are instruction-boundary operations, so both targets must be starts of instructions. A gap of 5 means the instruction at `main+99` occupies 5 bytes, so the next instruction starts at `main+104`. [Inference] This is consistent with the write-up's description of the skipped instruction. To verify it, run `objdump -d gdbme` and confirm that no instruction starts at `main+100` through `main+103`. Jumping to `main+100` would decode from mid-instruction, the Case B failure. Because the binary is a PIE (ch02.it02), absolute addresses change with the load base, but the offset from a symbol like `main` is fixed. That is why the offsets are reusable across runs.

### Retention Anchors

- **Primitives:** `rip` = address of the next instruction. Instruction = 1 to 15 bytes. Boundaries are not stored in the file. `objdump -d` = linear sweep decode from a start address.
- **Causal edges:** bytes + known start → decode → length → `rip + length` → next start. Wrong start → wrong decode, sometimes silently.
- **Rule of thumb:** `x/Nxb` counts bytes; `x/Ni` counts instructions.
- **Refuted misconception 1:** "`rip` increments by one." Killed by `stepi` landing at `0x401004`, not `0x401001`.
- **Refuted misconception 2 (failed path):** "A listing is true from any start." Killed by `nop %edx` (silent) and `(bad)` (loud) from `0x401001` and `0x401002`. Repaired by re-disassembling from a symbol, the entry point, or the section start.
- **Next:** ch03.it01 reads what these labelled instructions *do* (data movement with `mov`, `movzx`, `lea`).

## Chapter 2 Synthesis: The Debugger as Microscope: Operating the Machine

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Triage: file / break main"] -->|"names present"| B["break main"]
  A -->|"not defined = stripped"| C["readelf -h entry, then break *ADDR"]
  B --> D["run: a real process, frozen (ps state t)"]
  C --> D
  D --> E["Inspect only while frozen"]
  E --> F["rip = address of the NEXT instruction"]
  F --> G["bytes + known start = decode = length"]
  G --> H["next rip = rip + length (length varies, 1 to 15)"]
  H --> I["stepi / nexti / finish / continue choose how far to advance"]
  I --> E
  E --> J["x/NFU addr reads N x size bytes"]
  J --> K["little-endian: word view is byte-reversed vs byte view"]
  J --> L["Type EXEC: link-time addresses are runtime addresses"]
  J --> M["Type DYN (PIE): readelf address + load base"]
  M --> N["ASLR on: base moves in whole pages, low 12 bits fixed"]
  N --> O["gdb defaults ASLR off: matches setarch -R, not a normal run"]
  G --> P["wrong start = wrong decode: re-disassemble from symbol, entry or section start"]
```

The chain to remember is **freeze, then inspect, then decode, then advance**. A breakpoint gives you a frozen process. `rip` and `x/` tell you what is there. Decoding turns bytes into an instruction and a length. The stepping command you pick sets where `rip` goes next. Each link breaks in a recognizable way:

- **Triage:** no breakpoint set before `run`.
- **Stepping:** `next` used on a stripped binary.
- **Memory:** byte and word views confused.
- **Addresses:** a link-time address used as a runtime address.
- **Decoding:** a decode started at the wrong address.

### Side-by-Side Discrimination Table

| Choice | Use A when | Use B when | Failure mode if confused |
| --- | --- | --- | --- |
| `break main` vs `break *ADDR` | **A:** source with `-g`, or `file` says "not stripped" and names exist. | **B:** `break main` says "not defined" (stripped). Take the address from `readelf -h` Entry point. | Using A on a stripped binary gives "not defined", and the program then runs to the end if you `run` anyway. |
| `stepi` vs `next` / `step` | **A:** no line information (stripped), or you want one instruction at a time. It needs only an address. | **B:** line info exists and you want one source line (a line is several instructions). | Using `next` on a stripped binary gives an error, and the wrong conclusion is "gdb is broken." |
| `stepi` vs `nexti` | **A:** you want to enter a called function. | **B:** you want to skip a call and stay in the caller. | Using `stepi` on a `call` drops you inside the callee. Using `nexti` skips the code you wanted to see. |
| `nexti` vs `finish` | **A:** you are still at the `call` in the caller. | **B:** you are already inside the function and want to leave it (look for `Value returned` when type info exists). | The two land at the same address, so the failure is using the wrong one from the wrong place. `finish` in `main`'s caller context won't do what you expect. |
| `finish` vs `continue` | **A:** you want to return to the caller of this function. | **B:** you want to run to the next breakpoint or to the program's end. | `continue` with no later breakpoint runs the program to its end, so you lose the frozen state. |
| `x/Nxb` vs `x/Ni` | **A:** you want raw bytes (N bytes). | **B:** you want decoded instructions (N instructions). | Reading "4 bytes" as "one 4-byte instruction", or predicting `rip + N`. |
| `x/xb` vs `x/xw` | **A:** you want bytes in storage order. | **B:** you want the value as a 32-bit word. | Little-endian reverses the byte order in the word view, so `de ad be ef` in bytes reads as `0xefbeadde` as a word. |
| `x/s` vs `x/Nxb` | **A:** you expect a C string. It stops at the first `00`. | **B:** you want an exact byte count (`N × size`). | `x/s` hides everything after the first NUL, so a "short" string may be only part of the data. |
| Static address vs runtime address | **A (`EXEC`):** the address is fixed, so `readelf` and gdb agree. | **B (`DYN`/PIE):** `readelf` gives an offset, and the runtime address is base + offset. | Using an unrelocated PIE address in `x/` gives "Cannot access memory." |
| gdb vs a normal native run | **A:** gdb disables ASLR by default, so its addresses match `setarch -R`. | **B:** a normal native run has a different base each time, always page-aligned. | Treating a different native pointer as a contradiction when only the base moved. |
| `objdump -d` from a known start vs from a guess | **A:** start at a symbol, the entry point or a section start. | **B:** start mid-instruction (a decode with no known boundary). | It can fail loudly (`(bad)`) or silently (a plausible but wrong instruction such as `nop %edx`). |

### Interleaved Practice Set

> [!question] Problem 1: The program that ended before you looked  
> You are working on a binary with no source. `file` says "ELF 64-bit LSB executable, x86-64, … stripped". You run `run` in gdb and the program prints its output and exits. Then you type `break main`, and gdb says the function is not defined. You set a breakpoint, run again, and type `next`; gdb complains that it cannot find the bounds of the current function. At the stop, `rdi` reads `0x0` and you note that "the first argument is NULL."
>
> Name each mistake and give the corrected sequence.

> [!check]- Answer & Why  
> There are four separate mistakes:
>
> 1. **Breakpoint after `run`.** A program that has already ended cannot be inspected. The breakpoint must exist before `run`.
> 2. **`break main` on a stripped binary.** "Not defined" is the stripped signal. Use `readelf -h` to get the Entry point, then `break *ADDR`.
> 3. **`next` without line information.** It needs line info, which stripping removed. `stepi` needs only an address, so it works.
> 4. **Trusting `rdi=0x0` on the first instruction.** At a function's first instruction the argument registers are not trustworthy yet.
>
> The corrected sequence is `readelf -h` (note the entry address), `break *ENTRY`, `run`, then `stepi` as needed. `ps` would show the paused process in state `t`, which is why inspecting works only now: it is a real process, frozen.

> [!question] Problem 2: Four bytes, five bytes  
> A stripped, non-PIE binary is stopped with `rip = 0x401000`. You run `x/4xb $rip` and gdb prints `bf 2a 00 00`. A teammate says: "Four bytes shown, so `stepi` will land at `0x401004`." You then run `x/xw $rip`.
>
> What does the word view print? Is your teammate right? What is a better way to check than guessing?

> [!check]- Answer & Why
>
> - **Word view:** the bytes are stored `bf 2a 00 00`, and little-endian reverses them for the word view, so `x/xw` prints `0x00002abf`.
> - **Teammate:** wrong. `x/4xb` shows how many bytes you *asked to read* (`N × size`), not how long the instruction is. `bf 2a 00 00 00` is `mov $0x2a,%edi`, which is 5 bytes, so `stepi` lands at `0x401005`. Predicting "current plus a constant" fails because instruction lengths vary.
> - **Better check:** run `x/2i $rip`. `x/Ni` counts instructions, so it shows the decoded instruction and the address of the next one. Then `stepi` and read `rip`. Measure, don't predict.

> [!question] Problem 3: Two different pointers  
> A PIE binary reports `Type: DYN` in `readelf -h`, and `readelf -S` puts `.data` at `0x4010`. In gdb, the first mapping row starts at `0x555555554000`. A friend runs the same binary normally and prints a `.data` pointer with `%p`, getting `0x5581a3c3e010`. Your gdb session shows `0x555555558010` for the same object.
>
> Is something wrong? How would you make the two runs comparable, and what is the quickest sanity check?

> [!check]- Answer & Why  
> Nothing is wrong. The two values disagree only in the load base.
>
> - **Formula:** runtime address = load base + section/symbol *address*. Here `0x555555554000 + 0x4010 = 0x555555558010`, which matches gdb. The friend's base is `0x5581a3c3e010 − 0x4010 = 0x5581a3c3a000`.
> - **Why they differ:** ASLR is on in a normal run, so the base moves each run, but only in whole pages, so the low 12 bits stay fixed. Both addresses end in `010`.
> - **Making them comparable:** gdb defaults ASLR off, so its addresses match a native run under `setarch -R`, not a normal one.
> - **If the arithmetic fails twice:** check `readelf -h` Type and the first mapping row before anything else. Also make sure you used section *addresses*, not file offsets (they differ for `.data` here).

> [!question] Problem 4: Skip the call, or leave it?  
> A stripped binary is stopped on a `call` instruction at `0x40101a`. The call is the 5-byte form (`e8` plus a 4-byte displacement). You want the callee's result but do not care how it computes it, and you want to remain in the caller.
>
> (a) What address do you predict after `nexti`? (b) If you instead `stepi` into the callee and then use `finish`, where do you land? (c) Where do you read the result, and what will `finish` *not* show on this binary?

> [!check]- Answer & Why
>
> - **(a)** `nexti` steps over the call and lands at the next instruction: `0x40101a + 5 = 0x40101f`. It is not `+1`.
> - **(b)** `finish` leaves the function and returns to the caller, so you also land at `0x40101f`. `finish` and `nexti` over the same call land at the same address. What differs is where you issue them: `nexti` at the `call`, `finish` from inside the callee.
> - **(c)** Read the return register (`rax`) after landing. On a stripped binary there is no type information, so gdb has nothing to print as `Value returned`, and you read the register yourself.

### Novel Transfer Challenge

> [!question] The gatekeeper binary  
> You are given `gatekeeper`, a binary you have never seen. `file` says it is a stripped x86-64 executable, and `readelf -h` shows `Type: EXEC` and `Entry point address: 0x401060`. A teammate's notes say the "password check" is a compare at `0x40107a` and that it uses a 32-bit constant stored in `.data` at `0x404010`. The teammate's listing was produced by disassembling from `0x401060`.
>
> Describe, step by step, how you would (1) get a frozen process with `rip` at the program's start, (2) reach the compare without stepping every instruction, (3) read the stored constant if `x/4xb 0x404010` prints `ef be ad de`, and (4) judge whether the teammate's listing near `0x40107a` is trustworthy. Also say whether the same addresses will appear on your teammate's machine.

> [!check]- Answer & Why
>
> 1. **Frozen process at the start.** `break main` will fail on a stripped binary, so use the entry address: `break *0x401060`, then `run`. The breakpoint comes before `run`. At the stop the process is real and paused (`ps` shows `t`), and `rip = 0x401060`.
> 2. **Reach the compare.** Set a second breakpoint, `break *0x40107a`, and `continue`. `continue` proceeds to the next breakpoint. `next` is useless here (no line info), and repeated `stepi` is slower and unnecessary.
> 3. **Read the constant.** The byte view is `ef be ad de`. Little-endian storage means the word view is byte-reversed, so `x/xw 0x404010` prints `0xdeadbeef`. This is the value the compare actually uses, and it is a statement about the stored bytes, not about the order you read them in.
> 4. **Trust the listing.** The listing started at the entry point, which is one of the known-good starts (a symbol, the entry point or a section start), so the decode from there is trustworthy. Check that `0x40107a` is the start of a listed instruction, not an address inside one. At the stop, `x/3i $rip` decodes from the real `rip` and should agree with the teammate's lines. If the listing had started at an arbitrary offset, it could be silently wrong, like the `nop %edx` case.
>
> **Same addresses on the teammate's machine?** Yes. The binary is `EXEC`, so link-time addresses are runtime addresses and ASLR does not move the binary's own code and data. (Stack and library addresses would still vary.) A PIE build would need the load base added, and only the low 12 bits would carry over between runs.
>
> **Report only what you measured.** If you claim a difference between two runs, you need both tables to show it. If you cannot show them, you have no result.


# Reading x86-64 as State Transitions

## Data Movement: mov, movzx, lea and Memory Operands

## Data Movement: mov, movzx, lea and Memory Operands

### Advance Organizer

**Goal.** Take one line of x86-64 assembly and say, before stepping, which register or memory location changes and what value it receives. This unit covers three instructions: `mov`, `movzx` and `lea`.

**Refresher (ch02.it03).** An instruction is just bytes at an address, `rip` holds the address of the next instruction to run, and a disassembler decodes those bytes into text.

**New vocabulary, pre-trained here.**

- An *operand* is something an instruction works on, written after its name. In `mov rcx,0x3`, the operands are `rcx` and `0x3`.
- An *immediate* is a number written inside the instruction itself, such as `0x3`.
- A *memory operand* is anything in square brackets, such as `[rdi]`. The brackets mean "the bytes at this address".
- `BYTE PTR` means 1 byte and `QWORD PTR` means 8 bytes. They say how many bytes the access covers.

**When this procedure applies.** Use it whenever a disassembly line contains `[ ... ]`, or the name `mov`, `movzx` or `lea`.

**Artifact provenance (read this).** Rule 1 of this manual asks for a retired public challenge. I'm not using one here, for two reasons:

- The pinned candidates, picoCTF 2019 `asm1` and `asm2`, are [Unverified] here. I recall them from memory and did not fetch the binaries.
- They also lean on instructions from later units (frame setup, compares, loops). They return in the unit that introduces those, and the same procedure applies.

So this unit uses a 12-instruction training program whose full source is below. It is not a CTF challenge, but every output shown was observed by running it, and nothing was written from memory.

**Timebox (novice): 60 min.** Setup 10, worked trace 25, faded example 10, exit check 15. **Stop and re-triage if** you misread more than two lines of the trace. Then re-trace with `stepi` and `info registers` after each line and compare against your prediction.

**Setup.** All tools are free (GNU binutils and gdb). No licensed software is needed.

```bash
# Base image: debian:12 (bookworm) -- NOT run for this unit. Observed on Ubuntu 24.04.5,
# gdb 15.1-1ubuntu1~24.04.1, GNU as/ld 2.42. [Inference] Debian 12 (gdb 13.x, binutils 2.40
# [Unverified]) prints these lines identically.
docker run --rm -it --cap-add=SYS_PTRACE -v "$PWD/ch03:/w" -w /w debian:12 bash
apt-get update && apt-get install -y gdb binutils file
echo 'set disassembly-flavor intel' >> ~/.gdbinit     # Intel operand order from now on
```

```bash
cat > movlea.s <<'EOF'
        .intel_syntax noprefix
        .globl _start
        .text
_start:
        lea     rdi, [rip+table]
        mov     rcx, 3
        mov     rax, QWORD PTR [rdi]
        movzx   rbx, BYTE PTR [rdi+rcx]
        lea     rdx, [rdi+rcx*4+2]
        mov     rsi, QWORD PTR [rdi+rcx*4+2]
        nop
        .data
table:  .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
        .byte 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00
        .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
EOF
as movlea.s -o movlea.o && ld movlea.o -o movlea && file movlea
```

Observed output of `file`:

```
movlea: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped
```

That is the ch01 triage result. There is no libc, so `ltrace` and `strings` would tell you nothing here. The trace is the only way to learn what this program does.

> [!question] Entry Prediction  
> Suppose `rdi` = `0x402000` and `rcx` = 3. The bytes starting at address `0x40200e` are `ff 00 01 02 03 04 05 06`. Two instructions use the *same* bracket:
>
> 
>
```
lea rdx,[rdi+rcx*4+0x2]
mov rsi,QWORD PTR [rdi+rcx*4+0x2]
```
>
> After both run, do `rdx` and `rsi` hold the same value? Write your guess for each before opening the answer.
>
> > [!check]- Answer & Why  
> > They differ. `rdx` = `0x40200e`, which is an address. `rsi` = `0x06050403020100ff`, which is the 8 bytes found at that address, read little-endian. Both instructions compute `0x402000 + 3*4 + 2 = 0x40200e`. Only `mov` then goes and fetches the bytes. `lea` keeps the computed number. If you guessed "same", you have the most common wrong model of `lea`, and the worked example corrects it.

### Conceptual Why + Worked Example

Three rules cover everything in this unit.

1. **Intel order: destination first.** In `mov rcx,0x3` the destination `rcx` is on the left and the source `0x3` is on the right. Run `set disassembly-flavor intel` in gdb so every listing follows this order.
2. **A bracket is address arithmetic.** $$address = base + index \times scale + disp$$ The base and index are registers, the scale is 1, 2, 4 or 8, and the displacement (`disp`) is a constant. Compute this number first, every time. It is only a number until an opcode decides what to do with it.
3. **The opcode decides whether memory is touched.**
   - `mov reg, [..]` is a load: it reads the bytes at the address into the register.
   - `mov [..], reg` is a store: it writes the register's bytes to the address.
   - `movzx` is a load that reads fewer bytes than the register holds and fills the rest of the register with zeros.
   - `lea` stops at the number. The name means "load effective address".

```mermaid
flowchart LR
  A["[rdi + rcx*4 + 0x2]<br/>base + index*scale + disp"] --> B["address = 0x402000 + 3*4 + 2<br/>= 0x40200e (just a number)"]
  B --> C{"which opcode?"}
  C -->|"lea"| D["dest := 0x40200e<br/>memory NOT touched"]
  C -->|"mov or movzx, bracket on right"| E["read bytes at 0x40200e<br/>dest := those bytes"]
  C -->|"mov, bracket on left"| F["write source bytes<br/>to 0x40200e"]
```

**Decision log.** The trigger is a bracket in the listing. I rejected two alternatives:

- Reading the static listing alone fails, because `rcx` = 3 only exists at run time.
- Looking at decompiler output would hide the difference between lines 5 and 6, which is the point of this unit. A decompiler (a later tool) comes after the trace, never instead of it.

**Step 1: see the code and the data (observed).**

```
(gdb) break _start
(gdb) run
(gdb) x/6i $rip
=> 0x401000 <_start>:     lea    rdi,[rip+0xff9]        # 0x402000
   0x401007 <_start+7>:   mov    rcx,0x3
   0x40100e <_start+14>:  mov    rax,QWORD PTR [rdi]
   0x401011 <_start+17>:  movzx  rbx,BYTE PTR [rdi+rcx*1]
   0x401016 <_start+22>:  lea    rdx,[rdi+rcx*4+0x2]
   0x40101b <_start+27>:  mov    rsi,QWORD PTR [rdi+rcx*4+0x2]
(gdb) x/24xb 0x402000
0x402000:  0x11  0x22  0x33  0x44  0x55  0x66  0x77  0x88
0x402008:  0x99  0xaa  0xbb  0xcc  0xdd  0xee  0xff  0x00
0x402010:  0x01  0x02  0x03  0x04  0x05  0x06  0x07  0x08
```

All six registers (`rax rbx rcx rdx rsi rdi`) start at 0.

**Step 2: annotate and predict each line, then `stepi` and check `info registers`.** Every value below was observed in gdb.

| Line | Instruction | Annotation (rationale) | Register after |
| --- | --- | --- | --- |
| 1 | `lea rdi,[rip+0xff9]` | `rip` is the address of the *next* instruction, `0x401007`. The bracket is base + disp, so `0x401007 + 0xff9 = 0x402000`. `lea` stores that number and reads nothing. | `rdi = 0x402000` |
| 2 | `mov rcx,0x3` | The source is an immediate, so `rcx := 3`. | `rcx = 0x3` |
| 3 | `mov rax,QWORD PTR [rdi]` | Address = `rdi` = `0x402000`. Load 8 bytes, `11 22 33 44 55 66 77 88`. Little-endian puts the lowest-address byte in the lowest position. | `rax = 0x8877665544332211` |
| 4 | `movzx rbx,BYTE PTR [rdi+rcx*1]` | Address = `0x402000 + 3 = 0x402003`. Load 1 byte, `0x44`. The other 7 bytes of `rbx` become zero. | `rbx = 0x44` |
| 5 | `lea rdx,[rdi+rcx*4+0x2]` | Address = `0x402000 + 12 + 2 = 0x40200e`. `lea` keeps the number. | `rdx = 0x40200e` |
| 6 | `mov rsi,QWORD PTR [rdi+rcx*4+0x2]` | Same address, `0x40200e`. This time load 8 bytes: `ff 00 01 02 03 04 05 06`, read little-endian. | `rsi = 0x6050403020100ff` |

gdb drops the leading zero, so `0x6050403020100ff` is `0x06050403020100ff`. Confirm with the same address:

```
(gdb) x/8xb $rdx
0x40200e:  0xff  0x00  0x01  0x02  0x03  0x04  0x05  0x06
(gdb) x/gx $rdx
0x40200e:  0x06050403020100ff
```

**Spiral back to ch02.it03: why the CPU can tell lines 5 and 6 apart.** Here are the raw bytes of the three bracket instructions (observed `x/5xb`):

```
0x401011: 48 0f b6 1c 0f     movzx rbx,BYTE PTR [rdi+rcx*1]
0x401016: 48 8d 54 8f 02     lea   rdx,[rdi+rcx*4+0x2]
0x40101b: 48 8b 74 8f 02     mov   rsi,QWORD PTR [rdi+rcx*4+0x2]
```

Lines 5 and 6 end in the same bytes, `8f 02`. That pair encodes base `rdi`, index `rcx`, scale 4 and displacement 2 (decoded from the Intel instruction encoding). The only differences are the opcode byte (`8d` for `lea`, `8b` for `mov`) and the destination register field (`54` names `rdx`, `74` names `rsi`). The bracket is identical, and the opcode decides whether memory is read.

### Faded Example

A new program stores to memory. The six lines below were observed. Initially every byte from `0x402000` to `0x40201f` is `0x5a`.

```
0x401000 lea    rdi,[rip+0xff9]               # 0x402000
0x401007 mov    rcx,0x2
0x40100e mov    rax,0xffffffffffffffff
0x401015 mov    QWORD PTR [rdi+rcx*8],rax
0x401019 lea    rsi,[rdi+rcx*8+0x1]
0x40101e movzx  rdx,BYTE PTR [rsi]
```

Lines 1 to 3 are done for you:

- Line 1: `rdi := 0x402000`.
- Line 2: `rcx := 2`.
- Line 3: `rax :=`  all 64 bits set (`-1` in two's complement).

> [!question]  
> Fill in lines 4 to 6.
>
> 1. Line 4: which register changes, if any? What happens in memory, and at which address?
> 2. Line 5: what does `rsi` hold?
> 3. Line 6: what does `rdx` hold? Is it `0x5a` or something else?
>
> > [!check]- Answer & Why
> >
> > 1. **Line 4:** no register changes. The bracket is on the *left*, so it is the destination and the instruction is a store. The address is `0x402000 + 2*8 = 0x402010`. All 8 bytes `0x402010` to `0x402017` change from `5a` to `ff`. Observed `x/8xb 0x402010` afterwards: eight `0xff`.
> > 2. **Line 5:** `rsi = 0x402011` (`0x402000 + 16 + 1`). It is only an address, and `lea` reads nothing.
> > 3. **Line 6:** `rdx = 0xff`. Line 4 already overwrote `0x402011`, so the byte there is `ff`, not `5a`. Instruction order matters: a load after a store sees the stored data.

### Boundary Conditions & Failure Modes

**Failed path 1: "`lea` reads memory like `mov` does."** The evidence that kills it is a wild address. This program (observed) builds an address that points nowhere, then uses it twice:

```
0x401000 lea rdi,[rip+0xff9]          # 0x402000
0x401007 lea rdx,[rdi+0x10000000]
0x40100e mov rsi,QWORD PTR [rdx]
```

After the second line, `rdx = 0x10402000`, and nothing went wrong. The third line then gave `Program received signal SIGSEGV, Segmentation fault.` with `rip` still at `0x40100e`. `lea` never touches memory, so it cannot fault on a bad address. `mov` with a bracket can fault. If `lea` read memory, line 2 would have crashed.

**Failed path 2: reading AT&T output with Intel operand order.** gdb's default flavor is AT&T. This is the same program, listed before `set disassembly-flavor intel` (observed):

```
0x401016 <_start+22>:  lea    0x2(%rdi,%rcx,4),%rdx
0x40101b <_start+27>:  mov    0x2(%rdi,%rcx,4),%rsi
```

AT&T puts the destination *last*, and it writes registers with `%` and immediates with `$`. Read the second line with Intel habits and it looks like a store: "write `rsi` into memory at `0x40200e`". The prediction is that `rsi` stays 0 and memory at `0x40200e` becomes zeros. The observation is `rsi = 0x6050403020100ff`, and memory still reads `ff 00 01 02 03 04 05 06`. The mismatch tells you the operand order was backwards. Fix it with `set disassembly-flavor intel`, then re-read.

**Other boundaries.**

- The size word sets the byte count: `BYTE PTR` is 1 byte and `QWORD PTR` is 8. If a line shows a size or register name you have not met, label it "unknown" instead of guessing. Step it and diff `info registers` before and after to learn its effect.
- Decoding can also be wrong at misaligned addresses (ch02.it03). Trust a trace over a static listing if they disagree.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem.** Use the `table` bytes from the worked example (`0x402000` onwards). Here are six observed lines:
>
> 
>
```
0x401000 lea    rdi,[rip+0xff9]               # 0x402000
0x401007 mov    rcx,0x5
0x40100e lea    rax,[rdi+rcx*2]
0x401012 movzx  rbx,BYTE PTR [rax+0x1]
0x401017 mov    rdx,QWORD PTR [rax-0x2]
0x40101b lea    rsi,[rax+rcx*8-0x2]
```
>
> Predict `rax`, `rbx`, `rdx` and `rsi` after line 6, and say which lines read memory. Annotate each line first, as in the worked example.
>
> > [!check]- Answer & Why  
> > Observed after `stepi 6`: `rax = 0x40200a`, `rbx = 0xcc`, `rdx = 0xffeeddccbbaa99`, `rsi = 0x402030`.
> >
> > - **Line 3:** `lea`, so `rax := 0x402000 + 5*2 = 0x40200a`. No read.
> > - **Line 4:** load 1 byte at `0x40200b`, which is `0xcc`. Reads memory.
> > - **Line 5:** load 8 bytes at `0x402008`: `99 aa bb cc dd ee ff 00`. Little-endian gives `0x00ffeeddccbbaa99`, and gdb prints it without the leading zeros. Reads memory.
> > - **Line 6:** `lea`, so `rsi := 0x40200a + 40 - 2 = 0x402030`. No read. This address is past the end of the 24-byte table, and that is fine because `lea` never looks.
> >
> > Only lines 4 and 5 touch memory. If you misread more than two lines, re-trace with `stepi` and `info registers`, as the stop condition says.

> [!question]  
> **Transfer.** You find an unfamiliar disassembly in a challenge:
>
> 
>
```
lea rdx,[rdi+0x10000000]
mov rsi,QWORD PTR [rdx]
```
>
> where `rdi` = `0x402000`. Which line can crash, and what does `rdx` hold after the first line?
>
> > [!check]- Answer & Why  
> > The second line can crash, because it is a load from `rdx`. After the first line, `rdx = 0x10402000`, just a number. In the observed run, gdb reported `SIGSEGV` at the `mov`, not at the `lea`. For any line with a bracket, ask first whether the opcode is `lea` (no access, no fault) or a load or store (access, possible fault).

### Retention Anchors

**Decision triggers**

- See a `[`: compute `base + index*scale + disp` as a plain number first.
- Look at the opcode: `lea` means keep the number. `mov` or `movzx` with the bracket on the right is a load. `mov` with the bracket on the left is a store.
- Before reading any listing, check the flavor. Intel puts the destination first, and AT&T reverses it.

**Invariants**

- `lea` never reads memory and never faults on its address.
- A load of N bytes is little-endian: the lowest-address byte goes in the lowest position.
- `movzx` loads fewer bytes than the register holds and zero-fills the rest.

**Error traps**

- Treating `lea` as a load. Kill it with the wild-address run: `lea` survives, `mov` gets `SIGSEGV`.
- Misreading AT&T operand order. Kill it by predicting, stepping, and comparing, as in the observed `rsi` mismatch.
- Forgetting that a load after a store sees the new data (the faded example's `0xff`, not `0x5a`).

Next: ch03.it02 covers arithmetic, bitwise instructions and the flags they set.

## Arithmetic, Bitwise Instructions and the Flags They Set

## Arithmetic, Bitwise Instructions and the Flags They Set

### Advance Organizer

**Goal.** Read a short run of arithmetic and bitwise instructions (`add`, `sub`, `xor`, `and`, `shl`, `imul`) as a ledger of state changes. After each line you write down two things: the new value of `rax`, and which of the three flags `ZF`, `SF`, `CF` are now on. Then you recognise the per-byte transform from ch00.it05 in assembly form.

**You already own the parts** (one-line refreshers):

- ch03.it01: `mov` copies, `movzx` copies and widens, and `lea` computes an address-shaped number without touching memory.
- ch00.it02: `a ^ k ^ k == a`, so XOR undoes itself.
- ch00.it03: an 8-bit result wraps mod $2^8$, so `0xff + 1` is `0x00` with a carry out the top.

**New vocabulary, defined before use:**

- **Flag:** one bit inside a 64-bit register called `rflags` (gdb shows its low 32 bits as `eflags`). The CPU overwrites some of these bits as a side effect of most arithmetic and bitwise instructions.
- **ZF (zero flag):** 1 if the result was all zeros, else 0.
- **SF (sign flag):** a copy of the top bit of the result. It is 1 when the top bit is 1, which means "negative" under signed two's complement.
- **CF (carry flag):** for `add`, 1 if the true sum did not fit and a carry left the top bit. For `sub`, 1 if a borrow was needed (unsigned `a < b`). For `xor` and `and`, always cleared to 0.
- **Sub-register:** a named slice of a 64-bit register. `rax` is all 64 bits, `eax` the low 32, `ax` the low 16, `al` the low 8. `rcx`, `ecx`, `cl` and `rdx`, `edx`, `dl` follow the same pattern.

**When this applies.** Every time a checker transforms a byte before comparing it to something. You must be able to say what the transform does before you can bypass or invert it.

**Timebox (novice): 60 minutes.** **Stop and re-triage if** you mispredict a flag or register value **more than twice**. Go back to ch00.it03, redo the wraparound by hand for the failing line, then resume.

**Scope fence.** This unit never looks at how flags get *used*. How a later instruction reads a flag is ch03.it03. Here flags are only observed.

---

> [!question] Entry Prediction  
> Registers start with `rax = 0xffffffffffffffff`. The next two instructions run in this order:
>
> 
>
```
mov al, 0x41
mov eax, 0x41
```
>
> Predict `rax` after **each** line. Also decide: is the "clean" result (`rax = 0x41`) produced by the `al` line, the `eax` line, or both?
>
> > [!check]- Answer & Why  
> > After `mov al, 0x41`: `rax = 0xffffffffffffff41`. Only the bottom byte changed. After `mov eax, 0x41`: `rax = 0x0000000000000041`. The `eax` line wipes the upper 32 bits too.
> >
> > The rule: an instruction that writes the 32-bit name (`eax`) also sets bits 32–63 to zero. This is called zero-extension. An instruction that writes the 8-bit name (`al`) or 16-bit name (`ax`) leaves every other bit alone.
> >
> > If you predicted `0x41` after the `al` line, you assumed a small write cleans the rest of the box. That is the failed hypothesis this unit kills with observed output below.

---

### Conceptual Why + Worked Example

#### Why these instructions are "state changes"

At this level, a program is a list of lines. Each line reads some boxes (registers) and writes some boxes. Arithmetic and bitwise lines write **two** things:

1. the destination register (the answer), and
2. the flags (a by-product summary of the answer).

Flags are not an answer to a question someone asked. Nothing asked. The CPU stamps the summary every time, whether or not any later instruction cares. Two consequences follow:

- A `mov` or `lea` in between does **not** touch the flags, so the stamp from the last arithmetic line stays.
- The next arithmetic line **overwrites** the stamp. The flags always describe the most recent flag-writing instruction, nothing older.

```mermaid
flowchart LR
    A["add / sub / xor / and / shl / imul<br/>(operation line)"] -->|"writes answer"| R["destination register<br/>(rax, or its al/eax slice)"]
    A -->|"writes side-effect summary"| F["ZF · SF · CF<br/>(plus PF AF OF IF, ignored here)"]
    M["mov / movzx / lea"] -->|"writes answer"| R
    M -. "does NOT touch" .-> F
    F -->|"stays until the next<br/>flag-writing line overwrites it"| N["next arithmetic line"]
```

#### The three flags, concretely (8-bit examples)

| Operation | True math result | 8-bit result (`al`) | ZF | SF | CF |
| --- | --- | --- | --- | --- | --- |
| `0xff + 1` | `0x100` | `0x00` | 1 | 0 | 1 (carry out) |
| `0x00 - 1` | $-1$ | `0xff` | 0 | 1 | 1 (borrow) |
| `0x7f + 1` | `0x80` | `0x80` | 0 | 1 | 0 |
| `x ^ x` | `0` | `0x00` | 1 | 0 | 0 (cleared) |

#### Provenance of every number below (read this first)

> [!warning] Where the output came from
>
> - Lab container: **Ubuntu 24.04.5, x86-64, GNU as/ld/objdump 2.42, gcc 13.3.0**. This is not the Debian 12 / Kali base image the course targets.
> - gdb was **not installed** in that container. I captured the values by single-stepping with a ~20-line `ptrace` program (`trace.c`, below). It reads the same registers gdb's `stepi` + `info registers rax eflags` would. The values are real observations. The *gdb-formatted transcript* is not one.
> - **Reproduce on your own base image.** Debian 12 (`bookworm`) is the course target. Run the gdb commands in the next block. If your `rax` or flag list differs from the tables here, that is a real finding. Report it.
> - The tracer prints the state **before** each instruction runs. Row `n` = state after instruction `n−1`.

#### Part 1: the failed path, observed

Build the flag lab. Free tools only (GNU binutils, no licence needed).

```bash
# Base image: debian:12 (or kalilinux/kali-rolling)
#   apt-get update && apt-get install -y binutils gdb      # binutils 2.40 / gdb 13.1 on bookworm
# Lab build used for the observed output below: Ubuntu 24.04, binutils 2.42
mkdir -p /lab && cd /lab
cat > flaglab.s <<'EOF'
.intel_syntax noprefix
.globl _start
.text
_start:
    mov  rax, 0xffffffffffffffff
    mov  al, 0x41
    mov  eax, 0x41
    mov  al, 0xff
    add  al, 1
    mov  bl, 7
    lea  rbx, [rax+rax*2]
    sub  al, 1
    xor  eax, eax
    mov  eax, 0x7f
    add  al, 1
    mov  eax, 0xffffffff
    add  eax, 1
    mov  eax, 5
    imul eax, eax, 3
    mov  eax, 60
    xor  edi, edi
    syscall
EOF
as -o flaglab.o flaglab.s && ld -o flaglab flaglab.o
objdump -d -M intel --no-show-raw-insn flaglab | sed -n '7,40p'
```

Observed disassembly (this is Intel syntax: destination first, so the leftmost operand is written):

```
  401000: mov    rax,0xffffffffffffffff
  401007: mov    al,0x41
  401009: mov    eax,0x41
  40100e: mov    al,0xff
  401010: add    al,0x1
  401012: mov    bl,0x7
  401014: lea    rbx,[rax+rax*2]
  401018: sub    al,0x1
  40101a: xor    eax,eax
  40101c: mov    eax,0x7f
  401021: add    al,0x1
  401023: mov    eax,0xffffffff
  401028: add    eax,0x1
  40102b: mov    eax,0x5
  401030: imul   eax,eax,0x3
  401033: mov    eax,0x3c
  401038: xor    edi,edi
  40103a: syscall
```

The gdb session to reproduce on your image (the commands are standard; I did not run this transcript):

```bash
gdb -q ./flaglab
(gdb) set disassembly-flavor intel
(gdb) starti
(gdb) stepi
(gdb) info registers rax eflags      # repeat stepi + this line once per instruction
```

Observed values from the ptrace tracer (`rax` and the flag names that were set):

| After instruction | `rax` | Flags set (of ZF SF CF) |
| --- | --- | --- |
| `mov rax, 0xffff…ffff` | `0xffffffffffffffff` | none |
| `mov al, 0x41` | `0xffffffffffffff41` | none |
| `mov eax, 0x41` | `0x0000000000000041` | none |

**The failed hypothesis dies on that second row.** "A write to `al` leaves the upper bits cleared" predicts `0x41`. The observed value is `0xffffffffffffff41`. Only the `eax` write zero-extended.

---

#### Part 2: flags as side effects, line by line

Continue the same observed trace. The table below annotates each instruction with **why** the flags look the way they do.

| After instruction | `rax` | ZF | SF | CF | Rationale |
| --- | --- | --- | --- | --- | --- |
| `mov al, 0xff` | `0xff` | 0 | 0 | 0 | `mov` writes no flags. They are still the startup state. |
| `add al, 1` | `0x00` | **1** | 0 | **1** | $0xff+1=0x100$ does not fit in 8 bits. The low byte is `0x00` (ZF=1) and a carry left the top (CF=1). The upper bits of `rax` are still zero because the previous `eax` write cleared them. |
| `mov bl, 7` | `0x00` | 1 | 0 | 1 | A `mov` leaves the flags exactly as they were. |
| `lea rbx, [rax+rax*2]` | `0x00` | 1 | 0 | 1 | `lea` is an address computation and also leaves flags alone. |
| `sub al, 1` | `0xff` | 0 | **1** | **1** | $0-1$ needs a borrow (CF=1). The wrapped result `0xff` has top bit 1 (SF=1). ZF is rewritten to 0. |
| `xor eax, eax` | `0x00` | **1** | 0 | **0** | Zeroing idiom: any value XOR itself is 0. `xor` clears CF and sets ZF/SF from the result. |
| `mov eax, 0x7f` | `0x7f` | 1 | 0 | 0 | Flags unchanged by `mov`. They still describe the `xor`. |
| `add al, 1` | `0x80` | 0 | **1** | 0 | No carry (CF=0), but the top bit became 1. Read as signed, `0x80` is negative, so SF=1. |
| `mov eax, 0xffffffff` | `0xffffffff` | 0 | 1 | 0 | Stamp from the previous `add` persists. |
| `add eax, 1` | `0x00` | **1** | 0 | **1** | A 32-bit add. The result is zero-extended, so `rax` is `0`, **not** `0x100000000`. |
| `mov eax, 5` | `0x05` | 1 | 0 | 1 | Unchanged. |
| `imul eax, eax, 3` | `0x0f` | 0 | 0 | 0 | See the warning below. |

> [!warning] `imul` and flags  
> Intel's manual lists SF and ZF as **undefined** after `imul`. That means "do not rely on them", even if one machine prints plausible values. Here the observed flags happened to be ZF=0, SF=0, CF=0. Treat CF only as "the product did not fit" and ignore ZF/SF for `imul`. [Inference: other CPU models may print different ZF/SF for the same instruction.]

Also ignore any `PF`, `AF`, `OF`, `IF` that gdb lists next to the three flags above. `IF` is simply always on in a normal user process. `PF`, `AF`, `OF` are not in this unit's budget.

---

#### Part 3: the 5-instruction transform

**Real artifact.** picoCTF 2021, *Let's Get Dynamic* (retired, publicly archived). Public writeups, for example CTFtime writeup 28043 (mirrored from the IRS-Cybersec `ctfdump` repository), describe the decompiled per-byte step as this shape: each output byte is the XOR of a stored byte, a second table byte, the loop index `i`, and the constant `19` (`0x13`).

> [!note] Honest limits of this example
>
> - I did **not** have the challenge ELF in the lab. Nothing below is its machine code or its flag. Only the *algebraic shape* of the transform is borrowed.
> - The five instructions below are my **hand-written reduction** of that shape. A compiler's real `-O0` output would load `i` and the tables from stack slots. You will meet that in a later unit. [Inference] The real binary's instruction sequence is therefore longer than five lines.
> - The key and input bytes are my own test values, not the challenge's secrets.

Why this triggers recognition: three `xor` lines in a row, each against a different operand (a register, another register, an immediate). That is the signature of "XOR with several keys". By XOR's involution rule it is invertible by repeating the same three XORs.

Build and trace it:

```bash
# Base image: debian:12 or kali; lab build used: Ubuntu 24.04, binutils 2.42
cd /lab
cat > xform.s <<'EOF'
.intel_syntax noprefix
.globl _start
.data
src: .byte 0x70,0x69,0x63,0x6f
dst: .byte 0,0,0,0
.text
_start:
    lea  rdi, [rip+src]
    lea  rsi, [rip+dst]
    mov  ecx, 3
    mov  edx, 0xa5
    mov  rax, 0x1122334455667788
    movzx eax, byte ptr [rdi+rcx]
    xor  al, dl
    xor  al, cl
    xor  al, 0x13
    mov  [rsi+rcx], al
    movzx edi, byte ptr [rsi+rcx]
    mov  eax, 60
    syscall
EOF
as -o xform.o xform.s && ld -o xform xform.o
file xform
./xform; echo "exit=$?"
```

Observed:

```
xform: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped
exit=218
```

The five lines, with encodings (observed from `objdump -d -M intel`) and the observed state **after** each:

| # | Instruction | Bytes | `rax` after | Flags after (ZF SF CF) | Why |
| --- | --- | --- | --- | --- | --- |
| 1 | `movzx eax, byte ptr [rdi+rcx]` | `0f b6 04 0f` | `0x6f` | 0 0 0 | `rdi+rcx` is `src+3`, holding `0x6f`. Before this line `rax` was `0x1122334455667788` (a pre-set "dirty" value). Writing `eax` zero-extends, so the whole dirty value is gone. `movzx` writes no flags. |
| 2 | `xor al, dl` | `30 d0` | `0xca` | 0 **1** 0 | $\texttt{0x6f}\oplus\texttt{0xa5}=\texttt{0xca}$. Top bit is 1 so SF=1. CF is cleared. |
| 3 | `xor al, cl` | `30 c8` | `0xc9` | 0 **1** 0 | $\texttt{0xca}\oplus 3=\texttt{0xc9}$. `cl` is the low byte of `rcx`, which holds the index `3`. Top bit still 1. |
| 4 | `xor al, 0x13` | `34 13` | `0xda` | 0 **1** 0 | $\texttt{0xc9}\oplus\texttt{0x13}=\texttt{0xda}$. Still negative-looking top bit. |
| 5 | `mov [rsi+rcx], al` | `88 04 0e` | `0xda` | 0 1 0 | A store. Writes memory, not `rax`, and no flags. The stamp from line 4 persists. |

The program exits with the transformed byte as its status, which is the pass/fail channel you already know: `218` is `0xda`.

Cross-check by inverting with Python. XOR is its own inverse, so the same three operands in any order undo it:

```bash
python3 -c "print(hex(0xda ^ 0x13 ^ 3 ^ 0xa5))"
```

Observed:

```
0x6f
```

That is the original `'o'`. The inverse function is the same XOR chain, which is the "write the inverse function" move from ch00.it05.

**Decision, not just action.**

- *Trigger:* three consecutive `xor`s on `al` against different operands.
- *Alternative rejected:* "it is an encryption routine I need to understand deeply". Rejected, because XOR commutes and self-cancels, so the order of the three lines does not matter and inverting needs no cipher knowledge.
- *Alternative rejected:* brute forcing the keyspace. A 1-byte keyspace is only 256 tries, but you already have all three operands in the trace. Reading beats guessing.

**Decompiler as accelerator.** With the trace in hand, the decompiler's one-liner is a summary you can already verify:

```c
out[i] = in[i] ^ key[i] ^ i ^ 0x13;   /* simplified shape from the public writeup */
```

Without the trace you would have no way to know whether the tool dropped a line or reordered one.

---

### Faded Example

Same procedure, different transform. This one mixes `add`, `shl`, `xor`, `sub`, `and`, so it also exercises the **wrap** from ch00.it03. Disassembly (observed, `objdump -d -M intel`):

```
  401007: movzx  eax,BYTE PTR [rdi]     ; [rdi] holds 0xc3
  40100a: add    al,0x40
  40100c: shl    al,1
  40100e: xor    al,0x5a
  401010: sub    al,0x10
  401012: and    al,0xf
```

Source file (build as before, `as` + `ld`, then `./faded; echo $?`):

```bash
cat > faded.s <<'EOF'
.intel_syntax noprefix
.globl _start
.data
src: .byte 0xc3
.text
_start:
    lea  rdi, [rip+src]
    movzx eax, byte ptr [rdi]
    add  al, 0x40
    shl  al, 1
    xor  al, 0x5a
    sub  al, 0x10
    and  al, 0x0f
    movzx edi, al
    mov  eax, 60
    syscall
EOF
as -o faded.o faded.s && ld -o faded faded.o && ./faded; echo "exit=$?"
```

> [!question] Fill in the table  
> Reasoning from the instructions only (do not run it yet), predict `al`, **CF**, **ZF**, **SF** after each of the six lines. Rows 1 and 2 are done for you.
>
| After | `al` | CF | ZF | SF |
| --- | --- | --- | --- | --- |
| `movzx eax, [rdi]` | `0xc3` | (unchanged) | (unchanged) | (unchanged) |
| `add al, 0x40` | `0x03` | 1 | 0 | 0 |
| `shl al, 1` | ? | ? | ? | ? |
| `xor al, 0x5a` | ? | ? | ? | ? |
| `sub al, 0x10` | ? | ? | ? | ? |
| `and al, 0x0f` | ? | ? | ? | ? |
>
> Then predict the exit status that `./faded; echo $?` prints.
>
> > [!check]- Answer & Why  
> > Observed values from the ptrace tracer, which match the reasoning below:
> >
> > | After | `al` | CF | ZF | SF | Why |
> > | --- | --- | --- | --- | --- | --- |
> > | `add al, 0x40` | `0x03` | 1 | 0 | 0 | $0xc3+0x40=0x103$, so the low byte is `0x03` and a carry leaves (CF=1). |
> > | `shl al, 1` | `0x06` | 0 | 0 | 0 | Doubling: $3\times2=6$. CF becomes the last bit shifted out, which was bit 7 of `0x03`, i.e. 0. So CF is *rewritten* to 0, not left at 1. |
> > | `xor al, 0x5a` | `0x5c` | 0 | 0 | 0 | $0x06\oplus0x5a=0x5c$. Top bit 0. |
> > | `sub al, 0x10` | `0x4c` | 0 | 0 | 0 | $0x5c-0x10=0x4c$. No borrow. |
> > | `and al, 0x0f` | `0x0c` | 0 | 0 | 0 | Mask keeps the low nibble: `0x4c & 0x0f = 0x0c`. |
> >
> > Exit status: `12` (that is `0x0c`).
> >
> > **Where people slip.**
> >
> > - Keeping CF=1 from the `add` through the `shl`. Every flag-writing line rewrites the flags, so each line gets its own answer.
> > - Forgetting that `add al, 0x40` wraps inside 8 bits. `0xc3 + 0x40` is `0x103` in math but `0x03` in `al`, with the extra bit going into CF.
> > - Treating `shl` as "multiply, so it can grow past 8 bits". It cannot. The overflowing bit goes to CF and is not kept in `al`.
>
> **Invert it.** Only if you ignore the `and`, which throws away the high nibble. The transform is **not** invertible: many inputs give `0x0c`. Spotting a lossy `and` mask tells you to *brute force* the 256 possible input bytes with a validity predicate, as in CTF 01, instead of writing an inverse.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| You read flags **between** a `mov` and the arithmetic line before it | You blame the `mov`. Flags are the stamp from the last arithmetic line, so they look "stale" | Walk back to the nearest flag-writing instruction, not the nearest line |
| `imul` followed by a flag read | ZF and SF are architecturally undefined | Trust only `rax` and CF; recompute ZF/SF yourself if needed |
| An 8-bit or 16-bit register write | Upper bits survive, so a "clean" `rax` is an illusion | When a later full-width use matters, check whether an earlier `mov eax,…` or `movzx` cleared the box |
| A 32-bit `add`/`xor` | Result zero-extends, so `rax` can never exceed 32 bits afterward | Predict `rax` as 32-bit result padded with zeros |
| `shl` by a count other than 1 | OF is defined only for count 1; CF is the last bit out | Ignore OF here; compute CF as the bit shifted out last |
| Disassembly wrong at a misaligned address (ch02) | You decode garbage as `xor`/`add` | Confirm alignment with `x/6xb` vs `x/3i` on the same address |

**Re-triage trigger.** More than two wrong predictions in this unit means your wraparound arithmetic is shaky, not that assembly is hard. Redo three 8-bit adds by hand ($\bmod 2^8$) and mark which carry out. Then restart the trace.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A transform routine is disassembled as:
>
> 
>
```
movzx eax, byte ptr [rdi]
xor   al, 0x20
add   al, 0x30
```
>
> The input byte is `0xd5`. Predict `rax`, CF, ZF and SF after the `xor` and after the `add`. Then say: is this transform **invertible**, and by what inverse function?
>
> > [!check]- Answer & Why  
> > **After `movzx`:** `rax = 0xd5`, flags unchanged.
> >
> > **After `xor al, 0x20`:** $0xd5\oplus0x20=0xf5$. So `rax = 0xf5`, CF=0, ZF=0, SF=1 (top bit of `0xf5` is 1).
> >
> > **After `add al, 0x30`:** $0xf5+0x30=0x125$, so the 8-bit result is `0x25`, with a carry out. So `rax = 0x25`, CF=1, ZF=0, SF=0 (top bit of `0x25` is 0).
> >
> > **Invertible:** yes. `xor` with a constant is its own inverse. `add 0x30` mod $2^8$ is undone by `sub 0x30` mod $2^8$. Undo in reverse order: first `sub al, 0x30`, then `xor al, 0x20`.  
> > Check: $0x25-0x30=-0x0b\to0xf5$ (mod 256), and $0xf5\oplus0x20=0xd5$. ✓
> >
> > **Why the order matters:** XOR commutes with other XORs, but it does **not** commute with `add`. Undoing in the wrong order gives a different byte.

> [!question] Novel case (transfer)  
> You are handed a different routine from an unseen binary:
>
> 
>
```
xor   eax, eax
mov   al, 0x80
shl   eax, 1
```
>
> (a) Predict `rax` after each line. (b) After which line is ZF 1? (c) The disassembler instead shows `xor al, al` as the first line, and `rax` was `0xffffffffffffff00` before it. How does `rax` differ at the end, and what does that teach about the zeroing idiom?
>
> > [!check]- Answer & Why  
> > **(a)** `xor eax, eax`: `rax = 0`. `mov al, 0x80`: `rax = 0x80`. `shl eax, 1`: `rax = 0x100`. There is no 8-bit wrap here because the shift is on the 32-bit `eax`, so the bit that left bit 7 lands in bit 8.
> >
> > **(b)** ZF is 1 only after the `xor eax, eax` line. `xor` stamps ZF=1 for a zero result. The `mov` does not touch flags, so ZF stays 1 after it. `shl eax, 1` then rewrites ZF from the new result `0x100`, which is non-zero, so ZF=0.
> >
> > **(c)** `xor al, al` clears only the low byte. Starting from `0xffffffffffffff00`, `rax` stays `0xffffffffffffff00` after it, then `mov al, 0x80` makes it `0xffffffffffffff80`, and `shl eax, 1` (a 32-bit write) zero-extends: `eax` was `0xffffff80`, doubling gives `0xffffff00` with the carry-out bit dropped, so `rax = 0x00000000ffffff00`.
> >
> > The lesson: `xor eax, eax` zeroes all 64 bits because it writes `eax`. `xor al, al` does not. When you see a zeroing idiom, **read the register name's width**; it decides how much of `rax` was actually cleared.

---

### Retention Anchors

**Decision triggers**

- A line that writes `al`, `ax`, `eax` or `rax`: first ask "which slice, and does it zero-extend?"
- A run of `xor` lines on one register: suspect an invertible per-byte transform; write the inverse from the trace.
- `xor reg, reg` with the same name twice: zeroing idiom. Check whether the name is `eax` (clears all of `rax`) or `al` (clears only a byte).
- A flag listed in `info registers eflags`: attribute it to the **most recent flag-writing instruction**, not the nearest line.

**Invariants**

- Arithmetic and bitwise lines write the destination **and** the flags. `mov`, `movzx`, `lea` and stores write no flags.
- A 32-bit register write zero-extends into the full 64-bit register. An 8-bit or 16-bit write does not.
- `xor` and `and` clear CF. `add` and `sub` set CF on carry or borrow out of the *operand width*.
- `a ^ k ^ k == a`, but `add` and `xor` do **not** commute with each other. Undo in reverse order.

**Common error traps**

- "Flags remember a question someone asked." No. They are side effects of the last arithmetic line, overwritten by the next one.
- "`mov al, …` cleans the rest of `rax`." Observed false: `rax` stayed `0xffffffffffffff41` after the `al` write.
- Reading `imul`'s ZF/SF as meaningful. They are undefined.
- Assuming a retired-challenge writeup's decompiler line is the same as its assembly. It is the shape, not the five lines.

**Time check.** If you are past 45 minutes and still unsure of the `eax` vs `al` rule, replay the flag-lab table once with your hand covering the right-hand columns.

## Compare, Branch and the Loop Back-Edge

## Compare, Branch and the Loop Back-Edge

### Advance Organizer

**Goal.** Given a loop in disassembly, label its **counter**, **pointer** (if any), **exit condition** and **failure exit** (if any), then rewrite it in Python from your annotation alone.

**Refresher (ch03.it02).** Instructions such as `add`, `sub` and `xor` change a register and, as a side effect, set one-bit **flags** (ZF = result was zero, SF = top bit of result, CF = unsigned carry or borrow).

**Use this procedure when** you see a jump whose target address is **lower** than the jump's own address. That backward jump is called a **back-edge**, and it usually means a loop.

**Timebox: 75 minutes.**

| Block | Minutes |
| --- | --- |
| Entry prediction | 5 |
| Worked example: `asm2` | 25 |
| Worked example: compare-loop drill | 15 |
| Faded example | 10 |
| Exit check | 20 |

**Stop and re-triage if** you cannot state a loop's exit condition after 20 minutes. Go to [the watch-the-jump procedure](#boundary-conditions--failure-modes).

**Artifact scope**

- **Real artifact:** picoCTF 2019 `asm2` (Reverse Engineering, past competition), variant `asm2(0x9,0x1e)`. It is 32-bit x86. The compare and jump reading used here carries over to x86-64.
- **What it lacks:** `asm2` is a counting loop. It has no pointer and no failure exit.
- **Drill specimens:** to cover those two, this unit uses two small x86-64 programs **written for this manual**. They are not CTF artifacts and contain no flags.

**Lab environment.** All output shown was observed on **Ubuntu 24.04.5 x86-64** with binutils 2.42 (`as`, `ld`, `objdump`), gdb 15.1 and Python 3.13.18. It was **not** re-run on Debian 12 or Kali. To work in Debian, this container line should serve [Unverified: not run, no output captured]:

```bash
# Host: x86-64 Linux with Docker. Image: debian:bookworm
docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work -w /work debian:bookworm bash
# then, inside: apt-get update && apt-get install -y binutils gdb python3
```

All tools are free.

---

> [!question] Entry Prediction  
> A program runs these two instructions. `DWORD PTR [ebp-0x8]` means "the 4 bytes in memory at address `ebp-8`".
>
> 
>
```
cmp DWORD PTR [ebp-0x8],0x47a6
jle <earlier address>          ; jump if less than or equal
```
>
> The cell holds `9`. You pause **after** `cmp` but **before** `jle`, and overwrite the cell with `999999`. Does `jle` still jump?

> [!check]- Answer & Why  
> **Yes, it still jumps.** `jle` never looks at the cell or at the previous line's values. It reads only the flags register. `cmp` already recorded the result of "9 versus 0x47a6" there, and writing to memory from the debugger does not change those flags. Step 4 below shows the observed proof.

---

### Conceptual Why + Worked Example

#### Three ideas

**1. Flag-to-branch pair.** A decision takes two instructions.

- `cmp a, b` computes `a − b`, sets flags, and **throws the result away**.
- `test a, b` does the same with `a AND b`. So `test al, al` sets ZF=1 exactly when `al` is 0.
- A **conditional jump** (`jz`, `jnz`, `jl`, `jg` and relatives) then reads the flags. If its condition holds, execution goes to the target (the jump is **taken**). Otherwise it continues to the next line.

`jz` and `je` are the same instruction, as are `jnz` and `jne`. `objdump` prints `je` and `jne`.

**2. A loop is a backward jump** with something that changes on each pass (a counter) and a condition that eventually stops the jump being taken.

**3. Signed and unsigned jump families.** The same 32 bits can be read two ways (ch00.it03), and `cmp` does not know which you meant. The **jump** chooses.

- Signed ("less / greater": `jl`, `jle`, `jg`) uses SF and **OF**. OF, the overflow flag, is new here: it is 1 when the true signed result did not fit in the register width. `jl` is taken when SF≠OF. `jle` is taken when SF≠OF **or** ZF=1.
- Unsigned ("below / above": `jb`, `jbe`, `ja`) uses CF. `jb` is taken when CF=1. `jbe` is taken when CF=1 **or** ZF=1.

#### Decision: how to attack `asm2`

**Trigger:** the question asks what a routine returns, and the listing has a back-edge.

| Option | Verdict | Why |
| --- | --- | --- |
| Hand-simulate every pass | Rejected | Over a hundred passes, easy to slip |
| Only run it and read the result | Rejected as the first move | Gives a number but no reimplementation |
| Annotate, trace two passes, generalise, then run to confirm | **Chosen** | Cheap, and the run checks your reading |

#### Step 0: build it

The instructions come from an [archived write-up of the challenge](https://picoctf2019.haydenhousen.com/reverse-engineering/asm2) (it contains the answer, so open it later). I rewrote the jump targets as labels. Reassembled, the instruction offsets `<+0>` to `<+44>` match the archived listing.

`launch.S` is a **sealed launcher**. It hands two numbers to `asm2` and turns the return value into the exit status. Do not study it yet.

```bash
# Base: Ubuntu 24.04.5 (see environment note) · binutils 2.42
mkdir -p ~/ctf08 && cd ~/ctf08
cat > asm2.S <<'EOF'
.intel_syntax noprefix
.globl asm2
asm2:
    push ebp
    mov  ebp, esp
    sub  esp, 0x10
    mov  eax, DWORD PTR [ebp+0xc]
    mov  DWORD PTR [ebp-0x4], eax
    mov  eax, DWORD PTR [ebp+0x8]
    mov  DWORD PTR [ebp-0x8], eax
    jmp  .Lcheck
.Lbody:
    add  DWORD PTR [ebp-0x4], 0x1
    add  DWORD PTR [ebp-0x8], 0xa9
.Lcheck:
    cmp  DWORD PTR [ebp-0x8], 0x47a6
    jle  .Lbody
    mov  eax, DWORD PTR [ebp-0x4]
    leave
    ret
EOF
cat > launch.S <<'EOF'
.intel_syntax noprefix
.globl _start
_start:
    push SECOND
    push FIRST
    call asm2
    mov  ebx, eax
    mov  eax, 1
    int  0x80
EOF
build() {   # usage: build FIRST SECOND SOURCE OUTPUT
  as --32 --defsym FIRST=$1 --defsym SECOND=$2 launch.S -o launch.o &&
  as --32 "$3" -o body.o &&
  ld -m elf_i386 launch.o body.o -o "$4"
}
build 0x9 0x1e asm2.S asm2
objdump -d -M intel --no-show-raw-insn asm2 | sed -n '/<asm2>:/,$p'
```

Observed output:

```
08049012 <asm2>:
 8049012:	push   ebp
 8049013:	mov    ebp,esp
 8049015:	sub    esp,0x10
 8049018:	mov    eax,DWORD PTR [ebp+0xc]
 804901b:	mov    DWORD PTR [ebp-0x4],eax
 804901e:	mov    eax,DWORD PTR [ebp+0x8]
 8049021:	mov    DWORD PTR [ebp-0x8],eax
 8049024:	jmp    8049031 <asm2+0x1f>
 8049026:	add    DWORD PTR [ebp-0x4],0x1
 804902a:	add    DWORD PTR [ebp-0x8],0xa9
 8049031:	cmp    DWORD PTR [ebp-0x8],0x47a6
 8049038:	jle    8049026 <asm2+0x14>
 804903a:	mov    eax,DWORD PTR [ebp-0x4]
 804903d:	leave
 804903e:	ret
```

#### Step 1: annotate every line

`ebp` is a 32-bit register that stays fixed while this routine works, so `[ebp±n]` names fixed memory cells. Take as given that `[ebp+0x8]` holds the first argument (`0x9`) and `[ebp+0xc]` the second (`0x1e`). Chapter 4 derives this.

Call `[ebp-0x8]` **gate** (it is compared) and `[ebp-0x4]` **tally** (it is returned).

| Address | Instruction | What it does, and why you care |
| --- | --- | --- |
| `…012`–`…015` | `push` / `mov` / `sub` | Setup boilerplate. Skip until Chapter 4 |
| `…018`–`…01b` | `mov`, `mov` | tally = second argument (30) |
| `…01e`–`…021` | `mov`, `mov` | gate = first argument (9) |
| `…024` | `jmp …031` | Unconditional: go to the **check first**, so the body can run zero times |
| `…026` | `add [ebp-4],1` | Body: tally += 1 (the **counter**) |
| `…02a` | `add [ebp-8],0xa9` | Body: gate += 169 (drives the exit) |
| `…031` | `cmp [ebp-8],0x47a6` | Flags from gate − 18342 |
| `…038` | `jle …026` | **Back-edge.** Stay while gate ≤ 18342, signed |
| `…03a` | `mov eax,[ebp-4]` | Return value = tally |
| `…03d`–`…03e` | `leave`, `ret` | Exit boilerplate. Chapter 4 |

**Exit condition:** the loop ends when `jle` is *not* taken, meaning gate > 18342. There is no pointer and no failure exit.

```mermaid
flowchart TD
    A["gate = 9, tally = 30"] --> C{"cmp gate, 0x47a6<br/>jle taken?"}
    C -- "yes: gate <= 18342 (back-edge)" --> B["tally += 1<br/>gate += 0xa9"]
    B --> C
    C -- "no: gate > 18342" --> D["return tally"]
```

Spiral check (ch00.it03): run `objdump` without `--no-show-raw-insn` and the `cmp` bytes read `81 7d f8 a6 47 00 00`. The last four are `0x000047a6` stored little-endian.

#### Step 2: trace the first two checks

`x/2dw $ebp-8` shows two signed 4-byte values: gate, then tally.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
  -ex 'x/2dw $ebp-8' -ex 'info registers eflags' -ex stepi -ex 'x/i $pc' \
  -ex continue -ex 'x/2dw $ebp-8' -ex 'info registers eflags' ./asm2
```

Observed output (the address `0xffff8cf8` may differ for you):

```
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	9	30
eflags         0x287               [ CF PF SF IF ]
0x08049026 in asm2 ()
=> 0x8049026 <asm2+20>:	add    DWORD PTR [ebp-0x4],0x1

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	178	31
eflags         0x297               [ CF PF AF SF IF ]
```

Read the first check: SF is listed (1) and OF is not (0). SF≠OF, so "less", so `jle` is taken. After `stepi` we are back at the body. Ignore PF, AF and IF here.

#### Step 3: generalise, then watch the exit

Gate starts at 9 and grows by 169. With start $g_0$, step $s$ and limit $L$ (when $g_0 \le L$ and nothing overflows), the number of body passes is:

$$
n=\left\lfloor \frac{L-g_0}{s}\right\rfloor+1=\left\lfloor \frac{18342-9}{169}\right\rfloor+1=109
$$

So tally should end at 30 + 109 = 139 = `0x8b`. Now check the last two comparisons. `ignore 1 107` tells gdb to pass breakpoint 1 silently 107 times.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
  -ex 'ignore 1 107' -ex continue -ex 'x/2dw $ebp-8' -ex 'info registers eflags' \
  -ex continue -ex 'x/2dw $ebp-8' -ex 'info registers eflags' \
  -ex stepi -ex 'x/i $pc' ./asm2
```

Observed output:

```
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	18261	138
eflags         0x297               [ CF PF AF SF IF ]

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	18430	139
eflags         0x202               [ IF ]
0x0804903a in asm2 ()
=> 0x804903a <asm2+40>:	mov    eax,DWORD PTR [ebp-0x4]
```

| Check # | gate | tally | ZF / SF / OF | `jle` |
| --- | --- | --- | --- | --- |
| 1 | 9 | 30 | 0 / 1 / 0 | taken |
| 2 | 178 | 31 | 0 / 1 / 0 | taken |
| 109 | 18261 | 138 | 0 / 1 / 0 | taken |
| 110 | 18430 | 139 | 0 / 0 / 0 | **falls through** |

The compare runs 110 times and the body 109 times. `./asm2; echo $?` printed `139`, which agrees with the archived answer `0x8b`.

#### Step 4: prove the jump reads flags, not the cell

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
# set {int}(ADDR) = V   writes a 4-byte value into the running program
gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
  -ex 'set {int}($ebp-8) = 999999' -ex 'x/dw $ebp-8' \
  -ex 'info registers eflags' -ex stepi -ex 'x/i $pc' ./asm2
```

Observed output:

```
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	999999
eflags         0x287               [ CF PF SF IF ]
0x08049026 in asm2 ()
=> 0x8049026 <asm2+20>:	add    DWORD PTR [ebp-0x4],0x1
```

The cell says 999999, yet the jump went back to the body. **The flags decided.**

#### Failed path: "`jle` compares unsigned numbers"

**Wrong hypothesis:** feed first argument `0xfffffff0`. It is a huge number, larger than `0x47a6`, so the loop is skipped and the result is the untouched second argument, 30.

**Test it.** Also build a copy patched to use the unsigned jump `jbe` as a control.

```bash
# Base: Ubuntu 24.04.5 · binutils 2.42 · gdb 15.1
build 0xfffffff0 0x1e asm2.S asm2neg
sed 's/jle /jbe /' asm2.S > asm2u.S
build 0xfffffff0 0x1e asm2u.S asm2neg_jbe
./asm2neg; echo $?; ./asm2neg_jbe; echo $?
for b in asm2neg asm2neg_jbe; do echo "-- $b"
  gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
    -ex 'x/dw $ebp-8' -ex 'x/uw $ebp-8' -ex 'info registers eflags' \
    -ex stepi -ex 'x/i $pc' ./$b
done
```

Observed output:

```
139
30
-- asm2neg
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8ce8:	-16
0xffff8ce8:	4294967280
eflags         0x292               [ AF SF IF ]
0x08049026 in asm2 ()
=> 0x8049026 <asm2+20>:	add    DWORD PTR [ebp-0x4],0x1
-- asm2neg_jbe
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8ce8:	-16
0xffff8ce8:	4294967280
eflags         0x292               [ AF SF IF ]
0x0804903a in asm2 ()
=> 0x804903a <asm2+40>:	mov    eax,DWORD PTR [ebp-0x4]
```

**Evidence that kills it:** the real instruction returns 139, not 30. Both builds have **identical flags** (SF=1, CF=0, ZF=0, OF=0) and go opposite ways.

- `jle` sees SF≠OF: −16 is less than 18342, so it loops.
- `jbe` sees CF=0 and ZF=0: 4294967280 is above 18342, so it leaves.

**Corrected rule:** read the jump mnemonic to learn the signedness. Never infer it from how the number looks in a hex dump.

#### Step 5: reimplement

Python integers never wrap, so you must mask to 32 bits and convert to signed yourself.

```bash
# Base: Ubuntu 24.04.5 · Python 3.13.18
cat > re_asm2.py <<'EOF'
def s32(x):                      # read a 32-bit pattern as signed
    x &= 0xffffffff
    return x - 0x100000000 if x & 0x80000000 else x

def asm2(first, second):
    gate, tally = first & 0xffffffff, second & 0xffffffff
    while s32(gate) <= 0x47a6:   # jle: SIGNED, "stay while <="
        tally = (tally + 1) & 0xffffffff
        gate = (gate + 0xa9) & 0xffffffff
    return tally

print(hex(asm2(0x9, 0x1e)), hex(asm2(0xfffffff0, 0x1e)))
EOF
python3 re_asm2.py
```

Observed output: `0x8b 0x8b`. Both match the binaries (139). The two inputs happen to need the same number of passes.

---

#### Worked example 2: a byte-by-byte compare loop (drill specimen A)

**Trigger:** a back-edge, a byte load through `[base + index]`, and a conditional jump that leaves the loop early.

**Alternatives rejected:** `strings` shows stored bytes (`655*`), not what input produces them. `ltrace` sees library calls, and this program makes none. So read the loop.

```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
cat > drill_a.S <<'EOF'
.intel_syntax noprefix
.globl _start
.section .rodata
table:  .byte 0x36,0x35,0x35,0x2a
.text
_start:
    mov  esi, OFFSET candidate
    mov  edi, OFFSET table
    xor  ecx, ecx
.L1:
    mov  al, BYTE PTR [rsi+rcx]
    xor  al, 0x5a
    cmp  al, BYTE PTR [rdi+rcx]
    jne  .L2
    add  ecx, 1
    cmp  ecx, 4
    jl   .L1
    mov  al, BYTE PTR [rsi+rcx]
    test al, al
    jnz  .L2
    xor  edi, edi
    jmp  .L3
.L2:
    mov  edi, 1
.L3:
    mov  eax, 60
    syscall
EOF
mk() {   # usage: mk SPECIMEN CANDIDATE
  printf '.section .data\n.globl candidate\ncandidate: .asciz "%s"\n' "$2" > cand.S
  as cand.S -o cand.o && as "$1.S" -o "$1.o" && ld "$1.o" cand.o -o "$1"
}
mk drill_a loop
objdump -d -M intel --no-show-raw-insn drill_a | sed -n '/<_start>:/,$p'
objdump -s -j .rodata drill_a | tail -1
```

The candidate input is baked into `.data` as a NUL-terminated string. Observed output:

```
0000000000401000 <_start>:
  401000:	mov    esi,0x403004
  401005:	mov    edi,0x402000
  40100a:	xor    ecx,ecx
  40100c:	mov    al,BYTE PTR [rsi+rcx*1]
  40100f:	xor    al,0x5a
  401011:	cmp    al,BYTE PTR [rdi+rcx*1]
  401014:	jne    401029 <_start+0x29>
  401016:	add    ecx,0x1
  401019:	cmp    ecx,0x4
  40101c:	jl     40100c <_start+0xc>
  40101e:	mov    al,BYTE PTR [rsi+rcx*1]
  401021:	test   al,al
  401023:	jne    401029 <_start+0x29>
  401025:	xor    edi,edi
  401027:	jmp    40102e <_start+0x2e>
  401029:	mov    edi,0x1
  40102e:	mov    eax,0x3c
  401033:	syscall
 402000 3635352a                             655*
```

**Line-by-line annotation**

| Address | Label | Why |
| --- | --- | --- |
| `401000` | input **pointer** `rsi` | Writing `esi` also clears the top half of `rsi` |
| `401005` | table pointer `rdi` | `0x402000` is the `.rodata` dump address |
| `40100a` | **counter** `ecx = 0` | Zeroing idiom |
| `40100c` | `al = input[i]` | Index is `rcx`, scale 1: one byte per step |
| `40100f` | `al ^= 0x5a` | Per-byte transform |
| `401011` | flags from `al − table[i]` | ZF=1 means equal |
| `401014` | **failure exit** | Leaves on the first mismatch |
| `401016` | `i += 1` | Sets flags, but the next `cmp` overwrites them |
| `401019`–`40101c` | **exit condition** | Back-edge: stay while `i < 4` |
| `40101e`–`401023` | length check | `test`/`jnz`: byte 4 must be NUL, else fail |
| `401025`–`401027` | success | Status 0, and jump **over** the failure line |
| `401029` | failure | Status 1 |
| `40102e`–`401033` | exit boilerplate | `edi` becomes the exit status |

```mermaid
flowchart TD
    S["i = 0"] --> L{"input[i] ^ 0x5a == table[i] ?"}
    L -- "no (jne)" --> F["status 1"]
    L -- "yes" --> I["i += 1"]
    I --> C{"i < 4 ? (jl)"}
    C -- "yes: back-edge" --> L
    C -- "no" --> N{"input[4] == 0 ? (test)"}
    N -- "no (jnz)" --> F
    N -- "yes" --> OK["status 0"]
```

**Observe the failure exit.** In gdb, `commands … end` runs a script at each hit, `silent` hides the banner, and `continue` resumes. ZF is bit 6 of `eflags`.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
cat > a.gdb <<'EOF'
break *0x401014
commands
  silent
  printf "rcx=%d al=0x%02x table=0x%02x ZF=%d\n", $rcx, $al & 0xff, *(unsigned char*)($rdi+$rcx), ($eflags>>6)&1
  continue
end
run
EOF
mk drill_a lOop; gdb -q -batch -x a.gdb ./drill_a
mk drill_a loop; gdb -q -batch -x a.gdb ./drill_a
```

Observed output:

```
Breakpoint 1 at 0x401014
rcx=0 al=0x36 table=0x36 ZF=1
rcx=1 al=0x15 table=0x35 ZF=0
[Inferior 1 (process 750) exited with code 01]
Breakpoint 1 at 0x401014
rcx=0 al=0x36 table=0x36 ZF=1
rcx=1 al=0x35 table=0x35 ZF=1
rcx=2 al=0x35 table=0x35 ZF=1
rcx=3 al=0x2a table=0x2a ZF=1
[Inferior 1 (process 760) exited normally]
```

**Derive the code from the annotation.** XOR is its own inverse, so the accepted input is `table[i] ^ 0x5a`.

```bash
# Base: Ubuntu 24.04.5 · Python 3.13.18
cat > check_a.py <<'EOF'
table = bytes.fromhex("3635352a")

def check(s):                          # s: bytes, no NUL inside
    if len(s) < 4:
        return False
    for i in range(4):                 # counter: ecx
        if s[i] ^ 0x5a != table[i]:    # cmp + jne -> failure exit
            return False
    return len(s) == 4                 # test al,al + jnz

print(bytes(t ^ 0x5a for t in table))
print(check(b"loop"), check(b"loops"), check(b"loo"))
EOF
python3 check_a.py
```

Observed output:

```
b'loop'
True False False
```

**Stop and re-triage if** your Python and the binary disagree on any input. Run the `commands` trace on that input and find the first row that differs from your model.

---

### Faded Example

This is another `asm2` variant, with arguments `(0xb, 0x2e)`. Build it, but **do not run it yet**.

```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
sed 's/0xa9/0x80/; s/0x47a6/0x63f3/' asm2.S > faded.S
build 0xb 0x2e faded.S faded
objdump -d -M intel --no-show-raw-insn faded | sed -n '/<asm2>:/,$p'
```

The part of the output that matters:

```
 8049026:	add    DWORD PTR [ebp-0x4],0x1
 804902a:	add    DWORD PTR [ebp-0x8],0x80
 8049031:	cmp    DWORD PTR [ebp-0x8],0x63f3
 8049038:	jle    8049026 <asm2+0x14>
```

> [!question] Fill the blanks, then run `./faded; echo $?`
>
> 1. gate starts at ____ and tally starts at ____.
> 2. The back-edge is at address ____.
> 3. The loop **exits** when gate ____ ____ (signed / unsigned: ____).
> 4. At the first check: SF = ____, OF = ____, so the jump is ____.
> 5. Body passes = ____. Return value = ____.

> [!check]- Answer & Why
>
> 1. gate = `0xb` (11, first argument), tally = `0x2e` (46, second argument). The load order is the same as before.
> 2. `0x8049038`. Its target `0x8049026` is lower.
> 3. Exits when gate **>** `0x63f3` (25587), **signed**, because the jump is `jle` and the exit is its opposite.
> 4. SF = 1, OF = 0 (11 − 25587 is negative and fits), so **taken**.
> 5. ⌊(25587 − 11) / 128⌋ + 1 = **200** passes. Return 46 + 200 = **246 = `0xf6`**. The rebuilt binary exits with `246`.
>
> Variant constants and arguments: [archived write-up](https://dev.to/rooyca/picoctf-writeup-reverse-engineering-asm2-1659). The value 246 comes from the formula and the rebuilt binary.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Back-edge is an unconditional `jmp` | The exit is not at the bottom | Find the conditional jump **inside** the loop that leaves it |
| No `cmp` just before the jump | "Find the compare" fails | Walk up to the last instruction that **writes flags** (`sub`, `add`, `and`, `xor`, `test`). `mov` does not |
| Exit depends on data (`test al,al` then `jz`) | Pass count is unknown from the code | State the count in terms of the input, such as "until NUL" |
| Counter can wrap | The closed formula is wrong | Simulate with masking. `jle` against `0x7fffffff` never exits |
| Exit is `jne` and the step skips the limit | Loop runs on until the value wraps round to the limit, if it ever does | Check that (limit − start) is divisible by the step |
| Several early exits | One "failure exit" is not enough | Label every jump that leaves the loop |
| Result above 255 read from `$?` | Exit status keeps only the low 8 bits | Read the register or memory in gdb |

#### Re-triage: set a breakpoint on the jump and watch the flags

Use this at the 20-minute mark. Break on the back-edge, print the changing values and flags at each hit, and find the row where the flags flip.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
cat > watch.gdb <<'EOF'
break *asm2+38
commands
  silent
  printf "gate=%d tally=%d ZF=%d SF=%d OF=%d\n", *(int*)($ebp-8), *(int*)($ebp-4), ($eflags>>6)&1, ($eflags>>7)&1, ($eflags>>11)&1
  continue
end
run
EOF
gdb -q -batch -x watch.gdb ./asm2 > w.txt; head -4 w.txt; echo ...; tail -3 w.txt
```

Observed output:

```
Breakpoint 1 at 0x8049038
gate=9 tally=30 ZF=0 SF=1 OF=0
gate=178 tally=31 ZF=0 SF=1 OF=0
gate=347 tally=32 ZF=0 SF=1 OF=0
...
gate=18261 tally=138 ZF=0 SF=1 OF=0
gate=18430 tally=139 ZF=0 SF=0 OF=0
[Inferior 1 (process 737) exited with code 0213]
```

gdb prints exit codes in **octal**: `0213` is 139.

---

### Exit Check (Unassisted Problem & Transfer)

No peeking at earlier tables. Allow 20 minutes.

> [!question] Part 1: unassisted  
> Build `asm2(0xc,0x15)` with the commands below. Before running it: annotate the loop, give the return value in hex, and predict what `echo $?` will print.
>
> 
>
```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
sed 's/0xa9/0xaf/; s/0x47a6/0xa3d3/' asm2.S > exit1.S
build 0xc 0x15 exit1.S exit1
objdump -d -M intel --no-show-raw-insn exit1 | sed -n '/<asm2>:/,$p'
```

> [!check]- Answer & Why
>
> - gate = 12, step = 175 (`0xaf`), limit = 41939 (`0xa3d3`), tally = 21.
> - Back-edge `jle`: stay while gate ≤ 41939, signed.
> - Passes: ⌊(41939 − 12) / 175⌋ + 1 = 240.
> - Return: 21 + 240 = 261 = **`0x105`**.
> - `./exit1; echo $?` prints **`5`**, because 261 mod 256 = 5. If you answered 5 as the return value, you read the exit channel and not the value.
>
> Source for the variant and its answer: [archived write-up](https://github.com/Dvd848/CTFs/blob/master/2019_picoCTF/asm2.md).

> [!question] Part 2: transfer (drill specimen B, new loop shape)  
> Build it, then work from the disassembly.
>
> 
>
```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
cat > drill_b.S <<'EOF'
.intel_syntax noprefix
.globl _start
.section .rodata
table:  .byte 0x70,0x7b,0x53,0x5a,0x56
.text
_start:
    mov  esi, OFFSET candidate
    mov  edi, OFFSET table
    mov  ecx, 5
    mov  bl, 0x13
.L1:
    mov  al, BYTE PTR [rsi]
    xor  al, bl
    cmp  al, BYTE PTR [rdi]
    jne  .L2
    add  bl, 7
    add  rsi, 1
    add  rdi, 1
    sub  ecx, 1
    jnz  .L1
    xor  edi, edi
    jmp  .L3
.L2:
    mov  edi, 1
.L3:
    mov  eax, 60
    syscall
EOF
mk drill_b AAAAA
objdump -d -M intel --no-show-raw-insn drill_b | sed -n '/<_start>:/,$p'
```
>
> Observed output:
>
> 
>
```
0000000000401000 <_start>:
  401000:	mov    esi,0x403005
  401005:	mov    edi,0x402000
  40100a:	mov    ecx,0x5
  40100f:	mov    bl,0x13
  401011:	mov    al,BYTE PTR [rsi]
  401013:	xor    al,bl
  401015:	cmp    al,BYTE PTR [rdi]
  401017:	jne    40102d <_start+0x2d>
  401019:	add    bl,0x7
  40101c:	add    rsi,0x1
  401020:	add    rdi,0x1
  401024:	sub    ecx,0x1
  401027:	jne    401011 <_start+0x11>
  401029:	xor    edi,edi
  40102b:	jmp    401032 <_start+0x32>
  40102d:	mov    edi,0x1
  401032:	mov    eax,0x3c
  401037:	syscall
```
>
> 1. Label the counter, pointers, exit condition and failure exit.
> 2. Which instruction sets the flags that the jump at `401027` reads?
> 3. Write Python that recovers an accepted input. Test it with `mk drill_b <input>; ./drill_b; echo $?`.
> 4. Is that the **only** accepted input?
> 5. Suppose `cmp al,0x20` and `jl <failure>` were added right after the load at `401011`. Which byte values would be rejected that `jb` would let through?

> [!check]- Answer & Why
>
> 1. **Counter:** `ecx`, counting **down** from 5. **Pointers:** `rsi` (input) and `rdi` (table), both advanced each pass. **Changing key:** `bl`, starting at `0x13`, +7 per pass. **Exit:** `ecx` reaches 0. **Failure exit:** `401017`.
> 2. `sub ecx,0x1` at `401024`. No `cmp` is needed: `sub` sets ZF itself. The earlier `cmp` flags are long overwritten.
> 3. Invert each byte with the same key sequence:
>
>    
>
   ```python
   t = bytes.fromhex("707b535a56")
   print(bytes(b ^ ((0x13 + 7*i) & 0xff) for i, b in enumerate(t)))
   # b'carry'
   ```
>
>    On the binary, `carry` gives status `0` and `carrz` gives `1`.
> 4. **No.** `carryXYZ` also gives `0`. Unlike drill A, there is no `test al,al` after the loop, so any input **starting with** `carry` passes. Copying drill A's length check into your model would be wrong.
> 5. Bytes **`0x80`–`0xff`**. As signed 8-bit values they are negative, hence "less than 32", so `jl` rejects them. As unsigned values they are 128–255, not below 32, so `jb` lets them continue. Both reject `0x00`–`0x1f`.

**Pass standard:** correct labels, a working reimplementation and the prefix weakness, all without running gdb first. If you missed question 2 or 5, redo Step 4 or the failed path.

---

### Retention Anchors

**Decision triggers**

- Jump target lower than the jump's address → suspect a loop. Find what changes and what stops it.
- `[base+index]` byte load plus an early jump out → compare loop. Label counter, pointer, exit, failure.
- `l` / `g` jumps → signed. `b` / `a` jumps → unsigned.

**Invariants**

- A conditional jump reads **flags only**.
- The flags come from the **last instruction that wrote them**.
- Exit condition of a bottom-tested loop = the **opposite** of the back-edge's condition.
- Body count and compare count can differ (109 and 110 in `asm2`).

**Error traps**

| Trap | Catch it by |
| --- | --- |
| Reading `jl`/`jle` as unsigned | Testing a value with the top bit set |
| Assuming the jump re-reads the compared values | Remembering the 999999 experiment |
| Missing the check after the loop (or inventing one) | Trying a longer input |
| Taking `$?` as the full return value | Remembering it is mod 256 |
| Forgetting wraparound in Python | Masking with `0xff` or `0xffffffff` |

**Next (ch04.it01):** the setup and exit lines you skipped, and the sealed launcher, get opened by watching `push`, `pop`, `call` and `ret` live.

**Sources:** [picoCTF 2019 asm2, HHousen write-up](https://picoctf2019.haydenhousen.com/reverse-engineering/asm2). The two variant sources are linked inside their answer blocks.

## Chapter 3 Synthesis: Reading x86-64 as State Transitions

Every instruction in this chapter does the same thing: it takes the current machine state (registers, flags, memory) and produces the next one. The three units answer different parts of one question: *what exactly changed on this line, and what will the next line see?*

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Flavor check: Intel = destination first, AT&T = destination last"] --> B["See a bracket: compute base + index*scale + disp as a plain number"]
  B --> C{"Which opcode?"}
  C -->|"lea"| D["Keep the number: no memory access, never faults"]
  C -->|"mov or movzx, bracket on right"| E["Load: N bytes, little-endian"]
  C -->|"mov, bracket on left"| F["Store: memory state changes"]
  F -.->|"a later load sees the new bytes"| E
  D --> G["Which register slice was written? 32-bit write zero-extends, 8-bit or 16-bit write does not"]
  E --> G
  G --> H["Arithmetic or bitwise line: writes destination AND flags"]
  H --> I["Flags = side effect of the LAST flag-writing instruction"]
  I --> J["cmp: subtract, throw away the result, keep only the flags"]
  J --> K["Conditional jump reads flags only: l and g signed, b and a unsigned"]
  K --> L{"Jump target lower than the jump?"}
  L -->|"yes: back-edge"| M["Loop: exit condition is the OPPOSITE of the back-edge condition"]
  M -->|"next iteration"| B
  L -->|"no"| N["Forward skip: if or early exit"]
```

**How to read it:** the top row is *where does the data come from* (Unit 1). The middle is *what did the line do to the registers and flags* (Unit 2). The bottom is *how the flags steer control flow* (Unit 3). The arrow from the loop back to the top is why all three units appear together in almost every real listing.

### Side-by-Side Discrimination Table

| Confusable pair | Choose A when… | Choose B when… | Failure mode and how to catch it |
| --- | --- | --- | --- |
| `lea` vs `mov` with a bracket on the right | **`lea`**: you want the *address number itself*. It is arithmetic, with no memory read. | **`mov`**: you want the *bytes stored at* that address. | Reading `lea` as a load. Catch it with the wild-address run: `lea` survives, `mov` gets `SIGSEGV`. |
| `mov` load vs `mov` store | **Load**: bracket on the **right**. Memory flows into a register. | **Store**: bracket on the **left**. A register or immediate flows into memory. | Forgetting that a later load sees the stored data (the faded example's `0xff`, not `0x5a`). |
| `mov` vs `movzx` | **`mov`**: the load width matches the register width. | **`movzx`**: it loads fewer bytes than the register holds and zero-fills the rest. | Assuming the upper bits are clean after a plain `mov al, …`. They are not. |
| Intel vs AT&T | **Intel**: `op dest, src`, with brackets like `[rbx+rcx*4]`. | **AT&T**: `op src, dest`, with `%` registers, `$` immediates, and `disp(base,index,scale)`. | Misreading the operand order. Catch it by predicting, stepping, and comparing (the `rsi` mismatch). |
| 32-bit write vs 8/16-bit write | **`eax`, `ecx`, …**: zero-extends into the full 64-bit register. | **`al`, `ax`, …**: changes only that slice. | `rax` stayed `0xffffffffffffff41` after an `al` write. `xor eax, eax` clears all of `rax`; `xor al, al` clears one byte. |
| Flag-writing vs non-flag-writing lines | **`add`, `sub`, `xor`, `and`, `cmp`**: write the flags. | **`mov`, `movzx`, `lea`, stores**: write no flags. | Attributing a flag to the *nearest* line instead of the *most recent flag writer*. |
| `xor` undo vs `add` undo | **`xor`**: `a ^ k ^ k == a`, so the same operation undoes it. | **`add`**: undo with `sub`. | `add` and `xor` do not commute with each other. Undo a chain in **reverse order**. |
| `jl`/`jg` vs `jb`/`ja` | **`l`/`g`**: signed. | **`b`/`a`**: unsigned. | Reading `jl` as unsigned. Test a value with the top bit set. |
| `cmp` vs the jump after it | **`cmp`**: does the subtraction and sets the flags. | **`jcc`**: reads *only* the flags that exist when it runs. | Assuming the jump re-reads the compared values (the 999999 experiment). Anything flag-writing in between changes the decision. |
| Body count vs compare count (bottom-tested loops) | **Body count**: times the loop work ran. | **Compare count**: times the `cmp`/`jcc` ran. | They can differ (109 and 110 in `asm2`). Count both, and try a longer input. |
| `$?` vs the full return value | **`$?`**: only the low 8 bits (mod 256). | **`rax`/`eax`**: the full value. | Reading `$?` as the whole return. Mask in Python with `0xff` or `0xffffffff`. |

### Interleaved Practice Set

> [!question] Problem 1: One listing, three units  
> Intel syntax. Before the listing: `rbx = 0x2000`, `rcx = 2`, and memory holds these bytes starting at `0x2000`:
>
| Address | 0x2000 | 0x2001 | 0x2002 | 0x2003 | 0x2004 | 0x2005 | 0x2006 | 0x2007 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Byte | 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 |
>
> 
>
```
1: lea   rax, [rbx+rcx*4+1]
2: mov   edx, dword ptr [rbx+rcx*2]
3: movzx esi, byte ptr [rbx+rcx*2]
4: add   sil, 0xc0
```
>
> (a) What are `rax`, `rdx` and `rsi` after line 4? (b) Which line wrote flags, and what is CF? (c) If `rbx` were `0` instead, which lines could crash?

> [!check]- Answer & Why  
> **(a)** Compute the bracket as a number first.
>
> - Line 1: `0x2000 + 2*4 + 1 = 0x2009`. `lea` keeps the number, so **`rax = 0x2009`**.
> - Line 2: the address is `0x2000 + 4 = 0x2004`. The 4 bytes there are `50 60 70 80`, and little-endian puts the lowest address in the lowest position, so `edx = 0x80706050`. A 32-bit write zero-extends, so **`rdx = 0x0000000080706050`**.
> - Line 3: the same address, but only 1 byte is loaded (`0x50`) and the rest is zero-filled, so `rsi = 0x50`.
> - Line 4: `0x50 + 0xc0 = 0x110`, which doesn't fit in 8 bits. `sil` becomes `0x10`. It is an 8-bit write, so the upper bits are untouched (they were already zero). **`rsi = 0x10`**.
>
> **(b)** Only line 4 wrote flags. `lea`, `mov` and `movzx` do not. The add carried out of the 8-bit operand width, so **CF = 1**. ZF and SF are 0 because the 8-bit result `0x10` is nonzero and its top bit is clear.
>
> **(c)** Lines **2 and 3** can crash, because they are loads from address `0x4` (unmapped, so `SIGSEGV`). Line 1 only does arithmetic, so it never faults, even on a wild address.

> [!question] Problem 2: Read AT&T, then read the loop  
> The function receives `rdi` pointing at the bytes `01 02 03 04`.
>
> 
>
```
  xor   %eax, %eax
  xor   %ecx, %ecx
.L1:
  movzbl (%rdi,%rcx), %edx
  xor   $0x20, %edx
  add   %edx, %eax
  inc   %rcx
  cmp   $4, %rcx
  jl    .L1
  ret
```
>
> (a) What is the flavor, and what is the Intel form of the `movzbl` line? (b) What does the function return? (c) How many times does the body run, how many times does `jl` get taken, and which instruction's flags does `jl` use? (d) State the exit condition.

> [!check]- Answer & Why  
> **(a)** AT&T. The clues are `%` registers, `$` immediates, and the destination last. The Intel form is `movzx edx, byte ptr [rdi+rcx]`. The parentheses are the AT&T bracket, so it is a load.
>
> **(b)** Each byte `b` becomes `b ^ 0x20` (`0x21`, `0x22`, `0x23`, `0x24`, i.e. 33, 34, 35, 36), and these are summed. 33 + 34 + 35 + 36 = 138, so **`eax = 138` (`0x8a`)**. The opening `xor %eax, %eax` zeroes all of `rax`, because it is a 32-bit name.
>
> **(c)** The body runs **4 times** (`rcx` = 0, 1, 2, 3). The `cmp` also runs 4 times, and `jl` is taken **3 times** (it falls through when `rcx` reaches 4). `jl` uses the flags from the **`cmp`**, the last flag writer before it. The `inc` is earlier, so the `cmp` result overrides it.
>
> **(d)** The back-edge condition is `rcx < 4` (signed), so the exit condition is the opposite: **`rcx >= 4`**.

> [!question] Problem 3: Which flag, which jump?  
> Intel syntax:
>
> 
>
```
mov  al, 0x80
mov  bl, 0x01
cmp  al, bl
jl   path_signed
jb   path_unsigned
ja   path_above
```
>
> (a) Which jump is taken, and why? Give CF, ZF, SF and OF after the `cmp`. (b) Now suppose `xor ecx, ecx` is inserted between the `cmp` and the first jump. Which path is taken now?

> [!check]- Answer & Why  
> **(a)** `cmp al, bl` computes `0x80 - 0x01 = 0x7f` and discards it, keeping only the flags.
>
> - **CF = 0**: unsigned 128 minus 1 needs no borrow.
> - **ZF = 0**: the result is nonzero.
> - **SF = 0**: `0x7f` has its top bit clear.
> - **OF = 1**: signed, -128 - 1 = -129 is out of range.
>
> `jl` is taken when SF ≠ OF, and 0 ≠ 1, so **`path_signed`** is taken. Signed, the value is -128, which is less than 1. Unsigned it would be 128, which is above 1. This is the "test a value with the top bit set" check.
>
> **(b)** `xor` is a flag-writing line, so it replaces the `cmp`'s flags: ZF = 1, SF = 0, CF = 0, OF = 0.
>
> - `jl`: SF = OF, so not taken.
> - `jb`: CF = 0, so not taken.
> - `ja`: needs CF = 0 **and** ZF = 0, but ZF = 1, so not taken.
>
> None of the three is taken and execution falls through. The jumps never re-read `al` and `bl`. They only read whatever the flags say at that moment.

> [!question] Problem 4: Invert the transform, then find the dirty-register bug  
> A trace shows each input byte going through `xor al, 0x5a` and then `add al, 3`. The output byte for one input is `0x62`.
>
> (a) What was the input byte? What goes wrong if you undo the two steps in the *same* order they ran?
>
> (b) Before the transform, `rax = 0xffffffffffffff41`. The code loads the input byte (`0x05`) in one of two ways:
>
> - **Variant X:** `mov al, [rsi]`
> - **Variant Y:** `movzx eax, byte ptr [rsi]`
>
> After the transform, the program does `cmp rax, 0x62`. What does ZF show for each variant?

> [!check]- Answer & Why  
> **(a)** Undo in **reverse order**: first undo the add (`0x62 - 3 = 0x5f`), then undo the xor (`0x5f ^ 0x5a = 0x05`). The input was **`0x05`**. Check it forward: `0x05 ^ 0x5a = 0x5f`, then `0x5f + 3 = 0x62`. ✓
>
> Undoing in the same order gives `0x62 ^ 0x5a = 0x38`, then `0x38 - 3 = 0x35`, which is wrong. `xor` and `add` do not commute, so the order matters.
>
> **(b)**
>
> - **Variant X:** `mov al, …` writes only the low byte, so `rax` becomes `0xffffffffffffff05`. The `xor al` and `add al` (no carry out of the byte) leave the upper bytes alone, so the final `rax = 0xffffffffffffff62`. Comparing against `0x62` gives **ZF = 0**, no match, even though the low byte is right.
> - **Variant Y:** `movzx eax, …` zero-fills, and a 32-bit write also clears the top half of `rax`. So `rax = 0x62` and **ZF = 1**.
>
> This is the slice question from Unit 2: always ask which slice was written and whether the write zero-extends.

### Novel Transfer Challenge

> [!question] An unfamiliar function: predict it, then break it  
> You have never seen this function before. Intel syntax. `rdi` is a pointer to a byte buffer and `rsi` is its length.
>
> 
>
```
f:
    xor   eax, eax
    xor   ecx, ecx
.top:
    movzx edx, byte ptr [rdi+rcx]
    lea   edx, [rdx+rdx*2]
    xor   edx, 0x11
    add   eax, edx
    add   rcx, 1
    cmp   rcx, rsi
    jb    .top
    ret
```
>
> 1. Say in one sentence what the `lea` line does, and whether it can ever fault.
> 2. With `rdi` pointing at the bytes `01 02 03` and `rsi = 3`, what is the return value?
> 3. Is the exit condition on `jb` signed or unsigned, and what is it written as?
> 4. What happens if the caller passes `rsi = 0`? Which instruction is the one that could fault?
> 5. A teammate says "there's a run of `xor`, so I'll just invert the whole function from the return value." Why won't that work here?

> [!check]- Answer & Why  
> **1.** `lea edx, [rdx+rdx*2]` computes `rdx + rdx*2`, i.e. **3 × the byte**, as plain arithmetic. The brackets are only a syntax trick for the multiply-and-add. Nothing is read from memory, so it **can never fault**, whatever value `rdx` holds. It also writes no flags.
>
> **2.** Step through each byte:
>
> - `b = 1`: `3`, then `3 ^ 0x11 = 0x12` (18).
> - `b = 2`: `6`, then `6 ^ 0x11 = 0x17` (23).
> - `b = 3`: `9`, then `9 ^ 0x11 = 0x18` (24).
>
> Sum: 18 + 23 + 24 = 65, so **`eax = 0x41`**. (Python shape: `sum((3*b) ^ 0x11 for b in data) & 0xffffffff`.)
>
> **3.** `jb` is **unsigned** (`b`/`a` family), and it reads the flags from the `cmp rcx, rsi`. The back-edge condition is `rcx < rsi`, so the exit condition is the opposite: **`rcx >= rsi`**, unsigned. The `add rcx, 1` is also a flag writer, but the `cmp` runs after it and overrides it.
>
> **4.** The loop is **bottom-tested**: the body runs once *before* the first `cmp`. With `rsi = 0`, it still loads `[rdi+0]` and processes one byte. Then `rcx = 1`, and `1 < 0` is false for an unsigned compare, so the loop exits. The function returns a value built from a byte it should never have touched. The instruction that could fault is the **`movzx` load**, if `rdi` is bad. The `lea` still never faults. This is the body count and compare count lesson: here both are 1 when the "expected" count is 0.
>
> **5.** The `xor` is **not** a per-byte transform feeding a stored output. The function **sums** all the transformed bytes into one `eax`, so the individual bytes are lost. Many different inputs give 65. You can invert a single-byte step (undo `xor`, then divide by 3) only if you know the output for *that one byte*. The "invertible run of `xor` lines" trigger applies only when each byte's result is kept separately.


# Stack, Calls and Calling Convention — Derived from a Live Trace

## push, pop, call, ret: Watching the Return Address Move

## push, pop, call, ret: Watching the Return Address Move

### Advance Organizer

In ch03 you learned that `rip` holds the address of the next instruction, and that a branch changes `rip`. A `jnz` carries its destination inside its own bytes. This unit covers the other kind of control transfer: `call` and `ret`. `ret` has no destination in its bytes at all. It finds out where to go by reading memory, at an address held in a register called `rsp`.

Every later unit in this chapter depends on this, so the goal is narrow: predict `rsp`, the top stack slot and `rip` across one call, then confirm in gdb.

**Artifact provenance (read this).** The worked artifact is `callret.s`, a 12-line fixture written for this unit. It is not a retired challenge, because no archived challenge isolates a three-instruction function cleanly. Everything below is real observed output from that fixture. Part of it is also a real artifact: the first stack slot holds the return address of `main` itself, inside the system's C library.

**Environment and honesty.**

- Target environment: `debian:12`, with `apt-get install -y gdb gcc binutils` (expected gdb 13.1).
- I could not run Debian 12 here, so the output below was captured on **Ubuntu 24.04.5, gdb 15.1, gcc 13.3.0, GNU ld 2.42**.
- [Unverified] gdb 13.1 prints these lines identically. The `rsp` deltas and the `call`/`ret` behaviour belong to the CPU, not to gdb, so they do not change.
- Your absolute stack addresses will differ. Compare differences, not absolute values.
- [Inference] If gdb in a container warns that it cannot disable address randomization, rerun with `--security-opt seccomp=unconfined` on `docker run`.

**Timebox: 60 minutes for a novice.**

- 10 minutes setup.
- 20 minutes writing the prediction table.
- 20 minutes tracing.
- 10 minutes for the exit check.

**Stop and re-triage if** you mispredict an `rsp` change twice. Go back and trace `push rax` alone first, then return here.

> [!question] Entry Prediction  
> `main` starts with `rsp` = some number $S$. Then it runs `push rax`. Will `rsp` become $S+8$, $S-8$, or stay $S$? And what 8 bytes will be at the address `rsp` now holds? Commit to an answer before reading on.
>
> Then predict `call f`. Before it, `rip` is at the `call` instruction. After it, what is `rip`? What new value appears at the top of the stack?

> [!check]- Answer & Why  
> The trace below shows `rsp` becoming $S-8$ after a push, and the top slot holding the pushed register's value. If you guessed $S+8$, you applied a natural but wrong picture, and the trace kills it in step 2. For `call f`: `rip` becomes the address of `f`, and the top slot becomes the address of the instruction right after the `call`.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Picture a desk with a pile of index cards. You may only add a card on top or remove the top card. You are working on task A and need to do sub-task B. Before leaving, you write "resume A at step 17" on a card and put it on top. When B ends, you read the top card and go back to step 17. `rsp` is your finger on the top card. `call` writes the card and jumps. `ret` reads the card and jumps back.

**Representational.** Here is the fixture. One stack slot is 8 bytes.

```
# callret.s — teaching fixture (authored for this unit, not a retired challenge)
    .intel_syntax noprefix
    .text
    .globl main
main:
    mov rax, 0x1122334455667788
    push rax
    pop rbx
    call f
    xor eax, eax
    ret
f:
    mov eax, 7
    add eax, 1
    ret
```

```
# base image: Debian 12 (target) | observed on Ubuntu 24.04.5, gcc 13.3.0, ld 2.42
$ gcc -no-pie -o callret callret.s && ./callret; echo "exit=$?"
exit=0
```

The linker also prints a warning about a missing `.note.GNU-stack` section. It is irrelevant here, so ignore it.

`main` is written by hand with no setup code, so `break main` lands on its first instruction.

Fill in the blank cells in this table **before** running gdb. The answers are in the check below.

| After executing | `rip` | `rsp` vs. start | top slot `[rsp]` |
| --- | --- | --- | --- |
| (at `main` entry) | `main` | $S$ | (observe it) |
| `push rax` | ? | ? | ? |
| `pop rbx` | ? | ? | ? |
| `call f` | ? | ? | ? |
| `ret` (at end of `f`) | ? | ? | ? |

> [!question] Faded Step 1 of 2: first two rows  
> Using the cards analogy and the definitions of `push`/`pop`, fill the `push rax` and `pop rbx` rows. Give `rsp` as $S\pm$ something.

> [!check]- Answer & Why  
> `push rax`: `rsp` = $S-8$, top slot = the value of `rax`. `pop rbx`: `rsp` back to $S$, and `rbx` receives the 8 bytes from the top slot. `rip` moves to the next instruction each time. The causal rule is that `push` makes room and then writes. `pop` reads and then gives the room back.

> [!question] Faded Step 2 of 2: call and ret rows  
> A `call` at address `0x401112` is 5 bytes long. Predict the `rsp` change after `call f`. Also predict the top slot's value and whether `ret` restores `rsp`.

> [!check]- Answer & Why  
> After `call f`, `rsp` is $S-8$. The top slot holds `0x401112 + 5 = 0x401117`, which is the next instruction's address. After `ret`, `rsp` is $S$ again and `rip` = `0x401117`. A `call` is "push the address of the next instruction, then set `rip` to the target." A `ret` is "pop the top slot into `rip`."

### First-Principles Mechanism & Misconceptions

Now confirm in gdb. Every step below is annotated line by line. No decompiler is used in this unit.

```
# base image: Debian 12 (target) | observed on Ubuntu 24.04.5, gdb 15.1
$ gdb -q ./callret
(gdb) set disassembly-flavor intel
(gdb) break main
Breakpoint 1 at 0x401106
(gdb) run
Breakpoint 1, 0x0000000000401106 in main ()
(gdb) info registers rip rsp
rip            0x401106            0x401106 <main>
rsp            0x7fffffffe868      0x7fffffffe868
(gdb) x/4gx $rsp
0x7fffffffe868:	0x00007ffff7c2a1ca	0x00007fffffffe8b0
0x7fffffffe878:	0x00007fffffffe988	0x0000000100400040
```

**Annotation.**

- `x/4gx $rsp` means "show 4 giant (8-byte) words in hex, starting at the address in `rsp`." This is your stack view. Use it after every step.
- The first word is `0x00007ffff7c2a1ca`. That is not our code. In a separate run, `x/2i 0x7ffff7c2a1ca` showed `<__libc_start_call_main+122>: mov edi,eax`. So the top slot already holds the return address that `main` itself will use to go back to the C library. `main` was also called by something.

```
(gdb) stepi
(gdb) stepi
0x0000000000401111 in main ()
(gdb) info registers rax rip rsp
rax            0x1122334455667788  1234605616436508552
rip            0x401111            0x401111 <main+11>
rsp            0x7fffffffe860      0x7fffffffe860
(gdb) x/4gx $rsp
0x7fffffffe860:	0x1122334455667788	0x00007ffff7c2a1ca
0x7fffffffe870:	0x00007fffffffe8b0	0x00007fffffffe988
```

The first `stepi` ran the `movabs` and the second ran `push rax`. Two annotations:

- `rsp` went from `…e868` to `…e860`, so it **decreased by 8**.
- The new top slot is `0x1122334455667788`, and the old top is now one slot further along. New data landed at the *lower* address.

**Failed path.**

- *Wrong hypothesis:* "A stack grows toward higher addresses, so `push` should raise `rsp`."
- *Evidence that kills it:* `rsp` fell from `0x7fffffffe868` to `0x7fffffffe860`.
- *Repair:* On x86-64 the stack grows toward lower addresses. Pushed items sit at lower addresses than older ones.

> [!question] Predict -> Refute -> Repair  
> After `pop rbx`, what will `rsp` be? And will the memory at `0x7fffffffe860` still contain `0x1122334455667788`, or will `pop` have erased it?

> [!check]- Answer & Why  
> Observed after `pop rbx`: `rbx = 0x1122334455667788`, `rip = 0x401112`, `rsp = 0x7fffffffe868`. A separate dump at the `call` shows `x/gx 0x7fffffffe860` is still `0x1122334455667788`. `pop` only moves `rsp` back up. It does not erase memory. The slot is simply free space that a later push can overwrite, and the next step does exactly that.

Now the call:

```
(gdb) x/6xb $rip
0x401112 <main+12>:	0xe8	0x03	0x00	0x00	0x00	0x31
(gdb) stepi
0x000000000040111a in f ()
(gdb) info registers rip rsp
rip            0x40111a            0x40111a <f>
rsp            0x7fffffffe860      0x7fffffffe860
(gdb) x/4gx $rsp
0x7fffffffe860:	0x0000000000401117	0x00007ffff7c2a1ca
0x7fffffffe870:	0x00007fffffffe8b0	0x00007fffffffe988
(gdb) x/3i $rip
=> 0x40111a <f>:	mov    eax,0x7
   0x40111f <f+5>:	add    eax,0x1
   0x401122 <f+8>:	ret
```

**Annotation.**

- `e8 03 00 00 00` is a 5-byte `call`. The `0x31` is the first byte of the next instruction, `xor eax,eax`.
- After `stepi`, `rip` = `0x40111a`, the start of `f`.
- `rsp` fell by 8 again, and the new top slot is **`0x401117`**. That is `0x401112 + 5`, the address of `xor eax,eax` inside `main`. That value is the return address.
- The old `0x1122…` value was overwritten, which confirms it was only free space.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 210" role="img" aria-label="(svg_diagram) Stack slots right after call f">  
<title>(svg_diagram) Stack slots right after call f: rsp points at the pushed return address</title>  
<text x="10" y="18" font-size="13" font-family="monospace">higher addresses</text>  
<rect x="150" y="30" width="400" height="50" fill="none" stroke="currentColor" />  
<text x="160" y="52" font-size="12" font-family="monospace">0x7fffffffe868 0x00007ffff7c2a1ca</text>  
<text x="160" y="70" font-size="11" font-family="monospace">main's own return address (into libc)</text>  
<rect x="150" y="90" width="400" height="50" fill="none" stroke="currentColor" stroke-width="3" />  
<text x="160" y="112" font-size="12" font-family="monospace">0x7fffffffe860 0x0000000000401117</text>  
<text x="160" y="130" font-size="11" font-family="monospace">pushed by call: the instruction after the call</text>  
<text x="40" y="120" font-size="13" font-family="monospace">rsp →</text>  
<text x="10" y="165" font-size="13" font-family="monospace">lower addresses ↓ (new pushes land here)</text>  
<text x="10" y="190" font-size="12" font-family="monospace">ret: rip = [rsp]; rsp = rsp + 8</text>  
</svg>

```
(gdb) stepi      # mov eax,0x7
(gdb) stepi      # add eax,0x1
(gdb) stepi      # ret
0x0000000000401117 in main ()
(gdb) info registers rip rsp
rip            0x401117            0x401117 <main+17>
rsp            0x7fffffffe868      0x7fffffffe868
(gdb) x/i $rip
=> 0x401117 <main+17>:	xor    eax,eax
```

Before the `ret`, a separate run showed `rax = 0x8` and `rsp = 0x7fffffffe860`. After it, `rip = 0x401117` and `rsp` is back to `0x7fffffffe868`. The return address was found at the top of the stack, as the table predicted.

**Decision record.**

- *Trigger artifact:* a `call` in an `x/i` listing, plus the question "where does execution resume?"
- *Rejected: `nexti` over the call.* It steps across `f` and you never see the pushed slot.
- *Rejected: `info registers rsp` alone.* It gives an address, not the contents. You need `x/4gx $rsp`.
- *Chosen:* `stepi` into the call, then `x/4gx $rsp`.

> [!question] Misconception Check: "the CPU knows about stack frames"  
> A common belief is that the CPU tracks "this function's stuff" as a structure, so `ret` returns to the right place because it knows which function it is in. Predict what happens if we overwrite the top slot at the `ret` instruction with `0x401119`, the address of `main`'s final `ret`.

> [!check]- Answer & Why  
> Observed: at `ret` (`0x401122`), `x/gx $rsp` was `0x401117`. We ran `set {unsigned long}$rsp = 0x401119`, which writes 8 bytes at the address `rsp` holds. Then `stepi` gave `rip = 0x401119`, `rsp = 0x7fffffffe868`, and `=> 0x401119 <main+19>: ret`. The `xor eax,eax` was skipped. `ret` did not check anything. It popped 8 bytes into `rip` and obeyed. The CPU tracks only `rsp` and `rip`. "Frame" is a human reading convention, and the next unit shows what compilers do with it.

### Contrasting Cases

| Case | `rip` after | `rsp` change | Where the destination comes from |
| --- | --- | --- | --- |
| `push rax` | next instruction | $-8$ | no jump; value is `rax` |
| `pop rbx` | next instruction | $+8$ | no jump; `rbx` receives `[rsp]` |
| `call f` (`e8 03 00 00 00`) | `f` | $-8$ | displacement inside the instruction bytes |
| `ret` (`c3`) | old top slot | $+8$ | memory at `rsp` |
| **Non-example:** `jnz` (ch03) | target or next | $0$ | displacement inside the bytes |

The non-example matters. A `jnz` also changes `rip` and never touches `rsp`, so it cannot return anywhere. Only `call` writes a way back.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking, write the net effect of `call` and of `ret` in terms of `rsp`, the top slot and `rip`.

> [!check]- Answer & Why  
> `call T`: `rsp` decreases by 8, the new top slot holds the address of the instruction after the `call`, and `rip` = `T`. `ret`: `rip` = the top slot, and `rsp` increases by 8. The return address is data in memory that the `ret` reads. That is why it can differ from what you expect.

> [!question] 2. Discrimination  
> Three single-`stepi` observations: (a) `rsp` $-8$, top slot equals a register's value, `rip` moved to the next instruction. (b) `rsp` $-8$, top slot equals the address right after this instruction, `rip` is somewhere else. (c) `rsp` $+8$, `rip` now equals the old top slot. Name the instruction for each.

> [!check]- Answer & Why  
> (a) `push`. (b) `call`. (c) `ret`. A `pop` would also give $+8$, but its `rip` just moves to the next instruction. A `ret` sets `rip` from memory, which separates the two.

> [!question] 3. Novel transfer  
> Suppose `f` were `call g` followed by `ret`, and `g` were just `ret`. Starting from `rsp` = $S$ at `main`'s `call f`, give `rsp` and the top two slots (as "return address into ___") at each of: inside `f` at entry, inside `g` at entry, back in `f`, back in `main`. Then verify it in gdb.

> [!check]- Answer & Why  
> Inside `f` at entry: $S-8$, top = return into `main`. Inside `g` at entry: $S-16$, top = return into `f`, next slot = return into `main`. Back in `f`: $S-8$, top = return into `main`. Back in `main`: $S$. Two nested calls leave two return addresses on the stack at once, because each `call` pushes one more. Predicting this needs only the invariants, with no frame knowledge.

> [!question] 4. Spiral link (ch03.it03 and ch02.it02)  
> (a) The call's bytes at `0x401112` are `e8 03 00 00 00`. Using its length, show how the target `0x40111a` follows. (b) The binary is `-no-pie`, so `main` is at `0x401106` every run. What would you expect for a PIE binary's return addresses, and what command from ch02 would show the load base?

> [!check]- Answer & Why  
> (a) The call is 5 bytes, so the next instruction is `0x401117`. Adding the displacement `0x03` gives `0x40111a`. This is the same displacement idea as `jnz`, so the destination is in the bytes. (b) In a PIE binary, code addresses, and therefore return addresses, shift with the load base each run. `info proc mappings` shows the base. Stack addresses are in a different region, so compare differences, not absolute values.

### Retention Anchors

- **Primitives.** `rsp` is the address of the top stack slot. The stack grows toward lower addresses. `x/4gx $rsp` is the stack view.
- **Causal edges.**
  - `push`: $rsp \leftarrow rsp-8$, then store.
  - `pop`: load, then $rsp \leftarrow rsp+8$.
  - `call`: push the next instruction's address, then set `rip` = target.
  - `ret`: `rip` = top slot, then $rsp \leftarrow rsp+8$.
- **Refuted.**
  - "The stack grows toward higher addresses": `rsp` fell from `…e868` to `…e860` after a push.
  - "The CPU knows about stack frames": `ret` obeyed an overwritten slot.
  - "`pop` erases the slot": the old value was still in memory.
- **Next:** ch04.it02, how compilers organise the area just below the return address.

## Frames: Prologue, Epilogue and Locals at Negative Offsets

## Frames: Prologue, Epilogue and Locals at Negative Offsets

### Advance Organizer

**Goal.** Read the first lines of any function and turn them into a table: *slot → size → first value stored → value later*. Later units hide the flag check inside functions like this, so you need the table before you can follow the check.

**Refreshers you already own.**

- ch04.it01: `push` lowers rsp by 8 and writes there, `pop` reads there and raises rsp by 8, `call` pushes a return address, `ret` pops it into rip.
- ch03.it01: `mov DWORD PTR [rbp-0x4], 0x11` is a *store* to the address `rbp − 4`. It is pure address arithmetic.

**New in this unit (4 ideas).**

1. Frame setup: `push rbp; mov rbp, rsp; sub rsp, N`.
2. Locals as `[rbp - offset]` slots.
3. Teardown: `leave; ret`.
4. At `-O2` the rbp anchor disappears and offsets hang off rsp.

**Vocabulary, pre-trained.**

- *Frame*: the stretch of stack one running call uses.
- *Prologue / epilogue*: the instructions at a function's start and end that build and tear down its frame.
- *Slot*: a fixed-size piece of the frame holding one local.
- *Anchor*: the register all offsets are measured from.
- *Size words*: `BYTE`, `WORD`, `DWORD`, `QWORD` are 1, 2, 4 and 8 bytes.

**Trigger.** Use this on the first instructions of any function you are about to read.

**Timebox (novice): 60 min.** Setup 10, `-O0` mapping 20, `-O2` 15, exit check 15.  
**Stop and re-triage if** the slot table is not done after 20 minutes. Then ignore every load and annotate only the stores (`mov [..], imm`). Stores alone give slot, size and initial value.

> [!note] Provenance and environment (read this)  
> **Artifact.** The fixture is a teaching program written for this unit, printed in full below, so it is not a retired challenge. It is deliberately argument-free, because function arguments are a later unit. Every disassembly, trace row and stack dump below is real output from running these commands. Nothing was typed from memory. [Unverified]: a retired-challenge cross-reference for this unit has not been added.  
> **Observed on** Ubuntu 24.04.5, gcc 13.3.0, GNU objdump 2.42.  
> **Your target** is `debian:12` (gcc 12.2, binutils 2.40, gdb 13.1 are the bookworm release versions; I did not run them). [Inference]: the shape will match, but your offsets may differ from mine. That is fine, because the method maps by trace and never by remembered numbers.  
> **Traces.** My sandbox had no gdb, so I used a ptrace single-stepper that prints rip, rsp and rbp before each instruction (the same registers `info registers` shows). Stack addresses are shown abbreviated: `e8a8` means `0x7fffffffe8a8`. Yours will differ in the high digits, so compare differences, not absolutes.  
> **Cost.** All tools are free (gcc, binutils, gdb); nothing is licensed.

```bash
# base image: debian:12   (packages: gcc, binutils, gdb)
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y gcc binutils gdb
```

```c
/* frames.c */
void tick(void);                 /* defined in tick.c: does nothing */

void frame(void) {
    volatile int  a = 0x11;
    volatile int  b = 0x22;
    volatile long c = 0x3333;
    volatile char t = 'Z';
    tick();
    a = a + b;
    c = c + a;
    t = t + 1;
}

int main(void) { frame(); return 0; }
```

```c
/* tick.c */
void tick(void) { }
```

Two choices in this source are deliberate. `tick` lives in its own file so the compiler cannot see it is empty. `volatile` forbids the compiler from keeping a local in a register, so every local keeps a memory slot even at `-O2`.

```bash
F="-fcf-protection=none -fno-stack-protector -fno-pie -no-pie -g0"
gcc -O0 $F frames.c tick.c -o f_O0
gcc -O2 $F frames.c tick.c -o f_O2
./f_O0; echo $?      # observed: 0
./f_O2; echo $?      # observed: 0
```

### Entry Prediction

> [!question] Before you look at any disassembly, commit to three guesses
>
> 1. Will the names `a`, `b`, `c`, `t` appear anywhere in `f_O0`'s symbol table?
> 2. Locals are declared `a, b, c, t`. Where will `a` land, and will `b` sit above or below it?
> 3. The `-O2` build contains the same function. Will its instructions contain `[rbp-…]` slots?
>
> > [!check]- Answer & Why
> >
> > 1. **No.** `readelf -s f_O0 | awk '{print $8}' | grep -xE 'a|b|c|t' | wc -l` printed `0`. The CPU has no variables, only addresses. Names exist only if you compile with `-g`, and then they live in separate `.debug_*` sections (`readelf -S` showed 6). The instructions in `frame` were identical with and without `-g`.
> > 2. **A guess here is a coin-flip.** The compiler chooses the layout. In `-O0` it happened to be `a` at `rbp-0x4`, `b` at `rbp-0x8`, `c` at `rbp-0x10` and `t` at `rbp-0x11`, which looks like declaration order. The `-O2` build breaks that pattern (see the Worked Example), so never assume it.
> > 3. **No.** `grep -c rbp` on the disassembly gave **14** for `-O0` and **0** for `-O2`.

### Conceptual Why + Worked Example

**Why the prologue exists.** A function needs scratch memory that is private to one call. Stack space is the obvious source, and the stack only moves in 8-byte steps because of `push`, `pop`, `call` and `ret`. The compiler wants each local to sit at a *fixed distance from something that does not move*. rsp moves whenever the function pushes or calls, so at `-O0` the compiler plants a second, stable register as the anchor.

The prologue does three jobs:

1. `push rbp` parks the caller's anchor, because we are about to overwrite it.
2. `mov rbp, rsp` makes the anchor equal to the current stack top.
3. `sub rsp, N` claims N bytes *below* the anchor. Memory below rsp is fair game for the next push or call, so you claim it first.

Stack grows downward, so everything claimed lies below rbp, which is why the offsets are **negative**. The epilogue reverses it: `leave` is shorthand for `mov rsp, rbp` then `pop rbp`, and then `ret` pops the return address.

The diagram is the `-O0` frame captured at `rip = 0x401154` (just before `leave`):

<svg xmlns="http://www.w3.org/2000/svg" width="100%" viewBox="0 0 700 330" role="img" font-family="monospace" font-size="13">  
<title>(svg_diagram) -O0 stack frame of frame(), observed at rip 0x401154: slot addresses, sizes, rbp and rsp</title>  
<text x="190" y="18" fill="currentColor" font-weight="bold">higher addresses</text>  
<g stroke="currentColor" stroke-width="1.5">  
<rect x="190" y="26" width="230" height="36" fill="#888" fill-opacity="0.25" />  
<rect x="190" y="62" width="230" height="36" fill="#888" fill-opacity="0.12" />  
<rect x="190" y="98" width="230" height="36" fill="none" />  
<rect x="190" y="134" width="230" height="36" fill="none" />  
<rect x="190" y="170" width="230" height="36" fill="none" />  
<rect x="190" y="206" width="230" height="36" fill="none" />  
<rect x="190" y="242" width="230" height="36" fill="#888" fill-opacity="0.06" stroke-dasharray="5 4" />  
</g>  
<g fill="currentColor">  
<text x="95" y="49">e8a8</text><text x="200" y="49">return address 40115f</text><text x="435" y="49">pushed by call (caller's)</text>  
<text x="95" y="85">e8a0</text><text x="200" y="85">saved rbp …e8b0</text><text x="435" y="85">pushed by push rbp</text>  
<text x="95" y="121">e89c</text><text x="200" y="121">a = 0x33 (4 B)</text><text x="435" y="121">[rbp-0x4]</text>  
<text x="95" y="157">e898</text><text x="200" y="157">b = 0x22 (4 B)</text><text x="435" y="157">[rbp-0x8]</text>  
<text x="95" y="193">e890</text><text x="200" y="193">c = 0x3366 (8 B)</text><text x="435" y="193">[rbp-0x10]</text>  
<text x="95" y="229">e88f</text><text x="200" y="229">t = 0x5b (1 B)</text><text x="435" y="229">[rbp-0x11]</text>  
<text x="95" y="265">e880</text><text x="200" y="265">unused, 15 bytes</text><text x="435" y="265">e880..e88e</text>  
<text x="20" y="85" font-weight="bold">rbp ▶</text>  
<text x="20" y="265" font-weight="bold">rsp ▶</text>  
<text x="190" y="304">sub rsp,0x20 claimed e880..e89f. Lower addresses are below.</text>  
<text x="190" y="322">Row addresses are each slot's lowest byte.</text>  
</g>  
</svg>

**Worked example, part 1: the `-O0` trace.** Command: `objdump -d -M intel --no-show-raw-insn --disassemble=frame f_O0`. The "rsp before" and "rbp before" columns are observed.

| addr | instruction | rsp before | rbp before | what changed, and why |
| --- | --- | --- | --- | --- |
| 401106 | `push rbp` | e8a8 | e8b0 | rsp → e8a0. The caller's rbp value (`…e8b0`) is written at `[e8a0]`. We are about to reuse rbp, so we park its old value. |
| 401107 | `mov rbp, rsp` | e8a0 | e8b0 | rbp → e8a0. The anchor now sits on the saved-rbp slot and will not move again. |
| 40110a | `sub rsp, 0x20` | e8a0 | e8a0 | rsp → e880 (`e8a0 − 0x20`). Bytes e880..e89f are claimed. |
| 40110e | `mov DWORD PTR [rbp-0x4], 0x11` | e880 | e8a0 | 4-byte store at e89c. First slot: value 0x11. |
| 401115 | `mov DWORD PTR [rbp-0x8], 0x22` | e880 | e8a0 | 4-byte store at e898. Value 0x22. |
| 40111c | `mov QWORD PTR [rbp-0x10], 0x3333` | e880 | e8a0 | 8-byte store covering e890..e897. Value 0x3333. |
| 401124 | `mov BYTE PTR [rbp-0x11], 0x5a` | e880 | e8a0 | 1-byte store at e88f. `0x5a` is ASCII `Z`. |
| 401128 | `call 401166 <tick>` | e880 | e8a0 | Pushes return address `40112d`. By the call rule that is at e880 − 8 = e878. `tick` runs, `ret` pops it. The next row shows rsp back at e880. |

The slot table now exists without a single name: **offset + size + first value**. Rows 40112d through 401154 all show rsp = e880 and rbp = e8a0 (observed), so the anchor held still for the whole body.

**Part 2: the body.** This is a read-modify-write on each slot. `eax` and `edx` are only scratch registers. `movsxd` widens a 32-bit value to 64 bits keeping its sign, and `movzx` widens without sign.

| addr | instruction | effect |
| --- | --- | --- |
| 40112d | `mov edx, DWORD PTR [rbp-0x4]` | load slot −0x4 (0x11) |
| 401130 | `mov eax, DWORD PTR [rbp-0x8]` | load slot −0x8 (0x22) |
| 401133 | `add eax, edx` | 0x33 |
| 401135 | `mov DWORD PTR [rbp-0x4], eax` | store back: slot −0x4 = 0x33 |
| 401138 | `mov eax, DWORD PTR [rbp-0x4]` | reload it |
| 40113b | `movsxd rdx, eax` | widen to 64 bits (the next add is 8-byte) |
| 40113e | `mov rax, QWORD PTR [rbp-0x10]` | load the 8-byte slot (0x3333) |
| 401142 | `add rax, rdx` | 0x3366 |
| 401145 | `mov QWORD PTR [rbp-0x10], rax` | store: slot −0x10 = 0x3366 |
| 401149 | `movzx eax, BYTE PTR [rbp-0x11]` | load the 1-byte slot (0x5a) |
| 40114d | `add eax, 0x1` | 0x5b |
| 401150 | `mov BYTE PTR [rbp-0x11], al` | store the low byte: slot −0x11 = 0x5b |
| 401153 | `nop` | does nothing |

**Part 3: confirm with the stack view.** In gdb: `break *frame`, `run`, `stepi` repeatedly, then `x/6gx $rsp`. (`break frame` without the `*` skips the prologue and hides everything above. Use the star.) Here are the observed dumps from the real run.

```text
at 40112d (after tick returns)     at 401154 (before leave)
e880: 0000000000000000             e880: 0000000000000000
e888: 5a00000000000000             e888: 5b00000000000000
e890: 0000000000003333             e890: 0000000000003366
e898: 0000001100000022             e898: 0000003300000022
e8a0: 00007fffffffe8b0             e8a0: 00007fffffffe8b0
e8a8: 000000000040115f             e8a8: 000000000040115f
```

Reading it, using little-endian (low byte at the lowest address):

- The quad at e898 holds two dwords. Low half at e898 is **b** (`rbp-0x8`). High half at e89c is **a** (`rbp-0x4`): 0x11 before, 0x33 after.
- The quad at e890 is **c**: 0x3333 before, 0x3366 after.
- The *top* byte of the quad at e888 sits at e88f. That is **t**: 0x5a before, 0x5b after.
- e8a0 holds the saved rbp. e8a8 holds the return address `40115f`, which is the instruction in `main` after `call frame`.
- Arithmetic cross-check: 0x11+0x22 = 0x33, 0x3333+0x33 = 0x3366, 0x5a+1 = 0x5b. All three match.

**Part 4: the epilogue.**

| addr | instruction | rsp before | rbp before | effect |
| --- | --- | --- | --- | --- |
| 401154 | `leave` | e880 | e8a0 | `mov rsp, rbp` gives rsp = e8a0. `pop rbp` reads `[e8a0]` = …e8b0 into rbp and gives rsp = e8a8. The next observed row shows rsp e8a8, rbp e8b0, so the caller's anchor is restored. |
| 401155 | `ret` | e8a8 | e8b0 | Pops `[e8a8]` = 40115f into rip. rsp becomes e8b0 (derived by the pop rule; the trace window ends here). |

#### The `-O2` build, and the hypothesis it kills

> [!warning] Failed path  
> **Wrong hypothesis H:** "The `-O2` build is the same frame with fewer instructions, so I will keep reading `[rbp-0x..]`."  
> **Evidence that kills it.**
>
> - `grep -c rbp` on the `-O2` disassembly of `frame` gave **0**.
> - In the `-O2` trace the rbp column reads `…e950` on all 18 rows and is never written. It is just whatever the caller left in it.
>
> **Alternatives rejected.** (a) "objdump is hiding rbp": rejected because the register value never changes in the trace. (b) "the locals were optimised away": rejected because the stores to memory are still there, which is what `volatile` bought us.  
> **Corrected misconceptions.**
>
> - Locals are *not* named things in the binary. A tool that shows `local_8` or `var_4` is inventing that name from an offset.
> - "Optimised means rbp frames" is false.

Observed `-O2` disassembly (`objdump -d -M intel --no-show-raw-insn --disassemble=frame f_O2`):

```text
401120: sub    rsp,0x28
401124: mov    DWORD PTR [rsp+0x10],0x11
40112c: mov    DWORD PTR [rsp+0x14],0x22
401134: mov    QWORD PTR [rsp+0x18],0x3333
40113d: mov    BYTE PTR [rsp+0xf],0x5a
401142: call   401180 <tick>
...
401173: add    rsp,0x28
401177: ret
```

Here rsp is the anchor. Rsp is e8a8 on entry (return address at `[rsp]`) and e880 for every row after the `sub` (observed). So the offsets are **positive**, measured *up* from the lowest address. Putting both builds side by side on the same stack:

| local | size | `-O0` slot | `-O0` address | `-O2` slot | `-O2` address |
| --- | --- | --- | --- | --- | --- |
| a | 4 | `rbp-0x4` | e89c | `rsp+0x10` | e890 |
| b | 4 | `rbp-0x8` | e898 | `rsp+0x14` | e894 |
| c | 8 | `rbp-0x10` | e890 | `rsp+0x18` | e898 |
| t | 1 | `rbp-0x11` | e88f | `rsp+0xf` | e88f |

Same function, same stack depth, different layout. Also the total footprint below the return address is the same in both builds: `-O0` is 8 (push) + 0x20 = 0x28, and `-O2` is 0x28. Only the anchor changed. At `-O2` the end of the `-O2` dump at `401173` read `e890: 0000002200000033`, `e898: 0000000000003366` and top byte 0x5b at e88f, which confirms the mapping. The quad at `e8a0` holds leftover junk, an unused slot in the reserved block, and `e8a8` is the return address.

**Decision log (the artifact, the choice, and the rejected alternative).**

| Artifact you see | Decision | Rejected alternative, and why |
| --- | --- | --- |
| `push rbp; mov rbp, rsp` at entry | Anchor is rbp, offsets negative | Reading offsets from rsp: rsp moves with every push and call, while rbp held e8a0 on all rows |
| No rbp anywhere, `sub rsp, N` first | Anchor is rsp, offsets positive | Assuming `-O2` means rbp frames: killed by `grep -c rbp` = 0 |
| `mov [slot], imm` stores | Identify each slot by its first stored constant | Assuming declaration order: it held at `-O0` and broke at `-O2` (t is the lowest slot) |
| Mapping finished | Confirm with `x/6gx $rsp` at two points | Trusting the listing alone: a dump catches misread sizes |

### Faded Example

Real `-O0` output for a second function. The source is `short s = 0x0102; int x = 0x40; int y = 2; tick(); x = x + y; s = s + 1;`, all `volatile`.

```text
401106: push   rbp
401107: mov    rbp,rsp
40110a: sub    rsp,0x10
40110e: mov    WORD PTR [rbp-0x2],0x102
401114: mov    DWORD PTR [rbp-0x8],0x40
40111b: mov    DWORD PTR [rbp-0xc],0x2
401122: call   4011a0 <tick>
401127: mov    edx,DWORD PTR [rbp-0x8]
40112a: mov    eax,DWORD PTR [rbp-0xc]
40112d: add    eax,edx
40112f: mov    DWORD PTR [rbp-0x8],eax
401132: movzx  eax,WORD PTR [rbp-0x2]
401136: add    eax,0x1
401139: mov    WORD PTR [rbp-0x2],ax
40113d: nop
40113e: leave
40113f: ret
```

**Done for you.** The anchor is rbp (the setup triple appears at entry). The store at 40110e has size word `WORD`, so that slot is 2 bytes, holds 0x0102, and sits at `rbp-0x2`.

> [!question] Fill in the rest
>
> 1. How many bytes does the frame take below the return address, including the saved rbp?
> 2. Complete the slot table for `x` and `y`: slot, size, first value.
> 3. What are the final values of `x`, `y` and `s`?
> 4. If rsp is e8a8 on entry, what are the addresses of `s`, `x`, `y`, and which bytes are unused?
>
> > [!check]- Answer & Why
> >
> > 1. **0x18 (24 bytes):** 8 for `push rbp` plus 0x10 from `sub rsp, 0x10`.
> > 2. **`x` is `[rbp-0x8]`, DWORD, 0x40. `y` is `[rbp-0xc]`, DWORD, 2.** The size comes from the size word on the first store, and the first constant identifies which variable it is.
> > 3. **`x` = 0x42 (0x40 + 2), `y` = 2 (never written again), `s` = 0x103 (0x0102 + 1).** The loads at 401127 and 40112a feed `add`, and the store at 40112f writes back to `x`'s slot; the WORD store at 401139 does the same for `s`. (Derived by hand; confirm with `x/4gx $rsp`.)
> > 4. **rbp = e8a8 − 8 = e8a0, and rsp = e8a0 − 0x10 = e890.** `s` is at e89e..e89f, `x` at e898..e89b, `y` at e894..e897. Unused: e89c..e89d (2 bytes) and e890..e893 (4 bytes). That is 6 unused bytes plus 10 used, which equals 16 = 0x10.

### Boundary Conditions & Failure Modes

- **`-O2` without `volatile`.** Ordinary optimised code keeps most locals in registers, so many have *no slot at all*. My fixture used `volatile` to force slots. (Known gcc behaviour; I did not run the non-volatile variant.)
- **rsp-anchored offsets drift on a push.** After any `push` inside the function, rsp is 8 lower, so every `[rsp+k]` that follows points 8 bytes lower than the same-looking `[rsp+k]` before it. Track rsp changes as you read. In this fixture rsp stayed fixed from the `sub` to the `add` (observed), so you were spared this.
- **Frame pointers can survive `-O2`.** A binary built with `-fno-omit-frame-pointer` shows `push rbp` at any level, and gcc also keeps rbp for some variable-size frames (known gcc behaviour, not run here). Decide by what the first instructions *are*, not by the optimisation level you guess.
- **Layouts are not portable.** Different compiler, version or flags give different offsets, as the table showed even inside one source file. Re-map by stores each time.
- **Misaligned disassembly.** If the prologue looks like garbage, you may be decoding from the middle of an instruction (ch03).
- **Re-triage rule.** If the slot table is still not done at the 20-minute mark, annotate only the stores first.

### Exit Check (Unassisted Problem & Transfer)

Real output from `frames2.c`, `gcc -O0` then `-O2`, flags as above. The source is `long p = 0x77; char q = 'A'; int r = 5; int u = 9; tick(); r = r + u; q = q + 1; p = p + r;`, all `volatile`.

```text
-O0 frame3                                       -O2 frame3
401140: push   rbp                               401170: sub    rsp,0x28
401141: mov    rbp,rsp                           401174: mov    QWORD PTR [rsp+0x18],0x77
401144: sub    rsp,0x20                          40117d: mov    BYTE PTR [rsp+0xf],0x41
401148: mov    QWORD PTR [rbp-0x8],0x77          401182: mov    DWORD PTR [rsp+0x10],0x5
401150: mov    BYTE PTR [rbp-0x9],0x41           40118a: mov    DWORD PTR [rsp+0x14],0x9
401154: mov    DWORD PTR [rbp-0x10],0x5          401192: call   4011d0 <tick>
40115b: mov    DWORD PTR [rbp-0x14],0x9          401197: mov    eax,DWORD PTR [rsp+0x10]
401162: call   4011a0 <tick>                     40119b: mov    edx,DWORD PTR [rsp+0x14]
401167: mov    edx,DWORD PTR [rbp-0x10]          40119f: add    eax,edx
40116a: mov    eax,DWORD PTR [rbp-0x14]          4011a1: mov    DWORD PTR [rsp+0x10],eax
40116d: add    eax,edx                           4011a5: movzx  eax,BYTE PTR [rsp+0xf]
40116f: mov    DWORD PTR [rbp-0x10],eax          4011aa: add    eax,0x1
401172: movzx  eax,BYTE PTR [rbp-0x9]            4011ad: mov    BYTE PTR [rsp+0xf],al
401176: add    eax,0x1                           4011b1: movsxd rax,DWORD PTR [rsp+0x10]
401179: mov    BYTE PTR [rbp-0x9],al             4011b6: mov    rdx,QWORD PTR [rsp+0x18]
40117c: mov    eax,DWORD PTR [rbp-0x10]          4011bb: add    rax,rdx
40117f: movsxd rdx,eax                           4011be: mov    QWORD PTR [rsp+0x18],rax
401182: mov    rax,QWORD PTR [rbp-0x8]           4011c3: add    rsp,0x28
401186: add    rax,rdx                           4011c7: ret
401189: mov    QWORD PTR [rbp-0x8],rax
40118d: nop
40118e: leave
40118f: ret
```

> [!question] Unassisted problem (use the `-O0` column only)  
> Without looking back, produce: (1) the slot table (slot, size, first value) for `p`, `q`, `r`, `u`; (2) the frame footprint below the return address; (3) how many bytes of the claimed block are unused; (4) the final value of each local.
>
> > [!check]- Answer & Why
> >
> > 1. **`p`: `[rbp-0x8]`, QWORD, 0x77. `q`: `[rbp-0x9]`, BYTE, 0x41. `r`: `[rbp-0x10]`, DWORD, 5. `u`: `[rbp-0x14]`, DWORD, 9.** Each comes from the first store: size word, constant, offset.
> > 2. **0x28 (40 bytes):** 8 from `push rbp` plus 0x20 from `sub rsp, 0x20`.
> > 3. **15 unused.** Used bytes are 8 + 1 + 4 + 4 = 17, and 32 − 17 = 15. They sit at `rbp-0x20..-0x15` (12 bytes) and `rbp-0xc..-0xa` (3 bytes).
> > 4. **`r` = 14 (0xe), `q` = 0x42 (`B`), `p` = 0x77 + 0xe = 0x85, `u` = 9.** The `movsxd` at 40117f widens `r` to 64 bits before the 8-byte add into `p`. (Derived by hand; confirm with `x/6gx $rsp` before `leave`.)

> [!question] Transfer (the `-O2` column, a case you have not traced)  
> A teammate says: "Offset 0x10 appears in both listings, so `[rsp+0x10]` in `-O2` and `[rbp-0x10]` in `-O0` are the same local at the same address." Let E be the entry rsp (the address holding the return address). Express each of `p`, `q`, `r`, `u` as `E − something` in *both* builds, then say which locals share an address across the builds and whether the teammate's rule is sound.
>
> > [!check]- Answer & Why  
> > **Setup.** `-O0`: after `push rbp`, rbp = E − 8. `-O2`: after `sub rsp,0x28`, rsp = E − 0x28.
> >
> > | local | `-O0` (rbp − k) | `-O2` (rsp + j) |
> > | --- | --- | --- |
> > | p | E − 0x10 | E − 0x28 + 0x18 = **E − 0x10** |
> > | q | E − 0x11 | E − 0x28 + 0xf = **E − 0x19** |
> > | r | E − 0x18 | E − 0x28 + 0x10 = **E − 0x18** |
> > | u | E − 0x1c | E − 0x28 + 0x14 = **E − 0x14** |
> >
> > **Result.** `p` and `r` land on the same address in both builds, while `q` and `u` do not. The teammate's rule is unsound: the offsets have opposite signs and different anchors, and `p` and `r` matching is a coincidence of layout. Converting both builds to "distance below entry rsp" is the safe way to compare them. If a `push` appeared between the `sub` and the first store, every `[rsp+k]` after it would need +8 to refer to the same slot, which is why rsp-anchored reading must track rsp changes.

### Retention Anchors

**Decision triggers.**

- First instructions are `push rbp; mov rbp, rsp; sub rsp, N` → rbp anchor, locals at **negative** offsets, frame = 8 + N below the return address.
- First instruction is `sub rsp, N` and rbp is never mentioned → rsp anchor, locals at **positive** offsets from the lowest address.
- Mapping stalls past 20 minutes → annotate only the `mov [slot], imm` stores.

**Invariants.**

- A local is an offset plus a size, never a name.
- The first store (size word + constant) is how you identify a slot, and the `x/6gx $rsp` dump is how you confirm it.
- `leave; ret` restores the caller's rbp and pops the return address. The return address always sits just above the saved rbp (`-O0`) or just above the claimed block (`-O2`).
- Total footprint can match across builds even when the layout does not.

**Error traps.**

- Believing the names: they exist only in `-g` debug sections, never in the code.
- Reading `[rbp-…]` in an optimised binary without checking that `push rbp` is really there.
- Assuming declaration order or the same offsets across builds.
- Using `break frame` instead of `break *frame`, which skips the prologue you are trying to read.
- Forgetting little-endian: the top byte of a quad is at the *highest* address (that is where `t` hid).

## System V AMD64 Calling Convention: Who Holds the Arguments

## System V AMD64 Calling Convention: Who Holds the Arguments

### Advance Organizer

**Where you are.** Chapter 4, unit 3 of 4 on the stack and calls. Last unit (ch04.it02) showed that a function builds its frame with `push rbp; mov rbp, rsp; sub rsp, N` and keeps its locals at `[rbp - offset]`.

**The problem this unit solves.** In a stripped binary you will see `call strcmp@plt` (the call into libc's string-compare function through the PLT, the stub table that dynamically linked programs call through). The call instruction itself contains no operands. You need to know where the two strings being compared are held at that instant. Answer: in named registers, and you can read them before the call executes.

**Concepts introduced (three):**

1. Integer and pointer arguments travel in `rdi, rsi, rdx, rcx, r8, r9` (in that order), and the return value comes back in `rax`.
2. Break on the `call` instruction itself, then read the arguments with `x/s $rdi` and `x/s $rsi`.
3. Caller-saved vs callee-saved registers: which registers a callee may destroy and which it must restore.

**Provenance (read this).**

| Item | Status |
| --- | --- |
| Artifact | `chk.c`, 9 lines, source given below. It is a purpose-built training binary, **not** a retired challenge. I could not fetch an archived challenge binary and verify it in this session, and I will not describe one from memory. |
| Observed here | gcc 13.3.0 and objdump (binutils) in an Ubuntu 24.04 container; the binary's real run output; disassembly of 32-bit and 64-bit builds of the same call. |
| **Not observed here** | The gdb 13.1 and ltrace 0.7.3 sessions. Neither is installed in my authoring sandbox. Those steps give commands and the values you should see, derived from the source and the observed disassembly. They are marked **[Unverified-in-session]**. Your terminal is the authority. |
| Transfer target | Any retired, archived crackme from your CTF 01 practice set that calls `strcmp`. |

**Setup (Debian 12 image, expected bookworm packages: gcc 12.2.0, gdb 13.1, ltrace 0.7.3, binutils 2.40):**

```bash
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y gcc gdb ltrace binutils
```

```c
/* chk.c */
#include <string.h>
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int r = strcmp(argv[1], "hunter2");
    int m = memcmp(argv[1], "hunter2", 4);
    printf("strcmp=%d memcmp=%d\n", r, m);
    return 0;
}
```

```bash
gcc -O0 -fcf-protection=none -o chk chk.c
```

The `-fcf-protection=none` flag keeps instruction offsets identical across Debian and Ubuntu. Ubuntu's default adds a 4-byte `endbr64` at each function start, which would shift every address.

**Timebox:** 60 minutes. **Stop and re-triage if** you are reciting `rdi, rsi, rdx...` from memory instead of reading them off the trace. Return to the 3-argument `memcmp` trace below and re-derive the order from the instructions.

> [!question] Entry Prediction  
> `main` is about to call `strcmp(argv[1], "hunter2")`. You run `./chk hunter1`. Before reading further, commit to two predictions:
>
> 1. Which register holds the pointer to `"hunter1"`, and which holds `"hunter2"`?
> 2. Will `rax` after the call be zero, negative, or positive?
>
> > [!check]- Answer & Why
> >
> > 1. `rdi` holds `"hunter1"` (the first argument) and `rsi` holds `"hunter2"` (the second). The convention assigns argument 1 to `rdi` and argument 2 to `rsi`. You will confirm this from instructions rather than recall.
> > 2. Negative. The strings first differ at the last character, `'1'` (0x31) vs `'2'` (0x32), and the first string is smaller. The return value is `rax`. This build returned exactly `-1`, but only the sign is guaranteed by the C standard.

### Concrete-to-Abstract Model

**Concrete: the call site as actually compiled.** This is real `objdump -d -M intel` output of `chk` (gcc 13.3.0, Ubuntu 24.04, built with the flags above), trimmed to the `strcmp` call:

```
1175:  mov    rax,QWORD PTR [rbp-0x20]    ; rax = argv
1179:  add    rax,0x8                     ; rax = &argv[1]   (8-byte pointers)
117d:  mov    rax,QWORD PTR [rax]        ; rax = argv[1]    (a pointer to text)
1180:  lea    rdx,[rip+0xe7d]            ; rdx = 0x1187+0xe7d = 0x2004
1187:  mov    rsi,rdx                    ; rsi <- second argument
118a:  mov    rdi,rax                    ; rdi <- first argument
118d:  call   1050 <strcmp@plt>
1192:  mov    DWORD PTR [rbp-0x8],eax    ; r = return value, saved to local slot
```

The `lea` at `1180` is address arithmetic only (ch03 `lea`: compute the address, do not load). It points into `.rodata`. `objdump -s -j .rodata chk` shows `68756e74 65723200` at address `0x2004`, which is `hunter2` plus its NUL byte.

**Structural model.**

```mermaid
flowchart LR
  subgraph CALLER["Caller (main): sets up before the call"]
    A1["rdi = argv[1]"]
    A2["rsi = ptr to 'hunter2'"]
    A3["rdx = 4 (memcmp only)"]
  end
  CALLER -->|"call pushes return address"| CALLEE["strcmp / memcmp (libc)"]
  CALLEE -->|"result"| R["rax = return value"]
  R --> S["caller copies rax to a frame slot [rbp-0x8]"]
```

**Invariant (the rule to carry out of this section).** At the instant *before* a `call`, argument *n* sits in the *n*th register of the list `rdi, rsi, rdx, rcx, r8, r9`. At the instant *after* the call returns, the result sits in `rax`. The stack is not involved for the first six integer or pointer arguments.

**Re-derive the order from a three-argument call.** The `memcmp` call in the same binary takes three arguments:

```
11a0:  mov    edx,0x4          ; third argument = length 4
11a5:  lea    rcx,[rip+0xe58]  ; rcx = 0x11ac+0xe58 = 0x2004  ("hunter2")
11ac:  mov    rsi,rcx          ; second argument
11af:  mov    rdi,rax          ; first argument (rax = argv[1], loaded just above)
11b2:  call   1040 <memcmp@plt>
```

C's `memcmp(a, b, n)` becomes `rdi=a`, `rsi=b`, `rdx=n`. The compiler uses `edx` (the lower 32 bits of `rdx`) because `4` fits in an `int`-sized constant. This is the sub-register naming you already know.

The `main` prologue shows the same rule from the callee's side:

```
1161:  mov DWORD PTR [rbp-0x14],edi   ; argc arrived in edi (inside rdi)
1164:  mov QWORD PTR [rbp-0x20],rsi   ; argv arrived in rsi
```

`main` itself was called with `argc` in `rdi` and `argv` in `rsi`, then spilled both into locals. This is the "argc/argv as input channel" you already know, now seen at the register level.

### Worked → Faded Practice + Misconception Repair

#### Worked example: read `strcmp`'s arguments live

**Decision, stated.** *Trigger:* `ltrace` or `objdump` shows `call strcmp@plt`, and you want the exact two strings. *Alternatives rejected:*

- `strings` shows every printable string but cannot say which one is compared against your input.
- Reading the stack would mean hunting for pushed arguments that do not exist on this ABI.
- `ltrace` is quick, but it only works for dynamically linked binaries and only for library calls it knows. Breaking on the `call` works on anything.

**Step 1.** Find the call address. Do not memorise offsets; read the disassembly and find the line:

```
gdb -q ./chk
(gdb) set disassembly-flavor intel
(gdb) disassemble main
```

Look for `call ... <strcmp@plt>`. In my observed build it is `main+0x34`, because `main` starts at `0x1159` and the call is at `0x118d`. Check the arithmetic: `0x118d - 0x1159 = 0x34`.

**Step 2.** Break on the **call instruction**, then run with your input. Using `main+0x34` resolves correctly even under PIE and ASLR (the address randomisation you met in ch03), because gdb relocates `main` for you:

```
(gdb) break *main+0x34
(gdb) run hunter1
```

**Step 3.** Read the arguments:

```
(gdb) x/s $rdi
(gdb) x/s $rsi
(gdb) x/i $rip
```

**[Unverified-in-session]** Expected: `x/s $rdi` prints `''hunter1''`, `x/s $rsi` prints `"hunter2"`, and `x/i $rip` shows the `call` line. The pointer values (stack and PIE addresses) will differ per machine, so record yours.

**Step 4.** Predict `rax` before you act:

```
(gdb) nexti
(gdb) info registers rax
```

`nexti` steps *over* the call (you know `nexti` vs `stepi`). The result is the byte difference `'1' - '2'`. Observed program output for the same input is `strcmp=-1 memcmp=0`. Note that `memcmp(…, 4)` is `0` because it only compares `hunt` vs `hunt`.

**Step 5.** Link to ltrace:

```
ltrace ./chk hunter1
```

**[Unverified-in-session]** ltrace's line for `strcmp` should show the two strings in quotes and the return value after `=`. These are the same two values you read from `rdi` and `rsi`, so the techniques agree. ltrace's rendering of `memcmp`'s arguments (pointers vs strings) depends on its prototype table, so verify it yourself rather than expect a particular format.

**Time check.** Steps 1 to 5 should take a novice 15 to 20 minutes. **Stop and re-triage if** `x/s $rdi` shows garbage: you are probably not stopped at the `call` line (check `x/i $rip`).

#### Caller-saved vs callee-saved, read from this trace

Look again at what `main` does right after `call strcmp@plt`:

```
1192:  mov    DWORD PTR [rbp-0x8],eax    ; save rax immediately
1195:  mov    rax,QWORD PTR [rbp-0x20]   ; reload argv from memory, not from a register
```

`main` does not trust `rax`, `rdi` or `rsi` to survive the call, so it copies the result into a frame slot and reloads `argv` from its own stack slot. That is the **caller-saved** rule: `rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11` may be overwritten by any callee, so a caller that needs a value later must keep it in memory.

The **callee-saved** registers (`rbx, rbp, r12–r15`, and `rsp`) are the opposite: a callee that wants to use one must restore it before returning. You already saw this obligation without the name: `push rbp ... leave` in the prologue and epilogue is `main` preserving `rbp` for its own caller.

> [!question] Faded Step  
> Fill in the blanks for the `printf` call at the end of `main`. The source line is `printf("strcmp=%d memcmp=%d\n", r, m);`. Observed instructions:
>
> 
>
```
11ba:  mov    edx,DWORD PTR [rbp-0x4]   ; m
11bd:  mov    eax,DWORD PTR [rbp-0x8]   ; r
11c0:  mov    esi,eax
11c2:  lea    rax,[rip+0xe43]           ; format string address
11c9:  mov    rdi,rax
11cc:  mov    eax,0x0
11d1:  call   1030 <printf@plt>
```
>
> (a) Which register holds the format string, which holds `r`, which holds `m`? (b) Which line proves `r` is the *second* argument rather than the third? (c) The line `mov eax,0x0` writes a register that is not an argument. Is that a counter-example to "arguments only go in the six registers"?
>
> > [!check]- Answer & Why  
> > (a) `rdi` holds the format string, `esi` (lower half of `rsi`) holds `r`, `edx` (lower half of `rdx`) holds `m`.  
> > (b) `mov esi,eax` where `eax` was loaded from `[rbp-0x8]`, which is where `main` stored `r` after the `strcmp` call. `r` is the second argument to `printf`, so it goes to `rsi`.  
> > (c) No. `printf` takes a variable number of arguments. The convention reserves `al` (the low byte of `rax`) to tell a variadic callee how many vector registers carry floating-point values. Here that is zero because only integers are passed. It is a side channel, not an argument, so the six-register rule stands.

#### Failed path: "I'll break inside `strcmp` and read `rdi` there"

**Wrong hypothesis.** "`break strcmp`, then `x/s $rdi` will show the first argument."

**What happens.** `break strcmp` stops at the first instruction of libc's function, which is usually fine on its own. The mistake is continuing to step forward and then reading `rdi`. By then the callee's own code has already reused or advanced the argument registers, because they are caller-saved scratch space as far as it is concerned. `x/s $rdi` then shows a suffix of the string, a different address, or something unrelated.

**Evidence that kills it.** Re-run, but stop at the **`call` instruction in `main`** (`break *main+0x34`). There `x/s $rdi` and `x/s $rsi` give the clean pair. Move forward a few instructions with `stepi` and re-run the same two commands. If the values change, your hypothesis is dead. **[Unverified-in-session]**: the exact intermediate values depend on libc's implementation.

**The misconception this corrects.** "Arguments are always pushed on the stack." That is true on 32-bit x86, and I can show it from real disassembly. This is the same C line compiled for both:

```
; gcc -m32 -O0, observed objdump (arguments are pushed):
  push   0x0            ; second argument ("hunter2" address, unresolved in the .o file)
  push   eax            ; first argument  (argv[1])
  call   ...            ; the call itself targets strcmp
  add    esp,0x10       ; caller removes the pushed arguments afterwards

; gcc -O0 for x86-64, observed objdump (arguments go in registers):
  mov    esi,0x0        ; second argument (address unresolved in the .o file)
  mov    rdi,rax        ; first argument
  call   ...
```

The `0x0` is a placeholder in an unlinked `.o` file; the linker fills in the real address. The point is the structure: 32-bit code uses `push` and later `add esp,N`; 64-bit code uses register moves. Check the architecture with `file` before choosing which rule to apply.

**Boundary condition: -O2.** Compile the same function with `-O2` and the observed output is:

```
mov    rdi,QWORD PTR [rdi+0x8]
mov    esi,0x0
jmp    ...
```

There is no `call` at all: the compiler turned it into a jump (a tail call), so a `break` on a `call` instruction will never trigger. When the call you expect is missing, look for a `jmp` into the same function.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In one or two sentences: why does `main` re-load `argv` from `[rbp-0x20]` after the `strcmp` call instead of reusing the register it used before? Use the words caller-saved and callee in your answer.
>
> > [!check]- Answer & Why  
> > `argv[1]` was held in `rax` (then `rdi`), and both are caller-saved. The callee (`strcmp`) is allowed to overwrite them, so the caller must not assume they still hold the old value after the call returns. `main` keeps the durable copy in its own frame slot `[rbp-0x20]` and reloads it, which is safe because the callee cannot touch the caller's frame by the convention.

> [!question] Exit Check 2: Novel application  
> Without running anything first, predict for `./chk hunter22`: (a) the sign of `rax` after the `strcmp` call, (b) the value of `rax` after the `memcmp(…, 4)` call, (c) whether swapping the argument order (putting `"hunter2"` in `rdi`) would change the sign. Then check your predictions with the observed program output: `./chk hunter22` printed `strcmp=50 memcmp=0`.
>
> > [!check]- Answer & Why  
> > (a) Positive. `"hunter22"` and `"hunter2"` match through the seventh character; the eighth is `'2'` (0x32 = 50) in the first string and the NUL terminator (0) in the second, so the first string is "greater". The observed value `50` is exactly `0x32 - 0`. (Other libc builds are only required to return a positive number, not necessarily `50`; [Inference] for Debian 12's glibc, which may differ in magnitude but not in sign.)  
> > (b) `0`. `memcmp` only looks at the first 4 bytes, `hunt` vs `hunt`, which are equal.  
> > (c) Yes: the sign flips, because the result is "first minus second". This is why you must read which register is the *first* argument (`rdi`) rather than guess. Reading it backwards leads to inverted conclusions about which string is "larger".

> [!question] Exit Check 3: Transfer  
> You open an unfamiliar x86-64 crackme and find `call strcmp@plt`. State the three-step procedure (commands included) to recover the secret string it compares your input against, and name the one observation that would tell you the procedure does not apply.
>
> > [!check]- Answer & Why
> >
> > 1. `disassemble main` (or the function containing the call) and note the address of the `call strcmp@plt` line.
> > 2. `break *ADDR` on that address (or `main+OFFSET`), `run` with a test input, then `x/s $rdi` and `x/s $rsi`. One of them is your input; the other is the secret.
> > 3. Cross-check with `ltrace ./binary testinput`: the same pair should appear in the `strcmp(...)` line.
> >
> > The procedure does not apply if `file` reports a 32-bit binary (arguments are pushed, not in registers), or if the disassembly shows a `jmp` where you expected the `call` (tail call under optimisation), or if the binary is statically linked with a non-`strcmp` comparison routine. In those cases re-triage using the matching toolchain from your triage fork.

### Retention Anchors

**Core primitives**

- Argument registers, in order: `rdi, rsi, rdx, rcx, r8, r9`. Return value: `rax`.
- Break on the `call` instruction (not inside the callee), then `x/s $rdi`, `x/s $rsi`.
- Caller-saved: `rax, rcx, rdx, rsi, rdi, r8–r11`. Callee-saved: `rbx, rbp, r12–r15, rsp`.

**Causal edges**

- Source argument order becomes register order, so `strcmp(a, b)` puts `a` in `rdi` and `b` in `rsi`.
- Callees may clobber caller-saved registers, so a caller spills what it needs later into its frame and reloads it.
- `strcmp`'s result is first minus second at the first difference, so swapping arguments flips the sign.

**Boundary conditions**

- Only the sign of `strcmp`/`memcmp` is guaranteed; the magnitude depends on libc. Predict the sign, not the number.
- 32-bit x86 pushes arguments and the caller cleans them up with `add esp,N`.
- At `-O2`, the `call` may be a `jmp` (tail call) and your breakpoint never fires.
- Variadic calls like `printf` also set `al`; that is not an argument.
- Everything labelled **[Unverified-in-session]** above is derived from observed disassembly and the source, not from a gdb or ltrace session I ran. Your own run decides.

**Next:** ch04.it04 traces a complete flag check from input to verdict.

## Tracing a Complete Flag Check from Input to Verdict

## Tracing a Complete Flag Check from Input to Verdict

### Advance Organizer

**Where you are.** Chapter 4, unit 4. Two earlier facts do the heavy lifting here.

- **ch04.it03:** a function's first integer arguments sit in `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, and its result comes back in `rax`.
- **ch03.it03:** `cmp` subtracts two values only to set flags, and a conditional jump (`jne`, `jz`, …) reads one flag to choose the next instruction.

**The problem.** You are handed a stripped program with no names, no source and hundreds of instructions. Somewhere inside is the one decision that separates "right" from "wrong". You will produce one artifact, an **annotated trace**: a table of address, instruction, observed state and reason, running from the moment input arrives to the moment the verdict is printed. You mark the decisive branch in it and state the accepted input. Any pseudo-code comes *after* the table, derived from it.

Four words, defined once:

| Term | Meaning in this unit |
| --- | --- |
| **Verdict** | The program's yes/no outcome, visible as a message printed or an action taken. |
| **Decisive branch** | The conditional jump whose direction selects the success path or the failure path. |
| **Trace** | A record of instructions actually executed, with registers and memory observed along the way. |
| **Decoy** | Instructions that do work but never affect the verdict. |

**Artifact and environment (pinned).**

| Item | Value |
| --- | --- |
| Artifact | picoCTF 2022 "Bbbbloat" (Reverse Engineering, 300 pts), retired. Third-party mirror: `github.com/Tzion0/CTF`, path `PicoCTF/2022/Reverse_Engineering/Bbbbloat/bbbbloat` |
| Pin | 14472 bytes, sha256 `6676a9c9e4eb5870c7312e21c403f5ea7b34c9ed510d161e049d26fcde3f705d` |
| Observed on | Ubuntu 24.04.5: gdb 15.1-1ubuntu1~24.04.1, ltrace 0.7.3, strace 6.8, binutils 2.42. This was the only image I could run. |
| Your image | `debian:bookworm`. Install with `apt install -y gdb ltrace strace binutils file curl`. **[Unverified]** I did not run bookworm. Expect older tool versions (my recollection: gdb 13.x, binutils 2.40) and small wording differences in gdb output. |
| Licensed tools | None needed. Everything is free. |

**Timebox (novice): 90 minutes.** Triage 10, anchor on input 15, locate the load 15, trace 20, write the table and pseudo-code 30. **Stop and re-triage if** no decisive branch is identified at 30 minutes. The fallback is in the last section of this unit.

> [!question] Entry Prediction  
> You run the program, type `15`, and it prints a "Sorry" message. Before looking at any machine code, commit to three predictions:  
> (a) What will `echo $?` print right after the run?  
> (b) What kind of instruction pair decides the verdict?  
> (c) When that decision is made, where in memory is your `15`?

> [!check]- Answer & Why  
> (a) **0.** This is the trap in the prediction. Exit status is only the pass/fail channel when the programmer makes it one, and this program returns 0 on both paths (you will see the `mov eax, 0` that does it). The verdict is the text on screen.  
> (b) A `cmp` (or `test`) followed by a conditional jump. That is the only way compiled code makes a two-way choice.  
> (c) In a small slot on the stack. `scanf` needs a destination address and the program must have passed one in `rsi`. You will read that address off the register. If you guessed "in a register", the register only holds it after the program loads it from that slot.

### Concrete-to-Abstract Model

**Step 1: black-box triage.** This is the ch01 toolkit and costs about ten minutes.

```bash
# Image: ubuntu:24.04 (observed). Packages: binutils 2.42, file, strace 6.8, ltrace 0.7.3
curl -L -o bbbbloat https://raw.githubusercontent.com/Tzion0/CTF/master/PicoCTF/2022/Reverse_Engineering/Bbbbloat/bbbbloat
sha256sum bbbbloat; chmod +x bbbbloat; file bbbbloat
```

```text
6676a9c9e4eb5870c7312e21c403f5ea7b34c9ed510d161e049d26fcde3f705d  bbbbloat
bbbbloat: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=99c5c1ce06be240322c15bcabc3cd90318eb2003, for GNU/Linux 3.2.0, stripped
```

```bash
strings -n 8 bbbbloat | grep -iE "favorite|sorry|picoCTF|number"
echo 15 | ./bbbbloat; echo "exit=$?"
echo 15 | ltrace ./bbbbloat
```

```text
What's my favorite number? 
Sorry, that's not it!
What's my favorite number? Sorry, that's not it!
exit=0
printf("What's my favorite number? ")            = 27
__isoc99_scanf(0x55c3c9066020, 0x7ffe616fcbb0, 0xd2c49, 0xd2c49) = 1
puts("Sorry, that's not it!")                    = 22
```

Reading these results:

- `stripped` plus PIE means the program's own functions have no names. `break main` fails (observed: `Function "main" not defined.`). Library functions still have names, because the dynamic linker needs them.
- `strings` finds both messages and no flag or secret. The secret is not stored as readable text.
- `ltrace` shows `scanf` with format `"%d"` (the format string is the byte sequence `25 64 00` in `.rodata`; you can confirm with `objdump -s -j .rodata bbbbloat`). So the input is a **number**, and there is no `strcmp` to spy on. The compare must be done by the program itself.
- `exit=0` on the failure path. Remember it.

**Step 2: anchor on the input, then read the structure.** The causal chain you will verify is below.

```mermaid
flowchart TD
  A["0x1459 call scanf: rsi = address of 4-byte slot rbp-0x40"] --> B["0x145e-0x14c5 decoy arithmetic: touches only rbp-0x3c"]
  B --> C["0x14c8 mov eax, DWORD PTR rbp-0x40: first read of the input"]
  C --> D["0x14cb cmp eax, 0x86187: sets ZF"]
  D --> E{"0x14d0 jne 0x1583: reads ZF"}
  E -->|"ZF=0, jump taken"| F["0x1583 lea rdi to Sorry message, 0x158a call puts"]
  E -->|"ZF=1, falls through"| G["0x14d6 onward: call 0x1249, fputs flag, 0x1581 jmp"]
  F --> H["0x158f mov eax, 0 then return: exit status 0"]
  G --> H
```

The invariant behind the diagram, which you can apply to any flag check:

> **Input lands at an address the program handed to an input function. Some instruction later loads from that address. A compare sets flags. A conditional jump reads them. The two successors differ in what verdict they produce.**

Two tests separate the decisive branch from everything else.

- **Test A (input-dependence):** is the compared value derived from the input buffer?
- **Test B (verdict-divergence):** do the two successors lead to different verdict outputs?

A branch that fails either test is not your target. A branch that passes both may still not be the *whole* answer (see the length-check misconception below).

### Worked → Faded Practice + Misconception Repair

#### Worked example: the full trace for a wrong input (`15`)

**Decision log.** Each row states what triggered the choice and what was rejected.

| Observed artifact | Technique chosen | Rejected, and why |
| --- | --- | --- |
| `stripped`, and `Function "main" not defined.` | Break on a *library* function by name | Finding `main` by hand needs tools from ch05. |
| `ltrace` line `__isoc99_scanf(...)` (this gives the exact symbol name) | Break on `__isoc99_scanf`, read `rdi`/`rsi`, then `finish` | Breaking at program start puts you at the top of ~100 irrelevant instructions. |
| No `strcmp` in `ltrace` | Expect a numeric compare against an immediate | Hunting for the secret with `strings`. It found nothing. |

**Session 1: anchor on the input.** The `(gdb)` prompts are added by me. Output lines are verbatim, with `warning:` and thread-debugging noise trimmed. I fed these exact commands to gdb non-interactively to capture them.

```text
# Image ubuntu:24.04, gdb 15.1-1ubuntu1~24.04.1; input file made with: echo 15 > in15.txt
(gdb) set disassembly-flavor intel
(gdb) break __isoc99_scanf
Breakpoint 1 at 0x1140
(gdb) run < in15.txt
Breakpoint 1, __isoc99_scanf (format=0x555555556020 "%d") at ./stdio-common/isoc99_scanf.c:25
(gdb) x/s $rdi
0x555555556020:	"%d"
(gdb) p/x $rsi
$1 = 0x7fffffffe800
(gdb) finish
0x000055555555545e in ?? ()
Value returned is $2 = 1
```

Note on `Breakpoint 1 at 0x1140`: that is the program's stub for `scanf`, which exists before the program is loaded. The source-file and `Value returned` lines appear because Ubuntu's gdb package pulls in libc debug data. **[Unverified]** On bookworm without `libc6-dbg` I expect plain `in __isoc99_scanf () from /lib/x86_64-linux-gnu/libc.so.6`. The addresses are what matter.

What each line proves:

- `rdi` holds the format `"%d"`, and `rsi` (the second argument) holds the address where the number will be stored: `0x7fffffffe800`. This is the **input buffer**.
- `finish` ran until `scanf` returned, landing at `0x55555555545e`. That is the instruction right after the `call`. It is inside the program's own code, and we got there without knowing any function name.
- `rax = 1` is `scanf`'s return value, "one item converted".

Stack addresses depend on your environment and will differ. The *difference* between `rbp` and the buffer will not (next step).

**Session 2: from the load to the verdict.** The offset `0x14c8` comes from a pipe, not from reading the whole program:

```bash
objdump -d -M intel --no-show-raw-insn bbbbloat > bbbbloat.s
grep -B1 -A3 'DWORD PTR \[rbp-0x40\]' bbbbloat.s
```

```text
    14c5:	mov    DWORD PTR [rbp-0x3c],eax
    14c8:	mov    eax,DWORD PTR [rbp-0x40]
    14cb:	cmp    eax,0x86187
    14d0:	jne    1583 <strdup@plt+0x433>
    14d6:	mov    DWORD PTR [rbp-0x3c],0x3078
```

Two cautions. First, `<strdup@plt+0x433>` is not a function name. On a stripped file `objdump` labels an address with the nearest earlier symbol plus an offset, which is misleading. Second, `grep 'rbp-0x40'` over the whole file returns exactly two lines (`1446: lea rax,[rbp-0x40]` and `14c8`), so nothing else in the program reads the slot.

Now run to the load. The first line of `info proc mappings` gives the PIE base `0x555555554000`, and `0x555555554000 + 0x14c8 = 0x5555555554c8`.

```text
(gdb) break *0x5555555554c8
Breakpoint 2 at 0x5555555554c8
(gdb) continue
Breakpoint 2, 0x00005555555554c8 in ?? ()
(gdb) info registers rbp
rbp            0x7fffffffe840      0x7fffffffe840
(gdb) x/dw $rbp-0x40
0x7fffffffe800:	15
(gdb) x/dw $rbp-0x3c
0x7fffffffe804:	863305
(gdb) x/3i $rip
=> 0x5555555554c8:	mov    eax,DWORD PTR [rbp-0x40]
   0x5555555554cb:	cmp    eax,0x86187
   0x5555555554d0:	jne    0x555555555583
(gdb) nexti
0x00005555555554cb in ?? ()
(gdb) info registers rax
rax            0xf                 15
(gdb) nexti
0x00005555555554d0 in ?? ()
(gdb) info registers eflags
eflags         0x287               [ CF PF SF IF ]
(gdb) nexti
0x0000555555555583 in ?? ()
(gdb) x/2i $rip
=> 0x555555555583:	lea    rdi,[rip+0xa99]        # 0x555555556023
   0x55555555558a:	call   0x5555555550f0 <puts@plt>
(gdb) nexti
0x000055555555558a in ?? ()
(gdb) x/s $rdi
0x555555556023:	"Sorry, that's not it!"
(gdb) continue
What's my favorite number? Sorry, that's not it!
[Inferior 1 (process 482) exited normally]
```

`x/dw` is the same `x` command you know, with format `d` (signed decimal) and size `w` (a 4-byte word).

#### The annotated trace (the primary artifact)

| Address (PIE offset) | Instruction (Intel) | Observed state | Why it matters |
| --- | --- | --- | --- |
| `0x1459` | `call __isoc99_scanf@plt` | `rdi` → `"%d"`; `rsi` = `0x…e800` | Input acquisition. `rsi` is the buffer. |
| `0x145e` | *(return address)* | `rax = 1` | `scanf` converted one number. |
| `0x145e`–`0x14c5` | 26 instructions | `[rbp-0x3c]` ends at `863305` | **Decoy.** Touches only `[rbp-0x3c]` and immediates. |
| `0x14c8` | `mov eax, [rbp-0x40]` | `eax = 0xf` (15) | First instruction to read the input. Passes Test A. |
| `0x14cb` | `cmp eax, 0x86187` | flags: `ZF = 0` | Compares input to a constant held by the program. |
| **`0x14d0`** | **`jne 0x1583`** | **taken** (`rip = …583`) | **Decisive branch.** Reads `ZF`. |
| `0x1583` | `lea rdi, [rip+0xa99]` | `rdi` → `"Sorry, that's not it!"` | Failure message. Passes Test B. |
| `0x158a` | `call puts@plt` | prints Sorry | Verdict emitted. |
| `0x158f` | `mov eax, 0` … return | exit status 0 | Same on both paths. |

Reading `0x287`: `ZF` is not set (gdb lists `CF PF SF IF`), so `jne`, "jump if not equal", jumps. The other flags are side effects of the subtraction that `jne` ignores.

**Accepted input.** `0x86187 = 8·65536 + 6·4096 + 1·256 + 8·16 + 7 = 549255`. Check it:

```text
$ echo 549255 | ./bbbbloat; echo "exit=$?"
What's my favorite number? picoCTF{cu7_7h3_bl047_36dd316a}
exit=0
```

The flag text varies between copies of this challenge (another public writeup shows a different suffix), while the compare constant matched in the writeups I found. Always check *your* copy.

> [!question]  
> **Faded step 1.** Same program, input `549255`. Predict the eflags line at `0x14d0` and where `rip` goes after the next `nexti`. Which message path runs?

> [!check]- Answer & Why  
> `eax − 0x86187 = 0`, so `ZF = 1`. Observed: `eflags 0x246 [ PF ZF IF ]`. `jne` jumps only when `ZF = 0`, so it is *not* taken and `rip` becomes `0x5555555554d6`, the instruction right after the `jne`. That begins the success path. At `0x154c` the program calls the helper at `0x1249` (observed `rdi = 0`, `rsi = 0x7fffffffe810`) and then `fputs` prints the flag. The helper's internals are untraced here. `ltrace` shows only a `strdup` of a scrambled 31-character string and then the `fputs` of the flag.

> [!question]  
> **Faded step 2.** At the `scanf` breakpoint you saw `rsi = 0x7fffffffe800`. Later `rbp = 0x7fffffffe840`. Before reading any disassembly, what stack-slot expression should the compare load from?

> [!check]- Answer & Why  
> `0x…e840 − 0x…e800 = 0x40`, so the buffer is `[rbp-0x40]`. That matches the `lea rax,[rbp-0x40]` at `0x1446` (building the argument for `scanf`) and the load at `0x14c8`. Tying the buffer to a frame offset is how you find the compare without reading the 100-odd instructions before it.

#### Derived pseudo-code (written from the table, not from a decompiler)

```text
n = read_int()                       # 0x1459  scanf("%d") into slot rbp-0x40
(decoy arithmetic on slot rbp-0x3c)  # 0x145e-0x14c5, never reads n
if n == 0x86187:                     # 0x14c8-0x14d0
    print(helper_0x1249())           # flag text
else:
    print("Sorry, that's not it!")   # 0x1583-0x158a
return 0                             # 0x158f
```

#### The failed path: a wrong hypothesis, and the evidence that kills it

**Hypothesis H1:** "The long run of arithmetic after `scanf` transforms my input, so the check is on the transformed value."

It is tempting, because the arithmetic is the first thing you meet after the input. The evidence against it:

1. **Static:** the whole-file `grep` for `[rbp-0x40]` returns only `0x1446` (hand the address to `scanf`) and `0x14c8` (the load). None of the 26 instructions between them touch the input slot.
2. **Dynamic:** `[rbp-0x3c]` holds `863305` at the compare for input `15`. Re-running with `549255` gives the same `863305`. A value that does not change with the input cannot be a function of it.

**Correction:** the "bloat" is a decoy. Failing Test A removes it from consideration.

**Time rule:** if you have spent more than about 10 minutes reading instructions between the input call and the first read of the buffer, stop and run the `grep` for the buffer slot instead.

#### Misconception repair

| Misconception | Evidence in this unit | Repair |
| --- | --- | --- |
| "The check lives in `main`, so read `main` top to bottom." | Here the compare does sit in the function that called `scanf`, but about 100 instructions precede it and 77 of them come before the input even arrives. | Start from the input buffer and read *forward* from its first use. |
| "The first compare I see is the check." | **[Unverified by me, from a public writeup]** A writeup of picoCTF 2021 "Easy as GDB" (a 32-bit binary) reports a compare of the length against 30 *and* a per-byte compare inside a loop. The length check passes tests A and B but rejects only wrong-length inputs. | Rank candidate compares by the size of the set of inputs that pass them. |
| "Exit status will show pass/fail." | `exit=0` on both paths (observed). | Use `ltrace`: the failing run shows `puts`; the passing run adds `strdup`, `strlen`, `fputs`, `putchar`, `free`. |

### Exit Check (Production & Transfer)

> [!question]  
> **Q1 (causal).** In your own words, explain why `echo $?` is useless as a verdict signal for this binary. Name two *observations* from this unit that you use instead, and say which of Test A or Test B each one supports.

> [!check]- Answer & Why  
> Both paths execute `mov eax, 0` at `0x158f` and return, so the exit status is 0 whether you pass or fail. The verdict is carried by *which library call runs*, not by `$?`. First, the `ltrace` comparison: `puts("Sorry…")` against `strdup`/`fputs` shows the two successors differ, which supports **Test B**. Second, the `x/dw` dump showing `15` at `[rbp-0x40]` before the `cmp`, together with the whole-file `grep` for `[rbp-0x40]`, shows the compared value comes from the buffer, which supports **Test A**.

> [!question]  
> **Q2 (transfer, hypothetical).** A cousin of this program has the same load and `cmp eax, 0x86187` but the next instruction is `jl 0x…583`. (This is a thought experiment, not an observed trace.) Which inputs reach the success path? Does the same "type the constant" shortcut still work?

> [!check]- Answer & Why  
> `jl` is the *signed* "less than" jump, and it jumps (to the failure message) when `n < 0x86187` as a signed number. The success path is reached by every `n ≥ 549255` that fits a signed 32-bit integer, which is a huge set. Typing the constant still works, because `549255` is in the set, but it is no longer the *only* answer. This is the point of ranking a compare by its pass-set: `jne` against an immediate pins one value, while `jl` pins only a boundary.

> [!question]  
> **Q3 (transfer, new binary).** You are given a different stripped x86-64 PIE binary. `ltrace` shows its input arriving through `fgets` (the program reads a text line), not `scanf`. Without running anything, state your first three actions in order, and which register holds the buffer when you break.

> [!check]- Answer & Why  
> (1) Break on the input function by name, `break fgets`, and `run`. (2) Read the buffer address from `rdi`, which is the *first* argument of `fgets(buf, size, stream)`, then `finish` to return into the program's own code. (3) Search the disassembly for the first use of that buffer address, via a stack-offset `grep` as here, or a `call` to `strcmp` in `ltrace`, and break just before the compare. The two differences from this unit: `fgets` puts its destination in `rdi` (not `rsi` as `scanf` does, since `scanf`'s first argument is the format), and a text compare may be a library call visible to `ltrace` rather than an inline `cmp`.

### Retention Anchors

**Core primitives**

- Input channel plus **buffer address** (`rsi` for `scanf("%d", &x)`).
- **First read** of that buffer.
- `cmp` → flag → conditional jump.
- Two successors with different verdict outputs.
- Annotated trace table first; pseudo-code second.

**Causal edges**

- Stripped binary → no `main` symbol → anchor on a *library* function whose name survives → `finish` lands you in the program's own code.
- Buffer address + `rbp` → stack offset → the whole-file `grep` finds the one compare.
- `cmp` equal → `ZF = 1` → `jne` not taken → success path; unequal → `ZF = 0` → `jne` taken → failure path.
- Both paths run `mov eax, 0` → exit status 0, so the verdict lives in the output.

**Boundary conditions**

- Test A and Test B are necessary but not sufficient. Rank the compares by pass-set size.
- Frame offsets and stack addresses vary by environment. The PIE-relative offsets and the `rbp − buffer` difference were stable in my runs.
- **[Unverified]** Debian 12 output wording and the "Easy as GDB" details were not run by me. Verify before relying on them.
- **Re-triage at 30 minutes with no decisive branch.** Dump the failure string's address with `objdump -s -j .rodata bbbbloat` (`Sorry` starts at `0x2023`), then `grep '# 2023' bbbbloat.s` to find the instruction that refers to it, then `grep '1583' bbbbloat.s` to find the jump that targets that block. Work backward from the message to the jump. Ghidra automates this navigation in ch05.

**Next:** ch05.it01, Ghidra Orientation: Import, Analyse, Navigate.

## Chapter 4 Synthesis: Stack, Calls and Calling Convention — Derived from a Live Trace

### Cross-Unit Mental Model Map

```mermaid
graph TD
    ARGS["Caller loads arguments: rdi, rsi, rdx, rcx, r8, r9"] --> CALL["call target"]
    CALL --> PUSHRET["Pushes next-instruction address: rsp falls by 8"]
    PUSHRET --> RIP["rip = target"]
    RIP --> PRO["Prologue: push rbp, mov rbp rsp, sub rsp N"]
    PRO --> LOC["Locals = offset plus size: negative from rbp at -O0, positive from rsp at -O2"]
    PUSHRET -->|"the slot is plain data, the CPU has no frame concept"| OVER["Overwritten slot means ret jumps elsewhere"]
    LOC --> LEAVE["leave: restore caller rbp, then ret"]
    LEAVE --> RET["ret: rip = top slot, rsp rises by 8"]
    RIP --> RAX["Callee returns its result in rax"]
    RAX --> CMP["cmp or test sets ZF"]
    LOC --> BUF["Input buffer is a slot: rsi = its address"]
    BUF --> FIRST["First read of the buffer finds the compare"]
    FIRST --> CMP
    CMP --> JNE{"jne taken?"}
    JNE -->|"ZF = 0, taken"| FAIL["Failure path and message"]
    JNE -->|"ZF = 1, not taken"| OK["Success path and message"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Option A | Option B | How to tell them apart / failure mode |
| --- | --- | --- | --- |
| `push` vs `pop` | `rsp ← rsp−8`, then store | load, then `rsp ← rsp+8` | The order of move and memory access flips. After `pop`, the old value is still in memory, so it is not erased. |
| `call` vs `ret` | Pushes the next instruction's address, then `rip = target` | `rip` = top slot, then `rsp ← rsp+8` | They are mirror images. `ret` trusts whatever sits in the top slot, so an overwritten slot redirects it. |
| rbp-anchored vs rsp-anchored frame | Starts `push rbp; mov rbp, rsp; sub rsp, N`. Locals are at negative offsets from `rbp`. | Starts with `sub rsp, N` and never mentions `rbp`. Locals are at positive offsets from `rsp`. | Check the first instructions before reading any `[rbp-…]`. Wrong anchor means wrong slot. |
| `break frame` vs `break *frame` | Skips the prologue | Stops on the first instruction | Use `break *frame` when you want to read the prologue itself. |
| Argument registers vs 32-bit stack arguments | `rdi, rsi, rdx, rcx, r8, r9`, with the result in `rax` | Pushed on the stack, with the caller cleaning up using `add esp, N` | Know the architecture before you look for arguments. In 64-bit, break on the `call` and run `x/s $rdi`, `x/s $rsi`. |
| Caller-saved vs callee-saved | `rax, rcx, rdx, rsi, rdi, r8–r11` can be clobbered by the callee | `rbx, rbp, r12–r15, rsp` must be preserved | If the caller needs a value after a call, it spills it to its frame and reloads it. Do not assume a caller-saved register survived. |
| `strcmp` sign vs magnitude | Sign is guaranteed: first minus second at the first difference | Magnitude depends on libc | Predict the sign, not the number. Swapping arguments flips the sign. |
| `jne` taken vs not taken | `ZF = 0` (unequal), so the jump is taken: failure path | `ZF = 1` (equal), so it falls through: success path | Both paths exit with status 0, so the verdict is in the output, not the exit code. |
| Necessary vs sufficient compare | A test with a huge pass-set, such as `>= 0` | A test with a tiny pass-set, such as `== 0x539` | Rank compares by pass-set size. The smallest one usually pins down the input. |
| Names vs offsets | `-g` debug sections hold variable names | Code holds only offset plus size | Never trust a name. Identify a slot by its first store and confirm it with `x/6gx $rsp`. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: One call, one frame.** Just before a `call`, `rsp = 0x7fffffffe870`. The callee begins `push rbp; mov rbp, rsp; sub rsp, 0x20`, then runs `mov DWORD PTR [rbp-0x4], 0x539`.  
> (a) At the end of those four instructions, what are `rsp` and `rbp`?  
> (b) At what address is the return address?  
> (c) At what address does the 4-byte local sit?  
> (d) You run `x/6gx $rsp`. Which quad holds the local, and is `0x539` in its low half or its high half?

> [!check]- Answer & Why  
> (a) `call` pushes the return address, so `rsp = …e868`. `push rbp` makes it `…e860`, and `mov rbp, rsp` gives `rbp = …e860`. `sub rsp, 0x20` makes `rsp = …e840`.
>
> (b) The return address is at `…e868`, which is `rbp+8`, just above the saved `rbp`. The frame below it is 8 + 0x20 = 0x28 bytes, and `e868 − 0x28 = e840` matches `rsp`.
>
> (c) The local is at `rbp−4 = …e85c`, covering `e85c–e85f`.
>
> (d) `x/6gx $rsp` shows quads at `e840, e848, e850, e858, e860, e868`, which is the whole frame including the return address. The local is in the quad at `e858`. Little-endian puts the highest address in the top bytes, so `0x539` is in the **high** half, like `0x00000539????????`. The low half is whatever was there before.

> [!question]  
> **Problem 2: Reading a call site.** Source: `if (strcmp(buf, "letmein") == 0) puts("OK"); else puts("NO");`. You break on the `call strcmp` instruction and the user typed `abc`.  
> (a) Which register holds `buf` and which holds `"letmein"`? What do `x/s $rdi` and `x/s $rsi` show?  
> (b) After the call, is `rax` positive, zero or negative? Can you predict the exact number?  
> (c) The next instructions are `test eax, eax; jne L_fail`. Is the jump taken, and what does the user see?  
> (d) The caller needs its loop counter after this call. Why shouldn't it keep it in `rcx`?

> [!check]- Answer & Why  
> (a) Source order becomes register order, so `rdi = buf` (shows `abc`) and `rsi = "letmein"`.
>
> (b) The first difference is `'a'` (0x61) against `'l'` (0x6c), so first minus second is **negative**. Only the sign is guaranteed. The exact magnitude depends on libc, so don't predict it.
>
> (c) `eax ≠ 0` means `ZF = 0`, so `jne` is **taken** and the program prints `NO`. The exit status is 0 on both paths, so the output is the verdict.
>
> (d) `rcx` is caller-saved, so `strcmp` may clobber it. The caller spills the counter into its frame (a negative `rbp` offset at `-O0`) and reloads it after the call.

> [!question]  
> **Problem 3: A tampered return slot.** At a `leave` instruction, `rbp = 0x7fffffffe860`. Memory holds `[e860] = 0x7fffffffe880` (the saved rbp) and `[e868] = 0x4011a6`. The original return address was `0x401234`, but an earlier overflow overwrote it with `0x4011a6`. Execution runs `leave; ret`.  
> (a) After `leave`, what are `rsp` and `rbp`?  
> (b) After `ret`, what are `rip` and `rsp`?  
> (c) Did the CPU notice that something was wrong?

> [!check]- Answer & Why  
> (a) `leave` sets `rsp = rbp = …e860`, then pops the saved `rbp`. That loads `rbp = 0x7fffffffe880` and makes `rsp = …e868`.
>
> (b) `ret` sets `rip = 0x4011a6` (the overwritten value) and `rsp = …e870`.
>
> (c) No. The CPU has no idea what a stack frame is. `ret` pops whatever is in the top slot, and the stack holds plain data.

> [!question]  
> **Problem 4: A stripped binary at a different optimisation level.** A friend's notes say "the input buffer is at `[rbp-0x14]`," copied from a previous binary. In your new stripped binary the function starts with `sub rsp, 0x18` and never touches `rbp`. You see `lea rsi, [rsp+0xc]` before a `scanf("%d", …)` call. Later you find two compares on that slot:
>
> - `cmp DWORD PTR [rsp+0xc], 0x0; jl L_fail`
> - `cmp DWORD PTR [rsp+0xc], 0x539; jne L_fail`
>
> (a) What is wrong with the borrowed note?  
> (b) How far above the return address is the buffer?  
> (c) Which compare actually pins down the input? What number should you type, and which path does it take?

> [!check]- Answer & Why  
> (a) There is no `push rbp`, so this is an rsp-anchored frame with locals at **positive** offsets. Offsets and layout aren't portable between builds, and a `[rbp-…]` read would be meaningless.
>
> (b) After the `call`, `rsp` points at the return address. `sub rsp, 0x18` claims 0x18 bytes just below it, so the return address is at `rsp+0x18`. The buffer at `rsp+0xc` is 0xc bytes below it (`0x18 − 0xc`). Confirm with `x/6gx $rsp`.
>
> (c) The `== 0x539` compare has a pass-set of one value. The `>= 0` compare passes nearly everything and is necessary but not sufficient. Type `1337` (`0x539`). `cmp` equal gives `ZF = 1`, `jne` is not taken, and the program reaches the success path.

### Novel Transfer Challenge

> [!question]  
> You meet a **32-bit x86** binary you have never seen. All you know from this chapter is that 32-bit code pushes arguments and the caller cleans them up. Before the first instruction below, `esp = 0xffffd0a0`. Each `push` and `call` moves `esp` by 4, because slots are 4 bytes wide here.
>
> 
>
```
push 0x804a008
push eax
call strcmp
add  esp, 8
test eax, eax
jne  L_fail
```
>
> (a) What is `esp` after each of the two pushes, and just after the `call` (at the callee's first instruction)?  
> (b) Inside the callee, where are the return address and the two arguments relative to `esp`? Which argument is the **first** one, `0x804a008` or `eax`?  
> (c) You want to see both strings. Where do you break, and what do you run?  
> (d) What do `ret` and `add esp, 8` do to `esp`, and is the pushed data erased?  
> (e) Which parts of your 64-bit model carried over unchanged, and which parts had to change?

> [!check]- Answer & Why  
> This is derived from the rules above, not from a live gdb run. Check it in your own session.
>
> (a) After `push 0x804a008`, `esp = 0xffffd09c`. After `push eax`, `esp = 0xffffd098`. The `call` pushes the return address, so `esp = 0xffffd094`.
>
> (b) The return address is at `[esp]`. `[esp+4]` is the argument pushed last (`eax`), and `[esp+8]` is the argument pushed first (`0x804a008`). Pushes go right to left, so the last push is the **first** argument. That makes `eax` the first argument and `0x804a008` the second.
>
> (c) Break on the `call` instruction, not inside the callee. Run `x/2wx $esp` to see the two pointers, then `x/s` on each pointer value. This is the same "break on the call" habit as `x/s $rdi` and `x/s $rsi`, with the stack standing in for the registers.
>
> (d) `ret` pops the return address, so `esp = 0xffffd098`. `add esp, 8` then makes `esp = 0xffffd0a0`, back to where it started. Nothing is erased. The values stay in memory, and only `esp` moved, just like a `pop` leaving the old value behind.
>
> (e) **Carried over:** `call` pushes the next instruction's address and `ret` pops it, the stack grows toward lower addresses, and the prologue and epilogue idea still holds. `strcmp` still returns a sign, so `jne` is taken when `eax ≠ 0` (failure). **Changed:** arguments travel on the stack instead of in registers, the stack pointer is `esp` and moves by 4, and the caller cleans up with `add esp, N`.


# Static Analysis: The Disassembler and Decompiler as Accelerators

## Ghidra Orientation: Import, Analyse, Navigate

## Ghidra Orientation: Import, Analyse, Navigate

### Advance Organizer

**Goal.** Take a binary you already traced in gdb, load it into Ghidra, and land on the same verdict branch in the Listing window. You do this by converting the gdb address, not by hunting. A match is confirmed when the instruction bytes agree.

**Prerequisite refresher.** In ch04.it04 you followed a flag check from the input buffer to the instruction that separates success from failure, and wrote it up as an annotated trace. That trace is your ground truth here, and Ghidra has to agree with it.

**Four new things:**

1. Project, import and auto-analysis.
2. Three reading windows: Listing, Symbol Tree, Defined Strings.
3. Function Graph.
4. Cross-references (xrefs): "who points at this address?"

**Use this when** you have an unfamiliar ELF and want to read it at leisure instead of single-stepping.

**Artifact.** picoCTF 2022 *Bbbbloat*, a retired Reverse Engineering challenge (300 pts, practice gym challenge 255). You run it, it asks `What's my favorite number?`, and it prints a flag line if you answer correctly. Download the file `bbbbloat` into `~/ctf/bbbbloat/` on the host.

**Timebox for a novice: 60 minutes.**

| Phase | Budget |
| --- | --- |
| Install and launch Ghidra | 20 min |
| Import and analyse | 10 min |
| Navigate and confirm | 20 min |
| Decompiler cross-check and notes | 10 min |

**Stop and re-triage if:**

- The JDK or launch is still failing at 20 minutes. Switch to Cutter or radare2 (free alternatives, labelled as such below), or use the pinned container from your course kit.
- Analysis runs past 10 minutes on a binary this small. Re-check `file`: wrong format or architecture is the usual cause.

> **Provenance of numbers.** Addresses and values marked *(public)* come from published writeups. Values marked *(derived)* are arithmetic done in this unit. This unit did not execute the binary, so it shows no invented GUI or gdb output. Where a line says **record yours**, paste your real output into your notes.

> [!question] Entry Prediction  
> Your ch04.it04 trace says a function starts at runtime address `0x555555555307`. You press `G` (Go To) in Ghidra and type exactly that. What happens, and why? Then give the address you should type instead, if the Ghidra address of the same function is `0x00101307`.

> [!check]- Answer & Why  
> Ghidra rejects or ignores it, because nothing in its project sits at `0x555555555307`. Ghidra shows a PIE ELF as if loaded at a fixed, tidy base, `0x00100000` by default. gdb shows where the kernel actually placed it this run, typically `0x555555554000` when gdb has switched ASLR off. Both views use the same file offset: `0x555555555307 − 0x555555554000 = 0x1307`, and `0x100000 + 0x1307 = 0x101307`. So you type `0x00101307`. This is the load-base arithmetic from ch02.it02 used in the other direction.

### Conceptual Why + Worked Example

#### Why these windows

Each Ghidra window answers one question that you previously answered with a gdb or shell command. Pair them so nothing is mysterious.

| Ghidra window | Question it answers | Old tool it replaces |
| --- | --- | --- |
| **Listing** (centre) | What bytes and instructions are at address A? | `x/6xb` + `x/3i` |
| **Symbol Tree** (left) | Which names did analysis find: functions, imports? | `readelf`, `info functions` |
| **Defined Strings** (Window menu) | Which text constants exist, and at what address? | `strings -n` (but with addresses) |
| **Function Graph** (Window menu) | How do the jumps inside one function connect? | stepping with `stepi` |
| **References** (`Ctrl+Shift+F`; the `XREF` lines in the Listing) | Which instructions point at this address? | nothing static; gdb only tells you who touched it this run |

Auto-analysis is Ghidra's pass that decodes instructions, guesses where functions start and end, and attaches names. That makes the Listing a **decoding result**, not the file itself. The bytes are the truth. Everything else is Ghidra's reading of them, and your gdb trace is how you check that reading.

```mermaid
flowchart LR
  A["gdb trace: runtime address of the verdict branch"] -->|"subtract runtime base from info proc mappings"| B["file offset"]
  B -->|"add Ghidra image base 0x100000"| C["Ghidra address"]
  C -->|"G key"| D["Listing"]
  D --> E{"bytes equal x/6xb from gdb?"}
  E -->|yes| F["Function Graph, then xrefs, then decompiler last"]
  E -->|no| G["re-read base, check for ?? bytes"]
```

#### Worked example: Step 0, install the pinned Ghidra

Ghidra is a GUI program, so install it on your host, not in the headless container. The pin is 11.4.2, per the course plan. Ghidra 11.4 requires at minimum JDK 21 to run. Your course notes say "JDK 17+". That was true for 11.0, which required JDK 17, but it is too old for the pinned version. Current Ghidra has moved on; the 12.1 install guide asks for Java 25. These windows work the same way in later versions *[Inference]*. [Ghidra: NSA Reverse Engineering Software +2](https://ghidradocs.com/11.4_PUBLIC/docs/WhatsNew.html)

**Safety.** The Ghidra repository's README warns that certain versions have known security vulnerabilities. 11.4.2 is older than current releases. Open only retired, public challenge binaries in it, and do so inside a disposable VM. [github](https://github.com/NationalSecurityAgency/ghidra)

```bash
# Host: Debian 12 (bookworm) desktop or VM (any OS works; the zip is multi-platform)
# Package: ghidra_11.4.2_PUBLIC_20250826.zip, GitHub release tag Ghidra_11.4.2_build (Apache-2.0)
# JDK: Temurin 21 LTS from adoptium.net/temurin/releases (named in Ghidra's install guide)
mkdir -p ~/tools && cd ~/tools
curl -LO https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.4.2_build/ghidra_11.4.2_PUBLIC_20250826.zip
echo "795a02076af16257bd6f3f4736c4fc152ce9ff1f95df35cd47e2adc086e037a6  ghidra_11.4.2_PUBLIC_20250826.zip" | sha256sum -c -
unzip ghidra_11.4.2_PUBLIC_20250826.zip
java -version
./ghidra_11.4.2_PUBLIC/ghidraRun
```

- **Expected output:** `ghidra_11.4.2_PUBLIC_20250826.zip: OK` from `sha256sum -c`, which is the tool's standard format for a match. The hash comes from the FreeBSD ports distinfo entry for this exact zip. The first line of `java -version` should begin `openjdk version "21`. [freebsd](https://lists.freebsd.org/archives/dev-commits-ports-all/2026-February/191946.html)
- **Record yours:** the full `java -version` output and the Ghidra window title.

#### Step 1: Import

Choose `File → New Project… → Non-Shared Project`, and name it `ch05`. Drag `bbbbloat` into the project window, or use `File → Import File…`.

- **Decision:** accept the loader's proposal. It should read *Executable and Linkable Format (ELF)*, with language `x86:LE:64:default` and compiler `gcc`.
- **Rejected alternative:** the *Raw Binary* format. It throws away the section table and the image base, which are exactly what Step 4 relies on.
- **Record yours:** the format and language lines on the import summary.

#### Step 2: Auto-analyse

Double-click the imported file to open the CodeBrowser (the main working window). When it asks "Analyze now?", answer Yes and leave the default analyzers ticked. Watch the progress bar at the bottom right.

- **Decision:** defaults only.
- **Rejected alternative:** ticking every optional analyzer. It is slower and makes more guesses, and you only need orientation here.
- **Stop and re-triage:** at 10 minutes.

#### Step 3: Read the image base

Open `Window → Memory Map` and read the lowest value in the Start column. Expect `0x00100000`. A public writeup shows the check living in a function Ghidra names `FUN_00101307`, which is consistent with a base of `0x100000` plus offset `0x1307` *[Inference]*. `FUN_` is the prefix Ghidra gives a function it has no name for. [ctftime](https://ctftime.org/writeup/32824)

#### Step 4: Convert the trace address

$$
A_\text{ghidra} = A_\text{gdb} - B_\text{gdb} + \texttt{0x100000}
$$

Read $B_\text{gdb}$ from the first mapping of the binary in `info proc mappings`. Don't assume it. The public numbers below show the arithmetic:

| Quantity | Value | Source |
| --- | --- | --- |
| Function label in Ghidra | `0x00101307` | public |
| Offset from image start | `0x1307` | derived: `0x101307 − 0x100000` |
| Expected gdb address (base `0x555555554000`) | `0x555555555307` | derived |
| A branch target seen in gdb | `0x555555555583` | public: a writeup quotes a `jne` to this address |
| Its offset | `0x1583` | derived |
| Expected Ghidra address | `0x00101583` | derived |
| Distance past function start | `0x27c` = 636 bytes | derived sanity check: the target falls inside the function [scrapbox](https://scrapbox.io/cist-it/Bbbbloat) |

In Ghidra, press `G`, type `00101583`, and press Enter. The Listing should jump there.

#### Step 5: Confirm with bytes, not with hope

In gdb, run `x/6xb ADDR` at the runtime address. In the Listing, read the bytes column at the converted address. All six bytes must match, and the mnemonic must be a plausible jump.

- **If the Listing shows `??` or plain data at that address:** analysis decoded it wrongly. Click the address and press `D` (Disassemble). This is the "disassembly can be wrong" lesson from ch03, now seen in a GUI.
- **Record yours:** both byte strings, side by side.

> **Failed path (named hypothesis).**  
> **H1:** "Ghidra says `0x00101307`, so `break *0x101307` in gdb stops at the function."  
> **Evidence that kills it:** after `run`, gdb typically refuses to insert the breakpoint, with a message of the form *Cannot insert breakpoint 1. Cannot access memory at address 0x101307* *[Unverified exact wording]*. `info proc mappings` shows nothing mapped there.  
> **Misconception corrected:** Ghidra's output is not the process's address space. It is a static, rebased view of the file. The file offset is the shared coordinate.  
> **H2:** "The decompiler shows a compare with a constant, so rename this function `check_flag`."  
> **Kill test:** a name is a claim, so it must predict something in your trace.
>
> - The verdict branch from your ch04 trace, once converted, must land inside this function. In the *Bbbbloat* numbers above, it does, at +636 bytes.
> - If it doesn't, the name is falsified. Don't keep it.
> - Put the evidence in an end-of-line comment (`;`) next to the branch before you rename anything (`L`).

#### Step 6: Function Graph

Click inside the function and open `Window → Function Graph`. It cuts the same instructions into boxes. A box ends wherever the path can split, and arrows are jumps. The verdict instruction sits at the end of a box with two outgoing arrows, one for jump taken and one for fall-through. Read the mnemonic (`jz`, `jne`, and so on) to know which is which. Don't rely on arrow colours.

#### Step 7: One hop of xrefs

Select the function's label at its entry and press `Ctrl+Shift+F`. Each row shows a *From* location and a reference type letter. The usual letters are `c` for call, `j` for jump, `R` for read, `W` for write, and `*` for other data references *[Unverified: hover the letter to confirm in your build]*. Record one hop and stop. If the only xref is a `*` from a function named `entry`, that is the subject of ch05.it02, so don't chase it yet.

#### Step 8: Decompiler last, as a cross-check only

Open the Decompile window only now, after the annotated trace exists. The public writeup shows the decompiler producing a signature of `undefined8 FUN_00101307(void)` and a check against `0x86187`, which is 549255, so typing 549255 prints the flag line. Notice that both the name `FUN_00101307` and the return type `undefined8` are Ghidra's guesses, not recovered source. [ctftime](https://ctftime.org/writeup/32824)

A decompiled line is accepted only when it agrees with your trace on three things: the constant, the branch polarity, and where the input lands. Verify the constant yourself: $\texttt{0x86187} = 8\cdot65536 + 24967 = 549255$.

### Faded Example

Same technique, a different anchor. You are given the *Bbbbloat* branch target from a public writeup, `0x555555555583`, with gdb base `0x555555554000`. Fill the blanks.

| Step | Your work |
| --- | --- |
| 1. File offset = target − base | `0x____` |
| 2. Ghidra address = offset + `0x100000` | `0x00______` |
| 3. Which key and window? | ______ |
| 4. What do you compare to avoid a misaligned decode? | ______ |
| 5. What should the Function Graph show for a verdict instruction? | ______ |

> [!question] Complete the five rows, then open the answer to check.

> [!check]- Answer & Why
>
> 1. `0x1583`. The base cancels the high digits, leaving the offset into the file.
> 2. `0x00101583`. The `0x100000` is Ghidra's default PIE base. Ghidra shows PIE ELFs rebased there, which is why the formula adds it.
> 3. `G` (Go To) in the Listing. Navigation by address is the cheapest anchor, because your trace already gave you the exact address.
> 4. The raw bytes from `x/6xb` at the runtime address against the Listing's bytes column. Bytes are the ground truth, and a mnemonic is only Ghidra's decoding.
> 5. Two outgoing arrows from the box that ends in that conditional jump. A verdict branch is a split, with success on one side and failure on the other.

### Boundary Conditions & Failure Modes

- **Non-PIE binary.** Ghidra uses the link-time address (for example `0x400000`), and gdb shows the same one. Skip the subtraction. Confirm with `info proc mappings`.
- **ASLR left on in gdb.** $B_\text{gdb}$ changes every run, so re-read it each run. Never carry an address between sessions.
- **Wrong language on import.** Garbage instructions or a stalled analysis usually means the format guess was wrong. Re-run `file` and re-import.
- **Libraries.** libc's code is not in your project. Calls show up as imports in the Symbol Tree, and their addresses in gdb will not convert.
- **Obfuscated or unusual code.** Analysis can mis-split functions, so your trace remains the authority.
- **Tool budget.** If Ghidra is unavailable, Cutter (free GUI) or radare2 (free CLI) offer the same listing-and-xref workflow. The address arithmetic is identical, but their default image bases and menus differ.

### Exit Check (Unassisted Problem & Transfer)

> [!question] **Part A, unassisted.** Take the binary you traced in ch04.it04.
>
> 1. Import and analyse it in Ghidra 11.4.2.
> 2. Take your trace's verdict-branch address and base from `info proc mappings`, convert it, and use `G` to land on it.
> 3. Confirm the match with bytes, then write one `;` comment naming the evidence.
>
> Do this within the 60-minute box, and record your own output.
>
> **Part B, transfer.** Two cases, both exercise values, not captured output.
>
> 1. A non-PIE ELF: gdb shows a function at `0x401136`. What do you type into `G`?
> 2. A PIE ELF run with ASLR on. `info proc mappings` shows its first mapping starting at `0x560000000000`, and Ghidra shows a verdict branch at `0x00101583`. What runtime address do you break on?

> [!check]- Answer & Why  
> **Part A.** Success means the converted address lands on a conditional jump, the six bytes agree with `x/6xb`, and the branch lies inside one function. If the bytes differ, re-read the base. If the Listing shows `??`, press `D`. Rename only if your trace-based test passes.
>
> **Part B1.** `0x00401136`, with no arithmetic. Non-PIE images aren't rebased, so gdb and Ghidra agree. Verify against the Memory Map and `info proc mappings`.
>
> **Part B2.** Offset = `0x101583 − 0x100000 = 0x1583`. Runtime address = `0x560000000000 + 0x1583 = 0x560000001583`. The offset is the same on every run, but the base moves, so you re-read it each session.

### Retention Anchors

**Decision triggers**

- Have a gdb address and need Ghidra? Convert, then `G`.
- Need to know who points at an address? `Ctrl+Shift+F`, one hop.
- Landed on `??`? Press `D`, then compare bytes.
- Tempted to rename from the decompiled look? Write the trace evidence first.
- Tool trouble past 20 minutes? Switch to Cutter or radare2.

**Invariants**

- The file offset is the shared coordinate between gdb and Ghidra.
- Ghidra's Listing is a decoding of the bytes. Bytes beat names.
- The trace is the source of truth, and the decompiler is a hypothesis to check against it.

**Error traps**

- Typing Ghidra addresses into gdb, or the reverse.
- Trusting an old base after a new run.
- Trusting the `FUN_` name or `undefined8` type as if they were source.

**Next:** ch05.it02, Finding main in a Stripped Binary.

## Finding main in a Stripped Binary

## Finding main in a Stripped Binary

### Advance Organizer

**Goal.** Given a stripped x86-64 Linux executable, find the address where the program's own logic starts (`main`). Do it twice, in `gdb` first and then in Ghidra. Then give that function a name and argument types based on what you observed.

**Prerequisites (one-line refreshers).**

- *ch04.it03:* the first six integer arguments of a call travel in `rdi, rsi, rdx, rcx, r8, r9`, in that order.
- *ch05.it01:* Ghidra turns a file into a project, runs auto-analysis, and lets you move around with the Symbol Tree, the Listing, and cross-references.

**When this procedure applies.**

- `file` says *stripped*, and `nm` or `break main` finds nothing.
- You need a starting point before any other reading.

**Timebox (novice).** 40 minutes in total. **Stop and re-triage if** you have no candidate for `main` after 15 minutes. Then break at the entry point, single-step to the first `call`, and read the registers. If the entry bytes look nothing like the startup code below (no `call`, or no `__libc_start_main`), suspect a packed or non-glibc binary. Go back to `file` and `strings -n` before spending more time.

**Provenance of everything below.**

| Item | Value |
| --- | --- |
| Artifact | AlexCTF 2017 (Feb 2017), challenge **RE2** (retired). File `re2`, 10720 bytes |
| Archive | `HackThisCode/CTF-Writeups`, path `2017/AlexCTF/RE2-C++-is-awesome/re2`, commit `d9a63fb11838d9be61953d9dc927b4b5fdf4e50e` |
| SHA-256 | `5294e214a30f129c3b70b9c13edce6bed89a336b6dd3cbff3cb36cf2076cc6ab` |
| `file` | `ELF 64-bit LSB executable, x86-64 … dynamically linked … stripped` |
| Observed on | Ubuntu 24.04.5 build sandbox, `gdb` 15.1, `objdump` (binutils) 2.42, Ghidra 11.3.2 (build 20250415) on OpenJDK 21 `[Verified]` |
| Course image | Debian 12. `docker run --rm -it -v "$PWD":/ctf -w /ctf debian:12`, then `apt-get update && apt-get install -y gdb binutils file` |

The addresses in this unit come from the file, which is not PIE, so they are the same on every machine. Stack addresses vary by environment. `[Unverified]` Debian 12's `gdb` (13.x) prints the same values for the file-fixed addresses. This is expected but I did not run it there.

> [!question] Entry Prediction  
> `nm re2` will say there are no symbols, so nothing is named `main`. Predict two things before you open the answer.
>
> 1. When the process starts, does the CPU's first instruction belong to `main`? If not, where does execution begin?
> 2. Name one fact that survives stripping and could still lead you to `main`.
>
> > [!check]- Answer & Why
> >
> > 1. No. Execution begins at the **entry point** stored in the ELF header (`readelf -h` prints it; here `0x400a60`). That is a small startup stub, conventionally named `_start`. Its job is to set up registers and hand control to the C library, which later calls `main`.
> > 2. The program must still ask the C library to start it. The name `__libc_start_main` survives stripping because the dynamic loader resolves it by name at load time. The *first argument* of that call is the address of `main`. You find `main` by reading one call site, not by guessing.

### Conceptual Why + Worked Example

**Why this works.** A C program does not begin at `main`. The C library starts the process, prepares things such as `argc` and `argv`, and then calls your `main`. The compiler therefore writes the stub at the entry point that calls `__libc_start_main(main, argc, argv, …)`. By the calling convention, the address of `main` must be in `rdi` right before that `call`. Stripping removes names from the file. It cannot remove the instruction that loads `rdi`, because the program would not start without it.

This is the shape of the startup chain:

<svg xmlns="http://www.w3.org/2000/svg" width="100%" viewBox="0 0 680 250" role="img" style="max-width:680px">  
<title>(svg_diagram) Startup chain on a stripped x86-64 ELF: entry stub loads rdi with the address of main, then calls __libc_start_main, which calls main</title>  
<desc>Three boxes left to right. The entry stub at the ELF entry point sets rdi to main's address, rsi to argc, rdx to argv. It calls __libc_start_main in libc. libc calls main(argc, argv).</desc>  
<g fill="none" stroke="currentColor" stroke-width="1.5" font-family="monospace" font-size="12">  
<rect x="10" y="40" width="190" height="130" rx="4" />  
<rect x="250" y="40" width="190" height="130" rx="4" />  
<rect x="490" y="40" width="180" height="130" rx="4" />  
<line x1="200" y1="105" x2="248" y2="105" marker-end="url(#a)" />  
<line x1="440" y1="105" x2="488" y2="105" marker-end="url(#a)" />  
</g>  
<g fill="currentColor" font-family="monospace" font-size="12">  
<text x="20" y="30" font-weight="bold">1. entry stub (0x400a60)</text>  
<text x="20" y="64">rdi = 0x400b89 (main)</text>  
<text x="20" y="84">rsi = argc (popped)</text>  
<text x="20" y="104">rdx = argv</text>  
<text x="20" y="124">rcx = 0x400dc0 r8 = 0x400e30</text>  
<text x="20" y="150">call [0x601ff8]</text>  
<text x="260" y="30" font-weight="bold">2. libc (not in the file)</text>  
<text x="260" y="64">__libc_start_main</text>  
<text x="260" y="84">uses rdi as a function</text>  
<text x="260" y="104">pointer and calls it</text>  
<text x="260" y="150">never returns here</text>  
<text x="500" y="30" font-weight="bold">3. main (0x400b89)</text>  
<text x="500" y="64">edi = argc = 2</text>  
<text x="500" y="84">rsi = argv (pointer)</text>  
<text x="500" y="104">program logic starts</text>  
<text x="500" y="124">here</text>  
<text x="20" y="215">The one fact to extract: the value in rdi at the call. Everything else is setup.</text>  
</g>  
</svg>

#### Worked example, part 1: the entry stub as an annotated trace

Static view first. Container image `debian:12`, package `binutils`:

```bash
readelf -h re2 | grep Entry
objdump -d -M intel --start-address=0x400a60 --stop-address=0x400a90 re2
```

Observed `[Verified]`: `Entry point address: 0x400a60`, then the instructions below. The right-hand column is my line-by-line reading. Read the first seven rows once and move on. The row that matters is the highlighted one.

| Address | Instruction | What it does and why it is there |
| --- | --- | --- |
| `400a60` | `xor ebp,ebp` | Zeroing idiom. Clears `rbp` so stack-frame walkers know this is the outermost frame. Not needed to find `main`. |
| `400a62` | `mov r9,rdx` | Saves `rdx`, which the loader fills with a cleanup routine. It becomes the 6th argument (`r9`). Ignore. |
| `400a65` | `pop rsi` | Pops the top of the stack into `rsi`. At process start the top of the stack holds `argc`. So `rsi = argc` (this is the 2nd argument). |
| `400a66` | `mov rdx,rsp` | `rsp` now points just past `argc`, at the array of argument pointers. So `rdx = argv` (3rd argument). |
| `400a69` | `and rsp,0xfffffffffffffff0` | Rounds the stack pointer down to a multiple of 16, as the calling convention requires. Ignore. |
| `400a6d`, `400a6e` | `push rax` / `push rsp` | Two stack pushes (padding, then an extra argument for libc). Ignore. |
| `400a6f` | `mov r8,0x400e30` | 5th argument: the address of a startup-cleanup helper. |
| `400a76` | `mov rcx,0x400dc0` | 4th argument: the address of a startup-init helper. |
| **`400a7d`** | **`mov rdi,0x400b89`** | **1st argument = the address of `main`.** |
| `400a84` | `call [rip+0x20156e] # 601ff8` | Indirect call through a pointer slot at `0x601ff8`. The loader fills that slot with the real library function. |
| `400a8a` | `hlt` | A crash-if-reached guard. `[Unverified in this binary]` standard glibc behaviour is that `__libc_start_main` never returns. |

Check which function the slot at `0x601ff8` points to:

```bash
readelf -r re2 | grep 601ff8
```

Observed `[Verified]`: `000000601ff8 … R_X86_64_GLOB_DAT … __libc_start_main@GLIBC_2.2.5 + 0`.

> **Alternatives rejected, and why.**
>
> - `break main` in `gdb` was tried first and fails (below).
> - `strings` shows messages but not where code starts.
> - Reading the whole file from the top wastes the timebox. The startup stub is 43 bytes and always has the same shape.
> - `objdump` alone gives only the static claim "`rdi` is loaded with `0x400b89`". The next section confirms it by running the program.

### Worked Example, part 2: confirm in gdb, then repeat in Ghidra

Container `debian:12`, package `gdb`. Interactive session (the commands are the same ones used to capture the output below):

```gdb
$ gdb -q ./re2
(gdb) set disassembly-flavor intel
(gdb) break main
(gdb) info files
(gdb) break *0x400a84
(gdb) run ALEXCTF
(gdb) info registers rdi rsi rcx r8
(gdb) x/3i $rdi
```

Observed `[Verified]`:

- `break main` prints `Function "main" not defined.` (the failed first attempt: there is no symbol).
- `info files` prints `Entry point: 0x400a60`.
- At the breakpoint (just before the call executes): `rdi 0x400b89`, `rsi 0x2`, `rcx 0x400dc0`, `r8 0x400e30`.
- `x/3i $rdi` prints `push rbp`, `mov rbp,rsp`, `push rbx`, which is a function-frame setup.

`rsi = 2` fits the trace: one argument (`ALEXCTF`) plus the program name makes `argc = 2`. Now prove that `0x400b89` is `main`, not just *something* libc calls. Stop at its first instruction and read the arguments:

```gdb
(gdb) break *0x400b89
(gdb) continue
(gdb) info registers rdi rsi
(gdb) x/s *(char**)($rsi+8)
```

`*(char**)($rsi+8)` reads the 8-byte pointer at `rsi + 8`. That is argv[1], the second pointer in the array. Observed `[Verified]`: `rdi 0x2`, `rsi` is a stack address (varies per machine), and `x/s` prints `"ALEXCTF"`. At `0x400b89` the registers hold `argc` and `argv`. That is exactly what `main` receives.

**Then Ghidra** (11.3.2, JDK 21 here; the unit's pin is "11.x, JDK 17+").

- Import `re2` and run auto-analysis.
- In the Symbol Tree, open `entry` (the entry point).
- Read the call to `__libc_start_main` and note its first argument.

Ghidra's decompiled `entry`, with its generated names, `[Verified]` (headless run):

```text
(*(code *)PTR___libc_start_main_00601ff8)
          (FUN_00400b89,param_2,&stack0x00000008,FUN_00400dc0,FUN_00400e30,param_1,auStack_8);
```

The first argument is `FUN_00400b89`, the same `0x400b89`. Ghidra did **not** name it `main` on this file. It calls it `FUN_` plus its address.

### Recovering function boundaries and naming from observation

**Boundaries.** A function's start is a place something *refers to*: an entry point, a call target, or an address stored as data. Ghidra's recovered list for `re2` includes `0x400b89` (size 301 bytes) and also exactly the addresses sitting in `rcx` and `r8` (`FUN_00400dc0`, size 101, and `FUN_00400e30`, size 2) `[Verified]`. `[Inference]` it found them because the entry code references them. The 301 matches the size radare2 reports for `main` in a public write-up of the same binary `[Verified in write-up text; not re-run by me]`.

A prologue pattern is a weaker clue. The `push rbp; mov rbp,rsp` pattern at `0x400b89` fits, but at `-O2` the frame pointer may be omitted. References beat patterns.

**Naming and retyping.** Rename and retype only from *observed* facts. You saw `rdi = 2`, which is an integer count, and `rsi` pointing at an array of string pointers. So in Ghidra, right-click the function and choose *Edit Function Signature*. Set `int main(int argc, char **argv)`. (A rename hotkey, `L`, exists in the Decompiler `[Unverified in the GUI]`.)

Before, `[Verified]`: `undefined8 FUN_00400b89(int param_1,undefined8 *param_2)`. After, `[Verified]` (applied by a script; in the GUI you type the prototype): `int main(int argc,char **argv)`. The decompiled `entry` then shows `main` as its first argument.

> [!question] Failed path: "_start is the program"  
> A tempting hypothesis: the entry point is where the program logic begins, so read `0x400a60` for the flag check. Using only the trace above, find one piece of evidence that kills it.
>
> > [!check]- Answer & Why  
> > The entire stub from `400a60` to `400a8a` contains no comparison against input, no string address, and ends in `call` then `hlt`. It only moves registers and calls libc. The first comparison on user input is at `0x400b99` (`cmp DWORD PTR [rbp-0x64],0x2`, inside `0x400b89`). `[Verified]` The misconception it corrects is "no symbols means no way to know where the program begins". The entry point is in the ELF header and the call to `__libc_start_main` survives stripping.

### Faded Example

You have the first nine instructions of `main` (`[Verified]` objdump):

```text
400b89: push rbp
400b8a: mov  rbp,rsp
400b8d: push rbx
400b8e: sub  rsp,0x68
400b92: mov  DWORD PTR [rbp-0x64],edi
400b95: mov  QWORD PTR [rbp-0x70],rsi
400b99: cmp  DWORD PTR [rbp-0x64],0x2
400b9d: je   400bd7
400b9f: mov  rax,QWORD PTR [rbp-0x70]
```

Fill in the blanks, then run `./re2` with **no** arguments and compare.

1. `edi` holds ____, which `400b92` stores in the slot at `rbp-____`.
2. `rsi` holds ____, which `400b95` stores at `rbp-____`.
3. With no arguments, `cmp` compares ____ with ____, so `ZF` is ____ and `je` is ____.
4. Predict what the program does on that path.

> [!question] Fill in, then open the answer
>
> > [!check]- Answer & Why
> >
> > 1. `edi` holds `argc`; it goes to the slot `rbp-0x64`.
> > 2. `rsi` holds `argv`; it goes to `rbp-0x70`. These two lines are the "arguments" you confirmed in `gdb`.
> > 3. `argc = 1` is compared with `2`. They differ, so `ZF = 0` and `je` is **not taken**. The program falls through to `400b9f`.
> > 4. It takes the path that loads `argv[0]` (`mov rax,[rbp-0x70]`, then `mov rbx,[rax]`) and uses a string at `0x400f09`. Observed `[Verified]`: `x/s 0x400f09` prints `"Usage: "`, and running `./re2` prints `Usage: ./re2 flag`.

### Boundary Conditions & Failure Modes

- **PIE binaries.** The address in the file is an *offset*; the runtime address is `base + offset`. `break *0x1a0f` before `run` failed on my PIE test file with `Cannot access memory at address 0x1a0f` `[Verified]`. See the Exit Check.
- **`objdump` invents labels.** In this stripped file it printed the jump target `400bd7` as `<_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE5beginEv@plt+0x187>` `[Verified]`. That is the nearest *known* symbol plus an offset, not a function. Do not trust labels in a stripped binary.
- **Do not trust one pattern.** A frame-setup prologue is a hint; the reference from the entry stub is the evidence.
- **Exit status does not decide here.** `./re2`, `./re2 ALEXCTF`, and `./re2 zzz` all returned `0` `[Verified]`, so `echo $?` could not separate success from failure in this file.
- **Non-glibc or packed files.** If the entry code has no `__libc_start_main` call, re-triage (see the timebox).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: find main in a PIE binary  
> In your `debian:12` container, copy `/usr/bin/true` to a working directory. It is a stripped PIE binary. Using only the recipe above, find the address of `main`, then show it is `main` by reading its first-instruction registers. Notes: `starti` is a `gdb` command that runs the program and stops at its very first instruction. `readelf -h` and `info proc mappings` will help. Self-check (offset-independent): at your breakpoint, `rdi` is `1` and `x/s *(char**)$rsi` prints the path you ran.
>
> > [!check]- Answer & Why  
> > Observed on Ubuntu 24.04, `coreutils 9.4-3ubuntu6.3` `[Verified]`; Debian 12 has a different build, so **your offsets will differ** `[Unverified]`:
> >
> > - `readelf -h`: entry offset `0x19f0`.
> > - The stub is the same shape, but `rdi` is set with `lea rdi,[rip+0xfffffffffffffa81]` at offset `0x1a08`. The next instruction is at `0x1a0f`, so the target is `0x1a0f - 0x57f = 0x1490` (that is what `objdump` shows in its `#` comment).
> > - `break *0x1a0f` before `run` fails. After `starti`, `gdb` stopped at `_start` in `/lib64/ld-linux-x86-64.so.2`, the loader's own start, not the program's. `info proc mappings` shows the program's base `0x555555554000` (ASLR is off under `gdb`). Break at `base + 0x1a0f`; there `info registers rdi` shows `0x555555555490`.
> > - `break *$rdi`, `continue`: `rdi 0x1`, and `x/s *(char**)$rsi` shows the path. That confirms `main`.  
> >   The recipe is the same: the stub's `rdi` argument at the `__libc_start_main` call. The only change is that `lea` with `rip` replaces a fixed address.

> [!question] Transfer: a listing you did not run  
> This is the end of a startup stub from a retired CTF binary, NahamCon CTF 2020 "Dangerous", copied from a public write-up's listing `[Unverified: I did not run it; labels removed]`:
>
> 
>
```text
401101: push rax
401102: push rsp
401103: mov  r8,0x4013e0
40110a: mov  rcx,0x401370
401111: mov  rdi,0x4011d6
401118: call qword [0x403ff0]
40111e: hlt
```
>
> What is the address of `main`? What are `rcx` and `r8`? What should you check about the slot `0x403ff0`, and with which command?
>
> > [!check]- Answer & Why  
> > `main` is `0x4011d6` (`rdi`). `rcx = 0x401370` and `r8 = 0x4013e0` are the init and cleanup helpers, not `main`. Run `readelf -r <file> | grep 403ff0` and expect a relocation naming `__libc_start_main`. If it names something else, this is not a glibc startup stub; re-triage. The write-up says this binary is non-PIE, so the addresses are the runtime ones.

### Retention Anchors

**Decision triggers**

- *Stripped, no `main`:* read the entry stub and take the `rdi` value at the `__libc_start_main` call.
- *PIE:* offset is `base + offset`. Find the base with `info proc mappings`.
- *Unsure it is `main`:* stop at it and check `argc` and `argv`.

**Invariants**

- The entry point is not `main`.
- `rdi` at the call is the address of `main`; `rsi` is `argc`, `rdx` is `argv`.
- A name you give in Ghidra must come from something you observed.

**Error traps**

- Reading `_start` for program logic.
- Trusting `objdump` labels or a prologue pattern alone.
- Using `echo $?` as the verdict when it never changed.

*Next:* ch05.it03, backward slicing from the failure string.

## Backward Slicing from the Failure String

## Backward Slicing from the Failure String

### Advance Organizer

**Goal.** Start from the message a program prints when you are wrong, and work *backwards* until you can say, in four lines, what the program compares and where each side of the comparison comes from. Then confirm that summary with one gdb breakpoint.

**Prerequisites (one-sentence refreshers).**

- ch05.it02: in a stripped binary you find `main` by reading the first argument that `_start` passes to `__libc_start_main` (it arrives in `rdi`).
- ch04.it04: you already traced a flag check from input to verdict, and you know the verdict is a branch that picks "success" or "failure".

**When to use this.** You hold an unseen binary, you can see a failure message when you run it, and you want the check without reading the whole program.

**New vocabulary (three ideas).**

- A **basic block** is a run of instructions with one way in (the top) and one way out (the bottom). It never jumps into its own middle.
- A **control-flow graph (CFG)** draws basic blocks as boxes and branches as arrows. Ghidra's *Function Graph* is this drawing.
- A **slice** is the small set of instructions that *can influence* one value. "Slicing backwards" means starting at a value you care about and asking, one step at a time, "where did this come from?"

**Timebox (novice): 45 minutes.** Stop and re-triage if either of these happens:

- The string's cross-reference (xref) list is empty. The string is probably built at runtime, so go to ch08.it02.
- The slice passes through an *indirect call*, meaning a call through a register or pointer instead of a fixed address.

---

### Entry Prediction

You run an unknown program and it prints `Incorrect!`. You search the binary and find that exact string is used by **two different** `puts` calls in two different places.

> [!question] Prediction  
> If you slice backwards from only the *first* `Incorrect!` you happen to land on, will you necessarily learn the flag check? What would you want to know before trusting that slice?

> [!check]- Answer & Why  
> **No, not necessarily.** One message can be printed by several failure paths, and only some of them are the check you want. One path may reject bad *length*, another bad *content*. A slice from the wrong one gives you a true but incomplete story. Before trusting a slice, list **every** reference to the string, and ask of each one: "what condition leads here?" You will do exactly this in the worked example, and the second reference turns out to be the one that matters.

---

### Conceptual Why + Worked Example

#### Why slicing works

A flag check has to end in a branch that chooses between a success message and a failure message. Reading the whole program in order buries that branch under setup code, library glue and bookkeeping you do not need. The failure string is a **landmark**: the program must reference its address in the instruction that prints it. Everything that decides whether execution reaches that print sits upstream of it. So you can skip the rest.

The recipe has three moves:

| Move | Question | Tool |
| --- | --- | --- |
| 1. String → printing block | Which instructions reference this string's address? | Ghidra *Defined Strings* → xrefs (shell equivalent below) |
| 2. Printing block → deciding branch | Which conditional jump decides whether we reach this block? | Follow the CFG arrow backwards one block |
| 3. Branch → operands → input | What two values does the compare before that branch look at, and where did each come from? | Walk backwards through loads, calls and stores until you hit the input buffer |

#### The artifact (retired, public)

**CSAW CTF 2019 Qualifiers, "beleaf"** (a reverse-engineering challenge). It is a 64-bit, PIE, **stripped** binary, so there are no function names to help you. A copy is archived in the public `guyinatuxedo/nightmare` repository.

**Environment note, so you can reproduce this.**

- *I observed every output below on:* Ubuntu 24.04 container, `gdb` 15.1, GNU binutils 2.42 (`objdump`, `readelf`, `strings`), glibc 2.39.
- *Your target image is Debian 12.* I did **not** run these there. The binary and its addresses are fixed, so expect the same addresses. [Inference] Only the comment text after `#` in `objdump` lines (names like `__cxa_finalize@plt+0x39b`) may differ between binutils versions. Install with `apt install gdb binutils` and compare.
- **Ghidra** (free, Apache-2.0, needs JDK 17+) is the tool you will use for steps 1 and 2 on real challenges. I did not run the Ghidra GUI for this unit, so I give you its click path but no screenshots or output. The `objdump` commands below do the same job from the shell, and I ran them.
- The memory base address in the gdb session below (`0x555555400000`) is what **my** run printed. On a typical Debian host it is often `0x555555554000`. Always read it from `info proc mappings` rather than copying mine.

```bash
# base image: Debian 12 (observed on Ubuntu 24.04), packages: binutils, curl
mkdir ~/ch05it03 && cd ~/ch05it03
curl -sO https://raw.githubusercontent.com/guyinatuxedo/nightmare/master/modules/03-beginner_re/csaw19_beleaf/beleaf
chmod +x beleaf
sha256sum beleaf
file beleaf
```

Observed:

```
443d56b403ef0d859b9862758b4911403ba606e5f4c9c048f4ef99722de0c68b  beleaf
beleaf: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.
```

(`file` continues with the build ID and ends with `stripped`; I cut the line at 120 characters.)

#### Step 0: run it once and see the failure

```bash
python3 -c "print('a'*33)" | ./beleaf; echo "exit=${PIPESTATUS[1]}"
```

```
Enter the flag
>>> Incorrect!
exit=1
```

The pass/fail channel is visible: the message is `Incorrect!` and the exit status is `1`.

> **Honest side note.** Some other 33-character inputs make `beleaf` crash with exit status 139 instead of printing `Incorrect!`. For example, 33 copies of `C`, `1` or `z` all crashed in my runs. Why they crash lives inside a function this unit deliberately does not open. I chose `a` repeated 33 times because it reaches the compare cleanly. If your input crashes, change the character.

#### Step 1: the string is the landmark

*Decision.* `strings -n 4` can see the text but cannot say **who uses it**. We need addresses, so we need xrefs.

```bash
strings -n 4 beleaf | grep -n -i "incorrect\|correct\|enter"
```

```
24:Enter the flag
26:Incorrect!
27:Correct!
```

In Ghidra: *Window → Defined Strings*, filter for `Incorrect`, then right-click the entry → *References → Show References to Address*. [Inference] Ghidra loads PIE images at a default base of `0x00100000`, so file address `0x914` should display as `00100914`. Check this in your own project before relying on it.

The shell equivalent is to find every instruction that loads the string's address (`a7b` in `.rodata`, found by `objdump -s -j .rodata beleaf`):

```bash
objdump -d -M intel --no-show-raw-insn beleaf | grep "# a7b"
```

```
 914:	lea    rdi,[rip+0x160]        # a7b <__cxa_finalize@plt+0x39b>
 97f:	lea    rdi,[rip+0xf5]        # a7b <__cxa_finalize@plt+0x39b>
```

**Two xrefs, two printing blocks.** Entry Prediction was right to worry. We must slice from both.

#### Step 2: the CFG around the two blocks

I disassembled `main` (found at `0x8a1` using the ch05.it02 method) and cut it into basic blocks. Every address and instruction in the diagram is from the observed disassembly.

```mermaid
flowchart TD
  A["A 8a1-90a<br/>setup, printf prompt, scanf into [rbp-0x90],<br/>strlen into [rbp-0xa0], cmp len, 0x20"]
  A -->|"ja 92a taken: len above 0x20"| C
  A -->|"fall through"| B["B 914-925<br/>puts Incorrect!, exit(1)"]
  C["C 92a-935<br/>i = 0, jmp to loop test"] --> L
  L["L 99d-9ab<br/>cmp i, len  then  jb 937"]
  L -->|"jb taken: i below len"| D
  L -->|"fall through"| S["S 9ad-9b9<br/>puts Correct!, return 0"]
  D["D 937-976<br/>call 7fa with input[i];  result into [rbp-0x98];<br/>load table slot i;  cmp"] -->|"je 995 taken: equal"| N
  D -->|"fall through"| E["E 97f-990<br/>puts Incorrect!, exit(1)"]
  N["N 995-99d<br/>i = i + 1"] --> L
```

Read it like a map. The two failure blocks are **B** and **E**, and the success block is **S**. Block **D** ends with the compare that guards **E**, and block **A** ends with the compare that guards **B**. The loop **L → D → N → L** is what makes S reachable: you only get to S by passing D's compare once for every input position.

The `fs:0x28` lines at the very start (`8b9`) and end (`9c2`) of `main` are bookkeeping that never touches the verdict. They are not on any slice, so skip them.

#### Step 3: slice back from block E (the content check)

Now we walk **backwards** from the instruction that decides E. Each line gives the instruction, then why we care.

```
 976: cmp  QWORD PTR [rbp-0x98], rax
 97d: je   995          ; the DECIDING BRANCH for E
```

- `je` jumps when the zero flag (ZF) is set, i.e. when the compare found the two values **equal**. Equal → go to `995`, continue the loop. Not equal → fall through into block E and print `Incorrect!`.
- So to survive, the two compare operands must be equal at **every** position. That gives us two things to trace: operand A = `[rbp-0x98]` and operand B = `rax`.

**Operand B: where did `rax` come from?** Walk upward from the compare:

```
 95c: mov  rax, QWORD PTR [rbp-0xa8]            ; rax = i  (the loop counter)
 963: lea  rdx, [rax*8+0x0]                     ; rdx = i * 8
 96b: lea  rax, [rip+0x200b6e]                  ; rax = 0x2014e0 (a fixed address)
 972: mov  rax, QWORD PTR [rdx+rax*1]           ; rax = the 8-byte slot number i at 0x2014e0
```

`lea` only computes an address, so line `96b` just loads the constant `0x2014e0`. The `mov` on `972` is the real **load** (the mov-vs-lea distinction from ch03). That address is inside `.data` (`readelf -S -W beleaf` lists `.data` as `0x201000` to `0x2015e8`). **Operand B is one entry, chosen by `i`, from a table of 8-byte values stored in the file.** Dumping and decoding that table is a later job; for this unit, "the program's built-in answer for position `i`" is all we need to name.

**Operand A: where did `[rbp-0x98]` come from?**

```
 937: lea  rdx, [rbp-0x90]        ; rdx = start of the buffer
 93e: mov  rax, [rbp-0xa8]        ; rax = i
 945: add  rax, rdx               ; rax = buffer + i   (address arithmetic)
 948: movzx eax, BYTE PTR [rax]   ; eax = input[i]  (one byte)
 94b: movsx eax, al               ; widen that byte (sign-extend)
 94e: mov  edi, eax               ; first argument  <- input[i]
 950: call 7fa                    ; some function f(input[i])
 955: mov  [rbp-0x98], rax        ; operand A = f(input[i])   (return value is rax)
```

Operand A is **the return value of calling a function `7fa` on the i-th input byte.** We record *what goes in* (`edi` = one input byte) and *what comes out* (`rax`) and **do not read inside `7fa`**. It is a direct call to a fixed address, so the slice does not hit an indirect call and we are not forced to stop. What `7fa` does with the byte is its own investigation.

**Where does the buffer come from?** Go further up, past the loop, into block A:

```
 8d9: lea  rax, [rbp-0x90]
 8e0: mov  rsi, rax               ; second argument of scanf = buffer address
 8e3: lea  rdi, [rip+0x18e]       ; first argument = a7 8 (format string)
 8ef: call scanf
```

`scanf` writes the typed text into the buffer at `[rbp-0x90]`. The slice has reached the **input**.

#### Step 4: slice back from block B (the length check)

```
 8fb: mov  rdi, rax               ; rdi = buffer
 8fe: call strlen
 903: mov  [rbp-0xa0], rax        ; len = strlen(buffer)
 90a: cmp  QWORD PTR [rbp-0xa0], 0x20
 912: ja   92a                    ; jump if len is ABOVE 0x20 (unsigned)
 914: lea  rdi, ... a7b  (block B: Incorrect!)
```

`ja` is the *unsigned* "above" jump, so it is taken when `len > 0x20`, which means 33 or more characters. Anything of 32 characters or fewer falls into block B. **Block B is a length check; block E is a content check.** Same message, two different reasons.

#### The four-line summary (the slice's product)

```
1. Read one string with scanf into a buffer on the stack ([rbp-0x90]).
2. If strlen(buffer) <= 0x20 (32), print Incorrect! and exit(1).
3. For each position i below strlen: compute f(input[i]) with the call at 0x7fa, and compare it to the
   8-byte table entry i at 0x2014e0; if they differ, print Incorrect! and exit(1).
4. If every position matched, print Correct! and return 0.
```

Nothing in these four lines required reading anywhere except the slice.

#### Confirm with one breakpoint

Statics can lie, so we check the summary at the deciding branch. In gdb, `break *ADDR` on a PIE needs the **runtime** address, so first read the base with `info proc mappings` (the PIE/ASLR idea from ch03). I typed these lines at the `(gdb)` prompt with the input redirected from a file; I removed the `(gdb)` prompts and banner lines from the transcript.

```bash
# base image: Debian 12 (observed on Ubuntu 24.04), package: gdb 15.1 observed
python3 -c "print('a'*33)" > in.txt
gdb -q -nx ./beleaf
```

```
starti < in.txt
info proc mappings
```

```
      0x555555400000     0x555555401000     0x1000        0x0  r-xp   /tmp/w/beleaf
```

(This is the first line of my mappings table; the file path differs on your machine.) Now set the base and break at the deciding `je`:

```
set $b = 0x555555400000
break *($b+0x97d)
continue
info registers rip
x/s $rbp-0x90
x/gx $rbp-0xa0
x/gx $rbp-0xa8
x/gx $rbp-0x98
p/x $rax
info registers eflags
```

Observed:

```
Breakpoint 1, 0x000055555540097d in ?? ()
rip            0x55555540097d      0x55555540097d
0x7fffffffe7d0:	'a' <repeats 33 times>
0x7fffffffe7c0:	0x0000000000000021
0x7fffffffe7b8:	0x0000000000000000
0x7fffffffe7c8:	0x0000000000000011
$1 = 0x1
eflags         0x202               [ IF ]
```

Line-by-line:

- `x/s $rbp-0x90` shows our 33 `a` characters: the buffer is where the summary said.
- `[rbp-0xa0]` = `0x21` = 33: that is `strlen`.
- `[rbp-0xa8]` = `0`: the loop counter `i` is 0, the first position.
- `[rbp-0x98]` = `0x11`: operand A, the result of `f('a')`.
- `rax` = `0x1`: operand B, table entry 0.
- `eflags` shows `[ IF ]` and **no `ZF`**, so the compare found the values unequal and `je` will **not** be taken.

Now `stepi` once, then `continue`:

```
0x000055555540097f in ?? ()
Enter the flag
>>> Incorrect!
[Inferior 1 (process 511) exited with code 01]
```

Execution fell through to `0x97f`, which is the first instruction of block E, and the program printed `Incorrect!` and exited with status 1. **All four lines of the summary were confirmed**, and note that the breakpoint address came from the slice, not from reading the program in order.

---

### Faded Example

Here is the slice from **block B** (the length check), with the middle steps removed. Fill them in, using the observed gdb output above and the Step 4 disassembly as your evidence.

I ran `echo "abcdefghijklmnopqrstuvwxyz012345" | ./beleaf` (a 32-character input) with a breakpoint at `*($b+0x914)` and then ran `x/gx $rbp-0xa0`. Observed: `0x7fffffffe7c0: 0x0000000000000020`.

> [!question] Fill in the three blanks
>
> 1. At `0x912` the branch `ja 92a` was **(taken / not taken)** for this input.
> 2. The value stored in `[rbp-0xa0]` is the return value of which call, and why does that mean `0x20` is a **length**, not a character?
> 3. What is the smallest length that avoids block B?

> [!check]- Answer & Why
>
> 1. **Not taken.** `ja` is "jump if above (unsigned)". `0x20` is not above `0x20`, so execution falls through into block B and prints `Incorrect!`. I confirmed the program does print it for this 32-character input.
> 2. It is the return value (`rax`) of the `strlen` call at `0x8fe`, saved by `mov [rbp-0xa0], rax` at `0x903`. Because a `strlen` result is a count of bytes before the terminating NUL (the char-array-with-NUL idea from ch01), `0x20` here means "32 bytes long".
> 3. **33 (`0x21`).** The test is "above 0x20", so 0x21 is the first value that gets through. This is exactly why the first run, with 33 characters, reached block D.
>
> *Why this matters:* you just proved block B is a **length gate**, different from block E. This is the evidence that kills the "all `Incorrect!` messages mean the same check" hypothesis in the next section.

---

### Boundary Conditions & Failure Modes

**The wrong hypothesis, and the evidence that kills it.**

- *Hypothesis:* "The first `Incorrect!` I find (at `0x914`) is the flag check, so slicing from it is enough."
- *Evidence against:* the xref list has **two** entries. Slicing from `0x914` yields only "length must be above 32" and says nothing about content. Setting a breakpoint at `0x97d` instead showed the compare of `f('a')` (`0x11`) against a table value (`0x1`). A correct summary needs both.
- *Misconception this corrects:* "reading the whole program top to bottom is the efficient way". The slice read about 20 of roughly 90 lines of `main`, ignored everything else, and was enough to name the check.

**Stop and re-triage if:**

| Symptom | What it means | What to do |
| --- | --- | --- |
| Xref list for the string is empty | The string is assembled at runtime, or loaded some other way | Leave this procedure; go to ch08.it02 |
| The slice reaches `call rax` / `call [reg]` | The data flow goes through an indirect call; the target is unknown statically | Stop slicing; ch08 material |
| One message, many xrefs, and you cannot tell which matters | Several failure paths share a string | Slice *each* xref; compare their deciding branches |
| The process crashes (exit 139) before the compare | Your test input hit a bad path in code you have not read | Try other input characters; do not blame the slice |
| You have used 45 minutes | The timebox | Write down what you have (operands found, buffer found) and move to the next challenge |

**Limits of this method.** The slice names *what is compared* but not *how `f` works* or *what is in the table*. Those are deliberately left for later units. A slice that reaches the input buffer and the compare operands is a **complete** answer to this unit's question.

---

### Exit Check (Unassisted Problem & Transfer)

**Artifact for the unassisted problem:** `rev` from the helithumper RE challenge (also archived in `guyinatuxedo/nightmare`, folder `modules/03-beginner_re/helithumper_re/`). It is a 64-bit PIE and is **not stripped**, SHA-256 `2b704c51b17fe6ed1461f4068eb7d8824a7a66d37eae56dc9adcf0d2cbd0cce2`.

```bash
# base image: Debian 12 (observed on Ubuntu 24.04), package: binutils
curl -sO https://raw.githubusercontent.com/guyinatuxedo/nightmare/master/modules/03-beginner_re/helithumper_re/rev
chmod +x rev
echo "x" | ./rev; echo "exit=$?"
```

Observed:

```
Welcome to the Salty Spitoon™, How tough are ya?
Yeah right. Back to Weenie Hut Jr™ with ya
exit=1
```

The failure string sits at file address `0x2050`. Here is its use in `main` (observed from `objdump -d -M intel --no-show-raw-insn rev`):

```
 118c: mov  [rbp-0x8], rax        ; rax came back from calloc(0x32, 1)
 119c: mov  rax, [rbp-0x8]
 11a0: mov  rsi, rax              ; scanf's second argument
 11af: call scanf
 11b4: mov  rax, [rbp-0x8]
 11b8: mov  rdi, rax              ; first argument: the same pointer
 11bb: call 11ea <validate>
 11c0: test eax, eax
 11c2: je   11d7                  ; target block begins at 11d7
 11d7: lea  rdi, [rip+0xe72]      ; # 2050   <- the failure string
```

> [!question] Unassisted problem  
> Using only the listing above, answer:
>
> 1. Which instruction is the deciding branch, and does the failure block run when it is taken or not taken?
> 2. What are the compare operands of the deciding `test`, and which of them is "input"?
> 3. Write the slice as three lines: where the input lands, what function it goes to, and what the verdict depends on.
> 4. (Distinguish) `strings -n 4 rev | grep -i weenie` prints `Yeah right. Back to Weenie Hut Jr`, cutting off the `™`. Why does a string search lose the end of the message, and does it change your slice?

> [!check]- Answer & Why
>
> 1. **`je 11d7` at `0x11c2`.** The failure block starts at `0x11d7`, and `je` jumps when ZF is set. `test eax, eax` sets ZF when `eax` is **zero**, so a zero return from `validate` jumps to the failure block (taken = failure).
> 2. `test eax, eax` has only **one** value, `eax`, tested against itself. It is the return value of the call `validate` at `0x11bb`. It is *not* the input directly; it is a verdict computed from the input.
> 3. (a) `scanf` stores the typed text at the pointer `calloc` returned, held in `[rbp-0x8]` (on the heap, not the stack). (b) That same pointer goes in `rdi` to `validate` at `0x11ea`. (c) `validate` returns nonzero for success and zero for failure; zero leads to `Yeah right...`, and `main` returns 1 on that path (`mov eax, 0x1` at `0x11e3`).
> 4. `™` is stored as three bytes (`e2 84 a2`; look at `objdump -s -j .rodata rev` around `0x2070`), and those bytes are outside the printable-ASCII range. `strings -n 4` only reports runs of printable ASCII, so it stops at the first non-ASCII byte. The slice is unaffected: the xref uses the string's **address**, and the address of its first byte is unchanged. (Searching for the string by its visible prefix works; copying the whole printed message does not.)
>
> *Transfer point:* here the deciding value is a **function result**, so slicing continues *into* `validate`. That means the slice can cross a call, but only because the call is **direct** (`call 11ea`). An indirect call there would be your stop condition.

> [!question] Transfer problem (novel case)  
> You open a new stripped binary. Its failure message `Nope` shows no xrefs in Ghidra. You search for the string in `.rodata` and it is there, but nothing references its address. You *did* notice earlier that a run of `.data` bytes looks scrambled and a loop appears to rewrite them before a `puts`. What does the procedure tell you to do, and why is slicing from `Nope` the wrong tool right now?

> [!check]- Answer & Why  
> **Re-triage; go to ch08.it02.** A slice starts from a *reference to an address*. If no instruction refers to the string, the program is not using it the usual way, and the likely cause is a string assembled at runtime from scrambled bytes. The text at that address in the file is not what gets printed. The timebox rule exists for this: stop, write down the evidence (empty xref list, a rewriting loop before a `puts`), and change method instead of spending your 45 minutes searching for a reference that is not there.

---

### Retention Anchors

**Decision triggers**

- Failure message visible, no function names → **xref from the string**, then one block back to the branch.
- More than one xref → **slice every one**; ask of each, "what condition reaches this block?"
- Reached a `cmp` or `test` → **name both operands**, then walk each one backwards until it is a load from the input buffer, a constant, a table entry, or a call result.
- Operand is a `call` result → record **what went in** (`rdi`, `rsi`, ...) and **what came out** (`rax`); only enter the callee if the call is direct and you need to.
- Slice done → write **four lines**, then **one breakpoint at the deciding branch** and read `eflags` plus the two operands.

**Invariants**

- The deciding branch sits at the **end of a basic block**; its target and fall-through are the two successors in the CFG.
- `je` taken means "equal"; whether that is success or failure depends on **which side the failure block is on**, so always check the arrow.
- `lea` computes an address, `mov` from `[...]` loads a value.
- In a PIE, the file address in `objdump` plus the runtime base (from `info proc mappings`) is the breakpoint address.

**Common error traps**

- Slicing from the first xref and stopping (the second one was the real content check).
- Forgetting that `ja`/`jb` are **unsigned** jumps and getting the length boundary off by one.
- Copying someone else's base address instead of reading your own mappings.
- Treating a crash (exit 139) as part of the check, when it is only a bad test input.
- Opening a callee "just to see" and burning the timebox before the slice is written down.

**Next:** ch05.it04, *Decompiler as Hypothesis Generator: Where It Lies*. You will see the decompiler's version of this same `main`, and you will be able to judge it against the trace you just built.

## Decompiler as Hypothesis Generator: Where It Lies

## Decompiler as Hypothesis Generator: Where It Lies

### Advance Organizer

**Where you are.** Chapter 5, unit 4. In `ch05.it03` you worked *backwards* from the failure string to the deciding branch. In `ch03.it03` you learned that a loop is a compare, a conditional jump, and a backward jump. Both skills produce an **annotated trace**: a line-by-line record of what registers and memory hold as the code runs.

**The problem this unit solves.** Ghidra's Decompile window turns assembly into C-like text called *pseudo-C*. It is fast, and it is sometimes wrong in ways that look right. If you start from the pseudo-C, you inherit its mistakes. If you start from the trace, you can *check* the pseudo-C and keep the speed.

**Rule for this unit:** the trace is evidence, and the pseudo-C is a hypothesis.

**Artifact provenance.** This unit uses `chk`, a 64-bit PIE ELF whose source is in the answer key at the end of the worked example. I built it for this unit and it is not a retired competition challenge. I found no redistributable retired challenge that shows these exact failures at a size this unit can afford. All tool output below was observed on **Ubuntu 24.04.5** with gcc 13.3.0, GNU gdb 15.1 and Ghidra 11.4.3 on OpenJDK 21.

**Timebox (novice): 60 min.** Trace 15, read pseudo-C 15, diff and fix 15, verify 15.  
**Stop and re-triage if:** the pseudo-C and the trace disagree and you cannot say why within **20 min**. Trust the trace and go back to the disassembly.

> [!question] Entry Prediction  
> The trace (below) shows `al = 0xee` for the first input byte `'K'` (0x4B). Ghidra's pseudo-C computes `(byte ^ 0xffffffa5) + i` for that byte. Predict: does that expression equal `0xee`? If not, what in the code makes the comparison still work?
>
> > [!check]- Answer & Why  
> > It does not equal `0xee`. It equals `0xffffffee`, because 0x4B ^ 0xFFFFFFA5 = 0xFFFFFFEE and i is 0. The machine code then keeps only the low byte (`movzx ecx, al` and a one-byte `cmp`). So the 32-bit value is a faithful picture of the register, but the *check* sees 8 bits. A decompiler can be literally correct and still mislead you about what matters.

### Concrete-to-Abstract Model

**Concrete: build the trace first, with no decompiler open.**

Environment for this and later blocks: `docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD":/w -w /w debian:bookworm bash`. Inside the container, install tools with `apt-get update && apt-get install -y gcc gdb binutils python3`. Without that `docker run` flag, gdb may refuse to disable ASLR. [Unverified] I did not run this in `debian:bookworm`; Debian 12's gcc 12.2 and gdb 13.1 may place instructions at different offsets. Re-read your own disassembly rather than trusting my offsets.

```bash
# Observed on: Ubuntu 24.04.5, gcc 13.3.0, binutils (objdump) from the same image
gcc -O2 -o chk chk.c
./chk 'K3yh0le!'; echo "rc=$?"
./chk 'K3yh0le?'; echo "rc=$?"
objdump -s -j .rodata chk | tail -2
```

Observed:

```text
ok 151
rc=0
(no stdout)
rc=1
 2010 ee97ded0 99cec68b
```

The `ok 151` line and the exit status `0` are your verdict channel. The 8 bytes at `.rodata+0x10` are the table the code compares against.

**The annotated trace.** `main` starts at offset `0x10a0`. gdb disables ASLR, so a PIE loads at `0x555555554000` and offsets add to that. Here is the setup and loop, read line by line:

| Offset | Instruction (Intel) | What it does |
| --- | --- | --- |
| 10ef | `mov rax,[rbx]` | `rbx` holds `argv[1]` (saved at 10c2). Loads its first 8 bytes. |
| 10f2 / 10f4 | `xor edx,edx` / `xor edi,edi` | `rdx = 0` is the loop index; `edi = 0` is a running total. |
| 10f6 | `mov r8,rsp` | `r8` is the address of a local buffer on the stack. |
| 10f9 | `lea rsi,[rip+0xf10]` | `rsi` is the *address* of the table at `.rodata+0x10`. `lea` computes an address and reads no memory. |
| 1100 | `mov [rsp],rax` | Stores those 8 bytes into the buffer. |
| 1104 / 1108 | `movzx eax,[rbx+8]` / `mov [rsp+8],al` | Copies a 9th byte (the NUL). Together with 1100 this is a 9-byte copy done inline, with no `call`. |

Now the loop body:

| Offset | Instruction | Effect (loop head 1110, back-edge 112c) |
| --- | --- | --- |
| 1110 | `movzx eax,[r8+rdx]` | `eax = buf[i]`, **zero-extended** (padded with 0 bits, so no sign). |
| 1115 | `xor eax,0xffffffa5` | Raw bytes `83 f0 a5`: the 1-byte immediate `a5` is **sign-extended** (high bit copied left) to `ffffffa5`. |
| 1118 | `add eax,edx` | Adds the index `i`. |
| 111a | `movzx ecx,al` | Keeps only the low byte: call it `t`. |
| 111d | `add edi,ecx` | `total += t`. |
| 111f | `cmp [rsi+rdx],al` | One-byte compare of table byte against `t`. Sets ZF. |
| 1122 | `jne 10d4` | Mismatch jumps to `mov eax,1` (failure). |
| 1124–112c | `add rdx,1`, `cmp rdx,8`, `jne 1110` | Back-edge until `i == 8`. |

**Observed values** from gdb, with breakpoints at the `jne` (`main+0x82`) and at the `call tens` (`main+0x8e`):

```text
# Observed on: Ubuntu 24.04.5, GNU gdb 15.1
(gdb) set disassembly-flavor intel
(gdb) break main
(gdb) run K3yh0le!
(gdb) break *main+0x82
(gdb) continue
(gdb) p/x $rdx        -> 0x0
(gdb) p/x $al         -> 0xee
(gdb) x/1xb $rsi+$rdx -> 0x555555556010 <enc>:   0xee
(gdb) p/x $edi        -> 0xee
(gdb) info registers eflags -> eflags 0x246 [ PF ZF IF ]
(gdb) continue   # i=1: $al 0x97, enc[1] 0x97, $edi 0x185
(gdb) continue   # i=2: $al 0xde, enc[2] 0xde, $edi 0x263
(gdb) x/8xb $rsp -> 0x4b 0x33 0x79 0x68 0x30 0x6c 0x65 0x21
(gdb) x/s $rsp   -> "K3yh0le!"
```

At the `call tens` breakpoint, `p $edi` printed `1515`. ZF is set at `i=0`, so `jne` is not taken. For `i=1` and `i=2` the next breakpoint was still reached, which shows the same thing.

**Structural picture.**

```mermaid
flowchart TD
    A[Annotated trace: registers and bytes observed] --> B[Open decompiler: pseudo-C = hypothesis]
    B --> C{Diff: each pseudo-C expression vs a traced value}
    C -->|agrees| D[Keep it]
    C -->|disagrees| E[Name the error class: width, sign, split variable, size]
    E --> F[Retype or rewrite the pseudo-C]
    D --> G[Re-run known input and compare to trace]
    F --> G
    G -->|matches| H[Hypothesis confirmed]
    G -->|no match after 20 min| I[Trust the trace and re-triage]
```

**Invariant:** the pseudo-C describes what the decompiler *guessed about types*. The trace describes what the CPU *did with bytes*. When they differ, the trace wins.

### Worked → Faded Practice + Misconception Repair

**Step 1: only now read Ghidra's pseudo-C.** Run it in the GUI (Decompile window on `main`) or headless. For the headless route, `analyzeHeadless` ships in Ghidra's `support/` directory. The script below is ten lines.

```java
// Dump.java — Ghidra 11.4.3, needs a JDK (OpenJDK 21 in my run; Debian 12 offers openjdk-17-jdk) [Unverified on bookworm]
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
public class Dump extends GhidraScript {
  public void run() throws Exception {
    DecompInterface di = new DecompInterface(); di.openProgram(currentProgram);
    for (Function f : currentProgram.getFunctionManager().getFunctions(true))
      if (f.getName().equals("main") || f.getName().equals("tens"))
        println(di.decompileFunction(f, 60, monitor).getDecompiledFunction().getC());
  }
}
```

```bash
# Observed on: Ubuntu 24.04.5, Ghidra 11.4.3
analyzeHeadless ./proj p1 -import chk -scriptPath ./scripts -postScript Dump.java -deleteProject
```

Observed pseudo-C (declarations and the loop; the `tens` function is below):

```c
undefined8 main(int param_1,long param_2)
{
  char *__s;  uint uVar1;  undefined4 uVar2;  size_t sVar3;  undefined8 uVar4;
  long lVar5;  int iVar6;  long in_FS_OFFSET;
  undefined8 local_28;  char local_20;  long local_10;

  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  ...
      lVar5 = 0;  iVar6 = 0;
      local_28 = *(undefined8 *)__s;
      local_20 = __s[8];
      do {
        uVar1 = (*(byte *)((long)&local_28 + lVar5) ^ 0xffffffa5) + (int)lVar5;
        iVar6 = iVar6 + (uVar1 & 0xff);
        if ((&enc)[lVar5] != (char)uVar1) goto LAB_001010d4;
        lVar5 = lVar5 + 1;
      } while (lVar5 != 8);
      uVar2 = tens(iVar6);
  ...
  __stack_chk_fail();
```

```c
ulong tens(uint param_1)
{
  return (ulong)param_1 / 10;
}
```

**Step 2: diff each expression against the trace.** Three places where the loop diverges:

| # | Pseudo-C says | Trace says | Error class | Fix |
| --- | --- | --- | --- | --- |
| D1 | `uVar1 = (… ^ 0xffffffa5) + i`, a `uint` | Only the low byte `al` is used (1111a `movzx ecx,al`; 111f one-byte `cmp`). The `0xffffffa5` is the 1-byte immediate sign-extended. | Lost width and sign | `t = (uint8_t)((c ^ 0xA5) + i)` |
| D2 | `local_28` (8 bytes) plus `local_20` (1 byte), indexed as `(long)&local_28 + lVar5` | `x/s $rsp` shows one string; offsets 1100 and 1108 are an inlined 9-byte copy | Split variable | One buffer `uint8_t buf[…]` at `rsp` |
| D3 | `int iVar6`; table `(&enc)[…]` compared to `(char)uVar1` | Table bytes are `ee 97 de d0 …` (high bit set); `edi` is only ever added to with zero-extended bytes | Wrong type, lost sign | `uint32_t sum`; `const uint8_t enc[8]` |

Two more mismatches are worth noticing but are not loop errors. `main` is `undefined8` though the code only writes `eax`. `tens` returns `ulong` while the caller stores the result in an `undefined4`. Sizes in the signature are guesses too.

**Noise, not logic.** In the disassembly, `mov rax,fs:0x28 … sub rdx,fs:0x28 / jne → __stack_chk_fail` is a **stack canary**. It is a guard value that the compiler plants before the return address and re-checks before `ret`. In pseudo-C it appears as `in_FS_OFFSET`, `local_10` and `__stack_chk_fail()`, and it never touches the password check. Likewise, `imul rax,rdx` with `0xcccccccd` followed by `shr rax,0x23` is a **magic-number division**: the compiler replaces a slow divide by multiplying by a rounded reciprocal. Here 0xCCCCCCCD = ⌈2³⁵/10⌉, so `x * 0xcccccccd >> 35` is `x / 10`. Ghidra 11.4.3 folded it back into `/ 10`. Do not count on that, so learn to recognise the pair of constants.

Other idioms you will meet are not in `chk`, so I give only their shapes. A **jump table** is an indirect `jmp [table + reg*8]` after a bounds check, used by `switch`. An **inlined string operation** is what you just saw at 1100–1108: a short copy done as one or two moves instead of a `memcpy` call.

> [!question] Faded Practice (type the accumulator)  
> Offsets 111a–111d: `movzx ecx,al`, then `add edi,ecx`. After the loop, `edi` goes to `tens`, whose pseudo-C takes a `uint`. Decide `iVar6`'s correct type and name the one instruction that proves it is not signed.
>
> > [!check]- Answer & Why  
> > `uint32_t` (unsigned int). `movzx ecx,al` zero-extends, so every addend is 0–255 and never negative. The accumulator can never go below 0, and `tens` receives it as unsigned. Max total is 8 × 255 = 2040, so here the `int` type causes no wrong result, but it is still wrong. Retyping it in Ghidra costs 10 seconds and removes a trap for later units.

> [!question] Faded Practice (size the buffer)  
> The pseudo-C has `local_28` (8 bytes) followed by `local_20` (1 byte). From the binary alone, what can you assert about the buffer's size?
>
> > [!check]- Answer & Why  
> > At least 9 bytes, starting at `rsp`: the two stores at 1100 and 1108 write `[rsp]` through `[rsp+8]`. The canary sits at `[rsp+0x18]`, so it cannot be larger than 24. The binary does not tell you whether the source declared 9, 16, or 24. [Inference] A decompiler infers sizes from the accesses it sees, so two adjacent stores give two variables. This is why a split variable appears: it is a guess about *access*, not about *declaration*.

**Failed path: the wrong hypothesis.** Hypothesis: *"Ghidra's types are right, so the check is `table[i] == (byte ^ 0xffffffa5) + i` on signed ints with a signed char table."* Test it as a model against the binary, using a known input:

```python
# Observed on: Ubuntu 24.04.5, Python 3.12.3
import struct
enc_u = bytes.fromhex('ee97ded099cec68b')
enc_s = struct.unpack('8b', enc_u)            # (-18, -105, -34, -48, -103, -50, -58, -117)
def check_wrong(inp):
    return all(enc_s[i] == (c ^ 0xffffffa5) + i for i, c in enumerate(inp))
print(check_wrong(b'K3yh0le!'))
```

Observed output: `False`. The binary prints `ok 151` and exits `0` for the same input. **Evidence that kills it:** the model rejects an input the binary accepts. The cause is the high bit: bytes above 127 become negative if the table is read as signed, and `0xffffffee` never equals `-18` or `0xee`. This is the misconception *"decompiler output is ground truth"*, and the sub-case *"an int-typed variable that is really an unsigned char"*.

**Step 3: confirm the corrected pseudo-C.** Forward model only (you do not need to invert anything yet):

```python
# Observed on: Ubuntu 24.04.5, Python 3.12.3
def model(inp):
    s = 0
    for i, c in enumerate(inp):
        t = ((c ^ 0xa5) + i) & 0xff
        s += t
        if enc_u[i] != t: return False, None
    return True, s // 10
print(model(b'K3yh0le!'), model(b'K3yh0le?'))
```

Observed: `(True, 151) (False, None)`. It matches `ok 151`/`rc 0` and the empty-output/`rc 1` run. The traced `al` values (0xee, 0x97, 0xde) and total (1515) are reproduced by the same function. Hypothesis confirmed.

> [!note]- Answer key: `chk.c` (read only after your own trace)
>
> 
>
```c
#include <stdio.h>
#include <string.h>
static const unsigned char enc[8] = {0xEE,0x97,0xDE,0xD0,0x99,0xCE,0xC6,0x8B};
__attribute__((noinline)) static unsigned tens(unsigned x) { return x / 10; }
int main(int argc, char **argv) {
    char buf[16];
    if (argc < 2) return 2;
    size_t n = strlen(argv[1]);
    if (n != 8) return 1;
    memcpy(buf, argv[1], 9);
    unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        unsigned char c = (unsigned char)buf[i];
        unsigned char t = (unsigned char)((c ^ 0xA5) + i);
        sum += t;
        if (t != enc[i]) return 1;
    }
    printf("ok %u\n", tens(sum));
    return 0;
}
```
>
> The source says `buf[16]`; the binary alone only proves ≥ 9 bytes were used.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words, explain why `0xffffffa5` appears in both the disassembly and the pseudo-C even though the programmer wrote a one-byte constant, and why that did not change the check's result.
>
> > [!check]- Answer & Why  
> > x86 has a short encoding of `xor eax, imm` with a 1-byte immediate (`83 f0 a5`). The CPU sign-extends it to 32 bits, so 0xA5 (high bit set) becomes 0xFFFFFFA5. The decompiler prints the 32-bit value it sees. The result did not change because later instructions keep only the low byte (`movzx ecx,al`, `cmp …,al`), and the low byte of `x ^ 0xFFFFFFA5` equals the low byte of `x ^ 0xA5`. The upper 24 bits are discarded before any decision.

> [!question] Transfer: recognise an idiom  
> In another binary you see `mov edx,0xaaaaaaab`, `imul rax,rdx`, `shr rax,0x21` applied to a 32-bit unsigned value. What operation is this, and how do you check your answer without running anything?
>
> > [!check]- Answer & Why  
> > Division by **3**. Check: 2³³ = 8589934592, divided by 3 = 2863311530.67, rounded up = 2863311531 = 0xAAAAAAAB, and the shift is 33 = 0x21. The method is the same one you used on `tens`: constant ≈ 2^shift / divisor, rounded up. This is an exercise computed by hand, not output from a tool. After you recognise it you can treat the three instructions as one `/ 3` and stop looking for logic in them.

> [!question] Transfer: stop condition  
> You have spent 22 minutes and the pseudo-C says a loop runs 9 times while your trace shows 8 iterations. What do you do?
>
> > [!check]- Answer & Why  
> > Trust the trace and re-triage: re-read the loop bounds in the disassembly (`cmp rdx,8` / `jne` at 1128–112c in `chk`) and your breakpoint count, then retype or rewrite the pseudo-C to match. The 20-minute rule exists because chasing the decompiler's reasoning is the expensive path and the trace is the cheap, checkable one.

### Retention Anchors

- **Primitives:** annotated trace (observed values), pseudo-C (hypothesis), zero- vs sign-extension, one-byte compare after `movzx`, canary lines, magic-number division (`imul` by a rounded reciprocal, then `shr`).
- **Causal edges:** an inlined copy becomes two stores, which become two variables. A one-byte immediate sign-extended to 32 bits becomes a `0xffffffa5` in the output. A byte above 127 read as signed becomes a negative number that never matches. A model that rejects an accepted input is the signal to stop trusting the types.
- **Boundaries:** the trace proves behaviour for the inputs you ran, not for all inputs. The binary does not tell you declared sizes or source types, only accesses. Ghidra's idiom folding (`/ 10`) is version-dependent and not guaranteed.
- **Procedure:** trace first, read pseudo-C second, diff three expressions, retype, re-run a known input, and re-triage at 20 minutes of unexplained disagreement.
- **Spiral links:** `ch03.it02` (sign and zero extension, flags), `ch03.it03` (back-edge and exit condition), `ch05.it03` (backward slice from the failure string).

## Chapter 5 Synthesis: Static Analysis: The Disassembler and Decompiler as Accelerators

Static tools are fast, but they only produce *claims*. Your job in this chapter is to turn each claim into something you observed. Orientation, finding `main`, slicing and decompiler skepticism are one loop: **find the code, slice the decision, trace it, then check the decompiler against the trace.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  S["Stripped binary<br/>no main label"]
  E["Entry stub<br/>_start is not main"]
  M["rdi at the __libc_start_main call<br/>= candidate main"]
  V["Verify in gdb:<br/>rsi = argc, rdx = argv"]
  C["Shared coordinate:<br/>file offset"]
  G["Ghidra import and analyse<br/>Listing = decoding of bytes"]
  X["Xref from failure string<br/>slice EVERY xref, one hop"]
  B["Deciding branch<br/>end of basic block, cmp or test"]
  SL["Slice each operand back to:<br/>input byte, constant,<br/>table entry, call result"]
  F["Four-line summary"]
  BP["One breakpoint at deciding branch<br/>read eflags and both operands"]
  T["Trace<br/>observed values = source of truth"]
  D["Decompiler pseudo-C<br/>= hypothesis"]
  DF["Diff three expressions<br/>against the trace"]
  R["Retype, re-run a known input,<br/>then rename with written evidence"]
  TR["Stuck 20+ minutes<br/>switch to Cutter or radare2"]

  S --> E --> M --> V
  V -->|"main confirmed"| X
  G -->|"navigate, press D on ??"| X
  C -->|"convert addresses"| G
  C -->|"base + offset"| BP
  X --> B --> SL --> F --> BP --> T
  G --> D
  D --> DF
  T --> DF
  DF -->|"agree"| R
  DF -->|"disagree"| SL
  DF -->|"tool trouble or no progress"| TR
  R -.->|"names feed the Listing"| G
```

**How to read it:** The left side answers "where is the code?" (entry stub, `main`, Ghidra navigation). The middle answers "what decides the outcome?" (xref, branch, slice). The bottom is the check: the trace is compared with the decompiler, and only agreement earns a rename.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Ghidra address vs gdb address** | A: you are in Ghidra's Listing or Go-to (`G`). | B: you are setting a breakpoint or reading memory in gdb. | Typing one tool's address into the other lands on the wrong bytes or on `??`. Convert through the **file offset** first. |
| **Base from an old run vs base from this run** | A: you just ran `info proc mappings` in the current process. | B: never, for a breakpoint. | A stale base means the breakpoint never fires, or you misread the evidence. |
| **`_start` vs `main`** | A (`_start`): you want to find the `__libc_start_main` call. | B (`main`): you want program logic. It is the address in `rdi` at that call. | Reading `_start` for program logic wastes time on startup glue. |
| **Xref from a string vs backward slice** | A: you have a message but no function names. Find who points at it, one hop. | B: you reached the `cmp` or `test`. Walk each operand backward. | Stopping at the xref means you never learn what the check compares. |
| **First xref vs every xref** | A: one xref only. | B: more than one. Slice each and ask what condition reaches that block. | Slicing only the first one can land on a length check instead of the content check. |
| **`lea` vs `mov` from `[...]`** | A (`lea`): computes an *address*. | B (`mov` from `[...]`): loads a *value*. | Treating an address as the compared value, or the reverse. |
| **`je` taken vs "success"** | A: "equal" is the fact the CPU gives you. | B: whether it means success depends on which side the failure block is on. Check the CFG arrow. | Reading `je` as "pass" and flipping your conclusion. |
| **`ja`/`jb` vs `jg`/`jl`** | A (`ja`/`jb`): **unsigned** comparison. | B (`jg`/`jl`): signed comparison. | Off-by-one at the length boundary, or a "negative" byte that never matches. |
| **`movzx` vs `movsx`** | A (`movzx`): zero-extends, so bytes above 127 stay positive. | B (`movsx`): sign-extends, so bytes above 127 become negative. | A `0xffffffa5` in the output where the trace shows `0xa5`. |
| **Trace vs decompiler pseudo-C** | A (trace): what actually happened for the inputs you ran. | B (pseudo-C): a readable *hypothesis* to check. | Trusting `FUN_` names or `undefined8` types as if they were source. |
| **Rename after looking vs rename after observing** | A: write the trace evidence first, then rename. | B: never rename from how the code "looks". | A confident wrong name that misleads every later step. |
| **Ghidra vs Cutter or radare2** | A (Ghidra): normal work. | B (Cutter or radare2): tool trouble past 20 minutes. | Burning an hour on a tool problem instead of the binary. |

### Interleaved Practice Set

> [!question] **Problem 1: The breakpoint that never fires**  
> You are working on a stripped PIE binary. In the entry stub, the `lea rdi, [rip+...]` before the `__libc_start_main` call resolves to file offset `0x1189`. Yesterday's `info proc mappings` showed a base of `0x555555554000`. Today you start a fresh process, set `break *0x555555555189`, and the program runs to the end without stopping.  
> (a) Give two possible reasons.  
> (b) Say what you do next.  
> (c) Say where you would look in Ghidra, assuming its image base is `0x100000`.

> [!check]- Answer & Why  
> **(a)** The most likely reason is the **old base**: PIE can load somewhere new on each run, and a base copied from an earlier run is wrong. A second possibility is that `0x1189` is not really `main`, so the code you broke on was not reached.
>
> **(b)** Re-run, then read **this process's** mappings with `info proc mappings` and compute `base + 0x1189`. Break there. When it stops, check that `rsi` looks like `argc` and `rdx` looks like `argv`.
>
> **(c)** Convert through the file offset: `0x100000 + 0x1189 = 0x101189`. Press `G` and enter that. If you land on `??`, press `D` and compare the bytes with what gdb shows. Check your own image base in Ghidra rather than assuming it.
>
> **Why:** This mixes the shared coordinate (file offset), the PIE base rule, and the "verify `main`" trigger. The error traps are "trusting an old base" and "typing one tool's address into the other".

> [!question] **Problem 2: Right length, still rejected**  
> The program prints `Access denied` and exits. In Ghidra you press `Ctrl+Shift+F` on that string and get **two** xrefs. You slice the first one: it sits behind `cmp rax, 8` followed by `ja`, so you conclude "the password is 8 characters". You enter an 8-character string and still get `Access denied`.  
> (a) What went wrong?  
> (b) What exactly do you do next?  
> (c) Is length 8 itself accepted or rejected by that `ja`?

> [!check]- Answer & Why  
> **(a)** You stopped at the first xref. It was a **length check** and the second xref was probably the **content check**. Each xref is a different path to the failure message, and you have to slice every one.
>
> **(b)** For the second xref, ask "what condition reaches this block?", move one block back to the branch, and name both operands of the `cmp` or `test`. Walk each operand back until it is an input byte, a constant, a table entry or a call result. Write your four lines, then put **one breakpoint at the deciding branch** and read `eflags` plus both operands.
>
> **(c)** `ja` is an **unsigned** "above" jump, so with `cmp rax, 8` it is taken only when the length is greater than 8. Length exactly 8 is *not* rejected by that branch. Check which side the failure block is on before deciding anything. The boundary is easy to get off by one.
>
> **Why:** This combines xref-then-one-hop, slicing every xref, and the unsigned-jump trap.

> [!question] **Problem 3: The decompiler says it can never match**  
> You have traced an input and know it is **accepted**. The disassembly shows `movzx eax, byte [rbx+rcx]` followed by `cmp al, 0xa5`, and gdb confirms `al = 0xa5` at that moment. Ghidra's pseudo-C for the same spot reads `if (local_c == 0xffffffa5)`, where `local_c` is declared `char`.  
> (a) Why does the decompiled condition look impossible?  
> (b) What is the correct reading?  
> (c) Before renaming anything, what do you do?

> [!check]- Answer & Why  
> **(a)** The one-byte immediate `0xa5` has been **sign-extended** to 32 bits (`0xffffffa5`). A `char` holding a byte above 127 is read as a negative number. The pseudo-C compares the wrong thing, so it appears to never match, even though the real code compares one byte after `movzx`.
>
> **(b)** The real check is a **one-byte compare** of an input byte against the constant `0xa5`. The `movzx` means zero-extension, so the byte stays `0xa5`.
>
> **(c)** The model rejects an input the trace says is accepted, so **stop trusting the types**. Diff the three key expressions in the pseudo-C against the trace, retype `local_c` to an unsigned byte, re-run the known accepted input, and confirm the pseudo-C now agrees. Write the evidence first, then rename.
>
> **Why:** This links sign vs zero extension, "the trace is the source of truth", and "never rename from how it looks".

> [!question] **Problem 4: Odd arithmetic and a stuck tool**  
> Inside the function you are slicing, the pseudo-C shows `(ulong)x * 0xcccccccd >> 0x23` feeding a comparison, and the disassembly has an `imul` by `0xcccccccd` followed by a `shr`. Separately, your Ghidra import has been stuck on analysis for 25 minutes and you keep restarting it.  
> (a) What is the arithmetic probably doing, and how do you confirm it?  
> (b) What do you do about the stuck tool?

> [!check]- Answer & Why  
> **(a)** It is the compiler's **magic-number division**. An `imul` by a rounded reciprocal followed by a `shr` stands in for a divide, here most likely by 10. Confirm it by tracing: pick a known input, read the value of `x` and the result at the breakpoint, and check that the result is `x / 10`. Ghidra sometimes folds this into `/ 10` and sometimes does not, and that folding is version-dependent, so do not rely on it.
>
> **(b)** You are past the 20-minute mark with tool trouble, so **switch to Cutter or radare2** and keep slicing there. Your trace evidence and four-line summaries carry over, because they were never in the tool.
>
> **Why:** This covers decompiler idiom folding and the tool-trouble trigger in one scenario.

### Novel Transfer Challenge

> [!question] **A binary that gives nothing away**  
> You are given a stripped PIE binary, `gate`. Running it with any input prints `Nope.` and exits with status `0`, even for inputs that you are told are correct and print something else. The Ghidra function list shows only `FUN_` names. The string `Nope.` has **three** xrefs. One of them is inside a function that runs only when `argc` is wrong. In the pseudo-C of another candidate function you see `if ((int)local_14 == 0x41)` with `local_14` typed `undefined8`, and the disassembly there reads `movzx eax, byte [rdi]` then `cmp eax, 0x41`.
>
> Describe, in order, how you would find the real check and decide whether the pseudo-C is right. Name which tools and coordinates you use at each step, and say what you would **not** trust.

> [!check]- Answer & Why  
> **1. Find `main`.** The entry point is not `main`, so do not read `_start` for logic. In the entry stub, take the `rdi` value at the `__libc_start_main` call as the candidate `main`. Break there in gdb (using `base + offset` from **this run's** `info proc mappings`) and check that `rsi` looks like `argc` and `rdx` like `argv`.
>
> **2. Do not use the exit code as the verdict.** `echo $?` stays `0` and never changed, so it tells you nothing about success. Use the printed output and the trace.
>
> **3. Slice from the failure string.** Press `Ctrl+Shift+F` on `Nope.` in Ghidra, using Ghidra's address for the Listing, and **slice all three xrefs**. For each, ask "what condition reaches this block?". The one in the wrong-`argc` handler is an argument check, not the content check. The one at the end of a `cmp`-based branch on input is your candidate. Check the CFG arrow to see which side is the failure block, rather than assuming `je` means success.
>
> **4. Name both operands and slice each back.** At the `cmp`, one operand is a byte loaded with `movzx` from the input buffer and the other is the constant `0x41`. If an operand is a `call` result, record what went in (`rdi`, `rsi`) and what came out (`rax`), and enter the callee only if the call is direct and you need to.
>
> **5. Trace it.** Write four lines, then put **one breakpoint at the deciding branch** and read `eflags` and both operands for a known-good and a known-bad input.
>
> **6. Treat the pseudo-C as a hypothesis.** `(int)local_14 == 0x41` hides a one-byte compare after `movzx`, and `undefined8` is not a source type. Retype to a byte, re-run a known input, and confirm the pseudo-C agrees with the trace. Only then rename, and put the observed evidence in the comment.
>
> **7. If you stall.** With more than 20 minutes of unexplained disagreement between trace and pseudo-C, re-triage. If the tool itself is the problem, move to Cutter or radare2.
>
> **Not to trust:** `FUN_` names, `undefined8` types, objdump labels or a prologue pattern alone for `main`, the exit status, an old base address, and the first xref alone.
>
> **Why:** The task needs the chapter's whole loop. The `main` hunt and PIE base come from the second unit, xref and slicing from the third, the pseudo-C skepticism and extension rules from the fourth, and the coordinate rules and rename-after-evidence discipline from the first. It also revisits flags and extension from `ch03.it02`. The trace proves only what you ran, so repeat it for more than one input before claiming the whole check.


# Dynamic Analysis Toolkit: Watch, Patch, Script

## Targeted Breakpoints and Watchpoints

## Targeted Breakpoints and Watchpoints

### Advance Organizer

**Goal.** Given a running binary and one test input, find the instruction that first reads each input byte, and the loop it belongs to, without reading the whole disassembly first.

**Two refreshers.**

- In ch04.it04 you walked a flag check forward, from input to verdict, and kept an annotated trace.
- In ch05.it03 you started at the failure string and sliced backward to the deciding branch.

Today you start from the data, the input bytes, and let the CPU tell you who touches them. The failure-string side of the slice reappears at the end, so the two ends meet.

**When this applies.** You can run the binary, the input arrives as a string, and the cheap oracles do not hand you the answer. `ltrace` shows no `strcmp` with the secret in the clear, and `strings` shows only messages.

**Timebox: 50 minutes for a novice.** Setup 10, worked example 25, faded example 5, exit check 10.

**Stop and re-triage if** no watchpoint fires within 15 minutes. Check these in order:

1. Is the buffer address from this run?
2. Is the address typed as a literal number and not a register?
3. Did you use `awatch`, not `watch`?
4. Did the run actually reach the check?

If all four hold, re-read where the input lands via ch02.it02.

**Artifact.** `crackme0x04` from the IOLI crackmes, using the x86-64 port in `BinaryResearch/IOLI64`. It is a long-published teaching crackme, so it is retired material. Per the repo's Makefile it is built with `-no-pie -z execstack -fno-stack-protector`, so code addresses are the same for everyone.

```bash
# Intended base image: debian:12 (gdb 13.1).
# OBSERVED ON: ubuntu:24.04 — gdb 15.1-1ubuntu1~24.04.1, ltrace 0.7.3-6.4ubuntu3, strace 6.8-0ubuntu2.
# Debian 12 was not re-run. Expect the same shape, but libc frame text will differ [Unverified].
apt-get update && apt-get install -y gdb ltrace strace curl unzip file binutils
curl -sL https://codeload.github.com/BinaryResearch/IOLI64/zip/refs/heads/main -o ioli64.zip
unzip -q ioli64.zip && cd IOLI64-main/binaries && chmod +x crackme0x04
sha256sum crackme0x04
echo 1234 > /tmp/in04.txt
```

Observed: `1eb6c77fc732510eeb27b04c5deff21354cd2c03ab67e6d04dd78178b12c3a8c crackme0x04`

If your hash differs, you have a different build. Stop and re-fetch.

> [!question] Entry Prediction  
> `ltrace ./crackme0x04 < /tmp/in04.txt` prints this (observed):
>
> 
>
```
__isoc99_scanf(0x40204b, 0x7ffecc5054f0, 0, 0)   = 1
strlen("1234")                                   = 4
__isoc99_sscanf(0x7ffecc5054cf, 0x402018, 0x7ffecc5054d0, 0) = 1
strlen("1234")                                   = 4
... (five strlen lines in total, then puts("Password Incorrect!"))
```
>
> You will plant a watchpoint on the **third** input byte (index 2, the character `3`) and let the program run. How many times will it fire before the instruction in the check function that reads that byte, and which code will be responsible for those firings?
>
> > [!check]- Answer & Why  
> > It fires **3 times, all inside `strlen`**. The ltrace output shows `strlen` called once before every `sscanf`, so the check calls `strlen` at the top of each pass. `strlen` reads the whole string every time, including byte 2. Passes 0, 1 and 2 each call it before pass 2 reads `input[2]` itself. The lesson is that a data watchpoint reports every toucher, library code included, so you must learn to sort hits by who caused them. The observed run below confirms this.

### Conceptual Why + Worked Example

A **breakpoint** asks "when does execution reach this address?". A **watchpoint** asks "when does anyone touch this data?". That is the right question when you do not yet know which code matters.

The CPU has a few special **debug registers** that hold addresses and compare them against every memory access. x86-64 has four, each covering up to 8 bytes, so you can have at most four watchpoints at once. The comparison happens in hardware at no slowdown. gdb labels such a watchpoint `Hardware watchpoint`. If gdb cannot use the registers, it falls back to a **software watchpoint**, single-stepping every instruction, which is very slow, and it prints only `Watchpoint`, with no `Hardware`.

| New tool | Question it answers | Form |
| --- | --- | --- |
| Conditional breakpoint | "Stop at this address, but only when the data looks like X" | `break *0x401229 if $al == 0x33` |
| Hardware watchpoint | "Who writes (`watch`) or touches (`awatch`: read or write) these bytes?" | `awatch *(char*)0x7fffffffe7b2` |
| Syscall catchpoint | "Stop when the process asks the kernel to read or write" | `catch syscall read` |

I use `awatch` throughout because reading is what we want to catch. gdb also has `rwatch` (reads only); I did not test it here.

One display helper appears below. `bt` prints the chain of saved return addresses, innermost first. It is not a new idea, just the "call pushes the return address" fact you already know, printed as a list.

```mermaid
flowchart TD
  A["catch syscall read, fd 0<br/>anchor: input enters the process"] --> B["Data lands in libc's own stdio buffer<br/>(heap, 0x4062b0) - NOT what check reads"]
  B --> C["break check, then x/s $rdi<br/>find the buffer the check actually receives"]
  C --> D["awatch *(char*)LITERAL_ADDR<br/>one input byte, typed as a number"]
  D --> E["each hit: rip = instruction AFTER the toucher<br/>bt tells you whose code it was"]
  E --> F{"Frame is libc<br/>(strlen, sscanf)?"}
  F -->|"yes"| G["noise for now - continue"]
  F -->|"no, binary's own code"| H["culprit = instruction just before rip<br/>read it in the function listing"]
  H --> I["break *ADDR if $al == VALUE<br/>jump to the interesting iteration"]
```

#### Step 1 — Anchor on input (decision: no symbol knowledge needed)

`ltrace` showed no comparison and `strings` showed only the messages (`Password Incorrect!`, `Password OK!`, `Password:` ), so nothing is exposed. We go dynamic. First we find where input enters. `catch syscall read` stops on every `read`. The loader also reads the libc file on fd 3, so we add a condition to keep only reads from fd 0.

```
(gdb) catch syscall read
Catchpoint 1 (syscall 'read' [0])
(gdb) condition 1 $rdi == 0
(gdb) run < /tmp/in04.txt
Catchpoint 1 (call to syscall read), 0x00007ffff7d1bcf1 in __GI___libc_read (fd=0, buf=0x4062b0, nbytes=4096) at ../sysdeps/unix/sysv/linux/read.c:26
(gdb) info registers rdi rsi rdx
rdi            0x0                 0
rsi            0x4062b0            4219568
rdx            0x1000              4096
```

*Trace rationale.* At a syscall, the argument registers hold the arguments: `rdi` is the fd (0 = stdin), `rsi` is the destination buffer, `rdx` is the size (4096). So the kernel will write `1234\n` to `0x4062b0`. That is a low, heap-looking address, owned by libc's input buffering. It is **not** where the check will look. Step 2 shows that.

#### Step 2 — Find the buffer the check receives

```
(gdb) break check
Breakpoint 1 at 0x4011de
(gdb) run < /tmp/in04.txt
Breakpoint 1, 0x00000000004011de in check ()
(gdb) info registers rip rdi
rip            0x4011de            0x4011de <check+8>
rdi            0x7fffffffe7b0      140737488349104
(gdb) x/s $rdi
0x7fffffffe7b0: "1234"
(gdb) x/8xb $rdi
0x7fffffffe7b0: 0x31    0x32    0x33    0x34    0x00    0x00    0x00    0x00
```

*Trace rationale.*

- The first integer argument is in `rdi`, so `rdi` is the pointer given to `check`. It holds `0x7fffffffe7b0`, a stack address, different from the `0x4062b0` libc buffer. `scanf` copied the bytes from one to the other.
- The breakpoint is on a function entry we have not read at all. Breakpoints need not sit on understood instructions; they only need to sit somewhere informative.
- **Your stack addresses will differ.** Stack placement depends on environment size. Always take the address from your own `info registers rdi`. The code addresses (`0x4011de` and the like) match everyone's.

#### Step 3 — The failed path: watching the pointer

*Wrong hypothesis:* "The function stores its argument in a variable, so I should watch that variable." A look at the first lines shows `mov QWORD PTR [rbp-0x28], rdi`, which stores the pointer in a slot. The learner takes this slot as "the input".

```
(gdb) print $rbp
$1 = (void *) 0x7fffffffe7a0
(gdb) print/x $rbp - 0x28
$2 = 0x7fffffffe778
(gdb) watch *(long*)($rbp - 0x28)
Watchpoint 2: *(long*)($rbp - 0x28)
```

Two warnings appear before it even runs. The expression contains `$rbp`, a register, so gdb cannot use the debug registers. The label is `Watchpoint`, not `Hardware watchpoint`. That is the slow software fallback.

Restart the session and use the literal number:

```
(gdb) watch *(long*)0x7fffffffe778
Hardware watchpoint 2: *(long*)0x7fffffffe778
(gdb) continue
Hardware watchpoint 2: *(long*)0x7fffffffe778
Old value = 0
New value = 140737488349104
0x00000000004011e6 in check ()
(gdb) continue
Hardware watchpoint 2: *(long*)0x7fffffffe778
Old value = 140737488349104
New value = 140737488349040
_dl_fini () at ./elf/dl-fini.c:63
```

*Evidence that kills the hypothesis.*

- The slot fired **once**, at `check+16`, and it stored `140737488349104`. That is `0x7fffffffe7b0`, the buffer's **address**, not its bytes.
- The next hit, `_dl_fini`, is process teardown reusing that stack memory, long after the check finished.
- Across the whole loop, the pointer slot was only read, never written, so a write-watch saw nothing. Even an access-watch on it would only show that the pointer is loaded each pass, not which bytes are consumed.

The pointer says where the buffer is. The buffer holds the bytes. Watch the bytes.

A second trap: `awatch *(char*)$rdi` is refused outright with `Expression cannot be implemented with read/access watchpoint.` The fix is the same: evaluate the register yourself and type the number.

#### Step 4 — Watch the byte

Index 2 is `0x7fffffffe7b0 + 2 = 0x7fffffffe7b2`.

```
(gdb) break check
(gdb) run < /tmp/in04.txt
(gdb) awatch *(char*)0x7fffffffe7b2
Hardware access (read/write) watchpoint 2: *(char*)0x7fffffffe7b2
(gdb) continue          # repeat, running bt 1 at each stop
```

Observed hit sequence (trimmed to the first line of `bt` per hit):

| # | Value seen | Stopped in | Caller | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `51 '3'` | `__strlen_evex` | `check` | loop head, pass 0 |
| 2 | `51 '3'` | `__strlen_evex` | `check` | pass 1 |
| 3 | `51 '3'` | `__strlen_evex` | `check` | pass 2 |
| 4 | `51 '3'` | `0x0000000000401229 in check ()` | `main` | **the check reads the byte** |
| 5, 6 | `51 '3'` | `__strlen_evex` | `check` | passes 3 and 4 |
| 7 | `Old 51, New -1` | `__GI___call_tls_dtors` | exit code | stack reused at exit: ignore |

This matches the entry prediction exactly. The `strlen` name depends on your CPU's libc variant (`__strlen_evex` here, possibly `__strlen_avx2` elsewhere). Do not memorize it. The first hit lands on `kmovd` inside `strlen`, an instruction nobody asked you to understand. It still helped, because all we used was *whose code it is*, from `bt`.

#### Step 5 — From the hit to the culprit and the loop (annotated trace first)

**A watchpoint reports after the access finishes, so `rip` is the *next* instruction.** At hit 4, `rip = 0x401229`. Do not subtract bytes from `rip`, because x86 instructions vary in length and decoding at a wrong offset gives garbage. Instead, read the function listing from its start and take the line above `rip`.

```
(gdb) set disassembly-flavor intel
(gdb) x/3i 0x401226
   0x401226 <check+80>: movzx  eax,BYTE PTR [rax]
   0x401229 <check+83>: mov    BYTE PTR [rbp-0x11],al
   0x40122c <check+86>: lea    rdx,[rbp-0x10]
```

The block from `check+67` to `check+83`, annotated:

| Address | Instruction | What it does, and why it matters |
| --- | --- | --- |
| `0x401219` (+67) | `mov eax,[rbp-0x8]` | loads the loop counter `i` (this is the slot that `add [rbp-0x8],1` increments at +126) |
| `0x40121c` (+70) | `movsxd rdx,eax` | widens it to 64 bits (sign-extend) so it can join an address calculation |
| `0x40121f` (+73) | `mov rax,[rbp-0x28]` | loads the saved pointer: the slot we wrongly watched in step 3 |
| `0x401223` (+77) | `add rax,rdx` | pointer + index = the address of `input[i]` (for `i = 2` this is `0x7fffffffe7b0 + 2`, by arithmetic) |
| `0x401226` (+80) | `movzx eax,BYTE PTR [rax]` | **the read.** One byte loaded, zero-extended; the watchpoint culprit |
| `0x401229` (+83) | `mov [rbp-0x11],al` | stores that byte in a local char slot |

Loop shape, read from the same listing:

- **Head:** `check+30` (`0x4011f4`).
- **Counter:** slot `[rbp-0x8]`, incremented at `check+126`.
- **Backward jump:** `jmp 0x4011f4` at `check+130`.
- **Exit one:** the `cmp eax,[rbp-0x8]` / `jg` pair at +48 and +51. When the length is no longer greater than the counter, execution falls through to the `puts` at +60.
- **Exit two:** a second `cmp` / `je` pair at +120 and +124, comparing slot `[rbp-0x4]` with `0xf`.

Slot `[rbp-0x4]` is changed each pass using what `sscanf` produced, and what that means for valid inputs is **deliberately left unexplained here**. Mark it `?` on your trace. Locating the read and the loop was today's job; decoding the per-pass update is a later unit.

#### Step 6 — Conditional breakpoint: land on the iteration you care about

Instead of pressing `continue` through noise, stop only when the loop has just loaded `3` (`0x33`):

```
(gdb) break *0x401229 if $al == 0x33
Breakpoint 1 at 0x401229
(gdb) run < /tmp/in04.txt
Breakpoint 1, 0x0000000000401229 in check ()
(gdb) info registers rax rip
rax            0x33                51
rip            0x401229            0x401229 <check+83>
(gdb) x/dw $rbp-0x8
0x7fffffffe798: 2
(gdb) info breakpoints
Num     Type           Disp Enb Address            What
1       breakpoint     keep y   0x0000000000401229 <check+83>
	stop only if $al == 0x33
	breakpoint already hit 1 time
```

*Rationale.* `$al` is the low byte of `rax`. The loop counter reads 2, so we are on the third byte. This breakpoint sits on an address we learned **from the watchpoint**, not from understanding the code beforehand. Conditions let you skip past passes you do not care about.

#### Step 7 — The verdict side: `catch syscall write`

Output has to reach the kernel through `write`, so the failure message is a second anchor. Run this under a terminal, because stdout to a pipe or file is block-buffered. With stdout redirected, `strace` showed a single 54-byte `write` at the very end, which hides the call chain.

```
(gdb) catch syscall write
(gdb) run < /tmp/in04.txt        # first stop: fd=1, nbytes=24, the banner. continue twice to reach the next entry.
Catchpoint 1 (call to syscall write), ... (fd=1, buf=0x4052a0, nbytes=30)
(gdb) bt -frame-arguments none 12
#5  0x00007ffff7c87eba in __GI__IO_puts (str=...) at ./libio/ioputs.c:41
#6  0x0000000000401217 in check ()
#7  0x00000000004012c0 in main ()
(gdb) x/2i 0x401212
   0x401212 <check+60>: call   0x401090 <puts@plt>
   0x401217 <check+65>: jmp    0x401271 <check+155>
```

Return address `0x401217` sits right after `call puts` at `check+60`, and that is the failure message block you reach by falling through the `jg` at +51. The data end (`check+80`) and the verdict end (`check+60`) are now both pinned inside one function, so `check` is the whole check, found without reading `main`.

### Faded Example

Same binary, same input `1234`, same session. Fill in the blanks, then expand the answer.

> [!question]
>
> 1. Index 3 is the character `4`. What is its address, given the base `0x7fffffffe7b0`?
> 2. Predict the hit sequence for an `awatch` on that address: how many hits inside `strlen` come before the one from `check`, what `rip` value does the `check` hit show, and how many `strlen` hits come after?
> 3. Which observed fact tells you the `strlen` total?
>
> > [!check]- Answer & Why
> >
> > 1. `0x7fffffffe7b0 + 3 = 0x7fffffffe7b3`.
> > 2. Observed: **4** `__strlen_evex` hits, then one hit at `0x0000000000401229 in check ()`, then **1** more `strlen` hit, then stray stack-reuse hits in `__GI___call_tls_dtors` at exit (ignore them).
> > 3. The five `strlen("1234")` lines in the `ltrace` output. `strlen` runs at every loop head for passes 0 to 4. The first four precede `check` reading `input[3]` on pass 3. The fifth (pass 4) is the length test that ends the loop. The `check` hit has the **same `rip`** as for byte 2 because it is the same single read instruction. Only the iteration changes, which is exactly why one instruction address was enough to find the loop.

### Boundary Conditions & Failure Modes

| Failure | Evidence | What to do |
| --- | --- | --- |
| Watch expression contains a register | `Watchpoint N:` (no "Hardware"); or `awatch` says `Expression cannot be implemented with read/access watchpoint.` | Evaluate the register yourself, type the number. A software fallback is labelled and very slow. |
| Hardware watchpoints unavailable | gdb prints no "Hardware" even for a literal address | Some containers and VMs hide the debug registers. Retry in a privileged container; the software fallback works but is slow. [Unverified here: I did not reproduce this] |
| Stale address | Hits never come, or the wrong function | Stack addresses differ per machine and per environment. Re-read `rdi` in your own run. |
| Watching the pointer slot | One hit, then a hit at exit | Watch the bytes it points to (step 3). |
| Stray hits after the check ends | `__call_tls_dtors`, `_dl_fini` | The stack was reused. `delete` the watchpoint. |
| Hit shows the instruction after the toucher | `rip` is one past the read | Read the function listing from its start and take the line above `rip`. |
| Only four debug registers | Fifth watchpoint will not install | Watch one byte at a time. |
| Dynamic coverage | Code on paths your input never takes never fires | A silent watchpoint proves nothing about unexecuted code. See the transfer question below. |
| Pipe-buffered stdout | One late `write` at exit | Run under a terminal before using `catch syscall write`. |

If the symbol `check` does not exist (a stripped binary), step 2's `break check` is unavailable. The archive's `crackme0x07` is built with `-s` per its Makefile, so it is a stripped practice target, though it also reads an environment variable and will be noisier. The anchor `catch syscall read` still works there, but I did not run the stripped path in this unit [Unverified].

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem.** Use `crackme0x05` from the same archive (sha256 `df55c8977d665bb29d1504c10719348e11b5c0824f31c1866ad3e99e790f6f8e`) with input `88`, which passes (verify with `echo 88 | ./crackme0x05`). Break at `check`, take `rdi` from your own run, then `awatch` **byte index 1** (the second `8`) and `continue` repeatedly, running `bt` at each stop.  
> (a) Which instruction in `check` reads the byte?  
> (b) A new function name appears in later backtraces. Which one, and what return address does it show?  
> (c) What does that tell you that `strings` and `ltrace` alone would not?
>
> > [!check]- Answer & Why  
> > In my run `rdi` was `0x7fffffffe7b0`, so index 1 was `0x7fffffffe7b1` (yours may differ).  
> > (a) Observed hits, in order: two `__strlen_evex` hits from `check` (return address `0x40124f`); then one stop at `0x0000000000401278 in check ()`. The culprit is the line above, `0x401275 <check+80>: movzx eax,BYTE PTR [rax]`.  
> > (b) After that, two more hits in libc `sscanf` internals (`_IO_str_init_static_internal` calling `strlen`, then `__vfscanf_internal`), both under **`parell`**. Its frame shows return address `0x401202`, called from `check` at `0x4012af`, called from `main` at `0x401304`. The program then printed `Password OK!` and exited.  
> > (c) The same input buffer is consumed by a **second function**, a second stage of the check, found from dynamic evidence alone. A static listing shows `parell` exists, but only the run proves it received *your* bytes.

> [!question]  
> **Transfer.** Run the same `awatch` on byte 1 of `crackme0x05`, but with input `1234`, and you see no `parell` frame. Does that prove `parell` never touches the input?
>
> > [!check]- Answer & Why  
> > No. The disassembly of `check` shows the only `call parell` is at `0x4012aa`, behind the `cmp DWORD PTR [rbp-0x4],0x10` / `jne` pair at `0x40129d` to `0x4012a1`. If your input never satisfies that comparison, the call is never executed and the watchpoint has nothing to report. A watchpoint proves what ran, never what could run. This is also why `88` was needed: it is an input that takes the second path.

### Retention Anchors

**Decision triggers.**

- `ltrace` shows no compare and `strings` shows only messages → go to data-first dynamic analysis.
- You know where input lands but not who reads it → `awatch` one byte, with a literal address.
- A hit lands in libc → read the frame (`bt`), not the instruction. Continue past it.
- A hit lands in the binary's own code → the culprit is the instruction **before** `rip`.
- Many iterations and you want one → `break *ADDR if $al == VALUE`.
- You need the verdict end → `catch syscall write` under a terminal, then `bt` to the return address.

**Invariants.**

- A breakpoint does not need to be on code you understand; a watchpoint's value is *who*, not *what*.
- A pointer is an address; the bytes live elsewhere. Watch the bytes.
- The first reader of the libc-side buffer is libc.
- Silence from a watchpoint means "not on this path or not this address", never "not touched".

**Error traps.**

- Watching `$rdi` or `$rbp - 0x28` instead of a typed number.
- Subtracting bytes from `rip` to find the culprit.
- Reusing last session's stack address.
- Forgetting to `delete` a watchpoint after the function returns.
- Reading a missing `parell`-style hit as proof the code is absent.

## Bypass vs Understanding: Patching and Hooking

## Bypass vs Understanding: Patching and Hooking

> **Evidence status (read first).** The artifact is **self-built**, not a retired archived challenge. I could not fetch and run an archived binary in this build environment, so I made a small crackme and included its full source. The shape is deliberately CTF-like, and the flag in it is mine and not from any competition. Everything labelled *observed* ran on **Ubuntu 24.04.5, gcc 13.3.0, GNU objdump 2.42**. That is **not** Debian 12. `gdb` and `ltrace` were not installed there and there was no network, so **every gdb output below is `[Unverified]`**: it is derived by reasoning from the observed disassembly, and you confirm it yourself. Your addresses may differ on Debian 12, so you recompute them with the offset formula below and do not copy them.

### Advance Organizer

**Goal:** make one binary accept a wrong password three ways (an on-disk byte patch, an in-debugger patch, and a hook on `strcmp`), then say what each way gives you. The surprising result is that the flag can be *computed from the correct input*. A bypass that skips the check then leaves the flag unrecovered.

**Prerequisites (one-line refreshers):**

- *Targeted breakpoints (ch06.it01):* `break *ADDR` stops before an instruction, and `x/s $rsi` reads a string argument just before a call.
- *Compare, branch (ch03.it03):* `test eax,eax` sets ZF when `eax` is 0, and `je` jumps when ZF is set.

**When to use this procedure:** you have found the verdict branch (the instruction that separates success from failure) and need to decide between forcing it and understanding it.

**Timebox:** 60 min for a novice. **Stop and re-triage if:** the patched binary segfaults (the instruction length is wrong, so recheck ch02.it03), or the "flag" you get back is unreadable. Unreadable output means stop patching and go find the real input.

> [!question] Entry Prediction  
> `./crackme PASSWORD` prints `Access denied` for a wrong password, and `Access granted` plus a flag for the right one. You flip the verdict branch so that a wrong password is accepted, then run it with 16 letter A's. What do you expect on the `flag:` line: the real flag, nothing, or something else? Commit to an answer before opening the check.

> [!check]- Answer & Why  
> Observed: `Access granted`, then a line of unreadable bytes. The flag is not stored as text. The program computes it from your input, so the wrong input produces a wrong flag. Skipping the check removed the gate and left the lock's key as it was.

### Conceptual Why + Worked Example

**Why the three methods differ.** All three attack the same decision, "does the input equal the secret?", at a different layer:

- *On-disk patch* changes the instruction bytes in the file.
- *In-debugger patch* changes registers or memory of one running process.
- *Hook* replaces the function that supplies the answer.

None of them changes what is in `argv[1]`, and later code can still read it.

```mermaid
flowchart TD
  IN["argv[1] = input string"] --> CMP["call strcmp(input, secret)"]
  CMP --> T["test eax,eax"]
  T --> J{"je: ZF set?"}
  J -- "yes" --> G["puts Access granted"]
  J -- "no" --> D["puts Access denied"]
  G --> X["xor ecx,eax at 0x401236: blob byte ^ input byte"]
  IN -.-> X
  X --> F["printf flag: ..."]
  P1["A: patch je -> jne on disk"] -.-> J
  P2["B: set flags or rip in gdb"] -.-> J
  P3["C: LD_PRELOAD strcmp returns 0"] -.-> CMP
```

Dotted arrows from A, B and C stop at the decision. The dotted arrow from `argv[1]` into the `xor` is untouched by all three.

**The artifact** (self-built; save as `crackme.c`):

```c
#include <stdio.h>
#include <string.h>
static const unsigned char blob[16] = { 0x05, 0x03, 0x13, 0x15, 0x1e, 0x11, 0x11, 0x5b, 0x37, 0x5f, 0x19, 0x2c, 0x06, 0x59, 0x09, 0x16 };
int main(int argc, char **argv) {
    char out[17] = {0};
    if (argc < 2) { puts("usage: ./crackme PASSWORD"); return 2; }
    if (strcmp(argv[1], "correct-horse-ok") != 0) { puts("Access denied"); return 1; }
    puts("Access granted");
    for (int i = 0; i < 16 && argv[1][i]; i++) out[i] = blob[i] ^ argv[1][i];
    printf("flag: %s\n", out);
    return 0;
}
```

Treat it as a black box first. Build with `gcc -O0 -no-pie -fno-stack-protector -o crackme crackme.c`. I used `-no-pie` so addresses stay fixed and the byte arithmetic is easy to see. On a stripped PIE binary you would add the load base from `info proc mappings`.

**Step 1: baseline** (observed):

```
$ ./crackme wrong              -> Access denied      (exit 1)
$ ./crackme correct-horse-ok   -> Access granted / flag: flag{rev_0k_ctf}   (exit 0)
```

**Step 2: annotated trace, before any patch** (observed from `objdump -d -M intel` on the built binary):

| Address | Instruction | What it does, and why |
| --- | --- | --- |
| 4011bc | `mov rax,[rbp-0x30]` | Loads `argv`, which was saved from `rsi` at 401185. |
| 4011c0 | `add rax,0x8` | Pointers are 8 bytes wide, so this is `&argv[1]`. |
| 4011c4 | `mov rax,[rax]` | Loads `argv[1]`, the address of the input string. |
| 4011c7 | `lea rdx,[rip+0xe6c]` | Computes an address only: `0x40203a`, the secret in `.rodata`. |
| 4011ce / 4011d1 | `mov rsi,rdx` / `mov rdi,rax` | Argument 2 is the secret and argument 1 is the input. |
| 4011d4 | `call strcmp@plt` | Returns 0 in `eax` if the strings are equal. |
| 4011d9 | `test eax,eax` | ZF becomes 1 only when `eax` is 0. |
| 4011db | `je 4011f6` | Bytes `74 19`. The offset 0x19 is 25, and 0x4011dd + 25 = 0x4011f6, the "granted" block. **This is the verdict branch.** |

**Why this triggers the procedure:** the pattern `call strcmp; test eax,eax; je/jne` is the trigger. Alternatives I rejected: patching the `puts` strings (cosmetic) and hunting for a password first (kept for Step 7).

### Three Bypasses (all observed except B)

**File offset formula** (from `readelf -S`: `.text` is at VMA `0x401090`, file offset `0x1090`):

$$
\text{offset} = \text{VMA} - \texttt{0x401090} + \texttt{0x1090}
$$

For `0x4011db` that gives `0x11db`. The offset equals the VMA minus `0x400000` here only by coincidence. Always compute it.

**A. On-disk patch** (observed):

```
$ xxd -s 0x11db -l 2 crackme              -> 000011db: 7419
$ cp crackme crackme_p
$ printf '\x75' | dd of=crackme_p bs=1 seek=$((0x11db)) conv=notrunc
$ objdump -d -M intel --no-show-raw-insn crackme_p | grep 4011db  ->  jne 4011f6
$ ./crackme_p AAAAAAAAAAAAAAAA            -> Access granted / flag: DBRT_PP^Zv^^XmG^XHW   (via cat -v)
$ ./crackme_p correct-horse-ok            -> Access denied   (exit 1)
```

The opcode `74` (`je`) became `75` (`jne`) and the length is unchanged, which is why it does not crash. The correct password is now *rejected*, which confirms you inverted the branch.

**B. In-debugger patch** (`[Unverified]`: not run here; the logic follows from the trace). Break on the `test` so the flags exist before the branch reads them:

```
$ gdb -q ./crackme
(gdb) set disassembly-flavor intel
(gdb) break *0x4011d9
(gdb) run AAAAAAAAAAAAAAAA
(gdb) stepi
(gdb) info registers eflags    # [Inference] ZF not set (eax != 0)
(gdb) set $eflags |= 0x40      # ZF is bit 6, i.e. 0x40
(gdb) continue
```

Alternatives: `set $rip = 0x4011f6` jumps straight to the granted block, and `set {unsigned char}0x4011db = 0x75` patches the byte in the live process. `[Inference]` all three should print the same unreadable flag as A. This is a temporary change that vanishes when the process exits.

**C. Hook** (observed). A shared library whose `strcmp` always says "equal":

```c
/* shim.c */
#include <string.h>
int strcmp(const char *a, const char *b) { (void)a; (void)b; return 0; }
```

```
$ gcc -shared -fPIC -o shim.so shim.c
$ LD_PRELOAD=$PWD/shim.so ./crackme AAAAAAAAAAAAAAAA   -> Access granted / flag: DBRT_PP^Zv^^XmG^XHW
```

The dynamic loader resolves `strcmp` to your copy first. This only works because `crackme` is dynamically linked (`file` shows it).

**Step 6: why the flag is garbage.** At `0x401236` the program does `xor ecx,eax`: one operand is a byte from `blob`, the other is a byte of `argv[1]`. A, B and C all leave `argv[1]` as A's. Because XOR is its own inverse, `blob ^ 'A'` is not the flag. **Failed hypothesis:** "bypassing the check solves it." The garbage line kills it. It corrects the misconception that a bypass and a solve are the same thing.

**Step 7: recover the real input** (the understanding path, observed):

```
$ objdump -s -j .rodata crackme    -> at 0x402030..0x402040: "...PASSWORD.correct-horse-ok."
```

The `lea` at 4011c7 pointed at `0x40203a`, which is the `c` of `correct-horse-ok`. In gdb the same string appears at `break *0x4011d4` then `x/s $rsi` (`[Inference]`: `"correct-horse-ok"`). Then `./crackme correct-horse-ok` prints `flag: flag{rev_0k_ctf}`.

### Faded Example

Same binary, but now you *observe* instead of *override*. Fill in the blanks.

```c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
int strcmp(const char *a, const char *b) {
    int (*real)(const char *, const char *) = dlsym(______, "strcmp");
    fprintf(stderr, "[spy] strcmp(\"%s\", \"%s\")\n", a, b);
    return ______;
}
```

> [!question]  
> (1) What goes in the first blank, and what in the second? (2) You run `LD_PRELOAD=$PWD/spy.so ./crackme AAAAAAAAAAAAAAAA`. What do the exit status and the `[spy]` line show? (3) Does this give you the flag directly?

> [!check]- Answer & Why  
> (1) First blank: `RTLD_NEXT`, which means "the next `strcmp` after me", the real libc one. Without it the hook would call itself forever. Second blank: `real(a, b)`, which passes the true verdict through. (2) Observed: `Access denied`, exit 1, and `[spy] strcmp("AAAAAAAAAAAAAAAA", "correct-horse-ok")` on stderr. Your hook leaked the secret at call time. (3) No. It gives you the *input* to type. You still run `./crackme correct-horse-ok` yourself to get `flag{rev_0k_ctf}` (observed). A hook can be a bypass tool or an observation tool, and the observation use is the one that recovers flags here.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Next move |
| --- | --- | --- |
| Patch is the wrong length, or you used the VMA as the offset | Segfault or a corrupted neighbouring instruction | Recheck ch02.it03, recompute the offset, re-dump with `objdump` |
| Binary is statically linked | `LD_PRELOAD` has nothing to override | Use A or B, or find the inlined compare |
| Success output is a **constant** string in `.rodata` | Bypass *does* print the flag, so patching suffices | Check where the flag bytes come from before spending time |
| Flag derives from input (this unit) | Any bypass gives garbage | Recover the real input (Step 7) |
| gdb patch (B) | Lost when the process exits | Use A for a persistent file |

Also note the "timebox" line: if you are still patching after 30 min and the flag is garbage, stop and re-triage.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted.** Using only `crackme`, list the minimum steps to obtain the real flag *without* any bypass. Name the artifact that tells you the password and one thing that confirms the answer.
>
> **Transfer (hypothetical, not a tool output).** A different binary also checks a password with `strcmp`, but its success block does `puts("flag{...}")` with the whole flag as one `.rodata` string. A teammate patches the `je`, gets "granted" with a wrong password, and calls it solved. Is the teammate right? What single check settles it?

> [!check]- Answer & Why  
> **Unassisted:** (1) find the verdict branch with `objdump`, (2) read the `lea` target at the `strcmp` call (`0x40203a`), (3) dump it with `objdump -s -j .rodata` or `x/s $rsi` at the call, (4) run `./crackme correct-horse-ok`. Confirmation: exit status 0 and a readable `flag{...}` line.
>
> **Transfer:** Yes, in that case. The flag is a constant that the program prints regardless of input, so bypassing the gate reveals it. The check is: where do the flag bytes come from? If `strings` or the **Defined Strings** window shows the full flag text, the output is input-independent. If the printed bytes pass through an `xor` or other mixing with the input buffer, as in this unit, the bypass is not enough.

### Retention Anchors

- **Decision trigger:** `call strcmp` → `test eax,eax` → `je/jne` is the verdict branch. Before patching, ask "does later code use my input?"
- **Invariant:** a bypass changes *control flow* (which block runs). It never changes *data* (what `argv[1]` holds).
- **Offset trap:** file offset = VMA − section VMA + section file offset. Verify with `xxd` before and `objdump` after.
- **Error trap:** garbage flag after a bypass means the flag depends on the input. Go find the input.
- **Persistence:** on-disk patches persist, gdb patches do not, and hooks last only while `LD_PRELOAD` is set.

Next: ch06.it03 (scripted debugging and the instruction-count oracle).

## Scripted Debugging and the Instruction-Count Oracle

## Scripted Debugging and the Instruction-Count Oracle

### Advance Organizer

**Goal.** You will take an unseen, early-exit flag checker — one that tests the input character by character and bails out the moment a byte is wrong — and recover the flag without ever reading the comparison logic itself. Instead you will watch how *much work the program does* for each candidate character and let that measurement pick the right one.

**Why this is worth a dedicated unit.** Up to now, every "find the hidden byte" technique you've used (ch00.it05) assumed you could watch the comparison directly — read `strcmp`'s arguments with `ltrace`, or dump an embedded constant from `.rodata`. Sometimes you can't. The binary might be stripped, statically linked, hand-written in assembly, or deliberately obfuscated so that there is no clean `cmp` instruction to break on. The check still *exists* — it still has to execute more code for a correct prefix than a wrong one — but you can no longer read that logic. This unit gives you a way to extract the answer from the checker's *behavior* instead of its *source*.

**One-sentence refreshers on what you already have:**

- ch06.it01 (Targeted Breakpoints and Watchpoints): you can already stop a program at a chosen address or on a memory access and inspect registers when it hits.
- ch00.it05 (Writing a Byte-Level Solver in Python, Unaided): you've already written, from a blank file, a Python loop that tries every byte value against a validity test and keeps the one that passes.

This unit combines both: the "validity test" is no longer a clean predicate you can read off a register — it's a number that has to be *measured*.

> [!question] Entry Prediction  
> A checker reads a 20-byte key, compares it one character at a time, and calls `exit()` the instant a character is wrong. You can't find a usable `cmp` to break on (it's buried in inlined, repeated code). Someone on your team suggests: "just wrap the binary in `time` and try every character — the version that takes longest to run is the one that got further before exiting." You try it. What happens?
>
> > [!check]- Answer & Why  
> > It mostly doesn't work. `time`'s wall-clock measurement is dominated by things that have nothing to do with the checker: process creation overhead, scheduler jitter from whatever else is running on the machine, page-cache warm-up on the first run of a binary, and CPU frequency scaling. For a checker whose "do one more character right" cost is a few hundred extra instructions — a few hundred *nanoseconds* — that signal is far smaller than the noise floor of `fork`+`exec`+process teardown, which is milliseconds. You'll see the "right" character's time jump around run to run, sometimes beaten by a wrong character that happened to get scheduled generously.
> >
> > This is exactly what happened to the team that first solved the RECon 2015 crackme1 challenge referenced below: they spent time trying to get a reliable way to measure a program's execution time before settling on a different approach. Wall-clock time is the wrong oracle. The right oracle is a *count*, not a *duration* — specifically, a count of CPU instructions, which doesn't care how busy the rest of the machine is. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

### Conceptual Why + Worked Example

#### Why instruction count works as an oracle

Picture the checker as a loop (you've seen this shape since ch03.it03: compare, branch, loop back-edge):

```mermaid
flowchart TD
    A[i = 0] --> B{input byte i
correct?}
    B -- "no" --> F[call exit
program ends HERE]
    B -- "yes" --> C[run transform / bookkeeping
for position i]
    C --> D{i == length - 1?}
    D -- "no" --> E[i = i + 1] --> B
    D -- "yes" --> G[print success]
```

Every pass through the loop body before the exit costs a roughly fixed number of instructions. If position *i* is wrong, the program executes the instructions for positions `0..i-1` plus a handful to call `exit`, and then it's gone. If position *i* is right, it executes all of that *plus* another full pass through the loop. So: **the total instruction count the program executes is a monotonically increasing function of how many leading characters of your guess are correct.** You don't need to know what the loop body does. You only need to count how many instructions ran before the process died.

#### Why this doesn't blow up combinatorially

This is the point to directly confront the misconception that brute force is "always infeasible." A full brute force over a 20-character printable-ASCII key is $94^{20}$ guesses — astronomically infeasible. But the oracle lets you brute-force **one position at a time**: fix the confirmed prefix, try each of ~94 printable characters for the next position, keep the one that maximizes the count, move on. That's $94 \times 20 = 1880$ tries in the worst case for a 20-character key — linear, not exponential. A documented real case puts this concretely: a 37-character flag checked against roughly 95 printable characters needed only about 3,500 total executions to recover — fast enough to feel instant. The oracle is what converts an exponential search into a linear one; that's the whole trick. [ctftime](https://ctftime.org/writeup/40689)

#### Worked example: the RECon 2015 `crackme1` triage

The real binary here is `crackme1`, released at the end of Christopher Domas's 2015 REcon talk on his M/o/Vfuscator — a compiler that emits programs built almost entirely out of `mov` instructions, specifically to make static reading miserable. It was solved and written up publicly by security researcher Julien Voisin (dustri.org), and the archived binary and write-up are still available from his blog.

Static triage (the kind you already do with `readelf`/`objdump`/`strings`) on this binary turns up something odd: its import list contains printf, fgets, exit, and sigaction — and nothing else. That's a strong signal before you've read a single instruction of logic: [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

- `fgets` / `printf` instead of raw `read`/`write` → ordinary stdio, nothing weird on the I/O side.
- `sigaction` with no obvious signal-handling need → this is almost certainly how the obfuscated "big loop" of mov-only code drives its own control flow, since mov alone can't branch. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)
- `exit` called from inside what looks like VM dispatch code → this is the side channel: a clean way for the program to stop early, meaning it isn't running the same amount of code on every wrong guess. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

That third bullet is the whole insight. You don't need to crack the mov-only VM to use it.

#### The oracle, two ways

**Way 1 — hardware instruction counter (`perf`), when you have it.** The original solve used the kernel's performance-monitoring counters through `perf stat`, which count real executed instructions with no stepping overhead at all:

```
# Debian 12 (bookworm) / Kali, package linux-perf (or linux-perf-6.1 depending on kernel)
$ perf stat -x, -e instructions:u ./crackme1 <<< "flag{lorem_ipsum}"
```

Running this against a guess reports an exact user-space instruction count on its stderr/CSV output. Their Python driver tried every printable character at each position and kept whichever one produced the highest count, exactly the "per-position brute force" shape above. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

**Label, per the rule about hardware/licensed tools:** `perf stat -e instructions:u` needs the `perf_event_open` syscall, which Docker's default seccomp profile blocks unless the container runs with `--privileged` or `--cap-add=SYS_ADMIN`/`--cap-add=PERFMON` *and* the host's `/proc/sys/kernel/perf_event_paranoid` allows it for a non-root user. In a shared CTF container you frequently won't have this. **Free, always-available equivalent: GDB**, which only needs `ptrace`, almost always permitted.

**Way 2 — raw instruction stepping with gdb's Python API (this unit's new tool).** This is the generalizable template you can run anywhere GDB runs, because it counts instructions by literally stepping through them:

```python
# count_instructions.py — Debian 12, gdb 13.1-3 (built against libpython3.11)
# Usage: gdb -batch -q -x count_instructions.py ./target

import gdb

_exited = {"done": False}
gdb.events.exited.connect(lambda ev: _exited.__setitem__("done", True))

def count_instructions(stdin_path):
    _exited["done"] = False
    gdb.execute(f"starti < {stdin_path}", to_string=True)
    n = 0
    while not _exited["done"]:
        gdb.execute("stepi", to_string=True)
        n += 1
    return n
```

`starti` stops the program at its very first instruction (before any libc startup code has a chance to run), with stdin already redirected from the file you pass in. From there, `stepi` executes exactly one machine instruction and returns control to the script — you're not relying on any particular breakpoint address, which is valuable precisely when (as here) static analysis hasn't given you one yet.

### Faded Example

The idea above — count instructions with the gdb Python API, maximize per position — is exactly what was published against a second real movfuscator crackme: SwampCTF 2019's **`future_fun`**, write-up by Ammar Askar, binary mirrored in the `guyinatuxedo/ctf` archive. Rather than stepping every instruction one by one (which, for a mov-only VM running millions of instructions, is punishingly slow — more on that in Boundary Conditions below), the published solution picks a single address inside the obfuscated VM's dispatch loop and counts how many times *execution revisits it* in one run. Revisits of a loop address are a cheap, countable proxy for "how many instructions ran," and GDB's breakpoint object gives you that count for free via `hit_count`.

Below is the structure of that script with four blanks. Fill them in, then check your answer.

```python
import gdb
import string

gdb.execute("file future_fun")
# (1) __________________________  # keep the inferior alive instead of
                                   # letting signals from the VM's
                                   # dispatch mechanism stop it

class LoopHit(gdb.Breakpoint):
    def stop(self):
        return False   # never actually halt execution — just count hits

bp = LoopHit("*0x805262f")   # address inside the VM dispatch loop
bp.ignore_count = 90000000

flag = ""
while not flag.endswith("}"):
    for ch in string.printable:
        # (2) __________________________  # reset the counter before each try

        candidate = flag + ch
        with open("flagfile", "w") as f:
            f.write(candidate + "\n")

        gdb.execute("r < flagfile > /dev/null")

        # (3) __________________________  # the decision: is this candidate
                                           # an improvement over the best
                                           # one seen so far at this position?
        if bp.hit_count > (len(candidate) + 1) * 1000:
            flag = candidate
            # (4) __________________________  # stop trying more characters
                                               # at this position
```

> [!question] Fill in blanks (1)–(4) before expanding.
>
> > [!check]- Answer & Why
> >
> > 1. `gdb.execute("handle SIGSEGV nostop noprint pass"); gdb.execute("handle SIGILL nostop noprint pass")` — the movfuscator's dispatch mechanism uses SIGSEGV/SIGILL handlers internally to implement calls and loops, so GDB must be told to pass these signals straight through instead of stopping on them, or the "VM" never actually runs.
> > 2. `bp.hit_count = 0` — each new candidate character needs its own fresh count; otherwise hits from the previous (confirmed-correct) run leak into this one and the comparison is meaningless.
> > 3. Nothing to fill — the `if` line is given as written in the skeleton. The *why* is the whole unit: `bp.hit_count` grows with how much of the input matched before the VM bailed, so a jump well above the previous confirmed length means this character extended the correct prefix. A threshold scaled to the candidate's length (rather than a fixed number) keeps the test meaningful as the flag gets longer.
> > 4. `break` — out of the `for ch in string.printable` loop, so the outer `while` starts the next position with the newly confirmed, longer flag.
> >
> > Running this against the real binary recovers the flag flag{g00d_th1ng5_f0r_w41ting} character by character, confirming correct prefixes like g00d along the way before the next wrong guess is detected. [SwampCTF 2019 Future Fun (Reverse) Writeup +2](https://blog.ammaraskar.com/swampctf-future)

### Boundary Conditions & Failure Modes

| Signal you'll see | What's actually happening | What to do |
| --- | --- | --- |
| Counts are identical across several distinct runs of the *same* candidate | ASLR is re-randomizing addresses each run, and/or a background process is stealing cycles mid-measurement | Disable ASLR for the session: `echo 0 > /proc/sys/kernel/randomize_va_space` (needs root) or wrap the target with `setarch $(uname -m) -R ./target`. Re-run the same candidate 2–3 times before trusting a count. |
| Count keeps climbing even past where you're fairly sure the flag ends | Noise, not signal — the "stop and re-triage" trigger from the Target Mental Model | Periodically stop the automated search and run the candidate *interactively* against the live binary to get a ground-truth verdict, rather than trusting the oracle indefinitely. |
| No count differences at all, for any character, at any position | The checker uses a **constant-time compare**: it touches every byte and does the same work regardless of correctness, specifically to defeat this technique | The oracle has nothing to measure. Fall back to static/dynamic reading of the comparison logic itself (ch05/ch06.it01 territory) — this procedure cannot recover the answer here. |
| `stepi`-based counting takes minutes per candidate | Raw single-instruction stepping doesn't scale once the checker (or its obfuscation) runs into the millions of instructions | Switch to a loop-address hit-count (Faded Example above) or, if available, `perf`'s hardware counter — both read the same signal without executing one Python round-trip per machine instruction. |

The "noise past the true boundary" row above is not hypothetical — it is exactly what happened in the RECon 2015 solve: the automated search kept extending the candidate past {recon2016} before being interrupted, while a direct interactive run showed the program already printing its success message for just {recon2016} entered on its own. This is reported here as the real, slightly ambiguous data it is [Unverified beyond what the source shows] — not a fabricated clean ending — precisely so you recognize what a genuine oracle-noise situation looks like on your own screen, rather than only in a sanitized textbook example. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> A separate, real solve (PlaidCTF 2012, the challenge "simple" — a 112-byte custom VM) published its raw per-character counts while brute-forcing the last character of the key `l3ss_1s_m0r3`:
>
> 
>
```
trying key 'l3ss_1s_m0r3z'... 12309
trying key 'l3ss_1s_m0r3_'... 12309
trying key 'l3ss_1s_m0r3-'... 12309
trying key 'l3ss_1s_m0r3!'... 14559
trying key 'l3ss_1s_m0r30'... 12309
trying key 'l3ss_1s_m0r31'... 12309
trying key 'l3ss_1s_m0r32'... 12309
```
>
> Which character is correct, and what in the data tells you that — and what in the data tells you it's probably also the *last* character of the flag?
>
> > [!check]- Answer & Why  
> > `!` is correct: it produces a count of 14559 against 12309 for every other candidate tried at that position — a clear jump, exactly the oracle signature this unit is built around. That it's the *last* character is a secondary inference, not something the count alone proves: in a flag-format challenge you'd next try extending past it and expect counts to flatten out (no further jump for any candidate), which is weaker evidence than a jump but is the natural stopping signal when there's no closing brace to watch for. The published write-up in fact stopped here and confirmed the complete key directly against the live binary, which printed it back successfully. [epita](https://blog.lse.epita.fr/2020/04/11/2012-04-30-plaidctf-2012-simple-writeup.html)[epita](https://blog.lse.epita.fr/2020/04/11/2012-04-30-plaidctf-2012-simple-writeup.html)

> [!question] Transfer: a case where you should *not* reach for this unit's technique  
> picoCTF 2021's "Easy as GDB" is a stripped, 32-bit, PIE ELF binary that checks a flag one byte at a time and exits on mismatch — on the surface, the same shape as everything in this unit. Its real solve sets a GDB breakpoint at the comparison address and reads al and dl directly at that point, for each position, rather than brute-forcing candidate characters at all. Why does that solve skip the oracle entirely, and when would you make the same call?  
> [github](https://0xk4n3ki.github.io/posts/gdb-picoCTF)
>
> > [!check]- Answer & Why  
> > The oracle (counting instructions/hits across many guessed characters) is a workaround for when you **can't read the comparison itself** — it's obfuscated, inlined, or otherwise opaque. "Easy as GDB" is *not* obfuscated: it's an ordinary, un-obscured byte compare, and a single breakpoint sitting right at that `cmp` lets you read the expected byte straight out of a register, once per position, with zero brute forcing. That's strictly less work: one run per position instead of up to ~94.
> >
> > The recognition rule: **if a breakpoint can show you the expected value directly, read it — only reach for the instruction-count oracle when the check itself resists being read**, as with the mov-only VM in this unit's worked examples. Confusing these two is the single most common wasted-effort mistake in this chapter: don't brute-force what you can simply look at.

### Retention Anchors

- **Trigger:** an early-exit, char-by-char checker where you *cannot* find or read a usable comparison (stripped, inlined, obfuscated, or VM-based) → reach for an execution-count oracle. If you *can* read the comparison directly at a breakpoint, do that instead — it's cheaper and this unit's technique is unnecessary there.
- **Invariant:** for a correctly early-exiting checker, instructions executed (or a chosen loop address's hit count) grows monotonically with the length of the correct prefix. This is what turns an exponential whole-flag search into a linear per-position one.
- **Never use wall-clock time as the oracle.** `time ./target` is swamped by process-start and scheduling noise long before the checker's per-character cost is visible. Count instructions (or a proxy for them), don't time them.
- **`perf stat -e instructions:u`** is the exact, zero-overhead way to get this count, when `perf_event_open` is actually available in your container (it frequently isn't, by default, under Docker). **`gdb -batch -x script.py` with the Python API** (`starti`, `stepi`, `gdb.events.exited`, or a hit-counting `gdb.Breakpoint`) is the portable fallback that only needs `ptrace`.
- **Error trap:** stale counts across identical runs mean ASLR or system noise, not a flat signal — disable ASLR and re-measure before concluding a character is wrong. A count that seems to climb forever past where you expect the flag to end is the same symptom in reverse — re-verify against the live binary rather than trusting the automation indefinitely.
- **Hard stop:** a constant-time comparison defeats this entire family of techniques outright — there's no information to measure. Recognize that failure mode quickly (identical counts for every character at every position) and switch back to static/structural analysis rather than burning your timebox on a dead approach.

## Anti-Debugging Encounters: ptrace Self-Checks and Timing

## Anti-Debugging Encounters: ptrace Self-Checks and Timing

### Advance Organizer

**Position:** Chapter 6 (Dynamic Analysis Toolkit: Watch, Patch, Script), Unit 27/39 (`ch06.it04`). You already know how to set breakpoints, read registers, and patch a running process (`ch06.it02`) and how to use `strace`/`ltrace` as black-box oracles that report what a program asks the kernel and libc for without needing its source (`ch01.it03`). This unit is the first place those two skills get used *against* the toolchain itself.

**The problem this solves:** Some binaries do not merely compute the wrong answer when attacked wrong — they compute a *different program* depending on whether a debugger is attached. You will meet a crackme that prints its prompt normally but exits silently under `gdb`. Before you can reconstruct its flag-checking logic, you have to find and defeat the code that is making that decision, or every later static/dynamic finding you make will be from the wrong execution path.

**Timebox:** 75 minutes for a novice working a single ptrace-or-timing-style crackme end to end (detect → isolate → bypass twice → confirm the real path runs). **Re-triage condition:** if behavior still differs under `gdb` after you've neutralized the ptrace call and any timing comparison you can find, stop guessing — diff the `strace` and `ltrace` logs from both runs side by side first. A changed file descriptor table, a different `TERM`/`COLUMNS` environment variable, or an ASLR-dependent address printed to stdout can all look like "anti-debug" but are not; chasing a ptrace fix for a problem that is actually an environment difference burns the whole timebox.

> [!question] Entry Prediction  
> You run a stripped, dynamically-linked ELF twice. Run 1 (no tools attached): it prints a prompt and waits for input. Run 2 (`gdb ./chal`, then `run`, no breakpoints set): it prints nothing and exits with status 0 before `main`'s normal output would appear. Nothing crashed, nothing hung. Predict: (a) is this more likely a bug triggered by gdb's environment changes, or a deliberate check the program is performing on itself, and (b) if deliberate, what single syscall — already in your `strace` vocabulary from `ch01.it03` — would you expect to appear in run 1's trace, succeed, and then appear in run 2's trace and fail?
>
> [!check]- Answer & Why  
> It is a deliberate check, not a bug, and the syscall is **`ptrace`**, called by the program on itself with the `PTRACE_TRACEME` request. You already know `ptrace` as one of the syscalls `strace` can show you (`ch01.it03`'s vocabulary list names it alongside `read`, `write`, `openat`). What's new here is *why* that specific call fails only under a debugger — covered next — and that a "silent exit, status 0" is the classic signature of a program that checked, didn't like the answer, and left quietly rather than crashing loudly.

### Concrete-to-Abstract Model

**Grounded case — a real crackme's self-check.** `oxfoo1m3` is a 32-bit Linux crackme retired from the crackmes.de archive (the community collection now continued as crackmes.one), analyzed in a public livestream writeup. The author selected it from the archive's professional-difficulty directory specifically because it runs cleanly and demonstrates anti-debugging alongside anti-disassembly tricks. Running it under `strace` on Debian/Kali produces a trace whose first interesting line is the program tracing itself: [coldwind](https://gynvael.coldwind.pl/?id=639)

```
$ strace ./oxfoo1m3
execve("./oxfoo1m3", ["./oxfoo1m3"], [/* 18 vars */]) = 0
ptrace(PTRACE_TRACEME) = -1 EPERM (Operation not permitted)
--- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=0xf001} ---
```

*(quoted from the cited gist writeup; reproduce this yourself by running the binary in your own VM — do not take the line above as a substitute for your own trace)*

The call fails with EPERM, and the program answers by forcing a segmentation fault at a crafted address, 0xf001 — a deliberate hex-speak signature rather than a real memory bug. Compare that against a clean run with nothing attached: the same `ptrace(PTRACE_TRACEME)` call there returns 0, and execution falls through to the real program. [github](https://gist.github.com/meithecatte/da253c9d4a7d53fcd953d9a7d39cb03b)

**Why it fails only under a debugger — the invariant.** A process can be observed by at most one tracer at a time. `PTRACE_TRACEME` is the tracee telling the kernel "notify my parent of all my debug events"; if a debugger is already attached, that tracer slot is occupied, and the self-request returns -1 with `errno = EPERM`. This is documented kernel behavior, not a bug and not a race condition — the Linux `ptrace(2)` man page states the one-tracer-per-process rule directly. The program is reading a true fact about its own process state and branching on it. [coldwind](https://gynvael.coldwind.pl/?id=639)

```mermaid
flowchart TD
    A["execve: program starts"] --> B["ptrace(PTRACE_TRACEME, 0,0,0)"]
    B -->|"no debugger attached
returns 0"| C["normal path:
print prompt, read input,
run real flag check"]
    B -->|"debugger already holds
tracer slot: returns -1 EPERM"| D["hostile-environment path:
exit(0) silently, or
force SIGSEGV, or
feed decoy logic"]
```

**The structural point:** the branch target (C vs D) is decided once, at process start, by a kernel-level fact (`errno` after one syscall) — not by anything the debugger does to memory or speed. That is what makes it cheap to defeat: you only need to control one return value.

### Worked → Faded Practice + Misconception Repair

**Worked example — catching the syscall itself.** A second retired challenge, `shallweplayagame` (BalCCon2k20 CTF, rev category), uses the identical `PTRACE_TRACEME` trick and was solved live with `gdb`'s syscall catchpoint rather than a binary patch. The solver set a catchpoint on the `ptrace` syscall so gdb would stop both when the call was made and when it returned, then forced the return value to zero on the way out. [ctftime](https://ctftime.org/writeup/24049)

Annotated, instruction by instruction, the stop on return looked like this (addresses and the exact register are from that one build — yours will differ, but the pattern will not):

| Line | What it is | Why it matters |
| --- | --- | --- |
| `Catchpoint 2 (call to syscall ptrace)` | gdb stopped *before* the kernel runs the request | You haven't let the real `-1` happen yet |
| `=> ... mov QWORD PTR [rsp+0x10],rax` | the next instruction to execute, shown via `rip` | This is where the syscall's return value (in `rax`) gets stored to a stack slot — the thing the program will later test |
| `(gdb) set $rax = 0` | overwrite the return value before it's stored | `rax` holds the syscall's answer; forcing it to 0 means "pretend `PTRACE_TRACEME` succeeded" |
| `(gdb) c` → `Catchpoint 2 (returned from syscall ptrace)` | the second stop, post-return | Confirms the forced value is what gets stored, not the real `-1` |

This is the same `catch syscall` + `set $register` mechanic you used for conditional breakpoints and register inspection in earlier ch06 units — applied here to a specific syscall number instead of a generic stop.

**Second bypass — a shim instead of a live edit.** You already built an `LD_PRELOAD` shared library to override `strcmp` in `ch06.it02`. The identical mechanism overrides `ptrace`: a shim library exporting its own `ptrace` symbol loads before libc's, and the dynamic linker resolves every call to the shim's version instead, which can simply return 0 unconditionally. The difference from the catchpoint method is persistence and reach: a catchpoint lives only for one gdb session and one breakpoint hit; a preload shim survives `exec`, works without gdb attached at all (so it also survives any timing check that specifically detects gdb's presence), and patches every call site in one shot rather than one per catchpoint. [dev](https://dev.to/nuculabs_dev/bypassing-ptrace-calls-with-ldpreload-on-linux-12jl)

**Rejected alternative, and why:** patching the on-disk `ptrace` call to a `ret` is also valid (you did on-disk patches in `ch06.it02`) but costs you the ability to re-enable tracing later if the challenge turns out to use `ptrace` for something other than anti-debug (some challenges, e.g. the KeyGenMe writeup from DEFCON-style events, use `ptrace` *and* `seccomp` together to build a sandboxed fork-exec chain) — a shim or a catchpoint you can toggle per-session is lower commitment for triage.

> [!question] Faded Step  
> You have gdb attached to a binary whose `strace` shows exactly one `ptrace(PTRACE_TRACEME)` call near the start, returning `-1 EPERM`. Write the two-command gdb sequence (catchpoint + register fix) that would make this process believe it is untraced, using only the established `catch syscall` and register-set mechanics — no new syntax.
>
> [!check]- Answer & Why
>
> 
>
```
(gdb) catch syscall ptrace
(gdb) run
# first stop: call to syscall ptrace — let it through
(gdb) continue
# second stop: returned from syscall ptrace, rax holds -1
(gdb) set $rax = 0
(gdb) continue
```
>
> Why this order: you must let the *call* happen (continuing past the first stop) so the kernel's real side effects (if any) still occur; you only falsify the *answer* at the second stop, after the real `-1` is already in `rax` but before the program has copied it anywhere. Setting `$rax` before the call (at the first stop) would do nothing, since the kernel overwrites `rax` with the real return value when the syscall completes.

**Misconception refuted — "a program that behaves differently under a debugger is buggy."** It is not: the one-tracer-per-process rule is deterministic kernel-documented behavior, and a well-built anti-debug check produces the *same* wrong branch on every run under every debugger, every time — that reproducibility is itself evidence of design, not of a race condition or memory corruption. A genuine bug (e.g., an uninitialized-variable read) would not reproduce identically across runs and across different debuggers; a `ptrace`-based check will.

**Timing checks — the second mechanism, and a different failure mode.** A `ptrace` self-check answers "is someone attached?" A timing check instead asks "did this loop take too long?", using two reads of the CPU's timestamp counter (`rdtsc`) bracketing a short block of work:

```
rdtsc            ; first read -> reassembled into t0
... loop body ...
rdtsc            ; second read -> reassembled into t1
sub   t1, t0     ; delta
cmp   delta, THRESHOLD
```

With nothing attached, five baseline runs of a teaching specimen built this way produced deltas in the low hundreds of cycles against a 50,000-cycle threshold — comfortably clean. Running the same specimen under gdb with no breakpoints set at all produced an identical clean delta, because merely attaching a debugger does not slow the measured instructions. [pdx](https://web.cecs.pdx.edu/~dmcgrath/courses/F26/malware/anti_analysis_activity.html)

```mermaid
flowchart LR
    T0["rdtsc #1
(t0 latched)"] --> W["timed window
(loop body)"]
    W --> T1["rdtsc #2
(t1 latched)"]
    T1 --> D["delta = t1 - t0"]
    D --> J{"delta > threshold?"}
    J -->|"breakpoint/step
INSIDE window"| HIGH["delta in the
hundreds of thousands+
→ detected"]
    J -->|"no stop inside window,
or breakpoint placed
AFTER t1"| LOW["delta stays in the
low hundreds
→ clean"]
```

Stopping once with a breakpoint placed inside that window inflated the measured delta to roughly 400,000 cycles against the same 50,000 threshold, and pausing a few seconds to read the screen while stopped inside the window pushed it past eleven billion cycles — because the timestamp counter advances at a fixed rate regardless of what the core is doing, so any wall-clock pause while a breakpoint holds the process shows up directly in the delta. [pdx](https://web.cecs.pdx.edu/~dmcgrath/courses/F26/malware/anti_analysis_activity.html)

**Failed path, named explicitly:** a learner's first instinct is to single-step (`stepi`/`nexti`) through the timed region to watch each instruction execute — exactly the skill drilled in earlier ch06 units for reading a trace line by line. Here it is the wrong move: every `stepi` stop is a stop, and a stop inside the window is a stop inside the window whether you intended to linger or not. **The evidence that kills this hypothesis** is the delta table above — a single incidental stop inside the window already produces a delta thousands of times over threshold; stepping ten or twenty instructions one at a time guarantees detection on every single run, with no exception. **The correction:** place one breakpoint *after* the second `rdtsc` and the comparison, run to it in one `continue`, and read the already-computed delta or verdict register directly — the technique you already used for reading arguments before a call (`ch05`/established "breaking before a call" skill), now applied to reading a result after a measurement instead of stepping through it.

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> Explain, in your own words and using the invariant from this unit (not a vague "it detects debuggers"), why a `ptrace`-based check and an `rdtsc`-based check fail for two *different* underlying reasons even though both produce the same symptom — the program takes a different path under gdb.
>
> [!check]- Answer & Why  
> A `ptrace` check fails because of **state**: the kernel enforces a single-tracer-per-process limit, so the self-`ptrace(PTRACE_TRACEME)` call returns a different value (-1 vs 0) depending on whether that slot is already occupied — the check reads a fact about process ownership, true for the entire run, independent of anything you do after attaching. An `rdtsc` check instead fails because of **elapsed wall-clock time during a pause**: the TSC does not care who or what is attached, only how much real time passed between two reads, so the trigger is any stop (breakpoint, single-step, or you reading the screen) that happens to land inside the measured window. One is a static yes/no fact checked once at a fixed point; the other is a continuously re-measurable quantity that only misbehaves if your *workflow* — not your *presence* — happens to pause inside the window.

> [!question] Novel Application  
> You're handed an unseen, dynamically-linked, non-stripped ELF. `file` and `ltrace` show nothing unusual. `strace` on a clean run and a gdb-attached run (no breakpoints) are identical except for one extra pair of `clock_gettime(CLOCK_MONOTONIC, ...)` calls appearing close together in the gdb run's log, right before the program's output diverges. There is no `ptrace` call anywhere in either trace. Which of this unit's two mechanisms are you looking at, and what is your first diagnostic move — before touching any breakpoint — to confirm it, given the re-triage condition stated in the Advance Organizer?
>
> [!check]- Answer & Why  
> This is the timing family, not `ptrace` — no `ptrace` syscall appears in either trace, and `clock_gettime` is a userspace-reachable wall-clock source functionally equivalent to `rdtsc` for this purpose (a pair of time reads bracketing a window, compared against a threshold). Your first move is exactly the re-triage instruction: **diff the two `strace` logs you already have** before setting any breakpoint, specifically checking that the *only* difference is the extra `clock_gettime` pair and not something else (an environment variable, a file descriptor, a different arg) that merely correlates with gdb being attached. Once confirmed, proceed as in the worked example: locate the comparison following the second `clock_gettime`/`rdtsc`-equivalent read with `objdump` or a `catch syscall clock_gettime` breakpoint placed *after* the second read, not stepi through the window.

### Retention Anchors

**Core primitives**

- `ptrace(PTRACE_TRACEME)` — one tracer per process; a debugger already attached makes the self-call return `-1`/`EPERM`, a kernel-enforced fact, not a bug.
- Two bypasses for a ptrace self-check: (1) `catch syscall ptrace` + `set $rax = 0` at the post-return stop — session-scoped, per-hit; (2) `LD_PRELOAD` shim exporting a `ptrace` that always returns 0 — process-wide, survives without gdb attached at all.
- `rdtsc`/`clock_gettime` timing check = two time reads bracketing a window, subtracted, compared to a threshold constant.
- Bypass a timing check by placing your stop **after** the second read and the comparison, never by single-stepping through the window.

**Causal edges**

- Debugger attached → tracer slot occupied → self-`ptrace` returns `-1` → program branches to its hostile-environment path.
- Any stop (breakpoint, `stepi`, or a human pause) landing *inside* the timed window → wall-clock delta inflates by orders of magnitude → delta exceeds threshold → timing branch fires.
- Stop placed *after* the window closes → delta already computed from real elapsed time only → check reads as clean.

**Boundary conditions**

- These two mechanisms detect *tooling side effects* (an occupied tracer slot, a wall-clock pause), not code content — they tell you nothing about the flag-checking logic itself; defeating them only earns you the ability to reach that logic, which is `ch07.it01`'s job.
- A timing check's threshold is a fixed, re-derivable number for one binary and one build; recompilation or a different compiler changes every address and may change the threshold, so verify the constant fresh each time rather than trusting a prior session's number.
- Detection pairing: security monitoring tools (e.g., Datadog's Cloud Workload Security default ruleset) flag exactly this pattern in production systems. Its stated detection goal is any process calling `ptrace` with `PTRACE_TRACEME`, treating it as a signal worth checking the calling process's identity against — the same syscall you are instrumenting here to bypass a crackme is, on a monitored host, a line in someone else's alert queue. Know this before you practice the same technique outside a lab machine you own or a retired archive challenge. [datadoghq](https://docs.datadoghq.com/security/default_rules/ptrace_antidebug/)

**Where this goes next:** `ch07.it01` assumes the check now runs under your tools and shifts the problem from "can I watch it run" to "what is the per-byte transform it's comparing against" — invert-the-transform work, which this unit deliberately did not touch.

## Chapter 6 Synthesis: Dynamic Analysis Toolkit: Watch, Patch, Script

This chapter gave you four moves for a binary that won't give up its secret to static reading: **watch** the data (breakpoints and watchpoints), **patch or hook** the verdict (bypass), **script** a measurement (instruction-count oracle), and **neutralize** the environment checks that detect you (anti-debugging). The synthesis below connects them and trains you to choose between them under pressure.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    START["Target binary: static tools show little<br/>(ltrace: no compare, strings: only messages)"] --> ANTI{"Does it behave differently<br/>under a debugger?"}

    ANTI -- "Yes: hostile-environment path" --> TRACER["Debugger occupies tracer slot<br/>self-ptrace returns -1/EPERM"]
    ANTI -- "Yes: delta over threshold" --> TIMING["Stop landed inside timed window<br/>rdtsc / clock_gettime delta inflates"]
    TRACER --> BYP1["catch syscall ptrace + set rax=0<br/>OR LD_PRELOAD ptrace shim"]
    TIMING --> BYP2["Place stop AFTER 2nd time read<br/>and compare, never step the window"]
    BYP1 --> CLEAN["Clean run: checker logic reachable"]
    BYP2 --> CLEAN
    ANTI -- "No" --> CLEAN

    CLEAN --> DATA["Data-first dynamic analysis"]
    DATA --> WATCH["awatch ONE byte at a literal address<br/>value = WHO touches it, not WHAT"]
    WATCH --> LIBC{"Where did the hit land?"}
    LIBC -- "In libc" --> BT["Read frame with bt, continue past it"]
    LIBC -- "In binary code" --> CULPRIT["Culprit = instruction BEFORE rip"]
    BT --> WATCH
    CULPRIT --> VERDICT["Find verdict branch:<br/>call strcmp, test eax,eax, je/jne"]

    VERDICT --> READABLE{"Can you read the comparison<br/>at a breakpoint?"}
    READABLE -- "Yes" --> READ["Break there, read expected value.<br/>Conditional: break *ADDR if $al == VALUE"]
    READABLE -- "No: stripped, inlined,<br/>obfuscated, VM" --> ORACLE["Instruction-count oracle<br/>(grows with correct prefix)"]
    ORACLE --> PERF["perf stat -e instructions:u<br/>if perf_event_open available"]
    ORACLE --> GDBPY["gdb -batch -x script.py<br/>only needs ptrace"]
    PERF --> LINEAR["Exponential search becomes<br/>linear per-position recovery"]
    GDBPY --> LINEAR

    VERDICT --> BYPASS{"Does later code USE my input?"}
    BYPASS -- "No" --> PATCH["Bypass: flip control flow<br/>(file patch, gdb patch, or hook)"]
    BYPASS -- "Yes" --> GARBAGE["Garbage flag after bypass:<br/>go find the input instead"]
    GARBAGE --> READ
    GARBAGE --> ORACLE
    PATCH --> FLAG["Flag"]
    READ --> FLAG
    LINEAR --> FLAG
```

Read the map as a decision flow with one loop: you clear anti-debug obstacles first, locate the verdict through data, then choose between *bypassing* the check, *reading* the answer, or *measuring* your way to it. A garbage flag after a bypass sends you back into the read or measure branches, because the flag depended on your input.

### Side-by-Side Discrimination Table

| Situation | Reach for | Why it fits | Characteristic failure mode |
| --- | --- | --- | --- |
| You know where input lands but not who reads it | `awatch` on **one byte** at a literal address | A watchpoint answers *who*, not *what* | Watching `$rdi` or `$rbp - 0x28` instead of a typed number; watching a pointer instead of the bytes it points to |
| A watchpoint hit lands in libc | `bt`, read the frame, `continue` | The first reader of the libc-side buffer is libc itself | Staring at the libc instruction instead of the caller frame |
| A watchpoint hit lands in the binary's own code | Inspect the instruction **before** `rip` | `rip` already points past the culprit | Subtracting bytes from `rip` instead of reading the previous instruction |
| Many loop iterations, you want exactly one | `break *ADDR if $al == VALUE` | Conditional breakpoint skips the noise | Reusing a stale address from a previous session (ASLR) |
| You need the verdict end of the program | `catch syscall write` under a terminal, then `bt` to the return address | The output syscall is a fixed landmark near the verdict | Leaving old watchpoints enabled after the function returns |
| Checker is readable at a breakpoint | Read the comparison directly | Cheapest technique; no oracle needed | Over-engineering with an oracle when a breakpoint would do |
| Checker is stripped, inlined, obfuscated, or VM-based, early-exiting char by char | Instruction-count oracle | Count grows monotonically with the correct prefix | Using wall-clock `time` as the oracle (noise swamps the signal) |
| Exact instruction counts wanted | `perf stat -e instructions:u` | Exact, near-zero overhead | `perf_event_open` unavailable in a default Docker container |
| Portable counting | `gdb -batch -x script.py` (`starti`, `stepi`, hit-counting `gdb.Breakpoint`) | Only needs `ptrace` | Stale counts from ASLR; a count that climbs forever past the expected flag end |
| Verdict branch found and later code ignores your input | Patch or hook the branch (control flow) | Bypass changes *which block runs* | Expecting a bypass to change *data* such as `argv[1]` |
| Flag is garbage after a bypass | Go find the real input | The flag was derived from your input | Patching harder instead of changing approach |
| Self-`ptrace` returns `-1` under gdb | `catch syscall ptrace` + `set $rax = 0`, or `LD_PRELOAD` shim | Tracer slot is occupied; the check is about tooling | Applying the gdb-scoped fix and expecting it to persist without gdb |
| Timing check fires under the debugger | Stop **after** the second time read and compare | Delta is computed from real elapsed time only | Single-stepping through the timed window |

**Persistence cheat-line:** on-disk patches persist, gdb patches die with the session, and an `LD_PRELOAD` hook lasts only while the variable is set.

**Scope reminder:** the anti-debugging bypasses detect and defeat *tooling side effects*. They tell you nothing about the flag logic. They only earn you access to it.

### Interleaved Practice Set

> [!question]  
> **Problem 1.** A crackme prints "Wrong!" for bad input. `ltrace` shows no string compare, and `strings` shows only the success and failure messages. You run it under gdb and it immediately takes a different path than it does outside gdb, printing a decoy message. You've confirmed that the program calls `ptrace` early.
>
> (a) What is the first thing to neutralize, and give two ways to do it. (b) Once past that, what is your next technique for finding where the input is examined, and what exactly do you watch?

> [!check]- Answer & Why  
> **(a)** The self-`ptrace(PTRACE_TRACEME)` check. Your debugger occupies the single tracer slot, so the program's own call returns `-1`/`EPERM` and it branches to its hostile-environment path. Two bypasses:
>
> 1. `catch syscall ptrace`, then at the post-return stop `set $rax = 0`. This is session-scoped and needs repeating on every hit.
> 2. An `LD_PRELOAD` shim exporting a `ptrace` that always returns 0. This is process-wide and works even without gdb attached.
>
> **(b)** `ltrace` showing no compare and `strings` showing only messages is the trigger for data-first dynamic analysis. Find where your input lands, then `awatch` **one byte** of the buffer using a literal address (not `$rdi` or a stack expression). The watchpoint tells you *who* reads that byte. Expect the first hit in libc (the reader of the libc-side buffer), so use `bt` to read the frame and `continue` past it until a hit lands in the binary's own code.
>
> **Why:** Anti-debug must be cleared first because it corrupts every later observation. A wrong path under gdb would send your watchpoint session after decoy logic.

> [!question]  
> **Problem 2.** You `awatch` a byte of your input buffer. The first hit is inside `__strlen_avx2`. Your teammate says, "The check is in libc, so there's nothing to reverse." A second hit then lands in the binary at `0x401236`, and `rip` shows `0x401239`. The instruction at `0x401236` is `movzx eax, byte ptr [rbx+rcx]`. Later you see `call strcmp` → `test eax,eax` → `jne`. (a) Is your teammate right? (b) Which instruction is the culprit for the second hit? (c) You now want to patch `jne` to skip the failure. What question must you answer before you do?

> [!check]- Answer & Why  
> **(a)** No. The first reader of the libc-side buffer is libc itself, so a libc hit is expected. Read the frame with `bt`, not the libc instruction, and continue past it.
>
> **(b)** The instruction at `0x401236`, the one **before** `rip`. A watchpoint reports after the access completes, so `rip` points past the culprit. You do not subtract a byte count; you look at the previous instruction.
>
> **(c)** "Does later code use my input?" A bypass changes control flow (which block runs), never data (what `argv[1]` holds). If the success path derives the flag from the input, patching `jne` produces a garbage flag. In that case you must recover the real input (read the expected value at the `strcmp` breakpoint, or use the oracle) rather than patch.
>
> **Why:** This chains the watchpoint invariant ("the first reader is libc"), the post-access `rip` rule, and the bypass-vs-understanding decision.

> [!question]  
> **Problem 3.** A stripped binary checks a 12-character password one character at a time and exits at the first mismatch. The comparison is inlined and heavily obfuscated, so no breakpoint shows you the expected byte. A teammate proposes timing each guess with `time ./target` and picking the slowest. You find that `perf stat -e instructions:u` fails with a `perf_event_open` error inside your Docker container.
>
> (a) Why is the teammate's approach wrong? (b) What do you use instead? (c) Why does this make the search tractable? (d) After you recover the first 5 characters, the counts stop being stable between identical runs. What do you check?

> [!check]- Answer & Why  
> **(a)** Wall-clock time is swamped by process-start and scheduling noise long before the per-character cost is visible. Count instructions (or a proxy), don't time them.
>
> **(b)** The portable fallback: `gdb -batch -x script.py` using the Python API (`starti` + `stepi` with a counter, or a hit-counting `gdb.Breakpoint` on a loop address, with `gdb.events.exited` to report). It only needs `ptrace`, which `perf_event_open` restrictions don't affect.
>
> **(c)** For a correctly early-exiting checker, the instruction count grows monotonically with the length of the correct prefix. The correct character at each position is the one yielding the highest count, so you solve 12 positions × a small alphabet (linear) instead of searching the whole 12-character space (exponential).
>
> **(d)** Suspect ASLR or system noise, not a genuinely flat signal. Disable ASLR and re-measure before concluding a character is wrong.
>
> **Why:** The oracle is only the right tool because the comparison cannot be read directly. If you could read it at a breakpoint, that would be cheaper.

> [!question]  
> **Problem 4.** You want to use the instruction-count oracle from Problem 3's technique, but the binary also contains an `rdtsc` pair bracketing its work and a threshold check. Under your gdb script, which single-steps with `stepi`, the program always takes its "too slow" branch. (a) Why? (b) What is the minimal fix to the placement of your measurement? (c) Does fixing this tell you anything about the password?

> [!check]- Answer & Why  
> **(a)** Every `stepi` is a stop inside the timed window. The wall-clock delta between the two `rdtsc` reads inflates by orders of magnitude, exceeding the threshold constant, so the timing branch fires.
>
> **(b)** Don't stop inside the window. Place your stop **after** the second time read and the comparison, so the delta is computed from real elapsed time only. For counting, use a method that doesn't pause within the window (for example, hit-counting a breakpoint that is outside the timed region, or counting from a point after the check has already read clean).
>
> **(c)** No. Timing and `ptrace` checks detect tooling side effects, not code content. Defeating them only earns you access to the checker logic; recovering the password is still the oracle's job.
>
> **Why:** This forces you to combine the oracle (needs stepping or counting) with the timing boundary condition (stepping inside the window is itself the trigger).

### Novel Transfer Challenge

> [!question]  
> You are handed an unfamiliar stripped binary, `vault`. It reads a license key from `argv[1]` and prints either `Access granted: <8 hex chars>` or `Access denied`. Observations:
>
> - `ltrace` shows no compare call; `strings` shows only the two messages.
> - Run directly, it behaves normally. Run under gdb, it prints `Access denied` even for inputs you believe are close.
> - You suspect the check is char-by-char with early exit, but the loop body is a tangle of inlined arithmetic you cannot read.
> - In a container, `perf stat` is denied.
> - A colleague patches the final `jne` so `vault` always prints `Access granted`, but the 8 hex chars it prints change every time you vary your input.
>
> Lay out a complete plan, in order, to recover the real key and flag. Name each technique, say why it is needed at that step, and explain what the colleague's result tells you.

> [!check]- Answer & Why  
> **Step 0: Interpret the colleague's result first.** The patched binary prints "Access granted" but the hex chars change with the input. That means the flag is *derived from the input*. A bypass changes control flow, never data, so patching cannot give you the right flag. This tells you to stop bypassing and recover the real key. (The error trap: garbage flag after a bypass means "go find the input.")
>
> **Step 1: Defeat the environment check.** The different behavior only under gdb points to an anti-debugging check, likely a `ptrace(PTRACE_TRACEME)` self-check (your debugger occupies the tracer slot, so it returns `-1`/`EPERM`). Use `catch syscall ptrace` + `set $rax = 0` at the post-return stop, or build an `LD_PRELOAD` shim exporting a `ptrace` that returns 0. If the symptom persists, suspect a timing check next, and keep all your stops outside any timed window (after the second read and compare). This only gets you to the checker; it reveals nothing about the key.
>
> **Step 2: Decide read vs. measure.** You could try data-first analysis (`awatch` one byte of `argv[1]` at a literal address, treat the libc hit as expected, `bt` past it, then find the instruction before `rip` in the binary) to locate the loop. But the comparison is obfuscated and unreadable at a breakpoint, so reading the expected value directly is not available. That is exactly the trigger for the oracle.
>
> **Step 3: Build the instruction-count oracle.** `perf stat -e instructions:u` is unavailable (`perf_event_open` blocked), so use the portable fallback: `gdb -batch -x script.py` with the Python API (`starti`, `stepi`, or a hit-counting `gdb.Breakpoint` on a loop address, ending with `gdb.events.exited`). Never use `time` as the oracle. Disable ASLR so counts are stable across identical runs.
>
> **Step 4: Recover the key linearly.** Fix the first position, try each candidate character, and keep the one producing the highest count (the correct prefix grows monotonically with early exit). Repeat for each position. This is linear per position rather than an exponential search over the whole key. If counts become unstable or climb forever past where the key should end, re-check ASLR and noise before trusting a character.
>
> **Step 5: Verify.** Run `./vault <recovered key>` normally (no gdb). It should print `Access granted: <hex>`, and that hex is the real flag, derived from the true input.
>
> **Why this plan is correct:** It sequences the chapter's ideas by their dependencies: the colleague's garbage flag rules out the bypass branch; anti-debug must be cleared before any observation is trustworthy; and the unreadable comparison selects the oracle over a direct breakpoint read, with the gdb-Python variant chosen because `perf` is unavailable.


# Recovering Check Logic and Reimplementing It

## Transform-Then-Compare Checks: Invert the Per-Byte Transform

## Transform-Then-Compare Checks: Invert the Per-Byte Transform

### Advance Organizer

**Goal.** Take a binary that prints "Access denied!", find the 32 bytes it compares against, find the one-line transform it applies to your input before comparing, run that transform backwards in Python, and feed the result to the original binary.

**When this applies.** The verdict branch (the `je`/`jne` that picks success or failure) sits at the bottom of a loop. Inside the loop, an instruction changes one input byte, and a `cmp` then checks it against a byte read from a fixed address. No `strcmp` or `memcmp` call is involved.

**Refreshers (one sentence each).**

- ch05.it04: a decompiler's pseudo-C is a hypothesis, so it is checked against the trace.
- ch00.it05: `bytes.fromhex`, `ord`/`chr` and a byte-level loop are enough to write a solver without help.
- ch06.it01: `break *ADDR` plus a `commands` block can print registers every time a line runs.

**Timebox (novice): 90 minutes total.** Spend about 20 minutes on triage and the trace, 20 on extraction, 15 on the inverse, and keep the rest in reserve.

**Stop and re-triage if:**

- 20 minutes pass and you still can't find a `cmp` inside a loop that reads from a `lea reg,[rip+…]` address. Go back to the verdict-branch method from chapter 5.
- Your candidate has more than a couple of non-printable bytes. The direction or the constant is wrong.
- The inverse is right for 31 of 32 bytes. Look for an off-by-one in the index or an 8-bit wrap (see Boundary Conditions).

**Artifact and environment.**

- The real artifact is the check logic of picoCTF 2019 **vault-door-6** (Java, retired, still hosted in the picoGym archive).
- A Java source file doesn't give you a native register trace, so I wrote a **C port** of its check for this unit. It has the same transform and the same 32 expected bytes, and it is compiled and stripped so it behaves like an unseen binary.
- I could not re-fetch the original Java source here. I transcribed the array and the `^ 0x55` loop from it. [Unverified against the live archive] The decoded result below reads as coherent text, which is strong evidence the transcription is right, but compare it against the picoGym copy.
- Every block below was run in an **Ubuntu 24.04.5** sandbox. Debian 12 or Kali should accept the same commands, but I did not run them there [Unverified]. Package versions and compiler output will differ on bookworm, so do not copy my addresses. Find yours using the pattern in the trace.

```bash
# Base image: ubuntu:24.04 (observed). Debian 12 / Kali: same packages expected [Unverified]
apt-get update && apt-get install -y gcc gdb binutils python3 xxd file
gcc --version | head -1   # observed: gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
gdb --version | head -1   # observed: GNU gdb (Ubuntu 15.1-1ubuntu1~24.04.1) 15.1
python3 --version         # observed: Python 3.12.3
```

> [!note]- Build source for the C port (instructor copy: do not read before you trace)
>
> 
>
```c
/* C port of the check in picoCTF 2019 "vault-door-6" (Java original, retired). */
#include <stdio.h>
#include <string.h>
static const unsigned char expected[32] = {
    0x3b, 0x65, 0x21, 0x0a, 0x38, 0x00, 0x36, 0x1d,
    0x0a, 0x3d, 0x61, 0x27, 0x11, 0x66, 0x27, 0x0a,
    0x21, 0x1d, 0x61, 0x3b, 0x0a, 0x2d, 0x65, 0x27,
    0x0a, 0x6c, 0x61, 0x6d, 0x37, 0x6d, 0x6d, 0x6d,
};
int check(const char *s) {
    if (strlen(s) != 32) return 0;
    for (int i = 0; i < 32; i++)
        if (((unsigned char)s[i] ^ 0x55) != expected[i]) return 0;
    return 1;
}
int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s INNER\n", argv[0]); return 2; }
    if (check(argv[1])) { puts("Access granted."); return 0; }
    puts("Access denied!"); return 1;
}
```
>
> Build: `gcc -O0 -g0 -no-pie -o vd6 vd6.c && strip vd6`

---

> [!question] Entry Prediction  
> The binary computes `t = f(c)` for each input byte `c` and compares `t` with the byte `E[i]` stored in the file. You can dump `E`. Two shortcuts tempt a newcomer: **(a)** submit `E` itself as the input, or **(b)** run `f` over `E`. Predict whether each works for `f = c ^ 0x55`, and for `f = c + 0x13`.

> [!check]- Answer & Why  
> **(a) fails for every `f`.** `E` is what `f(input)` must equal, so `E` is the *output* of the transform, not the input. In this binary, 9 of the 32 expected bytes are control characters (one `0x00`, five `0x0a`, two `0x1d`, one `0x11`), and a flag is made of printable characters. A `0x00` also can't be passed through `argv` at all, because NUL ends a string.
>
> **(b) works for XOR and fails for add.** XOR is its own inverse (`a ^ k ^ k == a`), so running `f` forward over `E` happens to undo it. Add has a different inverse (subtract), so running it forward moves away from the answer. The XOR success is a coincidence that hides the bug. The drill below shows the add case failing against a real binary.

---

### Conceptual Why + Worked Example

**Why inversion works.** The check is `f(input[i]) == E[i]` for each position `i`. If `f` is one-to-one on bytes (no two inputs give the same output), exactly one input byte satisfies each position. That byte is `f⁻¹(E[i])`, so you compute it with one pass and never search for it.

```mermaid
flowchart LR
  subgraph BIN["What the binary does, per position i"]
    C["input byte c = s[i]"] --> F["transform f(c)"]
    F --> T["t"]
    T --> CMP{"t == E[i] ?"}
    E["E[i] read from .rodata"] --> CMP
  end
  subgraph YOU["What you do, per position i"]
    E2["E[i] dumped from file"] --> INV["inverse f_inv(E[i])"]
    INV --> C2["c = flag byte"]
  end
  C2 -. "feed back as argv[1]" .-> C
```

**The kinds of per-byte transform and their inverses.** Recognize the transform from the instruction it compiles to.

| Transform `f(c)` | Instruction cue | Inverse `f⁻¹(t)` | Trap |
| --- | --- | --- | --- |
| XOR key `k` | `xor eax, imm` | `t ^ k` (same function) | Self-inverse, so a wrong direction goes unnoticed |
| Add `k` | `add eax, imm` | `(t - k) & 0xff` | Python needs `& 0xff` or a negative number breaks `bytes()` |
| Sub `k` | `sub eax, imm` | `(t + k) & 0xff` | Same wrap |
| Rotate left `n` | `rol` or a shift-left, shift-right and `or` triple | rotate right `n` | Rotate left by `n` is not rotate left by `-n` in a shift expression |
| Table lookup | indexed load where the **input byte is the index** | build the reverse table `{T[c]: c}` | Only valid if no two inputs share an output |

The table-lookup row is described but not built in this unit.

#### Worked example: `vd6`, a stripped native binary

**Step 1: Triage (the black-box view).** Base image Ubuntu 24.04.5, binutils from the same repository.

```bash
./vd6 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; echo "exit=$?"
# observed: Access denied!
# observed: exit=1
strings -n 8 vd6 | grep -i -E "access|usage"
# observed: lam7mmmusage: %s INNER
# observed: Access granted.
# observed: Access denied!
readelf -S vd6 | grep -E "\.rodata|\.text"
# observed: [15] .text   PROGBITS  0000000000401090  00001090
# observed: [17] .rodata PROGBITS  0000000000402000  00002000
```

- **Decision:** the exit status is the pass/fail channel (0 or 1), and the two message strings are the labels on the verdict.
- **Trap in the output:** `strings` printed `lam7mmmusage…` as one run. The last seven bytes of the expected array are printable and have no NUL after them, so `strings` glued them onto the next string. Never take array boundaries from `strings`.
- **Rejected:** `ltrace`. The compare happens inside the binary's own loop, not in a `strcmp` call, so there is no library call whose arguments contain the secret (this follows from the disassembly below; I did not run `ltrace`).

**Step 2: Dump `.rodata` and spot the candidate array.**

```bash
objdump -s -j .rodata vd6     # binutils from Ubuntu 24.04.5
# observed (relevant lines):
#  402020 3b65210a 3800361d 0a3d6127 1166270a  ;e!.8.6..=a'.f'.
#  402030 211d613b 0a2d6527 0a6c616d 376d6d6d  !.a;.-e'.lam7mmm
```

This is 32 bytes starting at `0x402020`, but a candidate is only a hypothesis. Step 3 proves the code reads it.

**Step 3: Annotate the disassembly line by line.** The binary is stripped, so `objdump -d` shows no function names. I found the check by following the `call` out of `main`. Intel syntax (`objdump -M intel`).

| Address | Instruction | What it does and why |
| --- | --- | --- |
| `40117a` | `push rbp` / `mov rbp,rsp` | Frame setup (chapter 3 pattern). |
| `401182` | `mov [rbp-0x18], rdi` | Saves argument 1 (the input pointer `s`) in a local slot. |
| `40118d`–`401196` | `call strlen` / `cmp rax,0x20` / `je 40119f` | The length must be `0x20` = 32. Otherwise it falls to `mov eax,0` and returns 0. |
| `40119f` | `mov [rbp-4], 0` | `i = 0`. |
| `4011a6` | `jmp 4011dc` | Jumps to the loop condition at the bottom. |
| `4011dc`–`4011e0` | `cmp [rbp-4],0x1f` / `jle 4011a8` | Loop while `i <= 31`, which is 32 iterations. |
| `4011a8`–`4011ab` | `mov eax,[rbp-4]` / `movsxd rdx,eax` | `rdx = i`, sign-extended to 64 bits. |
| `4011ae`–`4011b5` | `mov rax,[rbp-0x18]` / `add rax,rdx` / `movzx eax, BYTE PTR [rax]` | `eax = s[i]`, one byte zero-extended. |
| **`4011b8`** | **`xor eax, 0x55`** | **The transform: `f(c) = c ^ 0x55`.** |
| `4011bb` | `mov ecx, eax` | Parks the transformed byte in `cl`. |
| `4011bd`–`4011c0` | `mov eax,[rbp-4]` / `cdqe` | `rax = i`. |
| **`4011c2`** | **`lea rdx,[rip+0xe57]`** | `rdx = 0x4011c9 + 0xe57 = 0x402020`. This is the **array base**, and it matches the dump. `lea` computes an address without reading memory. |
| `4011c9` | `movzx eax, BYTE PTR [rax+rdx*1]` | `eax = E[i]`, using `[base + index*scale]` addressing. |
| **`4011cd`** | **`cmp cl, al`** | **Compares `f(s[i])` with `E[i]`.** |
| `4011cf`–`4011d6` | `je 4011d8` / `mov eax,0` / `jmp 4011e7` | Mismatch: return 0 immediately. |
| `4011d8` | `add [rbp-4], 1` | `i++`. |
| `4011e2` | `mov eax, 1` | The loop finished, so return 1. |

The array's address comes from the `lea` at `4011c2`, and the byte compared against it is `E[i]` at `4011c9`. That ties the dump from Step 2 to the code, so the candidate is confirmed.

*Decompiler output is not shown.* I did not run Ghidra in this build [Unverified claim excluded]. [Inference] Its pseudo-C should show `s[i] ^ 0x55` against a 32-byte array, and ch05.it04 applies: if it shows the array as signed `char`, convert negative values by adding 256.

**Step 4: Confirm in a live run.** Break on the `cmp` and print both sides.

```bash
# Base: ubuntu:24.04; gdb 15.1. Non-PIE build, so 0x4011cd is stable on this build only.
cat > t.gdb <<'EOF'
set pagination off
set disassembly-flavor intel
break *0x4011cd
commands 1
silent
printf "i=%d  cl(user^0x55)=0x%02x  al(expected)=0x%02x\n", *(int*)($rbp-4), $rcx & 0xff, $rax & 0xff
continue
end
run AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
EOF
gdb -q -batch -x t.gdb ./vd6
# observed: i=0  cl(user^0x55)=0x14  al(expected)=0x3b
# observed: Access denied!
```

`'A'` is `0x41`, and `0x41 ^ 0x55 = 0x14`. The compare stopped at i=0, so the check fails at the first mismatching byte. This kills the misconception that the array is the flag. The register holding `E[i]` is compared against a modified input byte, not against the input.

**Step 5: Write the inverse unaided in Python.**

```python
# Python 3.12.3 (observed)
hexdump = ("3b65210a3800361d0a3d6127" "1166270a"
           "211d613b0a2d65270a6c616d376d6d6d")
E = bytes.fromhex(hexdump)
print(bytes(b ^ 0x55 for b in E))
# observed: b'n0t_mUcH_h4rD3r_tH4n_x0r_948b888'
```

**Step 6: Verify against the binary, not against your belief.**

```bash
./vd6 'n0t_mUcH_h4rD3r_tH4n_x0r_948b888'; echo "exit=$?"
# observed: Access granted.
# observed: exit=0
```

The original vault-door-6 wraps this inner string as `picoCTF{…}`, which the Java `main` strips before calling the check. Check the wrapper against your copy.

> **Failed path, named.** Hypothesis: "the expected array is the flag." Evidence that kills it: at `i=0` the register holds `0x3b` while the input byte is `0x41`, and 9 of the 32 array bytes are control characters. Misconception corrected: `E` is the *output* side of the check.

**Trace trick: the correct input advances `i`.** With the right input, the same breakpoint script prints one line per position instead of stopping at once:

```bash
sed -i 's/^run .*/run n0t_mUcH_h4rD3r_tH4n_x0r_948b888/' t.gdb
gdb -q -batch -x t.gdb ./vd6 | grep '^i=' | head -4
# observed: i=0  cl(user^0x55)=0x3b  al(expected)=0x3b
# observed: i=1  cl(user^0x55)=0x65  al(expected)=0x65
# observed: i=2  cl(user^0x55)=0x21  al(expected)=0x21
# observed: i=3  cl(user^0x55)=0x0a  al(expected)=0x0a
```

---

### Faded Example

**Task: invert an addition.** I built a variant (`vd6add`) from the same 32 characters, but with `f(c) = c + 0x13`. It is a constructed drill, not an archived challenge, and it is stripped like the original. Generator (any compiler flags as above):

> [!note]- Drill generator (writes `add.c` and `rol.c`; compile each with `gcc -O0 -no-pie -o vd6add add.c && strip vd6add`)
>
> 
>
```python
inner = b"n0t_mUcH_h4rD3r_tH4n_x0r_948b888"
arr = lambda f: ", ".join("0x%02x" % f(c) for c in inner)
rol = lambda c, n: ((c << n) | (c >> (8 - n))) & 0xff
tpl = r'''#include <stdio.h>
#include <string.h>
static const unsigned char expected[32] = { %s };
int check(const char *s){
    if (strlen(s)!=32) return 0;
    for (int i=0;i<32;i++){ unsigned char c=(unsigned char)s[i]; unsigned char t=%s; if (t!=expected[i]) return 0; }
    return 1;
}
int main(int argc,char**argv){
    if(argc!=2) return 2;
    if(check(argv[1])){puts("Access granted.");return 0;}
    puts("Access denied!");return 1;
}
'''
open("add.c","w").write(tpl % (arr(lambda c:(c+0x13)&0xff), "(unsigned char)(c + 0x13)"))
open("rol.c","w").write(tpl % (arr(lambda c:rol(c,3)), "(unsigned char)((c << 3) | (c >> 5))"))
```

Observed in `vd6add` (Ubuntu 24.04.5, gcc 13.3.0, binutils from the same repo):

```text
  40119f:  add    eax,0x13
  4011a2:  mov    BYTE PTR [rbp-0x5],al
  4011aa:  lea    rdx,[rip+0xe6f]        # 402020
  4011b1:  movzx  eax,BYTE PTR [rax+rdx*1]
  4011b5:  cmp    BYTE PTR [rbp-0x5],al
  # .rodata at 402020: 81438772 8068765b 727b4785 57468572 ...
```

**Steps 1 and 2 (done for you).**

1. Transform: `f(c) = (c + 0x13) & 0xff`, seen at `40119f`. The result is stored at `[rbp-0x5]`.
2. Expected bytes: start at `0x402020`, read with `[rax+rdx*1]`, compared with `cmp` at `4011b5`.

**Steps 3 to 5 (yours).**  
3. Write `f⁻¹` as a Python expression.  
4. Compute the first four input bytes by hand from `81 43 87 72`.  
5. State what the first four bytes should look like if your inverse is right, and what a wrong direction gives.

> [!question] Fill in steps 3 to 5 before opening the answer.

> [!check]- Answer & Why  
> 3. `f⁻¹(t) = (t - 0x13) & 0xff`. In Python, `bytes((t - 0x13) & 0xff for t in E)`. The `& 0xff` keeps a result below zero inside the byte range.  
> 4. `0x81 - 0x13 = 0x6e` (`n`), `0x43 - 0x13 = 0x30` (`0`), `0x87 - 0x13 = 0x74` (`t`), `0x72 - 0x13 = 0x5f` (`_`). That spells `n0t_`.  
> 5. A correct inverse gives printable ASCII from the first byte. The wrong direction (adding `0x13` to `E`) starts `94 56 9a 85 …`, all above `0x7f` and so not printable. Observed: with the full correct inverse, `./vd6add` printed `Access granted.` with exit 0. With the forward transform applied to `E`, the output contained non-ASCII bytes, and the binary printed `Access denied!` with exit 1. This is the failed path from the prediction, and the observed outputs kill it.

---

### Boundary Conditions & Failure Modes

**Where this procedure breaks:**

- **The transform isn't one-to-one.** If two inputs give the same output (for example, a lookup table with repeated entries), there is no single inverse. Either several inputs pass or you must pick among them.
- **The loop bound is wrong in your reading.** In `vd6` the bound is `jle` against `0x1f`, which is 32 iterations. Reading it as `<` gives 31 iterations, so you drop the last byte. This is the classic "31 of 32 bytes right" failure (re-triage trigger).
- **Python negative numbers.** Without `& 0xff`, `bytes([x - 0x13 ...])` raises `ValueError` for any `x < 0x13` (Python's rule that bytes must be in `range(0, 256)`).
- **The array is wider than you assumed.** An array of 32-bit values would show a stride of 4 in `[rax*4+rdx]`. Always read the scale in the addressing mode, not just the base.
- **The transform is more than one instruction.** One instruction (`xor`) is easy. A rotate showed up in my `vd6rol` build as `lea edx,[rax*8+0x0]`, `shr al,0x5`, `or eax,edx`. That is a shift-left-by-3, a shift-right-by-5 and an `or`, which together are a rotate-left-by-3 on a byte. A compiler can express one idea in three instructions. If the transform seems to take several instructions, ask what the combination does to one byte.
- **Do not trust addresses from this page.** The compiler on your system may place the loop elsewhere.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Build `rol.c` from the generator above and compile it with `gcc -O0 -no-pie -o vd6rol rol.c && strip vd6rol`. Do **not** read `rol.c`. Using only the binary, a disassembler and gdb, (1) find the transform and the expected array, (2) derive the inverse, (3) produce the 32-character input, and (4) verify it with the binary's exit status. Timebox: 25 minutes.

> [!check]- Answer & Why
>
> - Transform, observed in the disassembly: `lea edx,[rax*8+0x0]`, `shr al,0x5`, `or eax,edx`. That is `(c << 3) | (c >> 5)` on a byte, so a **rotate left by 3**. The compare is `cmp BYTE PTR [rbp-0x5], al` against bytes read from `0x402020`.
> - Expected bytes begin `73 81 a3 fa 6b aa 1b 42 fa 43 a1 93 22 99 93 fa` (the first 16, observed from the `.rodata` dump).
> - Inverse: **rotate right by 3**, `((t >> 3) | (t << 5)) & 0xff`.
> - Check by hand: `0x73 = 0111 0011`. Rotating right by 3 moves the low three bits `011` to the top, giving `0110 1110 = 0x6e`, which is `n`. Rotating `n` left by 3 gives `0x73`.
> - Observed: the Python inverse produced `b'n0t_mUcH_h4rD3r_tH4n_x0r_948b888'`, and `./vd6rol` printed `Access granted.` with exit 0. Applying the *forward* rotate to `E` instead printed `Access denied!` with exit 1.
> - Why: a rotate loses no bits, so it is one-to-one, and inverting it means rotating the other way by the same count.

> [!question] Transfer (novel case, arithmetic only; this binary is hypothetical and not built)  
> A binary applies two steps per byte, in this order: `t = (c ^ 0x55) + 0x13`, and it compares `t` with `E[i]`. For the byte `E[i] = 0x4e`, what is `c`? What do you get if you undo the steps in the *same* order as the code applies them?

> [!check]- Answer & Why  
> **Undo in reverse order.** The code does XOR then add, so you undo the add first, then the XOR: `0x4e - 0x13 = 0x3b`, then `0x3b ^ 0x55 = 0x6e`, which is `n`.
>
> **Same order gives garbage.** `0x4e ^ 0x55 = 0x1b`, then `0x1b - 0x13 = 0x08`, a backspace control character. Inverses of a sequence run in the opposite order, like taking off socks and shoes: whatever was done last is undone first. Check any candidate against the original binary before trusting it.

---

### Retention Anchors

**Decision triggers.**

- Seeing `cmp` against an indexed load from a `lea reg,[rip+…]` address inside a loop: it is a transform-then-compare check, so find the transform one step above the `cmp`.
- Seeing `xor` with an immediate: run the same function backwards. Seeing `add` or `sub` with an immediate: reverse it with the opposite operation and mask with `& 0xff`. Seeing a rotate or a shift-shift-or triple: rotate the other way.
- Your candidate is non-printable: stop and check the direction and the constant before anything else.

**Invariants.**

- The expected array is the **output** of the transform, never the input.
- The check holds for position `i` exactly when `f(input[i]) == E[i]`, so each position can be solved on its own.
- Verification against the binary comes last, by exit status.

**Error traps.**

- XOR hides the "apply instead of invert" mistake because it is self-inverse.
- Taking array boundaries from `strings` output (it glued the array's tail onto `usage:`).
- Forgetting `& 0xff` after subtracting.
- Reading `jle 0x1f` as 31 iterations instead of 32.
- Undoing a two-step transform in the original order.

**Next.** ch07.it02 covers transforms whose behaviour depends on position (a key that changes with `i`), state carried across the loop, and shuffled positions. The single-instruction inverse from this unit does not carry over to those cases unchanged.

## Position-Dependent Transforms, Accumulators and Permutations

## Position-Dependent Transforms, Accumulators and Permutations

### Advance Organizer

[Unverified] Treat this whole unit as labeled. "Observed" below means I compiled and ran it in the authoring sandbox. Everything else carries an inline tag.

**Goal.** A check loop looks like "transform each byte, then compare with a stored array." Decide from its trace which of three shapes it has:

- **Index-dependent:** the transform changes with the position $i$.
- **Permutation:** bytes move to different positions.
- **Accumulator:** a value survives from one iteration to the next.

Then pick the matching inverse and reject the other two.

**Refresher (ch07.it01).** You located the expected-bytes array and the loop, wrote the function that undoes one byte, and checked it against the binary. That only works when every byte is transformed the same way, alone, in place.

**Why this order.** We need "the transform can depend on $i$" first, because it changes the inverse function but not the program's shape. Then "bytes can move," because it changes where you look. Last comes "bytes can remember," because it breaks the one-byte-at-a-time habit itself. Each step adds one thing to track.

**Prerequisite check.** If `add DWORD PTR [rbp-0x4],0x1` / `cmp` / `jle` back to the top doesn't read as "counter, test, repeat," revisit ch03.it03 before continuing.

**Timebox (novice):** 90 minutes total.

| Phase | Time |
| --- | --- |
| Read worked examples | 30 |
| Faded example | 20 |
| Exit check | 30 |
| Review | 10 |

**Stop and re-triage if** you cannot state which of the three shapes you have after 20 minutes. Then add the one-byte-change test below.

**Artifacts used** (all retired):

- picoCTF 2019 `reverse_cipher` is an ELF `rev` plus a ciphertext file `rev_this`. Its loop subtracts 2 at odd positions and adds 5 at even ones. The transformed range is indexes 8 through 22. One write-up reports the binary is not stripped. [reverse cipher +2](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/reverse-engineering/reverse-cipher.html)
- picoCTF 2019 `vault-door-3` is Java source. It fills a buffer with several loops that read the password at different index formulas. [neocities](https://shukularuni.neocities.org/guide/ctf/picoctf/reverse/vault-door-3.html)
- RARCTF 2021 `verybabyrev`: the write-up describes each compared byte as the previous compared byte XORed with the next flag byte. [Unverified] I did not obtain that binary. Its constants never appear below. [ctftime](https://ctftime.org/writeup/29754)
- picoCTF 2019 `vault-door-7` is used in the transfer check.

**Instance variance.** picoCTF gave each account its own constants:

- Public `vault-door-3` write-ups show different scrambled strings. [johantannh.github.io +2](https://johantannh.github.io/picoctf2019-writeup/reversing)
- Public `reverse_cipher` write-ups show different flags. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/reverse-engineering/reverse-cipher.html)[watchguard](https://watchguard.com/node/96401)

Never copy a flag from a write-up. Re-derive it.

**Native analogues.** `rc`, `vd3`, `acc` and `sum` are C programs I wrote, not the original binaries.

- `rc` and `vd3` reproduce the logic and constants published in write-ups.
- `acc` and `sum` use my own constants. Their plaintexts are training strings, not flags.
- [Unverified] I did not compare their machine code with the originals.

#### Setup (once)

**Base image:** course target is `debian:12`. Captured on Ubuntu 24.04.5 LTS with gcc 13.3.0, GNU objdump (binutils 2.42) and Python 3.12.3. [Unverified] Debian 12 ships older gcc and binutils, so instruction choice and addresses may differ. Re-read addresses from your own `objdump`. [Unverified] On Debian, `apt-get install -y gcc libc6-dev binutils python3` should provide the tools; I could not run it (no network).

```bash
mkdir -p ~/u29 && cd ~/u29
cat > rc.c <<'EOF'
#include <stdio.h>
#include <string.h>
static const unsigned char want[24] = "picoCTF{w1{1wq84fb<1>49}";
__attribute__((noinline)) int check(const char *s){
  unsigned char buf[24];
  if (strlen(s)!=24) return 0;
  for (int i=0;i<24;i++){
    unsigned char c = s[i];
    if (i>=8 && i<=22) c = (i&1) ? c-2 : c+5;
    buf[i]=c;
  }
  return memcmp(buf,want,24)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
EOF
cat > vd3.c <<'EOF'
#include <stdio.h>
#include <string.h>
__attribute__((noinline)) int check(const char *p){
  char b[32]; int i;
  if (strlen(p)!=32) return 0;
  for (i=0;i<8;i++)   b[i]=p[i];
  for (;i<16;i++)     b[i]=p[23-i];
  for (;i<32;i+=2)    b[i]=p[46-i];
  for (i=31;i>=17;i-=2) b[i]=p[i];
  return memcmp(b,"jU5t_a_sna_3lpm12g94c_u_4_m7ra41",32)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
EOF
cat > shim.c <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>
#include <string.h>
int memcmp(const void*a,const void*b,size_t n){
  int (*real)(const void*,const void*,size_t)=dlsym(RTLD_NEXT,"memcmp");
  if(n>=17){ const unsigned char*x=a,*y=b; fprintf(stderr,"got : ");
    for(size_t i=0;i<n;i++)fprintf(stderr,"%02x",x[i]); fprintf(stderr,"\nwant: ");
    for(size_t i=0;i<n;i++)fprintf(stderr,"%02x",y[i]); fprintf(stderr,"\n"); }
  return real(a,b,n);
}
EOF
F="-O0 -fno-pie -no-pie -fcf-protection=none -fno-stack-protector"
gcc $F -o rc rc.c && gcc $F -o vd3 vd3.c && gcc -shared -fPIC -o shim.so shim.c -ldl
```

Observed output: none (silence is success). The flags give fixed addresses and no `endbr64` noise. The shim is the LD_PRELOAD tool from earlier: it prints both `memcmp` buffers, so you can see the transformed input next to the expected bytes.

---

> [!question] Entry Prediction  
> From ch07.it01 you have one reflex: take the expected array and undo "the" per-byte transform. Suppose a loop computes `c + 5` when $i$ is even and `c - 2` when $i$ is odd (positions 8 to 22), and you apply only the even-position undo, `c - 5`, to every byte. Predict what the recovered string looks like. Take the expected byte at index 9, `0x31`.

> [!check]- Answer & Why  
> Even positions come out right and odd positions come out wrong, so the string alternates between correct and garbled characters. At index 9 the true input is `0x33` (`'3'`), because the odd path subtracted 2. Your `c - 5` gives `0x31 - 5 = 0x2c` (`','`). The error is exactly $5+2=7$ below the truth.
>
> The lesson: a single inverse function is only valid if the forward transform had a single behavior. When the forward behavior depends on $i$, the inverse must read $i$ too.

---

### Conceptual Why + Worked Example

#### Three questions that pick the pattern

Every loop in this unit has the same skeleton: read `s[?]`, compute, write `buf[?]`. The three patterns differ in only three places. Ask the questions in this order, because the earlier ones are cheaper to answer from the disassembly:

1. **Where does it write versus where did it read?** Compare the two address expressions. Different means permutation.
2. **Is a slot read before it is written inside the body, and set before the loop?** That slot is an accumulator.
3. **Does arithmetic or a branch read $i$?** Then the transform is index-dependent.

```mermaid
flowchart TD
  L["Loop found: reads s[...], writes buf[...]"] --> Q1{"Read index and write index the same formula in i?"}
  Q1 -- "No (e.g. 23-i vs i)" --> P["PERMUTATION: tabulate source index per output slot, invert the table"]
  Q1 -- "Yes" --> Q2{"A slot read in the body before it is written, and set before the loop?"}
  Q2 -- "Yes" --> A["ACCUMULATOR: invert front to back using the previous OUTPUT"]
  Q2 -- "No" --> Q3{"Does an instruction or branch read i?"}
  Q3 -- "Yes" --> I["INDEX-DEPENDENT: per-byte inverse that takes i"]
  Q3 -- "No" --> B["Plain per-byte transform: ch07.it01"]
```

Reading the diagram: each "No" falls through to a cheaper explanation. A "Yes" is the signal that triggers a different inversion strategy.

When the code is unclear, use the one-byte-change test. It is the tie-breaker the 20-minute rule asks for. Feed two inputs that differ in one byte and see which output bytes move:

| One input byte changed | Which output bytes change | Pattern |
| --- | --- | --- |
| position $p$ | only output $p$ | index-dependent or plain (check the code for $i$) |
| position $p$ | only output $q \ne p$ | permutation |
| position $p$ | output $p$ and every later one | accumulator |

#### Worked Example A: index-dependent (analogue of `reverse_cipher`)

**Base image:** as in Setup. First the one-byte test on `rc`. Both inputs are 24 characters, and the second changes only index 12 (`A` to `B`).

```bash
LD_PRELOAD=./shim.so ./rc 'picoCTF{AAAAAAAAAAAAAAA}' 2>&1 | head -1
LD_PRELOAD=./shim.so ./rc 'picoCTF{AAAABAAAAAAAAAA}' 2>&1 | head -1
```

Observed output:

```
got : 7069636f4354467b463f463f463f463f463f463f463f467d
got : 7069636f4354467b463f463f473f463f463f463f463f467d
```

Exactly one output byte moved, at the same position: byte 12, `0x46` to `0x47`. That excludes accumulator and permutation. The remaining question is whether the code reads $i$. Observed disassembly of `check` (`objdump -d -M intel --no-show-raw-insn rc`), loop body only:

```
401174: mov    eax,DWORD PTR [rbp-0x4]
401177: movsxd rdx,eax
40117a: mov    rax,QWORD PTR [rbp-0x28]
40117e: add    rax,rdx
401181: movzx  eax,BYTE PTR [rax]
401184: mov    BYTE PTR [rbp-0x5],al
401187: cmp    DWORD PTR [rbp-0x4],0x7
40118b: jle    4011b0
40118d: cmp    DWORD PTR [rbp-0x4],0x16
401191: jg     4011b0
401193: mov    eax,DWORD PTR [rbp-0x4]
401196: and    eax,0x1
401199: test   eax,eax
40119b: je     4011a6
40119d: movzx  eax,BYTE PTR [rbp-0x5]
4011a1: sub    eax,0x2
4011a4: jmp    4011ad
4011a6: movzx  eax,BYTE PTR [rbp-0x5]
4011aa: add    eax,0x5
4011ad: mov    BYTE PTR [rbp-0x5],al
4011b0: mov    eax,DWORD PTR [rbp-0x4]
4011b3: cdqe
4011b5: movzx  edx,BYTE PTR [rbp-0x5]
4011b9: mov    BYTE PTR [rbp+rax*1-0x20],dl
4011bd: add    DWORD PTR [rbp-0x4],0x1
4011c1: cmp    DWORD PTR [rbp-0x4],0x17
4011c5: jle    401174
```

Now the line-by-line trace. I recorded it with a small single-step tracer I wrote with `ptrace` (gdb is not installed in my sandbox). It prints registers and two stack slots before each instruction runs, for the iteration $i=9$, run on `picoCTF{r3v3rs36ad73964}`. That flag is the one published in a write-up, and I confirmed it encodes to the expected array.

Slot map, read from the code: `[rbp-0x4]` is $i$, `[rbp-0x5]` is `c`, `[rbp-0x28]` is the saved pointer `s`, and `buf` starts at `rbp-0x20`.

| Addr | Instruction | State before (rax, i, c) | What happens |
| --- | --- | --- | --- |
| 401174 | `mov eax,[rbp-4]` | `0x8`, 9, `0x77` | Load $i$ into eax → 9. (`c=0x77` is left over from iteration 8: `'r'+5`.) |
| 401177 | `movsxd rdx,eax` | `0x9` | Widen to 64 bits: rdx = 9. |
| 40117a | `mov rax,[rbp-0x28]` | `0x9` | rax = `s`, the input pointer. |
| 40117e | `add rax,rdx` | `…7c31` | rax = `s+9`. |
| 401181 | `movzx eax,BYTE [rax]` | `…7c3a` | Load one byte, zero-fill the rest: `0x33` = `'3'` = `s[9]`. |
| 401184 | `mov [rbp-5],al` | `0x33` | `c = 0x33`. |
| 401187 | `cmp [rbp-4],7` | 9, `c=0x33` | Compare 9 with 7. |
| 40118b | `jle 4011b0` | 9 | 9 ≤ 7 is false, so fall through (next address observed: 40118d). |
| 40118d | `cmp [rbp-4],0x16` | 9 | Compare 9 with 22. |
| 401191 | `jg 4011b0` | 9 | 9 > 22 is false, so fall through. Range 8 to 22 confirmed. |
| 401193 | `mov eax,[rbp-4]` | `0x33` | eax = 9. |
| 401196 | `and eax,1` | `0x9` | eax = 1 (the lowest bit of $i$: odd). |
| 401199 | `test eax,eax` | `0x1` | ZF = 0 (derived). |
| 40119b | `je 4011a6` | `0x1` | ZF=0, so not taken. Odd path (next observed: 40119d). |
| 40119d | `movzx eax,[rbp-5]` | `0x1` | eax = `c` = `0x33`. |
| 4011a1 | `sub eax,2` | `0x33` | eax = `0x31`. |
| 4011a4 | `jmp 4011ad` | `0x31` | Skip the even path's `add 5`. |
| 4011ad | `mov [rbp-5],al` | `0x31` | `c = 0x31`. |
| 4011b0 | `mov eax,[rbp-4]` | c=`0x31` | eax = 9. |
| 4011b3 | `cdqe` | `0x9` | Widen eax to rax: 9. |
| 4011b5 | `movzx edx,[rbp-5]` | `0x9` | rdx = `0x31`. |
| 4011b9 | `mov [rbp+rax-0x20],dl` | rdx=`0x31` | `buf[9] = 0x31`. |
| 4011bd | `add [rbp-4],1` | i=9 | i = 10. |
| 4011c1 | `cmp [rbp-4],0x17` | i=10 | Compare 10 with 23. |
| 4011c5 | `jle 401174` | i=10 | Taken: backward jump, the loop. |

Even-path check at $i=10$ (observed): `c` is `0x76`. The even branch (`je` taken to 4011a6) runs `add eax,5` and gives `0x7b`, which is the expected byte at index 10 (`'{'`).

**Decisions from the trace:**

- **Question 1:** Read index and write index are both $i$ (`add rax,rdx` with rdx = $i$; store at `rbp+rax-0x20` with rax = $i$). Not a permutation.
- **Question 2:** `c` looks like state because row 1 shows a leftover `0x77`. But it is written at 401184 before it is read at 40119d, every iteration. A slot is an accumulator only if it is read before it is written. Not an accumulator.
- **Question 3:** `and eax,1` reads $i$. This is index-dependent.

The key is chosen by the index: `+5` for even and `-2` for odd. A branch inside the loop selects it, and it applies only to $8 \le i \le 22$.

Pseudo-C derived by hand from the trace, not decompiler output:

```c
for (i = 0; i <= 23; i++) {
    c = s[i];
    if (i > 7 && i <= 22)
        c = (i & 1) ? c - 2 : c + 5;
    buf[i] = c;
}
```

[Speculation] A decompiler will probably show something shaped like this. I did not run Ghidra here, so compare its output against your own trace.

The inverse mirrors the branch: even gives `c - 5`, odd gives `c + 2`, in range only, $\bmod\ 256$. Python 3.12.3:

```python
import subprocess
want = bytes.fromhex("7069636f4354467b77317b317771383466623c313e34397d")
a = bytes(((c-5 if i%2==0 else c+2) & 255) if 8<=i<=22 else c
          for i,c in enumerate(want))
print(a.decode())
print(subprocess.run(["./rc", a.decode()], capture_output=True, text=True).stdout.strip())
```

Observed output:

```
picoCTF{r3v3rs36ad73964}
OK
```

The `want` bytes are the second line the shim printed for `rc`. I confirmed the result against the binary's verdict.

Two related forms you may meet are `b ^ i` and `b + i*k`. [Inference] They should show the counter slot loaded and combined with the byte directly, instead of being tested with `and`. I did not build those variants in this unit. The inverse is the same idea: `s[i] = out[i] ^ i`, or `s[i] = out[i] - i*k` $\bmod\ 256$.

#### Worked Example B: permutation (analogue of `vault-door-3`)

The Java original uses four loops with different read formulas. `vd3` reproduces them in C using the scrambled string from two public write-ups. One-byte test on `vd3`, where the second input changes only index 10:

```bash
LD_PRELOAD=./shim.so ./vd3 '0123456789abcdefghijklmnopqrstuv' 2>&1 | head -1
LD_PRELOAD=./shim.so ./vd3 '0123456789Abcdefghijklmnopqrstuv' 2>&1 | head -1
```

Observed output:

```
got : 303132333435363766656463626139387568736a716c6f6e6d706b7269746776
got : 303132333435363766656463624139387568736a716c6f6e6d706b7269746776
```

Input byte 10 changed, and output byte 13 changed (`0x61` to `0x41`). One byte moved to a different position, so this is a permutation. Now the trace. In loop 2, the read address is not $i$, so look at one iteration, $i=10$, run on the derived solution below. The first row's `rax=9` is stale. Slot map: `[rbp-0x4]` is $i$, `[rbp-0x38]` is `p`, and `b` starts at `rbp-0x30`.

| Addr | Instruction | State before | What happens |
| --- | --- | --- | --- |
| 40119c | `mov eax,0x17` | i=10 | eax = 23. |
| 4011a1 | `sub eax,[rbp-4]` | rax=`0x17` | eax = 23 − 10 = `0xd` = 13. |
| 4011a4 | `movsxd rdx,eax` | rax=`0xd` | rdx = 13. |
| 4011a7 | `mov rax,[rbp-0x38]` | rdx=`0xd` | rax = `p`. |
| 4011ab | `add rax,rdx` | rax=`p` | rax = `p+13`. |
| 4011ae | `movzx edx,BYTE [rax]` | rax=`p+13` | rdx = `p[13]` = `0x5f` (`'_'`). |
| 4011b1 | `mov eax,[rbp-4]` | rdx=`0x5f` | eax = 10. |
| 4011b4 | `cdqe` | rax=`0xa` | rax = 10. |
| 4011b6 | `mov [rbp+rax-0x30],dl` | rax=10 | `b[10] = p[13]`. |
| 4011ba | `add [rbp-4],1` | i=10 | i = 11. |
| 4011be | `cmp [rbp-4],0xf` | i=11 | Compare 11 with 15. |
| 4011c2 | `jle 40119c` | i=11 | Taken. |

The decision: read address `0x17 - i` against write address `i`. The formulas differ, so this is a permutation by Question 1. The stored byte is a copy, not arithmetic, so there is nothing to invert except position.

Reading all four loops from the disassembly gives the table of which input index lands in each output slot:

| Loop | $i$ values | Read index |
| --- | --- | --- |
| 1 | 0 to 7 | $i$ |
| 2 | 8 to 15 | $23-i$ |
| 3 | 16, 18, … 30 | $46-i$ |
| 4 | 31, 29, … 17 | $i$ |

As a list, `src[output slot] = input index`: `[0..7, 15,14,13,12,11,10,9,8, 30,17,28,19,26,21,24,23,22,25,20,27,18,29,16,31]`. I checked it is a permutation: every number 0 to 31 appears exactly once.

Invert by writing each expected byte back to the input index it came from, `sol[src[i]] = target[i]`. Python 3.12.3:

```python
import subprocess
t = b"jU5t_a_sna_3lpm12g94c_u_4_m7ra41"
src = [None]*32
for i in range(8): src[i] = i
for i in range(8,16): src[i] = 23-i
for i in range(16,32,2): src[i] = 46-i
for i in range(31,16,-2): src[i] = i
print(sorted(src) == list(range(32)))
sol = [0]*32
for i,s in enumerate(src): sol[s] = t[i]
b = bytes(sol).decode(); print(b)
print(subprocess.run(["./vd3", b], capture_output=True, text=True).stdout.strip())
```

Observed output:

```
True
jU5t_a_s1mpl3_an4gr4m_4_u_c79a21
OK
```

The binary accepts my derived string, so I confirmed it for this instance. A different instance has a different target string and a different answer, but the same table.

---

### Faded Example

Sample `acc` is my analogue of the chain structure the `verybabyrev` write-up describes. Its constants are mine. Bytes in the check are 19 characters long, and the expected array is `6102614c284d204f6252635162566355625a63` (observed from the shim's `want:` line).

**Given (observed).** One-byte test: all `A`s versus a `B` at index 6.

```
got : 41004100410041004100410041004100410041
got : 41004100410042034203420342034203420342
```

Pre-loop and loop body of `check`, from objdump:

```
40116b: mov    rax,QWORD PTR [rbp-0x28]
40116f: movzx  eax,BYTE PTR [rax]
401172: mov    BYTE PTR [rbp-0x1],al
401175: movzx  eax,BYTE PTR [rbp-0x1]
401179: mov    BYTE PTR [rbp-0x20],al
40117c: mov    DWORD PTR [rbp-0x8],0x1
401185: mov    eax,DWORD PTR [rbp-0x8]
401188: movsxd rdx,eax
40118b: mov    rax,QWORD PTR [rbp-0x28]
40118f: add    rax,rdx
401192: movzx  eax,BYTE PTR [rax]
401195: xor    BYTE PTR [rbp-0x1],al
401198: mov    eax,DWORD PTR [rbp-0x8]
40119b: cdqe
40119d: movzx  edx,BYTE PTR [rbp-0x1]
4011a1: mov    BYTE PTR [rbp+rax*1-0x20],dl
4011a5: add    DWORD PTR [rbp-0x8],0x1
4011a9: cmp    DWORD PTR [rbp-0x8],0x12
4011ad: jle    401185
```

**Step 1 (done for you).** Slot map: `[rbp-0x8]` is $i$, `[rbp-0x28]` is `s`, `buf` starts at `rbp-0x20`. The loop starts at $i=1$ (line 40117c).

**Step 2 (done for you).** Question 1: reads use $i$ and writes use $i$, so not a permutation.

> [!question] Your steps  
> 3. Which slot is read before it is written inside the loop body, and where is it set before the loop? Is this an accumulator?  
> 4. Does the one-byte test agree? State what the second `got` line shows.  
> 5. Write the recurrence for `buf[i]`, including the first byte.  
> 6. Write the inverse. Which array supplies the "previous" value: the input, or the expected bytes? Why?  
> 7. Compute the input.

> [!check]- Answer & Why  
> **3.** The slot `[rbp-0x1]`. Line 401195 does `xor [rbp-0x1],al`, which reads it, and it is first set at 401172, before the loop, to `s[0]`. A slot that is read before written and survives across iterations is an accumulator.
>
> **4.** Changing index 6 changed output byte 6 and every byte after it (`00 41 00 …` became `42 03 42 03 …`). Bytes 0 to 5 were untouched. That is the accumulator signature. Running the same trace at $i=2$ with the real input (observed): `acc` is `0x02`, `al` is `0x63`, and after the `xor` `acc` is `0x61`.
>
> **5.** `out[0] = s[0]`, and for $i \ge 1$, `out[i] = out[i-1] XOR s[i]`. The accumulator `acc` is what gets stored, so `acc` after iteration $i-1$ equals `out[i-1]`.
>
> **6.** Since $\text{out}_i = \text{out}_{i-1} \oplus s_i$ and XOR undoes itself, $s_i = \text{out}_i \oplus \text{out}_{i-1}$ with $s_0 = \text{out}_0$. The previous value comes from the expected array, which holds every `out[i]`. You never need the previous input.
>
> **7.** Python 3.12.3, run against the binary:
>
> 
>
```python
import subprocess
w = bytes.fromhex("6102614c284d204f6252635162566355625a63")
s = bytes([w[0]] + [w[i]^w[i-1] for i in range(1,len(w))]).decode()
print(s, subprocess.run(["./acc", s], capture_output=True, text=True).stdout.strip())
```
>
> Observed output: `acc-demo-0123456789 OK`.
>
> To reproduce the binary (base image as in Setup):
>
> 
>
```c
#include <stdio.h>
#include <string.h>
static const unsigned char want[19] = {0x61,0x02,0x61,0x4c,0x28,0x4d,0x20,0x4f,0x62,0x52,0x63,0x51,0x62,0x56,0x63,0x55,0x62,0x5a,0x63};
__attribute__((noinline)) int check(const char *s){
  unsigned char buf[19]; unsigned char acc;
  if (strlen(s)!=19) return 0;
  acc = s[0]; buf[0]=acc;
  for (int i=1;i<19;i++){ acc ^= (unsigned char)s[i]; buf[i]=acc; }
  return memcmp(buf,want,19)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
```

---

### Boundary Conditions & Failure Modes

**Failed path (the misconception this unit kills).**

- **Wrong hypothesis:** "Every check can be reversed one byte at a time, because each output byte depends only on its own input byte."
- **Evidence that kills it:** the `acc` experiment above. Changing one input byte at index 6 changed bytes 6 through 18 of the output, not just byte 6. A per-byte transform would have changed exactly one byte. The `sum` sample in the exit check shows the same thing.
- **The same hypothesis fails on `vd3` in a different way.** One change moved a byte to a different position, so applying "the inverse" at the same position would put `'_'` at index 10 instead of 13.

**Where the procedure breaks:**

| Situation | What goes wrong | What to do |
| --- | --- | --- |
| Table has a repeated or missing index | Two output slots read the same input byte, so information was lost | Stop. It is not a pure permutation. Re-read the loops. |
| Accumulator uses a step that destroys information (for example an `and` with a mask) | The inverse is not unique | Record what you have and re-triage. Do not guess. |
| Loop bounds read as `< 23` instead of `<= 22` | Off-by-one at the range edge | Re-read the `cmp` and the jump family (`jle` versus `jg`). |
| Forgetting $\bmod\ 256$ | Wrong bytes whenever the sum overflows | Mask with `& 255` in the inverse. |
| Seed skipped | First byte wrong | Check what `acc` holds before iteration 0 (here `s[0]`; in `sum` it is 0). |

[Inference] Patterns can stack. For example, a loop could add an index-dependent key and also carry an accumulator. If so, undo the layers in the reverse order they were applied, and re-run the one-byte test after each layer. I did not build a stacked sample.

[Unverified] I only built at `-O0`. At `-O2` the offsets hang off `rsp` and loops may be unrolled. I expect the three questions still apply, but I did not test that.

**Stop and re-triage if:**

- you cannot state the pattern after 20 minutes. Run the one-byte test.
- you have the pattern but no verified inverse after 30 more minutes. Re-check the slot map, the loop bounds and the seed.
- the binary still says `NO` after your inverse. Check bounds, mod 256, and the first element, in that order.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: sample `sum`  
> **Base image:** as in Setup. Input length is 17. Expected bytes (observed shim `want:`): `73e85582e64bb8275495d71a5ea3e93078`. Loop body of `check` (observed objdump):
>
> 
>
```
401178: mov    eax,DWORD PTR [rbp-0x8]
40117b: movsxd rdx,eax
40117e: mov    rax,QWORD PTR [rbp-0x28]
401182: add    rax,rdx
401185: movzx  eax,BYTE PTR [rax]
401188: add    BYTE PTR [rbp-0x1],al
40118b: mov    eax,DWORD PTR [rbp-0x8]
40118e: cdqe
401190: movzx  edx,BYTE PTR [rbp-0x1]
401194: mov    BYTE PTR [rbp+rax*1-0x20],dl
401198: add    DWORD PTR [rbp-0x8],0x1
40119c: cmp    DWORD PTR [rbp-0x8],0x10
4011a0: jle    401178
```
>
> Shim runs (observed). All `A`; `B` at index 16; `B` at index 6:
>
> 
>
```
got : 4182c3044586c708498acb0c4d8ecf1051
got : 4182c3044586c708498acb0c4d8ecf1052
got : 4182c3044586c8094a8bcc0d4e8fd01152
```
>
> (a) Name the pattern and the evidence from both the code and the three runs. (b) Say which two patterns you reject and why. (c) What is the seed? (d) Recover the 17-character input and say how you would check it.

> [!check]- Answer & Why  
> **(a)** Accumulator. In the code, `add BYTE PTR [rbp-0x1],al` reads and updates the same slot every iteration, and that slot is stored to `buf`. In the runs, changing index 16 changed only the last byte. Changing index 6 changed byte 6 and every later one (each later byte rose by 1, because 'B' is one more than 'A').
>
> **(b)** Not a permutation: reads and writes both use $i$, and the byte that changed stayed at its own position. Not index-dependent: nothing reads $i$ except to address the arrays, and the same input byte gives different outputs depending on what came before.
>
> **(c)** In the all-`A` run, `got[0]` is `0x41`, which is `'A'`. So the seed is 0 and `out[0] = s[0]`. The next byte is `0x41 + 0x41 = 0x82`, and the byte after that is `0xc3`, then `0x04`: `0xc3 + 0x41 = 0x104`, which wraps to `0x04`. The slot is one byte, so overflow is $\bmod\ 256$ automatically.
>
> **(d)** The previous output is in the expected array, so $s_i = (w_i - w_{i-1}) \bmod 256$ with $s_0 = w_0$. Python 3.12.3:
>
> 
>
```python
import subprocess
w = bytes.fromhex("73e85582e64bb8275495d71a5ea3e93078")
s = bytes([w[0]] + [(w[i]-w[i-1]) & 255 for i in range(1,len(w))]).decode()
print(s, subprocess.run(["./sum", s], capture_output=True, text=True).stdout.strip())
```
>
> Observed output: `sum-demo-ABCDEFGH OK`. You verify by running the binary on your answer.
>
> Source, to rebuild with Setup's flags:
>
> 
>
```c
#include <stdio.h>
#include <string.h>
static const unsigned char want[17] = {0x73,0xe8,0x55,0x82,0xe6,0x4b,0xb8,0x27,0x54,0x95,0xd7,0x1a,0x5e,0xa3,0xe9,0x30,0x78};
__attribute__((noinline)) int check(const char *s){
  unsigned char buf[17]; unsigned char acc = 0;
  if (strlen(s)!=17) return 0;
  for (int i=0;i<17;i++){ acc += (unsigned char)s[i]; buf[i]=acc; }
  return memcmp(buf,want,17)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
```

> [!question] Transfer: `vault-door-7` (source level)  
> This retired picoCTF 2019 challenge is Java source. Its method builds each of 8 integers from 4 consecutive password bytes using left shifts by 24, 16, 8 and 0. Public copies carry different expected integers, so constants vary by instance. Take the instance in one public copy: the first two expected integers are `1096770097` and `1952395366`.  
> [git.pvv.ntnu.no +2](https://git.pvv.ntnu.no/oysteikt/hacc/src/branch/main/rev/vault_door_7/VaultDoor7.java)  
> (a) Which of the three patterns is this closest to? Which do you reject? (b) Write the inverse for one integer. (c) Decode the two integers. (d) Why does one changed input byte affect only one output integer here, and what does that do to the one-byte test?

> [!check]- Answer & Why  
> **(a)** Closest to index-dependent. The shift amount depends on the byte's position inside its group of four, $j = i \bmod 4$. There is no state carried across iterations, so not an accumulator. Bytes are not moved between groups in a data-dependent way, so not a permutation in the sense of this unit.
>
> **(b)** Byte $j$ of group $k$ is $(x_k \gg (24 - 8j)) \,\&\, \mathrm{0xFF}$ for $j = 0..3$.
>
> **(c)** `1096770097` is `0x415F6231`, which is `A`, `_`, `b`, `1`. `1952395366` is `0x745F3066`, which is `t`, `_`, `0`, `f`. So the first eight characters are `A_b1t_0f`. For the whole instance I ran the same decoding in Python 3.12.3 over all 8 integers in that public copy (observed): `A_b1t_0f_b1t_sh1fTiNg_fb12546a4d`.
>
> **(d)** Four input bytes feed one output integer, so one changed byte changes exactly one integer, though several of its bytes move. Compare in units of integers, not bytes. [Unverified] I did not compile or run the Java; this is source-level reasoning plus the Python decode.

---

### Retention Anchors

**Decision triggers.**

| Artifact signal | Pattern | Inversion | Reject because |
| --- | --- | --- | --- |
| Read formula differs from write formula (`0x17 - i`, `0x2e - i`) | Permutation | Build `src[output] = input index`, then `sol[src[i]] = target[i]` | One-byte change lands at a different position |
| A slot is read before written in the body and set before the loop | Accumulator | Front to back: `s[i] = f⁻¹(out[i], out[i-1])` | One-byte change spreads to every later output |
| `and eax,1`, or the counter slot used in arithmetic or a branch | Index-dependent | Per-byte inverse that takes $i$ | One byte, same position, and the code reads $i$ |

**Invariants.**

- A slot is state only if it is read before it is written in the body. Seeing a leftover value in the first row of a trace does not make it state.
- The accumulator inverse needs the previous output, which you already have in the expected array, never the previous input.
- A permutation table must contain each input index exactly once before you trust it.
- Overflow wraps at the width of the slot: $\bmod\ 256$ for a byte.

**Common error traps.**

- Applying one inverse to every byte when a branch on $i$ chose the forward key.
- Reading a trace row as "after." Mine show the state before the instruction runs.
- Bounds: `cmp 0x16` with `jg` means $i \le 22$ is transformed, inclusive.
- Skipping the seed and the first element.
- Copying a flag or target string from a write-up. Instances differ, so re-derive.

[Unverified] gdb equivalent of my tracer, not run here because gdb is not installed in the authoring sandbox. Take the address from your own `objdump`: `break *0x401174 if *(int*)($rbp-4) == 9`, then `run 'picoCTF{r3v3rs36ad73964}'`, then `stepi` with `info registers rax rdx` repeated, and `x/bx $rbp-5` for `c`. Check your rows against the trace table above.

## Constraint Solving with z3: Declare, Don't Derive

## Constraint Solving with z3: Declare, Don't Derive

> **What was and wasn't run**
>
> - **Challenge:** Google CTF 2020 Quals, reversing "beginner" (retired).
> - **Binary:** a **reconstruction** in C from constants in public write-ups, not the original file. It accepts the published flag.
> - **Observed on:** Ubuntu 24.04, gcc 13.3.0, gdb 15.1, Python 3.11.
> - **Target environment, not run here:** Debian 12 (`gcc`, `gdb`, `python3`, `python3-venv`). Your addresses may differ.
> - **z3 was not run.** It was unavailable and could not be installed. Expected z3 results are derived from a separate exhaustive search, shown at the end.

### Advance Organizer

**Where you are.** You can locate a check, trace it, and invert per-byte and position-dependent transforms.

**Refreshers.**

- *Position-dependent transforms:* an output byte may depend on where the input byte sits or on state from earlier bytes, so order matters.
- *XOR involution:* `(a ^ k) ^ k == a`.

**Problem.** Some checks can be inverted by hand, but the bookkeeping (shuffles, carries, chains of dependencies) is error-prone. A **solver** lets you state what must be true and searches for values that make it true.

**Three terms**

- **Constraint:** a statement that must hold, such as "output byte 0 equals input byte 0".
- **BitVec:** z3's fixed-width bit string. `BitVec("x0", 8)` is an unknown byte whose arithmetic wraps at $2^8$.
- **Model:** one assignment of values to the unknowns that satisfies every constraint. z3 answers `sat` (there is one) or `unsat` (there is none).

This check is a system of equations mixing addition and XOR, so it is not linear in the strict mathematical sense. A purely linear check is transcribed the same way.

**Timebox: 75 min**

| Step | Minutes | Stop and re-triage if |
| --- | --- | --- |
| Trace the check | 25 | You cannot say which operands reach the compare |
| Extract constants | 10 | Dumped bytes disagree with the registers in gdb |
| Write the model | 20 | An instruction's effect is still a guess |
| Solve | 5 max | No answer in 5 min: model too wide, or a hash. Return to hand inversion |
| Sanity check and verify | 15 | The binary rejects the answer: fix the model, don't resubmit |

> [!question] Entry Prediction  
> The check requires `out0 = (in2 + 0xEF) ^ 0x76` and `out0 == in0`. The correct input has `in0 = 'C'` (0x43) and `in2 = 'F'` (0x46). If you compute this with ordinary unlimited integers, does the equation hold? Commit to yes or no, with a reason.

> [!check]- Answer & Why  
> **No.** `0x46 + 0xEF = 0x135`, and `0x135 ^ 0x76 = 0x143`, not `0x43`. A byte keeps only the low 8 bits: `0x35 ^ 0x76 = 0x43`.
>
> Observed:
>
> 
>
```text
$ python3.11 -c 'print(hex((0x46+0xEF)^0x76), hex(((0x46+0xEF)&0xff)^0x76))'
0x143 0x43
```
>
> Width is part of the check. Leave it out and you are solving a different problem.

### Concrete-to-Abstract Model

#### Get the artifact

Save as `chk.c`:

```c
// Reconstruction of Google CTF 2020 Quals "reversing/beginner" check, from published write-ups
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <tmmintrin.h>
static const uint8_t SHUFFLE[16]={0x02,0x06,0x07,0x01,0x05,0x0b,0x09,0x0e,0x03,0x0f,0x04,0x08,0x0a,0x0c,0x0d,0x00};
static const uint8_t ADD32[16]={0xef,0xbe,0xad,0xde,0xad,0xde,0xe1,0xfe,0x37,0x13,0x37,0x13,0x66,0x74,0x63,0x67};
static const uint8_t XOR[16]={0x76,0x58,0xb4,0x49,0x8d,0x1a,0x5f,0x38,0xd4,0x23,0xf8,0x34,0xeb,0x86,0xf9,0xaa};
int main(void){
  char in[16]={0}, out[16];
  printf("Flag: ");
  if(scanf("%15s",in)!=1) return 2;
  __m128i x=_mm_loadu_si128((const __m128i*)in);
  x=_mm_shuffle_epi8(x,_mm_loadu_si128((const __m128i*)SHUFFLE));
  x=_mm_add_epi32(x,_mm_loadu_si128((const __m128i*)ADD32));
  x=_mm_xor_si128(x,_mm_loadu_si128((const __m128i*)XOR));
  _mm_storeu_si128((__m128i*)out,x);
  if(!strncmp(in,out,16) && !strncmp(out,"CTF{",4)){puts("SUCCESS");return 0;}
  puts("FAILURE");return 1;
}
```

The source is here so you can build the target. Treat the binary as your evidence from now on.

```bash
# Observed: Ubuntu 24.04, gcc 13.3.0 (target: Debian 12, package gcc)
gcc -O1 -mssse3 -fno-builtin -no-pie -o chk chk.c
echo 'CTF{S1MDf0rM3!}' | ./chk; echo $?    # published flag
echo 'CTF{AAAAAAAAAA}' | ./chk; echo $?
```

```text
Flag: SUCCESS
0
Flag: FAILURE
1
```

#### Read the instructions

Three new instructions work on `xmm0`, a 128-bit register holding 16 bytes:

| Instruction | Effect |
| --- | --- |
| `pshufb` | Rearranges bytes: here `new[i] = old[SHUF[i]]` |
| `paddd` | Four **separate** 32-bit additions. Each 4-byte group is a **lane**; carries never cross lanes |
| `pxor` | XOR across all 128 bits |

```bash
# Observed: Ubuntu 24.04, binutils objdump (target: Debian 12, package binutils)
objdump -d -M intel --no-show-raw-insn chk | awk '/<main>:/,/^$/'
```

Excerpt, annotated:

```text
401212: movdqa xmm0,XMMWORD PTR [rsp]       ; load 16 input bytes from the stack
401217: pshufb xmm0,XMMWORD PTR [rip+0xe10] ; permute, indexes at 0x402030
401220: paddd  xmm0,XMMWORD PTR [rip+0xe18] ; add 4 words from 0x402040
401228: pxor   xmm0,XMMWORD PTR [rip+0xe20] ; XOR key at 0x402050
401230: movaps XMMWORD PTR [rsp+0x10],xmm0  ; result -> second stack buffer
401235: lea    rsi,[rsp+0x10]               ; arg 2 = transformed bytes
40123a: mov    rdi,rsp                      ; arg 1 = your input
40123d: mov    edx,0x10                     ; compare up to 16 (stops at NUL)
401242: call   401080 <strncmp@plt>
401247: test   eax,eax
401249: jne    401267                       ; differ -> FAILURE
...
40125c: call   401080 <strncmp@plt>         ; result must start "CTF{"
```

```bash
# Observed: Ubuntu 24.04, binutils objdump
objdump -s -j .rodata chk
```

```text
 402030 02060701 050b090e 030f0408 0a0c0d00  ................
 402040 efbeadde addee1fe 37133713 66746367  ........7.7.ftcg
 402050 7658b449 8d1a5f38 d423f834 eb86f9aa  vX.I.._8.#.4....
```

#### Watch the registers

```bash
# Observed: Ubuntu 24.04, gdb 15.1 (target: Debian 12, package gdb)
echo 'CTF{S1MDf0rM3!}' > good.txt
gdb -q -batch -ex 'break *0x401217' -ex 'run < good.txt' \
  -ex 'p/x $xmm0.v16_int8' -ex 'si' -ex 'p/x $xmm0.v16_int8' \
  -ex 'si' -ex 'p/x $xmm0.v16_int8' -ex 'si' -ex 'p/x $xmm0.v16_int8' ./chk
```

```text
$1 = {0x43, 0x54, 0x46, 0x7b, 0x53, 0x31, 0x4d, 0x44, 0x66, 0x30, 0x72, 0x4d, 0x33, 0x21, 0x7d, 0x0}
$2 = {0x46, 0x4d, 0x44, 0x54, 0x31, 0x4d, 0x30, 0x7d, 0x7b, 0x0, 0x53, 0x66, 0x72, 0x33, 0x21, 0x43}
$3 = {0x35, 0xc, 0xf2, 0x32, 0xde, 0x2b, 0x12, 0x7c, 0xb2, 0x13, 0x8a, 0x79, 0xd8, 0xa7, 0x84, 0xaa}
$4 = {0x43, 0x54, 0x46, 0x7b, 0x53, 0x31, 0x4d, 0x44, 0x66, 0x30, 0x72, 0x4d, 0x33, 0x21, 0x7d, 0x0}
```

| Line | State | How to read it |
| --- | --- | --- |
| `$1` | input | `C T F { ...` and a NUL |
| `$2` | after `pshufb` | byte 0 is `0x46`, which was input byte 2 |
| `$3` | after `paddd` | lane 0: `0x54444D46 + 0xDEADBEEF` keeps `0x32F20C35` (little-endian: `35 0c f2 32`) |
| `$4` | after `pxor` | identical to `$1`, so the check passes |

#### The structure

```mermaid
flowchart LR
    I["input: 16 unknown bytes"] --> P["pshufb: permute positions"]
    P --> A["paddd: 4 lanes, each mod 2^32"]
    A --> X["pxor: 16 key bytes"]
    X --> C{"output == input?"}
    I --> C
    C -->|"yes, and starts CTF{"| S["SUCCESS"]
    C -->|no| F["FAILURE"]
```

**Invariant:** for the accepted input $x$, with permutation $P$, per-lane addition $\boxplus$ and key $K$:

$$
(P(x) \boxplus A) \oplus K = x
$$

#### Show the decision

**Trigger:** the compare is between your input and a transform *of that same input*. There is no stored expected array to run backwards.

| Alternative | Verdict |
| --- | --- |
| Read the secret from the `strncmp` arguments | Rejected: argument 2 is the transform of your guess, not the flag |
| Brute force | Rejected: 10 unknown printable characters is about $95^{10} \approx 6\times10^{19}$ |
| Hand inversion | Possible, but a chain through all 16 positions with carries |
| z3 | Chosen: 16 byte unknowns, short transform, exact widths |

The hand chain starts like this. From `in0 = 'C'`:

$$
in_2 = ((\texttt{0x43} \oplus \texttt{0x76}) - \texttt{0xEF}) \bmod 256 = \texttt{0x46}
$$

The next link gives `in7`, but it needs the carry out of byte 1, which depends on `in6`, which you have not recovered yet. You must guess and backtrack. The solver does that bookkeeping.

### Worked -> Faded Practice + Misconception Repair

#### Worked example

| Seen in trace | Write in z3 | Why |
| --- | --- | --- |
| 16 input bytes | 16 `BitVec(..., 8)` | The unknowns are bytes |
| `pshufb` | reindex a Python list | Moving bytes needs no arithmetic |
| `paddd` | join 4 bytes into 32 bits, add | Carries must move within a lane |
| little-endian lane | `Concat(b3,b2,b1,b0)` | `Concat` takes the most significant part first |
| `pxor` | `Extract` each byte, `^ key` | `Extract(high, low, v)` slices bits |
| `strncmp` results | `==` constraints | Success *is* the constraint |

Save as `solve.py`:

```python
from z3 import BitVec, Concat, Extract, Solver, sat, Or

SHUF = bytes.fromhex("0206070105 0b090e030f04080a0c0d00")
ADD  = bytes.fromhex("efbeadde addee1fe 37133713 66746367")
KEY  = bytes.fromhex("7658b449 8d1a5f38 d423f834 eb86f9aa")

x = [BitVec(f"x{i}", 8) for i in range(16)]          # one unknown per input byte
shuffled = [x[j] for j in SHUF]                      # pshufb

def word(bs):                                        # little-endian: bs[3] is most significant
    return Concat(bs[3], bs[2], bs[1], bs[0])

s = Solver()
for lane in range(4):
    i = 4 * lane
    a = int.from_bytes(ADD[i:i+4], "little")
    total = word(shuffled[i:i+4]) + a                # paddd: wraps at 2^32
    for k in range(4):                               # pxor, then must equal the input
        s.add(Extract(8*k+7, 8*k, total) ^ KEY[i+k] == x[i+k])

for i, c in enumerate(b"CTF{"):                      # second strncmp
    s.add(x[i] == c)

assert s.check() == sat, s.check()
m = s.model()
flag = bytes(m.eval(v, model_completion=True).as_long() for v in x)
print(flag)

s.add(Or([v != b for v, b in zip(x, flag)]))         # block this model: is there another?
print("second solution:", s.check())
```

```bash
# NOT RUN. Debian 12, python3.11, z3-solver==4.15.0.0 from PyPI
python3.11 -m venv v && . v/bin/activate
pip install z3-solver==4.15.0.0
timeout 300 python solve.py; echo $?    # exit 124 means the 5-minute limit hit
```

**Expected, not observed:** the bytes `CTF{S1MDf0rM3!}\x00`, then `second solution: unsat`.

What was checked: I ran this script against a stand-in module (not z3) that substitutes the published flag's bytes, and every constraint held. That tests the transcription, not z3 or its API. The binary accepting that flag is the observed run above.

angr is a heavier free tool that explores binaries automatically. You do not need it here.

#### Sanity check the model before trusting it

| Check | How | Catches |
| --- | --- | --- |
| Model matches machine | Fix `x` to any input; compare the model's transformed bytes with gdb | Wrong order, width or constant |
| Uniqueness | Block the model and solve again | Missing constraints |
| Final judge | Feed the answer to the binary and read `$?` | Everything else |

For the first check, use the wrong input in the failed path below. Your model should turn it into the same bytes gdb shows.

If you later add range limits, note that `<=` on a BitVec is **signed**. Use `ULE` and `UGE` for unsigned byte ranges.

#### Failed path: the carry is wrong

**Wrong hypothesis:** "These are byte operations, so each byte can be solved on its own width."

A [published write-up](https://github.com/TFNS/writeups/blob/master/2020-08-24-GoogleCTF/beginner/README.md) reports that its solver first produced `CTF{S1NCf0rM3!}`, caused by a carry error. On the rebuilt binary:

```bash
# Observed: Ubuntu 24.04, gdb 15.1
echo 'CTF{S1NCf0rM3!}' | ./chk; echo $?
echo 'CTF{S1NCf0rM3!}' > bad.txt
gdb -q -batch -ex 'break *0x401242' -ex 'run < bad.txt' -ex 'x/s $rdi' -ex 'x/s $rsi' ./chk
```

```text
Flag: FAILURE
1
0x7fffffff9710:	"CTF{S1NCf0rM3!}"
0x7fffffff9720:	"CUE{S1MDf0rM3!}"
```

(gdb startup lines omitted.)

**Evidence that kills it:** the two strings differ, so the binary rejects the answer, however plausible it looks.

An extreme version of the mistake drops every carry (`shuffled[i] + ADD[i]` on 8 bits). The exhaustive search finds **no** solution for that model, so z3 should report `unsat`. An `unsat` for a check that a real flag passes means your model is wrong.

**The related `Int` mistake.** `Int` is an unbounded integer: it never wraps, as in the `0x143` result above. In z3py it also has no `^` operator, so this script would fail with a type error (not run here). Use BitVecs at the machine's width.

#### Misconception repair

> **"The solver replaces understanding the check."**  
> It does not. z3 never reads the binary. It solves the equations *you typed*. Lane width, byte order, permutation direction and the `CTF{` test all came from your trace. A wrong transcription gives a correct answer to the wrong question.

#### Faded practice

> [!question] Finish byte 1  
> Byte 0's sum was `0x135`. Byte 1 of the shuffled data is `0x4D`, its add byte is `0xBE`, its key byte `0x58`.
>
> 1. Compute output byte 1.
> 2. Fill the blanks for lane 0 only:
>
> 
>
```python
total = Concat(____, ____, ____, ____) + 0x________
s.add(Extract(____, ____, total) ^ 0x58 == x[1])
```

> [!check]- Answer & Why
>
> 1. `0x4D + 0xBE + 1 = 0x10C`. Keep `0x0C`, then `0x0C ^ 0x58 = 0x54 = 'T'`, which equals input byte 1. Without the carry you get `0x0B ^ 0x58 = 0x53 = 'S'`, which fails.
> 2. Code:
>
> 
>
```python
total = Concat(x[1], x[7], x[6], x[2]) + 0xDEADBEEF
s.add(Extract(15, 8, total) ^ 0x58 == x[1])
```
>
> The shuffled lane is `x[2], x[6], x[7], x[1]` in memory order. `Concat` needs it reversed. Byte 1 occupies bits 15 down to 8.

### Exit Check (Production & Transfer)

> [!question] 1. Explain the limit  
> A different check computes SHA-256 of your input and compares it with 32 stored bytes. You can write that as BitVec operations. Why should you still expect z3 to fail?

> [!check]- Answer & Why  
> SHA-256 is a **cryptographic hash**: a function designed so that no practical way is known to find an input from its output. It mixes the input through 64 rounds of rotations, XORs, ANDs and modular additions, so each output bit depends on the input in a large, tangled, nonlinear way.
>
> Being able to *state* the constraints does not make them *easy to satisfy*. The solver finds little structure to exploit and its search approaches brute force.
>
> What to do: stop at 5 minutes and re-triage. Ask whether the input space is small enough to brute force (for example, a short or mostly known string), or whether there is another route such as patching the verdict branch. A patch passes the check but does not recover the input.
>
> "Hash" alone is not the test. A tiny homemade hash over a short input may be solvable.

> [!question] 2. Transfer to a changed instruction  
> This is a hypothetical variant of the retired check: `paddd` becomes `paddq` (two independent **64-bit** additions), with the same constant bytes.
>
> - What changes in `solve.py`?
> - What should z3 report with the `CTF{` constraints, and without them?

> [!check]- Answer & Why
>
> 
>
```python
for lane in range(2):
    i = 8 * lane
    a = int.from_bytes(ADD[i:i+8], "little")
    total = Concat(*shuffled[i:i+8][::-1]) + a
    for k in range(8):
        s.add(Extract(8*k+7, 8*k, total) ^ KEY[i+k] == x[i+k])
```
>
> - **With `CTF{`:** `unsat`.
> - **Without it:** `sat`. The exhaustive search finds exactly two solutions, both full of non-printable bytes. Blocking the first yields the second; blocking both gives `unsat`.
>
> **Why:** carries now cross from byte 3 to 4 and from byte 11 to 12, so the equations differ. And `sat` only means "satisfies what you wrote". It does not mean "this is the flag". (These results come from the search script below, not a z3 run.)

> [!note]- Independent cross-check: what was run in place of z3  
> It relies on this permutation forming one 16-step cycle: guess every carry and `in0`, derive the rest, keep only consistent cases.
>
> 
>
```python
from itertools import product
S = bytes.fromhex("0206070105 0b090e030f04080a0c0d00")
A = bytes.fromhex("efbeadde addee1fe 37133713 66746367")
K = bytes.fromhex("7658b449 8d1a5f38 d423f834 eb86f9aa")

cycle = [0]                                   # S is one 16-step cycle
while S[cycle[-1]] != 0:
    cycle.append(S[cycle[-1]])

for width in (1, 4, 8):                       # bytes per add lane
    inner = [i for i in range(16) if i % width != width - 1]
    found = []
    for bits in product((0, 1), repeat=len(inner)):    # guess every carry
        c = [0] * 16
        for i, b in zip(inner, bits):
            c[i + 1] = b
        for first in range(256):                       # guess in[0]
            x = {0: first}
            for a, b in zip(cycle, cycle[1:]):         # invert round the cycle
                x[b] = ((x[a] ^ K[a]) - A[a] - c[a]) & 255
            z = cycle[-1]
            if x[z] != ((first + A[z] + c[z]) & 255) ^ K[z]:
                continue
            if all(c[i+1] == (x[S[i]] + A[i] + c[i]) >> 8 for i in inner):
                found.append(bytes(x[i] for i in range(16)))
    print(width, len(set(found)), sorted(set(found)))
```
>
> Observed (Ubuntu 24.04, Python 3.11, standard library only, about 15 s):
>
> 
>
```text
1 0 []
4 1 [b'CTF{S1MDf0rM3!}\x00']
8 2 [b"\xba'\xddOn5\xc0\xbbR\xbd]Q(\x1a\x84\x8b", b'\xf3D\x96j\xa2\x81]tu "\xbccQM\xf0']
```

### Retention Anchors

**Core primitives**

- `BitVec(name, width)`: an unknown that wraps like the machine.
- `Concat` (most significant first) and `Extract(high, low, v)`: move between bytes and words.
- `Solver`, `add`, `check`, `model`.

**Causal edges**

- Trace → operations, widths, order → constraints → model → **binary verdict**.
- Wrong width → wrong carries → rejected answer or `unsat`.
- Too few constraints → extra models that satisfy your equations but may not be the flag.

**Boundary conditions**

- Good fit: short, exact transforms that are tedious to invert.
- Poor fit: cryptographic hashes and large nonlinear state.
- No answer in 5 minutes: stop, narrow the model or invert by hand.
- `sat` is a candidate. Exit status 0 from the target is the proof it passes. Here that target is a reconstruction, so it is not proof about the original file.

**Spiral links:** XOR undoes itself (ch00.it02), fixed widths and little-endian layout decide the carries (ch00.it03), and the permutation is ch07.it02 inside one instruction.

**Next:** ch07.it04, reimplementing and testing the check.

**Sources:**

- [bcaller: Google CTF 2020 write-up](https://gist.github.com/bcaller/72c860e6046ff9a287ae8364aaff21d8) (constants, flag)
- [TFNS: beginner write-up](https://github.com/TFNS/writeups/blob/master/2020-08-24-GoogleCTF/beginner/README.md) (constants, flag, carry error)
- [pleasedonthack.me: Google CTF 2020 beginner](https://pleasedonthack.me/blog/Google-CTF-2020-beginner/) (constants, order of operations)
- [PyPI: z3-solver 4.15.0.0](https://pypi.org/project/z3-solver/4.15.0.0/) (version pin)

## Reimplement and Differential-Test the Check

## Reimplement and Differential-Test the Check

### Advance Organizer

**Goal.** Given a check you have already traced, write a Python function `validate(data)` from scratch. Then prove it agrees with the binary by running both on many inputs, and derive the flag from your function, not from the binary.

**Prerequisites (one line each).**

- *ch07.it01:* you can invert a per-byte transform by writing the inverse function.
- *ch07.it03:* a solver (z3) answers questions about a model you declare. It cannot tell you whether the model matches the binary.

**When this applies.** Use it when the annotated trace shows a loop of arithmetic over the input buffer and one verdict branch, and you are about to trust your reading of it.

**New vocabulary.**

- *Reimplementation:* your own code that does what the binary does, built only from the trace.
- *Differential testing:* feeding the same input to your function and to the binary, and comparing their verdicts.
- *Edge case:* an input at the boundary of what the code handles. Here that means length, NUL bytes (the value `0x00`, which ends a C string), and high-bit bytes (`0x80`–`0xff`).

> [!warning] Provenance and what was actually run
>
> - **Artifact.** The worked example is a **teaching build** whose source and SHA-256 are given below. It is not a retired public challenge, because I could not retrieve one from the authoring environment. Your graded artifact is the **ch07.it01 binary (or the ch04.it04 binary)**. This packet carries no hash for it, so pin it yourself: `sha256sum` it and write the hash down before you start. `[Unverified]`
> - **Environment.** Every output printed here was observed on **Ubuntu 24.04.5, gcc 13.3.0, binutils 2.42, Python 3.12.3**. Nothing was run on `debian:12`.
> - **Not run.** gdb, ltrace, strace and Ghidra were not available. The gdb script and the Ghidra step below have **no pinned output**. You will observe those yourself.
> - **Address shifts.** Ubuntu's gcc inserts `endbr64` at function starts by default. Debian's may not `[Unverified]`, so your addresses may shift by a few bytes. Trust the pattern, not the numbers, and re-read your own addresses with the same `objdump` commands.

**Timebox (novice).** 90 minutes total. **Stop and re-triage if** a disagreement is still unexplained after 30 minutes. Then pick one failing input and trace the binary on it (recipe in Boundary Conditions).

---

> [!question] Entry Prediction  
> You inverted a check (ch07.it01 style) and got a string. You pipe it into the binary and it prints `ok`. You then run your Python model and the binary on 200 random byte strings, and every single one prints `no` in both.
>
> Is your model proven right? What would you test next?
>
> > [!check]- Answer & Why  
> > No. `ok` on one string shows that one input is accepted. It says nothing about the other inputs the binary accepts. Random byte strings are almost never accepted, so "all `no` in both" only proves your model also says `no` to garbage. A model that is just `s == "DiffTest"` passes that test. Below, the binary accepts 0 of 200 random inputs. Test inputs *near* the accepted one (one byte changed), plus deliberate edge cases.

---

### Conceptual Why + Worked Example

**Why reimplementation proves understanding.** Reading a disassembly gives you a belief about the code. Writing `validate()` forces you to commit to every detail: byte width, wraparound, string end, which bytes are ignored. Comparing it with the binary then tests that belief on inputs you did not hand-pick. Any disagreement is concrete evidence that a specific line of your understanding is wrong.

**Alternatives rejected, and why.**

| Route | Why not here |
| --- | --- |
| Pipe the inverted answer in and stop | Proves one input only. This is the misconception we are killing. |
| Feed the model to z3 and trust the answer | z3 faithfully solves *your model*. A wrong model gives a confidently wrong solution. |
| Reimplement, then differential-test | Cheap, and it tells you which line of the model is wrong. |

```mermaid
flowchart TD
  A[Annotated trace] --> B[Write validate from the trace]
  B --> C[Run model and binary on three input pools]
  C -->|zero disagreements| D[Derive flag from validate and confirm in binary]
  C -->|any disagreement| E[Keep ONE failing input]
  E --> F[Trace binary on it: first instruction where state differs from model]
  F --> G[Fix the model line that mirrors that instruction]
  G --> C
```

#### Step 0 — Build and probe the artifact

```bash
# Base image: debian:12 (bookworm); authoring run on Ubuntu 24.04 (see provenance note)
docker run --rm -it -v "$PWD":/work -w /work debian:12 bash
apt-get update && apt-get install -y gcc binutils python3 file xxd gdb   # gdb only needed for the trace recipe
```

Save the source from the collapsed block below as `chk.c`. Open it **only after** you have read the annotated listing. It is the answer key for the demonstration.

> [!note]- Answer key: `chk.c` (sha256 `e1464a38128ce3e0410b33082f57cbe5652254527d64d4a89dc030ca3566bff4`)
>
> 
>
```c
#include <stdio.h>
#include <string.h>

static const unsigned char want[8] = { 0x65, 0xaf, 0xf2, 0x35, 0x8a, 0xd0, 0x26, 0x81 };

static int check(const char *s)
{
    size_t n = strlen(s);
    if (n != 8)
        return 0;
    unsigned char acc = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i] & 0x5f;
        unsigned char t = (unsigned char)((c ^ (0x21 + i)) + acc);
        if (t != want[i])
            return 0;
        acc = acc + c;
    }
    return 1;
}

int main(void)
{
    char buf[64];
    if (!fgets(buf, sizeof buf, stdin))
        return 2;
    buf[strcspn(buf, "\n")] = 0;
    if (check(buf)) { puts("ok"); return 0; }
    puts("no"); return 1;
}
```

```bash
gcc -O0 -no-pie -fno-stack-protector -o chk chk.c
file chk
# Observed: chk: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked,
#   interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=fc41f15beb61329440fda82442b9f6eedac37e18,
#   for GNU/Linux 3.2.0, not stripped
```

This build keeps its symbols (`check`, `main`) for readability. After `strip chk` the names disappear but the instructions do not. You would then recover function boundaries by following the cross-reference from the `ok`/`no` strings, as in ch04.

Now probe it. The verdict channel is the printed word plus the exit status:

```bash
t(){ printf "%-10s " "$1"; printf "$2" | ./chk | tr '\n' ' '; echo "rc=${PIPESTATUS[1]}"; }
t exact 'DiffTest\n'; t lower 'difftest\n'; t short 'DiffTes\n'; t nul 'DiffTest\0junk\n'
t highbit '\xc4\xe9\xe6\xe6\xd4\xe5\xf3\xf4\n'; t AAAA 'AAAAAAAA\n'; t empty '\n'; t eof ''
# Observed:
# exact      ok rc=0
# lower      ok rc=0
# short      no rc=1
# nul        ok rc=0
# highbit    ok rc=0
# AAAA       no rc=1
# empty      no rc=1
# eof        rc=2
```

Even before reading any disassembly, the probes already show something odd. Lower-case, a NUL-padded string and a string of high-bit bytes are all accepted. Hold that thought.

#### Step 1 — The annotated trace of `check` (read this before any decompiler)

```bash
objdump -d -M intel --no-show-raw-insn chk | awk '/<check>:/,/<main>:/'   # binutils 2.42, observed below
```

Stack slots, deduced from the listing (`[rbp-0x28]` is written first from `rdi`, the first argument):

| Slot | Holds | Evidence |
| --- | --- | --- |
| `[rbp-0x28]` | `s`, the pointer to the input | `mov [rbp-0x28], rdi` |
| `[rbp-0x18]` | `n`, the length | `mov [rbp-0x18], rax` right after `call strlen` |
| `[rbp-0x10]` | `i`, the loop counter | starts at 0, `add …,1`, compared with `n` |
| `[rbp-0x01]` | `acc`, a 1-byte running sum | starts at 0, `add [rbp-1], al` |
| `[rbp-0x19]` | `c`, a 1-byte masked input | stored from `al` after the `and` |
| `[rbp-0x1a]` | `t`, a 1-byte computed value | stored from `al`, then compared |

**Prologue and length gate**

```
401196 endbr64                      ; landing-pad marker; no effect on our model
40119a push rbp / mov rbp,rsp       ; frame setup
40119e sub rsp,0x30                 ; room for the locals above
4011a2 mov [rbp-0x28],rdi           ; save arg 1: s
4011a6 mov rax,[rbp-0x28]
4011aa mov rdi,rax                  ; (-O0 reload) put s back in rdi as strlen's argument
4011ad call strlen@plt              ; rax = length of s, stopping at the FIRST NUL
4011b2 mov [rbp-0x18],rax           ; n = strlen(s)
4011b6 cmp [rbp-0x18],0x8           ; n vs 8
4011bb je 4011c4                    ; equal -> go on; otherwise fall through
4011bd mov eax,0x0                  ; return value 0 = reject
4011c2 jmp 401233                   ; to leave/ret
4011c4 mov BYTE [rbp-0x1],0x0       ; acc = 0
4011c8 mov QWORD [rbp-0x10],0x0     ; i = 0
4011d0 jmp 401224                   ; jump to the loop test at the bottom
```

**Loop body, part 1: build `c`**

```
4011d2 mov rdx,[rbp-0x28]           ; rdx = s
4011d6 mov rax,[rbp-0x10]           ; rax = i
4011da add rax,rdx                  ; rax = s + i  (address arithmetic: &s[i])
4011dd movzx eax,BYTE [rax]         ; eax = s[i], ZERO-extended (unsigned byte)
4011e0 and eax,0x5f                 ; clear bits 7 and 5 of the byte  <-- remember this line
4011e3 mov [rbp-0x19],al            ; c = s[i] & 0x5f
```

**Loop body, part 2: build `t` and compare**

```
4011e6 mov rax,[rbp-0x10]           ; rax = i
4011ea add eax,0x21                 ; eax = i + 0x21   (the key depends on the index)
4011ed xor al,[rbp-0x19]            ; al = (i+0x21) ^ c
4011f0 mov edx,eax                  ; edx = that
4011f2 movzx eax,BYTE [rbp-0x1]     ; eax = acc
4011f6 add eax,edx                  ; eax = acc + ((i+0x21)^c)   (may exceed 0xff)
4011f8 mov [rbp-0x1a],al            ; t = low byte only: the mod-256 wrap happens HERE
4011fb lea rdx,[rip+0xe06]          ; rdx = address 0x402008 (lea: address only, no load)
401202 mov rax,[rbp-0x10]           ; rax = i
401206 add rax,rdx                  ; rax = &want[i]
401209 movzx eax,BYTE [rax]         ; eax = want[i]
40120c cmp [rbp-0x1a],al            ; t vs want[i]      <-- the deciding compare
40120f je 401218                    ; equal -> next byte
401211 mov eax,0x0 / 401216 jmp 401233   ; mismatch: return 0 (reject)
```

**Loop body, part 3: update and loop back**

```
401218 movzx eax,BYTE [rbp-0x19]    ; eax = c
40121c add [rbp-0x1],al             ; acc += c (byte-wide, wraps mod 256)
40121f add QWORD [rbp-0x10],0x1     ; i += 1
401224 mov rax,[rbp-0x10]
401228 cmp rax,[rbp-0x18]           ; i vs n
40122c jb 4011d2                    ; jb = unsigned "below": a backward jump, so a loop
40122e mov eax,0x1                  ; fell out of the loop: accept
401233 leave / 401234 ret           ; return rax (0 or 1)
```

The table at `0x402008` in `.rodata` is `want`:

```bash
objdump -s -j .rodata chk
# Observed:
#  402000 01000200 00000000 65aff235 8ad02681  ........e..5..&.
#  402010 0a006f6b 006e6f00                    ..ok.no.
```

So `want` = `65 af f2 35 8a d0 26 81`. The bytes at `0x402010` are the `"\n"` string handed to `strcspn`, then `"ok"` at `0x402012` and `"no"` at `0x402015`.

**The front end in `main`.** The annotation is in brief, because it matters for the edge cases:

- `fgets(buf, 0x40, stdin)` reads at most 63 bytes and stops after a newline.
- A NULL return (EOF with no data) goes `test rax,rax` / `jne` and falls to `mov eax,2`. That is the third verdict, exit status 2.
- `strcspn(buf, "\n")` returns the index of the first newline.
- `mov [rbp+rax*1-0x40], 0` writes a NUL there.
- `call check` follows. Its result drives `puts("no")` with status 1 or `puts("ok")` with status 0.

#### Step 2 — Hand-computed trace (derived from the annotation, not observed in a debugger)

Verify these in gdb at `0x40120c`, where `[rbp-0x1a]` is `t` and `al` is `want[i]`.

| i | `s[i]` | `c = s[i] & 0x5f` | key `i+0x21` | key ^ c | + acc | `t` (low byte) | `want[i]` | acc after |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | `D` 0x44 | 0x44 | 0x21 | 0x65 | 0x00 | 0x65 | 0x65 ✓ | 0x44 |
| 1 | `i` 0x69 | 0x49 | 0x22 | 0x6b | 0x44 | 0xaf | 0xaf ✓ | 0x8d |
| 2 | `f` 0x66 | 0x46 | 0x23 | 0x65 | 0x8d | 0xf2 | 0xf2 ✓ | 0xd3 |
| 3 | `f` 0x66 | 0x46 | 0x24 | 0x62 | 0xd3 | 0x135 → **0x35** | 0x35 ✓ | 0x19 |

Row 3 shows the wraparound. The sum is `0x135`, but only `al` is stored at `4011f8`, so `t = 0x35`. A Python model that forgets `& 0xff` fails here.

**Pseudo-code, derived by hand from the annotation (not decompiler output):**

```
if strlen(s) != 8: reject
acc = 0
for i in 0..7:
    c = s[i] & 0x5f
    t = ((c ^ (0x21+i)) + acc) & 0xff
    if t != want[i]: reject
    acc = (acc + c) & 0xff
accept
```

#### Step 3 — The model and the harness

The harness below contains three models, and you will meet each below:

- `v1`: "only the accepted input".
- `v2`: "case-insensitive", via `toupper`.
- `v3`: the full model.

```python
# difftest.py — Python 3.12.3 observed; run next to ./chk
import random, subprocess

WANT = bytes([0x65,0xaf,0xf2,0x35,0x8a,0xd0,0x26,0x81])

def binary(data: bytes) -> str:
    r = subprocess.run(["./chk"], input=data, capture_output=True)
    return {0:"ok",1:"no",2:"eof"}[r.returncode]

def front_end(data: bytes):
    """What main() does before check(): fgets(buf,64) -> strcspn newline -> (strlen inside check)."""
    if not data: return None
    line = data[:63].split(b"\n")[0]
    return line.split(b"\0")[0]

def v1(data):                       # "validate only the accepted input"
    return "ok" if data.rstrip(b"\n") == b"DiffTest" else "no"

def v2(data):                       # "case-insensitive": toupper() for a-z only, not the real mask
    s = front_end(data)
    if s is None: return "eof"
    if len(s) != 8: return "no"
    acc = 0
    for i, b in enumerate(s):
        c = b - 32 if 0x61 <= b <= 0x7a else b
        t = ((c ^ (0x21 + i)) + acc) & 0xff
        if t != WANT[i]: return "no"
        acc = (acc + c) & 0xff
    return "ok"

def v3(data):                       # full model
    s = front_end(data)
    if s is None: return "eof"
    if len(s) != 8: return "no"
    acc = 0
    for i, b in enumerate(s):
        c = b & 0x5f
        t = ((c ^ (0x21 + i)) + acc) & 0xff
        if t != WANT[i]: return "no"
        acc = (acc + c) & 0xff
    return "ok"

def invert():                       # ch07.it01: run the transform backwards
    acc, out = 0, bytearray()
    for i, w in enumerate(WANT):
        c = ((w - acc) & 0xff) ^ ((0x21 + i) & 0xff)
        out.append(c); acc = (acc + c) & 0xff
    return bytes(out)

edge = {
 "eof": b"", "empty": b"\n", "len7": b"DiffTes\n", "len9": b"DiffTestx\n",
 "no-newline": b"DiffTest", "upper": b"DIFFTEST\n",
 "nul-after8": b"DiffTest\0junk\n", "nul-inside": b"Diff\0est\n",
 "highbit": bytes.fromhex("c4e9e6e6d4e5f3f4") + b"\n",
 "long": b"DiffTest" + b"x"*70 + b"\n",
}

def run(model, name):
    rng = random.Random(7)
    bad, rand_acc, mut_acc = [], 0, 0
    for _ in range(200):                                   # pool 1: random
        d = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 14))) + b"\n"
        b_, m_ = binary(d), model(d); rand_acc += (b_ == "ok")
        if b_ != m_: bad.append(("random", d))
    for _ in range(200):                                   # pool 2: near-miss (1 byte changed)
        s = bytearray(b"DiffTest"); p = rng.randrange(8)
        s[p] ^= rng.choice([0x20, 0x80, 0xa0, rng.randrange(1, 256)])
        d = bytes(s) + b"\n"
        b_, m_ = binary(d), model(d); mut_acc += (b_ == "ok")
        if b_ != m_: bad.append(("mutant", d))
    for k, d in edge.items():                              # pool 3: edge
        if binary(d) != model(d): bad.append(("edge:" + k, d))
    print(f"{name}: random-accepted-by-binary={rand_acc}/200  mutants-accepted-by-binary={mut_acc}/200  disagreements={len(bad)}")
    return bad

if __name__ == "__main__":
    print("inverse ->", invert())
    for m, n in ((v1, "v1"), (v2, "v2"), (v3, "v3")):
        bad = run(m, n); by = {}
        for k, d in bad: by.setdefault(k.split(":")[0], []).append((k, d))
        for grp, items in by.items():
            print("   ", grp, len(items), "e.g.", items[0][0], items[0][1][:16])
```

```bash
python3 difftest.py
# Observed (Python 3.12.3; a different Python may shift counts slightly, but not the pattern):
# inverse -> b'DIFFTEST'
# v1: random-accepted-by-binary=0/200  mutants-accepted-by-binary=146/200  disagreements=150
#     mutant 146 e.g. mutant b'DiffTe\xf3t\n'
#     edge 4 e.g. edge:eof b''
# v2: random-accepted-by-binary=0/200  mutants-accepted-by-binary=146/200  disagreements=85
#     mutant 84 e.g. mutant b'DiffTe\xf3t\n'
#     edge 1 e.g. edge:highbit b'\xc4\xe9\xe6\xe6\xd4\xe5\xf3\xf4\n'
# v3: random-accepted-by-binary=0/200  mutants-accepted-by-binary=146/200  disagreements=0
```

#### Step 4 — Read the evidence

**The failed path, killed by evidence.**

- *Hypothesis A: "if it prints `ok`, my model is right."* `v1` accepts `DiffTest` and rejects everything else. It has **zero** disagreements on the 200 random inputs and **150** in total. The 146 near-miss disagreements are inputs the binary accepts and `v1` rejects.
- *Hypothesis B: "the check is case-insensitive."* `v2` accepts `DiffTest` and `DIFFTEST`, so a natural reading of the probes confirms it. It still disagrees 85 times. The smallest witness is the `highbit` edge input, where the binary says `ok` and `v2` says `no`. Instruction `4011e0 and eax,0x5f` is the line your model got wrong: `0xe9 & 0x5f = 0x49`, the same as `'i' & 0x5f`. The mask ignores two bits, bit 5 and bit 7, so every byte has four equivalent forms.

**Why the pools matter.**

| Pool | Binary accepted | `v1` caught | `v2` caught |
| --- | --- | --- | --- |
| 200 random | 0 | 0 | 0 |
| 200 near-miss | 146 | 146 | 84 |
| 10 edge | 5 of 10 | 4 | 1 |

Random inputs have almost no power here, because a random 8-byte string passes with negligible probability. Near-miss inputs and edge cases do the work. Keep the 200 random anyway. They are cheap, and they catch harness mistakes and wrong exit statuses.

**The flag, from the model.** `invert()` gives `DIFFTEST` as the canonical form. Each of the 8 positions has 4 equivalent byte values, so the accepted 8-byte strings number $4^8 = 65{,}536$ (derived, not exhaustively run). In a real challenge you submit the form the challenge expects, which is normally the canonical one.

---

### Faded Example

Same binary, you do the steps. Part 1 completes the front end of the model.

> [!question] Faded step 1 — complete `validate`'s front end
>
> 
>
```python
def validate(data: bytes) -> str:
    if not data: return ____                  # (1) verdict word when stdin is empty
    line = data[:____].split(b"\n")[0]        # (2) bytes fgets(buf, 0x40, stdin) can read
    s = line.split(____)[0]                   # (3) what ends the string inside check()
    # ... length gate, loop as in v3 ...
```
>
> Then predict the binary's verdict on `b"Diff\0est\n"`.
>
> > [!check]- Answer & Why  
> > (1) `"eof"`. `fgets` returns NULL, `test rax,rax` / `jne` falls through, and `mov eax,2` makes exit status 2. (2) `63`. The size argument `0x40` includes room for the terminating NUL. (3) `b"\0"`. `strlen` inside `check` stops at the first NUL, however many bytes follow. `Diff\0est` therefore has `n = 4`, fails the `n != 8` gate, and prints `no` (matches the `nul-inside` edge case, which agreed in all three models). By contrast, `DiffTest\0junk` has `n = 8` and is accepted, which is the `nul-after8` case.

Part 2 is to trace a disagreement back to an instruction.

> [!question] Faded step 2 — from disagreement to instruction  
> You keep `v2`. It says `no` on `DiffTe\xf3t\n` and the binary says `ok`. Without a debugger, use the annotated listing to explain, byte by byte, why the binary accepts the `\xf3`. Name the instruction.
>
> > [!check]- Answer & Why  
> > At position 6 the binary computes `0xf3 & 0x5f = 0x53`, the same as `'s' & 0x5f`. That happens at `4011e0 and eax,0x5f`, after `movzx` loaded the byte as unsigned. Everything after that sees `c = 0x53`, so `t` and `acc` are identical to the accepted case. `v2` computed `c = 0xf3` (it only handled a–z), so its `t` differs and it rejects. The fix is to mirror the instruction exactly: `c = b & 0x5f`. Confirm this in gdb with the recipe below.

---

### Boundary Conditions & Failure Modes

**The single-input trace recipe (use at the 30-minute mark).** This script was **not run** in the authoring sandbox, because gdb was absent. `[Unverified]` syntax. If gdb rejects a line, fix it and carry on. Addresses are from the Ubuntu build, so substitute yours.

```bash
# Base image: debian:12, package gdb (bookworm ships 13.x [Unverified])
cat > trace.gdb <<'EOF'
set disassembly-flavor intel
break *0x40120c
commands
  silent
  printf "i=%lu  t=%02x  want=%02x\n", *(unsigned long*)($rbp-0x10), *(unsigned char*)($rbp-0x1a), $al
  continue
end
run < probe.bin
EOF
gdb -q -batch -x trace.gdb ./chk
# Observed: not run here. Compare each printed t with your model's t for the same input.
# The first i where they differ names the model line to fix.
```

**Where the procedure breaks.**

- **Nondeterminism.** A check that depends on the clock or random numbers makes the diff noisy. Pin the inputs and repeat a failing input several times. If the verdict flips, it is not your model.
- **Verdict is the only observable.** Two models can agree on every verdict and still differ internally. Differences inside an accepted equivalence class (like our 4 forms per byte) only show up if you probe inside it. Near-miss mutants that flip bits 5 and 7 did this.
- **Harness bugs masquerade as disagreements.** If *all 200* random inputs disagree, suspect the harness first: a missing trailing newline, wrong stdin framing, or a wrong exit-status mapping.
- **Huge accepted-set vs. tiny search power.** If a check accepts one string in $2^{64}$, random inputs say nothing. Build near-miss inputs from the accepted string.
- **Anti-debug.** If the binary refuses to run under gdb (ptrace in strace), your *diagnosis* step breaks, but the black-box differential harness does not.
- **Hashes and big nonlinear state.** You can still reimplement and diff-test them, but you cannot invert them. Do not claim a flag from `validate` unless you actually invert it.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem — the pinned course binary  
> **Artifact:** the ch07.it01 binary (or the ch04.it04 binary). Run `sha256sum` on it first and record the hash.
>
> Without looking at your earlier solution script, do all of the following within the 90-minute timebox:
>
> 1. Write an annotated trace of its check, with every slot and every jump explained.
> 2. Write `validate(data)` from scratch, covering the front end (how it reads input) and the loop.
> 3. Differential-test it on 200 random inputs, 200 near-miss inputs and at least 10 edge cases. Include at least one case each for **length**, **NUL byte** and **high-bit byte**.
> 4. Get zero disagreements, then derive the flag from `validate` and confirm the binary accepts it.
> 5. For any disagreement you saw, keep the smallest failing input and name the instruction that explains it.
>
> **Stop and re-triage if** a disagreement is unexplained at 30 minutes: run the single-input trace.
>
> > [!check]- Answer & Why  
> > A correct submission shows: (a) the pinned hash; (b) the annotated trace, with a table mapping each instruction to a line of your model; (c) harness output with all three pools and zero disagreements; (d) a flag that the binary accepts; (e) for each disagreement along the way, one input and one instruction.
> >
> > Use the disagreement pattern to locate the fault:
> >
> > - *Only near-miss inputs disagree:* the accepted set is under-modelled. Look for ignored bits, case folding or a masked byte.
> > - *Only edge cases disagree:* the front end is mis-modelled (read size, newline strip, NUL handling).
> > - *Only the high-bit pool disagrees:* suspect signed vs. unsigned loads (`movsx` vs. `movzx`) or masks.
> > - *Everything disagrees:* suspect the harness.
> >
> > Why these criteria: a flag derived from a model nobody tested is a guess. The pools and the "name the instruction" requirement turn it into evidence.

> [!question] Novel case — a different front end  
> A different binary reads `argv[1]` instead of stdin. Its loop loads each byte with `movsx` instead of `movzx`. Which of your three edge categories disappears, which becomes sharper, and what input exposes the `movsx`?
>
> > [!check]- Answer & Why  
> > **NUL disappears.** Command-line arguments are NUL-terminated C strings, so you cannot pass an embedded NUL. The nearest equivalent edge is the empty argument `''`. **High-bit becomes sharper.** `movsx` sign-extends bytes `0x80`–`0xff` to negative 32-bit values. Any later 32-bit add, compare or signed jump (`jl`/`jg`) then behaves differently from the unsigned case. To expose it, put bytes `0x80`–`0xff` in each position and compare against a model that sign-extends. The length category stays as is, plus the question of whether the argument is missing entirely (`argc == 1`). Your harness must pass arguments instead of stdin.

---

### Retention Anchors

**Decision triggers**

- Annotated trace shows arithmetic over the input plus one verdict branch → write `validate()` before inverting anything.
- A model that "works" on the accepted input → run near-miss and edge pools before you trust it.
- The binary accepts inputs your model rejects → find the first instruction where state differs, on one input.

**Invariants**

- Reimplementation is the proof of understanding: the model must agree with the binary on every input you can think of.
- Any disagreement traces to one instruction.
- A solver or an inversion is only as good as the model fed to it.

**Common error traps**

- "It printed `ok`, so I'm done" validates one input out of tens of thousands.
- Believing random inputs test a check. They mostly test the reject path.
- Forgetting `& 0xff` at the store: here `4011f8` stores only `al`.
- Treating `movzx` vs. `movsx`, or `jb` vs. `jl`, as cosmetic. They change high-bit behaviour.
- Forgetting the front end: `fgets` reads at most 63 bytes, `strcspn` cuts at the newline, and `strlen` stops at the first NUL.

**Next:** ch08.it01 (Packed Binaries: Recognise, Unpack, Dump in Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs).

## Chapter 7 Synthesis: Recovering Check Logic and Reimplementing It

Chapter 7 is one loop, repeated: read the artifact, name the pattern, invert or declare it, then prove the result against a model and against the binary. Each unit answers one question in that loop. Unit 1 asks what the single-step inverse is. Unit 2 asks which pattern you are in when that inverse stops working. Unit 3 asks who does the inverting. Unit 4 asks whether your model of the check is correct at all.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Annotated trace or disassembly"] --> B["Locate the cmp against the expected array E"]
    B --> C{"What feeds the cmp one step above it?"}
    C -->|"f of input at i only, no use of i"| D["Transform-then-compare (it01)"]
    C -->|"Key or branch reads i, or counter slot used in arithmetic"| E["Index-dependent (it02)"]
    C -->|"A slot is read before it is written in the body"| F["Accumulator (it02)"]
    C -->|"Read index differs from write index"| G["Permutation (it02)"]
    D --> H["Hand inverse: opposite op, reverse the order, mask with 0xff"]
    E --> I["Per-byte inverse that takes i"]
    F --> J["Front to back: s at i = f inverse of E at i and E at i-1"]
    G --> K["Build src table, then sol at src of i = target at i"]
    D --> Z["Declare operations in z3 with exact widths (it03)"]
    E --> Z
    F --> Z
    H --> L["Candidate input"]
    I --> L
    J --> L
    K --> L
    Z --> L
    L --> M["Reimplement validate and differential-test it (it04)"]
    M -->|"Model agrees with binary on near-miss and edge pools"| N["Binary verdict: exit status 0"]
    M -->|"Disagreement"| O["Find first instruction where state differs on one input"]
    O --> A
    P["Error traps: width, 0xff mask, movzx or movsx, loop bound, front-end limits"] -.-> M
    P -.-> H
    P -.-> Z
```

Read it from the top. The pattern name decides the inverse, and the inverse (or the solver) only produces a candidate. The model check and the binary's exit status decide whether you are finished. Every disagreement loops back to the trace, never to guessing.

### Side-by-Side Discrimination Table

**Which pattern is this?**

|  | Transform-then-compare (it01) | Index-dependent (it02) | Accumulator (it02) | Permutation (it02) |
| --- | --- | --- | --- | --- |
| **Artifact signal** | `cmp` against an indexed load from `lea reg,[rip+…]`; one op such as `xor`, `add`, `sub` or a rotate one step above it | `and eax,1`, a branch on the counter, or the counter slot used in arithmetic | A slot read before it is written in the body, and set before the loop | Read formula differs from write formula (`0x17 - i`, `0x2e - i`) |
| **Effect of changing one input byte** | Only the same output position changes | Same position changes, but the key depends on that position | That output and every later output change | A different output position changes |
| **Solve move** | Invert the op, reverse the order, `& 0xff` | Per-byte inverse that takes $i$ | Front to back, using the previous **output** from E | Build `src[output] = input index`, then `sol[src[i]] = target[i]` |
| **Classic failure** | Applying instead of inverting (XOR hides it); undoing a two-step transform in the original order | One inverse applied to every byte when a branch on $i$ chose the forward key | Using the previous input; skipping the seed and the first element | Trusting a table that does not hold each input index exactly once |
| **Quick test** | Is the candidate printable? If not, check direction and constant | Does the code read $i$? | Is the slot read before written? A leftover value in the first trace row does not count | Do read and write indices differ? |

**Who does the inverting, and what proves it?**

| Situation | Prefer | Why | Failure mode |
| --- | --- | --- | --- |
| One or two invertible instructions per byte | Hand inversion | Fast and transparent | Forgetting `& 0xff`, wrong undo order |
| Short, exact, mixed operations that are tedious to invert | z3 with `BitVec` | You declare operations and widths; the solver derives | Wrong width means wrong carries, so `unsat` or a rejected answer; too few constraints means extra models |
| Hash-like or large nonlinear state | Neither; stop after about 5 minutes and narrow the model or invert by hand | Poor fit for a solver | Burning time on a model that will not finish |
| A "working" model or a solver answer disagrees with the binary | Reimplement and differential-test | The model is the thing that is wrong, so fix it before solving anything | Testing only the accepted input, or random inputs that mostly hit the reject path |
| Any candidate, from any method | Binary exit status | It is the only verdict that counts | Treating `sat` or one `ok` as proof |

**Look-alikes that bite:**

- A trace row shows state **before** the instruction runs, not after.
- `jle 0x1f` means $i \le 31$, which is 32 iterations. `cmp 0x16` with `jg` means $i \le 22$ is transformed.
- `movzx` and `movsx`, or `jb` and `jl`, change high-bit behaviour, so they are not cosmetic.

### Interleaved Practice Set

> [!question] Problem 1: Two steps, one bound  
> A loop body does `movzx eax, byte [input+i]`, then `add eax, 0x13`, then `xor eax, 0x5a`, then `cmp al` against `E[i]` loaded from a `lea`/rip-relative table. The loop test is `cmp dword [rbp-0x14], 0x1` followed by `jle`. `E` starts `2c 3f`.  
> (a) How many bytes does the loop check? (b) Recover them. (c) Your friend gets `Cv` by subtracting first. Why is "it's printable" not enough to rule that out, and what should both of you do?

> [!check]- Answer & Why  
> **(a)** `jle 0x1` means $i \le 1$, so 2 iterations, not 1.
>
> **(b)** The table is the **output** of the transform, so undo in reverse order: XOR first, then subtract.
>
> - `0x2c ^ 0x5a = 0x76`, then `(0x76 - 0x13) & 0xff = 0x63` → `c`
> - `0x3f ^ 0x5a = 0x65`, then `(0x65 - 0x13) & 0xff = 0x52` → `R`
>
> The input is `cR`. Forward check for `R`: `0x52 + 0x13 = 0x65`, and `0x65 ^ 0x5a = 0x3f`. ✓
>
> **(c)** Subtracting first undoes the steps in the original order. It gives `0x43` and `0x76` (`Cv`), which are both printable. Forward check: `0x43 + 0x13 = 0x56`, and `0x56 ^ 0x5a = 0x0c`, which is not `0x2c`, so `Cv` fails. A printable candidate only tells you the direction is not obviously wrong. Write `validate()` for the two-step transform, run both candidates through it, then confirm the survivor by the binary's exit status.

> [!question] Problem 2: The slot that remembers  
> The loop body loads a byte from `[rbp-8]`, does `add al, byte [input+i]`, stores `al` back to `[rbp-8]`, then compares `al` to `E[i]`. `[rbp-8]` is set to 0 before the loop. `E` starts `41 92 f4`.  
> (a) Which pattern is this, and which fact in the body proves it? (b) Recover the first three bytes. (c) A teammate subtracts the previous **input** instead and gets a non-printable third byte. Which byte, and what does that tell you?

> [!check]- Answer & Why  
> **(a)** Accumulator. The slot at `[rbp-8]` is read before it is written in the body, and it is seeded before the loop. A one-byte change would spread to every later output.
>
> **(b)** Front to back using the previous **output** from `E`, with seed 0:
>
> - `s0 = 0x41 - 0 = 0x41` → `A`
> - `s1 = (0x92 - 0x41) & 0xff = 0x51` → `Q`
> - `s2 = (0xf4 - 0x92) & 0xff = 0x62` → `b`
>
> The input starts `AQb`.
>
> **(c)** The third byte. Using the previous input gives `0xf4 - 0x51 = 0xa3`, which is non-printable. The previous output is already sitting in `E`, so the previous input is never the right thing to subtract. Since the check is `acc = acc + s`, a non-printable result is the cue to stop and check direction and constants before anything else.

> [!question] Problem 3: `sat`, but the binary says no  
> You model a check in z3 using Python integers and `Concat` over four input bytes. z3 returns `sat` and gives a model. You type the resulting string into the target and the exit status is 1. List, in order, what you would check, linking at least three different causes from this chapter.

> [!check]- Answer & Why  
> `sat` is a candidate, not a proof. The binary's exit status decides. Work through these in order:
>
> 1. **Reproduce on one input.** Run your `validate()` reimplementation on the candidate. If it says accept while the binary rejects, your model is wrong. Find the first instruction where state differs on that one input, not on a pile of inputs.
> 2. **Widths.** Plain Python integers do not wrap, so declare `BitVec(name, 8)` and `BitVec(name, 32)` to match the machine. A wrong width means wrong carries. The store at `4011f8` writes only `al`, so the mask must be there too. Also check `Concat` order (most significant first) against little-endian layout.
> 3. **Instruction semantics.** `movzx` or `movsx`, `jb` or `jl`, and the loop bound (`jle 0x1f` is 32 iterations) are not cosmetic.
> 4. **Front end.** `fgets` reads at most 63 bytes, `strcspn` cuts at the newline, and `strlen` stops at the first NUL. A candidate containing a newline or NUL, or one that is too long, is cut before the check ever sees it.
> 5. **Too few constraints.** The solver may have returned a different model that satisfies your equations but is not the flag. Add constraints (such as printable range) or compare against the binary on several models.
>
> Then run near-miss and edge pools against both the model and the binary. Random inputs mostly test the reject path, so they prove little.

> [!question] Problem 4: Three snippets, three inverses  
> Name the pattern and give the inverse for each. All three compare their output to an expected array `E`.  
> (a) `and eax,1`, then a branch: if the result is 0 the byte goes through `xor 0x21`, otherwise through `add 5`.  
> (b) For $i$ from 0 to 15: `out[0x0f - i] = in[i] ^ 0x33`, then `out` is compared with `E`.  
> (c) `shl al,3` on a copy, `shr bl,5` on the original, then `or al,bl`.

> [!check]- Answer & Why  
> **(a)** Index-dependent. The code reads $i$, so the inverse takes $i$. For even $i$: `in[i] = E[i] ^ 0x21`. For odd $i$: `in[i] = (E[i] - 5) & 0xff`. Applying one inverse to every byte is the classic trap.
>
> **(b)** Permutation. The read index is $i$ and the write index is $15 - i$, so `src[p] = 15 - p`. First confirm the table holds each input index exactly once. Then `sol[15 - p] = E[p] ^ 0x33` for each output position $p$. A one-byte change in the input lands at a different output position.
>
> **(c)** Transform-then-compare, in the rotate family. A shift-shift-or triple whose shift amounts add to 8 is a rotate left by 3 on a byte. Undo it by rotating the other way: rotate right by 3 within 8 bits. Mask with `& 0xff`, since the intermediate values are wider than a byte.

### Novel Transfer Challenge

> [!question] Key table, running total, and two tables to tell apart  
> A checker reads 3 input bytes. The loop test is `cmp 2` followed by `jle`. For each $i$:
>
> 1. `t = input[i] ^ K[i]`, where `K = 10 a0 30` is loaded from a `lea`/rip-relative table.
> 2. `acc = (acc + t) & 0xff`, where `acc` is a byte slot seeded with 0 before the loop.
> 3. `cmp acc` against `E[i]`, where `E = 43 08 5b` is loaded from a **second** `lea`/rip-relative table.
>
> (a) Which pattern(s) is this, and which of the two tables is the expected array? (b) Recover the input. (c) What does a one-byte change in `input[0]` do to the outputs, and what would you declare if you used z3? (d) What finishes the job?

> [!check]- Answer & Why  
> **(a)** This is two patterns stacked. Step 2 is an accumulator, because `acc` is read before it is written and is seeded before the loop. Step 1 is an index-dependent per-byte transform, because the XOR key `K[i]` changes with $i$. The expected array is the table that feeds the `cmp`, which is `E`. `K` feeds the `xor`, so it is a key, not a target. The expected array is always the **output** of the transform.
>
> **(b)** Work front to back, undoing the accumulator first and the XOR second, in the reverse of the forward order. Seed 0, mask with `& 0xff`:
>
> - `t0 = 0x43`, `t1 = (0x08 - 0x43) & 0xff = 0xc5` (the subtraction wraps), `t2 = (0x5b - 0x08) & 0xff = 0x53`
> - `in0 = 0x43 ^ 0x10 = 0x53` → `S`, `in1 = 0xc5 ^ 0xa0 = 0x65` → `e`, `in2 = 0x53 ^ 0x30 = 0x63` → `c`
>
> The input is `Sec`. Forward check: `0x53^0x10 = 0x43`, then `0x43 + (0x65^0xa0) = 0x43 + 0xc5 = 0x108`, and `& 0xff` gives `0x08`. Then `0x08 + (0x63^0x30) = 0x08 + 0x53 = 0x5b`. ✓
>
> **(c)** Changing `input[0]` changes `acc` at position 0 and therefore every later output, which is the accumulator signature. If you used z3, declare three 8-bit `BitVec`s, build `acc` with 8-bit addition so it wraps like the machine, and constrain each running total to equal its `E` entry. Add a printable-range constraint to avoid extra models. This is a good fit: it is short and exact, with no hash-like mixing.
>
> **(d)** Reimplement it as `validate()` with the `& 0xff` and the 3-iteration bound, then run near-miss inputs (flip one byte, shift a byte by one) and edge inputs (newline, NUL, over-long input) through both the model and the binary. Only the binary's exit status counts as the verdict. If a recovered input disagrees, find the first instruction where state differs on that single input.


# Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs

## Packed Binaries: Recognise, Unpack, Dump

## Packed Binaries: Recognise, Unpack, Dump

### Advance Organizer

**Goal.** Given an executable whose strings, symbols and code look "wrong", decide in about 10 minutes whether it is packed. Then get the real program back by two routes: asking the packer to undo itself (`upx -d`), and letting the packer's own loader code run, then snapshotting memory.

**Two refreshers (one sentence each).**

- *ch06.it01 (targeted breakpoints):* a breakpoint or catchpoint stops the process at a chosen address or system call, so you can inspect registers and memory at that exact moment.
- *ch01.it04 (sections and symbols):* a **section** is a labelled slice of the file (`.text`, `.rodata`) listed in the section headers, and stripping removes the symbol table. A packed file may have neither.

**New terms (4).**

- **Packer:** a tool that stores a program compressed, together with a small loader that undoes the compression.
- **Stub:** that small loader. It is what the operating system actually starts.
- **OEP (original entry point):** the address where the real program's first instruction lives. When the stub finishes, it jumps there.
- **Dump:** copying a range of a running process's memory into a file.

**Pinned artifact.** picoCTF 2022 "unpackme", Reverse Engineering, 300 points. The challenge ships a binary named `unpackme-upx`, packed with UPX, and a public writeup records it as 379,116 bytes packed. The competition is over, so this counts as a retired artifact. [ctftime](https://ctftime.org/writeup/32825)

| Pin | Value |
| --- | --- |
| File | `unpackme-upx` |
| Public copy | `https://raw.githubusercontent.com/evyatar9/Writeups/master/CTFs/2022-picoCTF2022/Reverse_Engineering/300-unpackme/unpackme-upx` |
| Size / SHA-256 | 379,116 bytes / `961a57788ff73683cfa1755b42ef695ec8cc0ef53dae919a7495126ba44d4806` [Confirmed] |

Another public writeup reports a 379,188-byte packed file for the same challenge name, so copies are not byte-identical. **Run `sha256sum` before trusting any address in this unit.** [github](https://printn.github.io/posts/unpackme-picoctf)

**Environment.**

```text
Course base image : debian:12 (bookworm), package upx-ucl      <- NOT run for this unit [Unverified]
Observed on       : Ubuntu 24.04.5 LTS sandbox
                    upx-ucl 4.2.2-3 (UPX 4.2.2), GNU gdb 15.1, binutils 2.42, strace 6.8
Container recipe  : docker run --rm -it --cap-add=SYS_PTRACE -v "$PWD":/work -w /work debian:12 bash
                    apt-get update && apt-get install -y upx-ucl gdb binutils file strace python3 curl
```

Every "Observed" block below came from the Ubuntu run. On Debian the UPX banner and version may differ. Addresses starting `0x7f…` change per run, and the addresses at `0x4…` do not.

**Timebox (novice, 75 min).**

| Phase | Minutes |
| --- | --- |
| Recognise | 10 |
| `upx -d` | 5 |
| Manual unpack | 25 |
| Verify | 15 |
| Read the check | 20 |

**Stop and re-triage if the OEP is not found after 25 minutes.** Go back to the Step 3 syscall trace and break on `mprotect` or `mmap` (details in Boundary Conditions).

> [!question] Entry Prediction  
> `unpackme-upx` prints `What's my favorite number?`  and, for a wrong answer, `Sorry, that's not it!`. You run `strings` on the **packed file** and `grep` for each message. Predict (a) how many of the two messages you find, and (b) what `readelf -S` prints for a normal-looking 379 KB Linux executable like this.

> [!check]- Answer & Why  
> (a) **One of the two.** The prompt (`favorite`) appears once, at `strings` line 3558. `Sorry` and `not it` appear **zero** times (`grep -a -c` gave 0 and 0) [Confirmed]. The compressor copies some stretches verbatim when it finds no repetition to exploit, so short fragments can survive by luck. Neither "strings finds everything" nor "strings finds nothing" is the right expectation. What matters is that the picture is incomplete.  
> (b) `There are no sections in this file.` [Confirmed]. UPX on Linux rewrites the file as a loader plus compressed bytes and drops the section headers. Programs run without them, because the kernel only reads program headers.

### Conceptual Why + Worked Example

A packer works like a self-extracting archive. On disk you have a stub plus compressed bytes. The OS starts the stub, the stub rebuilds the original program in memory, and then it jumps to the OEP. The consequence is that **the real code exists only in memory, after the stub has run.** You have two ways to get at it.

1. Ask the packer's own tool to reverse the process (`upx -d`). This is fast, but it works only if the tool recognises the file's format.
2. Let the stub do the work under a debugger, stop right after the jump into the original code, and dump memory. This is slower, but it works even when step 1 is refused.

```mermaid
flowchart TD
  A["Packed file on disk: stub + compressed program"] -->|"kernel starts at entry 0x455008"| B["Stub runs"]
  B -->|"mmap: rebuild original segments at 0x400000"| C["Original image now in memory"]
  C -->|"munmap: free temporary copy of the file"| D["pop rdx ; ret"]
  D -->|"ret lands on OEP 0x401c90"| E["Original program starts: _start then main"]
  E -. "dump 0x400000 to 0x4e3000" .-> F["dump.bin"]
```

#### Step 1: Recognise (decision: which toolchain does this artifact select?)

The trigger is a mismatch. A 379 KB statically linked program should have symbols and sections, and this one has neither.

```bash
# Debian/Kali; tools: file, binutils (readelf, strings), coreutils. Observed on Ubuntu 24.04.
sha256sum unpackme-upx
file unpackme-upx
readelf -S unpackme-upx
readelf -lW unpackme-upx | head -12
strings -n 8 unpackme-upx | wc -l
```

```text
961a57788ff73683cfa1755b42ef695ec8cc0ef53dae919a7495126ba44d4806  unpackme-upx
unpackme-upx: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux), statically linked, no section header

There are no sections in this file.

Elf file type is EXEC (Executable file)
Entry point 0x455008
There are 3 program headers, starting at offset 64
  LOAD  0x000000 0x0000000000400000 ... 0x05593a 0x05593a R E 0x1000
  LOAD  0x000000 0x0000000000456000 ... 0x000000 0x08c980 RW  0x1000
  GNU_STACK ...
259
```

Annotation, line by line:

- **`no section header`:** `file` and `readelf` agree that the section table is absent.
- **Entry `0x455008`:** the program starts near the *end* of the first segment (`0x400000 + 0x5593a = 0x45593a`), where a small stub would sit. A normal program starts near the beginning of `.text`.
- **Second `LOAD`:** its file size is `0x000000` but its memory size is `0x08c980` (575,872 bytes). It is a large empty region that is filled at run time. That is a hint that something will unpack into memory.
- **259 strings** of 8+ characters is low for a program of this size (the unpacked one has 3,132).

Next, look for the packer's own signature, and measure how random the bytes look:

```bash
strings -n 4 unpackme-upx | grep -n -i upx
dd if=unpackme-upx bs=1 skip=4096 count=348160 2>/dev/null | gzip -9 -c | wc -c   # 348,160 bytes in
```

```text
1:UPX!@
5059:$Info: This file is packed with the UPX executable packer http://upx.sf.net $
5060:$Id: UPX 3.95 Copyright (C) 1996-2018 the UPX Team. All Rights Reserved. $
5072:UPX!u
5761:UPX!
5762:UPX!
340660
```

- **`UPX!`** is a magic marker, and the `$Info:` line is a plain-text banner. This is the strongest tell [Confirmed].
- **340,660 out of 348,160 bytes** after `gzip` is 97.8%. Data that does not shrink looks random, and compressed data looks random. The unpacked `.text` (720,400 bytes) shrinks to 305,987, or 42%, for comparison [Confirmed]. A formal version of this idea is *entropy*, a 0 to 8 score of randomness per byte. I measured 7.92 for the packed range and 6.42 for the unpacked `.text`.
- **PE files differ.** A public Windows writeup identified UPX from only three section names: UPX0, UPX1 and .rsrc. Odd section names are the Windows tell, and the Linux ELF has no sections to inspect. [github](https://github.com/whiletruectf/writeups/blob/master/HSCTF7/generic-flag-checker.md)

**Alternatives rejected.** Running `ltrace` first would show the stub's calls, not the program's. Opening the file in a disassembler first spends time on the wrong code (see the failed path below).

#### Step 2: Method 1, ask the packer (`upx -t`, then `upx -d`)

```bash
cp unpackme-upx unpacked-d && upx -d unpacked-d      # upx-ucl 4.2.2; test first with: upx -t unpackme-upx
file unpacked-d
```

```text
[WARNING] bad b_info at 0x55940
[WARNING] ... recovery at 0x5593c
   1006877 <-    379116   37.65%   linux/amd64   unpacked-d
Unpacked 1 file.
unpacked-d: ELF 64-bit LSB executable, x86-64, ..., not stripped
```

- **Result:** the original appears, `not stripped`, with real section headers and symbols (`nm` shows `_start` at `0x401c90` and `main` at `0x401e73`) [Confirmed].
- **Sizes differ by tool version.** `upx -l` on the packed file reports 1,002,408 bytes as the original size, `upx -d` on 4.2.2 wrote 1,006,877 bytes, and the CTFtime writeup (UPX 3.96) printed 1,002,408. I did not determine why [Unverified]. Do not use output size as ground truth, and instead run the result.
- **The warnings** mean the file's header bookkeeping is slightly off. UPX recovered anyway.

`echo 1 | ./unpacked-d` printed `Sorry, that's not it!` with exit status 0, and the real program is back [Confirmed].

#### Step 3: Method 2, watch the stub work (annotated syscall trace)

Method 1 may be refused (Exit Check Part A shows a case). So learn to read what the stub does. `strace` prints each system call the stub makes. `mmap` asks the kernel for memory at an address, `mprotect` changes its read/write/execute permissions, and `munmap` returns it.

```bash
echo 1 | strace -f ./unpackme-upx 2>&1 | head -20   # strace 6.8; one readlink line (contains the local path) and arch_prctl omitted
```

```text
open("/proc/self/exe", O_RDONLY)        = 3
mmap(NULL, 350883, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7fe60c506000
mmap(0x7fe60c506000, 350522, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED, 3, 0) = 0x7fe60c506000
mprotect(0x7fe60c55b000, 2723, PROT_READ|PROT_EXEC) = 0
mmap(0x400000, 929792, PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0) = 0x400000
mmap(0x400000, 1328, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0) = 0x400000
mprotect(0x400000, 1328, PROT_READ)     = 0
mmap(0x401000, 728161, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0x1000) = 0x401000
mprotect(0x401000, 728161, PROT_READ|PROT_EXEC) = 0
mmap(0x4b3000, 163258, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0xb3000) = 0x4b3000
mprotect(0x4b3000, 163258, PROT_READ) = 0
mmap(0x4dc000, 21008, PROT_READ|PROT_WRITE, ...) = 0x4dc000
mprotect(0x4dc000, 21008, PROT_READ|PROT_WRITE) = 0
mmap(0x4e2000, 2432, PROT_READ|PROT_WRITE, ...) = 0x4e2000
munmap(0x7fe60c506000, 350883)          = 0
```

- **`open("/proc/self/exe")` plus the first two `mmap`s:** the stub opens *itself* and maps its own file (350,522 bytes) into a scratch area, so it can read the compressed data.
- **`mmap(0x400000, 929792, PROT_NONE …)`:** it reserves the whole address range where the original program must live. The length 929,792 is `0xe3000`, so the original image spans `0x400000` to `0x4e3000`.
- **Each `mmap` plus `mprotect` pair** builds one original segment and then sets its final permissions. These lengths match the unpacked file's `LOAD` table exactly:

| `mmap` at | length | Original `LOAD` (from `readelf -lW unpacked-d`) | Final perms |
| --- | --- | --- | --- |
| `0x400000` | 1328 = `0x530` | `0x400000`, size `0x530` | R |
| `0x401000` | 728161 = `0xb1c61` | `0x401000`, size `0xb1c61` | R-X (the code) |
| `0x4b3000` | 163258 = `0x27dba` | `0x4b3000`, size `0x27dba` | R |
| `0x4dc000` | 21008 = `0x5210` | `0x4dc0c0`, size `0x5150` (+ `0xc0` page offset) | RW |
| `0x4e2000` | 2432 = `0x980` | zero-filled tail of `0x4dc0c0 + 0x68c0` | RW |

- **`mprotect(0x401000, 728161, R|X)`** is the moment the unpacked code becomes runnable. If you must break earlier than in Step 4, break here.
- **`munmap(…, 350883)`** frees the scratch copy. Its length equals the first `mmap`'s length. The stub is finished with the file, and what remains is the jump.

#### Step 4: Find the jump (annotated register and stack trace)

`catch syscall munmap` in `gdb` stops at that last system call. Then single-step the instructions after it.

```bash
# gdb 15.1; run from the directory containing the file
gdb -batch -ex 'set disassembly-flavor intel' -ex 'catch syscall munmap' \
    -ex 'run < /dev/null > /dev/null' -ex 'continue' \
    -ex 'x/2i $rip-2' -ex 'x/2gx $rsp' -ex 'stepi' -ex 'stepi' \
    -ex 'info registers rip' -ex 'x/4i $rip' ./unpackme-upx
```

```text
   0x4b2c61:	syscall
=> 0x4b2c63:	pop    rdx
0x7fffffffe920:	0x0000000000000000	0x0000000000401c90
0x00000000004b2c64 in ?? ()
0x0000000000401c90 in ?? ()
rip            0x401c90            0x401c90
=> 0x401c90:	endbr64
   0x401c94:	xor    ebp,ebp
   0x401c96:	mov    r9,rdx
   0x401c99:	pop    rsi
```

(The first `catch` stop is the call, and `continue` reaches the "returned from syscall" stop at the same `rip`. Under gdb, `rdi` was `0x7ffff7fa1000` and `rsi` was `350883` at the call.)

Line by line:

- **`0x4b2c61: syscall`:** the `munmap` call we just returned from. Its address (`0x4b2c61`) is the first byte *after* the original code (`0x401000 + 0xb1c61`), so the stub left a 3-instruction tail in the padding after `.text`. I infer it must finish from there because the stub's main body at `0x455008` just got overwritten by the `mmap(0x400000, …)` [Inference].
- **`pop rdx`:** copies the top stack value (`0x0`) into `rdx`, then `rsp` moves up 8. The new top value is `0x401c90`.
- **`ret`** (the second `stepi`): pops `0x401c90` into `rip`. `ret` normally returns to a caller, and here it is used as a jump to the OEP. The stub pushed the destination earlier.
- **`0x401c90`:** `endbr64; xor ebp,ebp; mov r9,rdx; pop rsi` is the opening of a C program's `_start`, the same address `nm` reported in `unpacked-d`. That is the **OEP**.

**Decision, and alternatives rejected:**

- A hardware breakpoint on the OEP is impossible, because you do not know it yet.
- Stepping from the entry point means roughly thousands of `stepi`s through a decompression loop.
- Breaking on the last syscall is cheap, deterministic and runs in under a second. The next control transfer that lands in the freshly mapped, now-executable range is the OEP.

#### Step 5: Dump and verify

Still stopped at `0x401c90`, snapshot the image range from the strace (`0x400000` to `0x4e3000`):

```bash
gdb -batch -ex 'catch syscall munmap' -ex 'run < /dev/null > /dev/null' -ex 'continue' \
    -ex 'stepi' -ex 'stepi' -ex 'dump binary memory dump.bin 0x400000 0x4e3000' ./unpackme-upx
ls -l dump.bin
cmp -n 728161 -i 4096:4096 dump.bin unpacked-d; echo "cmp exit=$?"
```

```text
-rw-r--r-- 1 root root 929792 ... dump.bin
cmp exit=0
```

- **929,792 bytes** equals the `mmap` length.
- **`cmp exit=0`** means the dumped `.text` is byte-identical to `upx -d`'s `.text` (`-i 4096:4096` skips the first page of each file, and `-n 728161` compares the code segment). The two methods agree [Confirmed].
- **`dump.bin` is raw memory, not a runnable ELF.** `strings -n 8` finds 1,412 lines, fewer than the unpacked file's 3,132, because the dump has no section headers or symbol table.

#### Step 6: Read the check from the dump (disassembly, then decompiler)

```bash
objdump -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 --no-show-raw-insn -D \
        --start-address=0x401ef5 --stop-address=0x401f05 dump.bin | tail -6
```

```text
  401ef5:	mov    eax,DWORD PTR [rbp-0x3c]
  401ef8:	cmp    eax,0xb83cb
  401efd:	jne    0x401f42
  401eff:	lea    rax,[rbp-0x30]
  401f03:	mov    rsi,rax
```

- **`mov eax, [rbp-0x3c]`:** loads the number the program read with `scanf`. It is the local slot at `rbp-0x3c`, which `scanf` filled one call earlier.
- **`cmp eax, 0xb83cb`** compares it with a constant. This is the verdict compare, and `0xb83cb` is 754,635 in decimal.
- **`jne 0x401f42`:** if not equal, jump to the failure path.
- **`lea rax,[rbp-0x30]; mov rsi,rax`:** otherwise, prepare an argument pointing at the 16-byte local array that `main` filled with constants a few instructions earlier (it starts at `movabs rax,0x4c75257240343a41`).

Only now does the decompiler help. The Ghidra output in the public writeup shows `main` testing the input against 0xb83cb and printing the transformed array on a match, which is the same logic compressed into three lines of pseudo-C. Reimplementing `rotate_encrypt` is outside this unit's scope. [ctftime](https://ctftime.org/writeup/32825)

**Differential check.** Run both files on the same input:

```text
$ echo 754635 | ./unpackme-upx          →  What's my favorite number? picoCTF{up><_m3_f7w_ed7b0850}   exit=0
$ echo 754635 | ./unpacked-d            →  What's my favorite number? picoCTF{up><_m3_f7w_ed7b0850}   exit=0
```

Identical, so the packed file, the `upx -d` output and your understanding agree [Confirmed].

#### The failed path: "disassemble the packed file and the program is in there"

Suppose you open `unpackme-upx` in a disassembler and read from the entry point. The evidence kills this quickly:

| Evidence | Packed file | Real program |
| --- | --- | --- |
| Code after entry `0x455008`, up to the end of that segment | `0x5593a - 0x55008` = **2,354 bytes** | `.text` is 720,400 bytes |
| First instructions at entry | `push rax; push rdx; call 0x4552d7; push rbp; push rbx; push rcx; push rdx; add rsi,rdi …` (register saving, then a `call`) | `main` starts `endbr64; push rbp; mov rbp,rsp; sub rsp,0x50` |
| Bytes `3d cb 83 0b 00` (`cmp eax,0xb83cb`) | **not found** (`find` returned -1) | found at file offset 7928 (`0x1ef8`) = address `0x401ef8` |
| The 8 bytes `41 3a 34 40 72 25 75 4c` (first expected-array constant) | found once, at offset 2557 | found at 7831 |

The corrected hypothesis is that the code you can read statically is the **loader**, about 2 KB of bookkeeping with no flag logic in it. A handful of data fragments survive as literals (the prompt, one array constant), but the compare, the control flow and the error path do not. That corrects the misconception that "the logic is still visible in the packed file".

### Faded Example

Same file, new job: take the memory snapshot *yourself*, with the key steps blank.

> [!question] Faded Example: fill the four blanks  
> You have `unpackme-upx` (sha256 `961a5778…4806`) and the `strace` listing from Step 3.
>
> 1. The stub's **last** system call is `munmap`. Write the `gdb` command that stops there: `______ syscall ______`.
> 2. After that command's stop reports "returned from syscall", name the two instructions you must still execute before the program's own code runs, and the value `rip` should hold at the end.
> 3. The `strace` shows `mmap(0x400000, 929792, PROT_NONE, …)`. Compute the **end** address for your dump: `dump binary memory dump.bin 0x400000 ______`.
> 4. Write a single command that proves your dump's code matches the `upx -d` output.

> [!check]- Answer & Why
>
> 1. `catch syscall munmap`. The catchpoint fires twice per call (entry, then return). Use `continue` once after the first stop to reach the "returned" stop. This is the last system call the stub makes before leaving.
> 2. `pop rdx` and `ret`. `rip` ends at `0x401c90`. The `ret` pops the OEP the stub left on the stack.
> 3. `0x4e3000`. `0x400000 + 929792` where 929,792 = `0xe3000`. The length of the reserved range is the length of the image.
> 4. `cmp -n 728161 -i 4096:4096 dump.bin unpacked-d` (exit status 0 means identical). The `-i` skip aligns the first page in both files, and `-n` limits the comparison to the code segment's length from the table in Step 3.  
>    Why it works: the reservation `mmap` tells you the image's start and length, the last system call tells you when the stub is done, and a byte-for-byte check against an independent method tells you the snapshot is right.

### Boundary Conditions & Failure Modes

- **`upx -d` is refused.** If the magic markers are damaged, UPX will not recognise its own format. I rebuilt this case from the real file by overwriting the four `UPX!` strings (offsets 236, 349404, 379071 and 379080) with `XPX?` [Confirmed, derived sample, not a public artifact]. `upx -d` then printed `NotPackedException: not packed by UPX` and `Unpacked 0 files`, yet the program still ran correctly, and the OEP was still `0x401c90`. Recognition then rests on the other tells: no sections, tiny stub, random-looking bytes, and the `mmap` trace. In this variant the plain-text `$Info` banner still showed in `strings` (2 hits for `upx`). A variant that also scrubs it would remove that tell [Inference].
- **`upx -d` succeeds but the result does not run.** A public Windows writeup reports exactly this: the unpacked executable would not even start, so the author switched to a debugger. The memory-dump route is the fallback because it captures what the stub really built. [github](https://github.com/whiletruectf/writeups/blob/master/HSCTF7/generic-flag-checker.md)
- **Other packers, other endings.** The `munmap` then `pop rdx; ret` ending is what this stub does on this file. A different packer or stub version may end differently, for example with a plain `jmp` [Speculation, not tested]. The heuristic that carries over is "the first control transfer into the freshly mapped, now-executable region".
- **A dump is a snapshot at one instant.** It holds the program as it was at the OEP. Anything the program builds later is not in it, which is the next unit's topic.
- **A dump is not a runnable program.** No section headers or symbols (1,412 vs 3,132 strings). Treat it as raw bytes with a known base address (`0x400000`) when loading it into an analysis tool [Unverified in Ghidra, tested only with `objdump -b binary`].
- **Debugger quirks.** In some Docker setups `gdb` warns that it cannot disable address randomisation. This file is `EXEC` type, fixed at `0x400000`, so the warning should not matter here [Inference].

**Stop and re-triage if:**

- No OEP after **25 min**: stop single-stepping. Use `catch syscall mprotect` and find the call that gives a large range `R-X` (here, `0x401000`, 728,161 bytes). Run on to the next `jmp` or `ret` that lands in that range.
- No `mmap` pattern at all in `strace`: the file may not be a packer's output. Go back to Step 1.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A, unassisted problem (about 25 min)  
> Create the variant from the real file (this is setup only):
>
> 
>
```bash
python3 - <<'EOF'
import re
d = bytearray(open('unpackme-upx','rb').read())
for m in re.finditer(b'UPX!', d): d[m.start():m.start()+4] = b'XPX?'
open('variant-nomagic','wb').write(d)
EOF
chmod +x variant-nomagic
```
>
> With no further hints: (1) show whether `upx -d` works, (2) get the original program's image from memory, (3) find the exact number the program compares your input against, and (4) prove your finding by running the program with a wrong and a right input.

> [!check]- Answer & Why  
> (1) `upx -d variant-nomagic` → `NotPackedException: not packed by UPX`, `Unpacked 0 files`. The tool relies on the markers you overwrote.  
> (2) `gdb` with `catch syscall munmap`, `run`, `continue`, two `stepi`s lands on `rip = 0x401c90` (observed identical to the original file). Dump `0x400000` to `0x4e3000`. The stub never checked the markers, so it unpacked normally.  
> (3) `objdump -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 -D dump.bin` around `0x401ef5` shows `cmp eax,0xb83cb` followed by `jne`, so the number is **754635** (`0xb83cb`).  
> (4) `echo 754635 | ./variant-nomagic` printed `What's my favorite number? picoCTF{up><_m3_f7w_ed7b0850}`. A wrong input such as `1` takes the failure path (`Sorry, that's not it!` was observed on the unpacked original).  
> Why: the variant breaks the tool's recognition, not the loader's operation, so the loader still builds the same image. Your method relied only on what the stub does, which a header edit does not change.

> [!question] Part B, transfer (about 10 min)  
> A teammate sends a different packed ELF. `upx -t` says it is UPX and `upx -d` finishes, but the result crashes immediately when run. They want to know if it is hopeless. What do you do next, which signal tells you that you found the real OEP, and what would you check before trusting your dump?

> [!check]- Answer & Why  
> It is not hopeless. This failure has a public precedent (the Windows writeup in the boundary list). Run the **original packed file** under the debugger, which is the one that runs correctly. Use `strace` to see the `mmap` and `mprotect` pairs, break at the stub's last system call or at the `mprotect` that makes a large range `R-X`, and step to the first transfer into that range. A candidate OEP looks like a program's start. In our sample it opened with `endbr64; xor ebp,ebp; mov r9,rdx; pop rsi`, the same shape as `_start`. Before trusting the dump, check the base and length against the `mmap` reservation and compare the code range against the `upx -d` output where the two overlap, since a mismatch there points at the broken unpacker's output and not at the stub.

### Retention Anchors

**Decision triggers**

- File shows no sections, few strings, a tiny code area after the entry point, and a `UPX!` marker → packed. Run `upx -t` then `upx -d` first.
- `upx -d` refuses or its output will not run → let the stub run, catch its last syscall, and dump.
- Nothing recognisable at all → `strace` and look for a reservation `mmap` followed by `mmap`/`mprotect` pairs.

**Invariants**

- The stub's reservation `mmap` gives the image's start and length (here `0x400000`, `929792`).
- The OEP is where the first control transfer into the freshly mapped, executable range lands (here `0x401c90`, `_start`).
- Two independent methods (`upx -d` and the dump) must produce the same code bytes, and a program that behaves identically on both is your proof.

**Error traps**

- Reading the stub as the program (2,354 bytes of bookkeeping).
- Trusting output sizes across UPX versions (1,002,408 vs 1,006,877 here).
- Treating `strings` as all-or-nothing (1 of 2 messages survived).
- Assuming a missing `UPX!` marker means "not packed".

> [!warning] Reviewer flags (strip before publishing)
>
> 1. **Debian 12 not exercised.** All outputs came from Ubuntu 24.04 (UPX 4.2.2). *Recommendation:* re-run the transcripts in `debian:12` before release and note the bookworm UPX version.
> 2. **The tamper variant is derived, not public.** It is built from the real file by a 4-line script. *Recommendation:* keep it, labelled as derived, since it is the only way to show the manual route without a second archive artifact. Alternatively, find a public sample with a modified stub.
> 3. **The `munmap` rule is validated on one UPX stub.** *Recommendation:* add a second archive sample (for example picoCTF 2024 "packer") before generalising it beyond UPX on Linux.

## Runtime-Decoded Secrets: Break After the Decode

## Runtime-Decoded Secrets: Break After the Decode

### Advance Organizer

**Goal.** When the expected password or flag is never stored as readable text, catch the program at the moment its plaintext exists in memory and read it there.

**Prerequisites (one-sentence refreshers).**

- *ch07.it01:* you found the expected-bytes array and the per-byte transform loop, then wrote the inverse function.
- *ch06.it01:* a hardware watchpoint (`watch *(char*)ADDR`) stops the program on the instruction that writes an address.

**When this applies.** All three signals together:

1. `strings -n 4 ./bin | grep -i <flag-prefix>` finds nothing, or only a fragment.
2. The compare or verdict code reads from a stack slot or a pointer returned by a function. It does not read from an address inside `.rodata` or `.data`.
3. Some loop or chain of calls writes into that slot before the compare runs.

**New ideas (3).**

1. Secrets built or decrypted at runtime leave no complete string and no cross-reference (xref) to one.
2. Break *after* the decode loop, then read the buffer with `x/s` or dump it.
3. Extracting the encoded blob statically is not enough, because the decode rule lives in the code.

**Evidence labels used below.**

| Label | Meaning |
| --- | --- |
| **[W]** | Quoted from a public writeup. I did not re-run it. |
| **[O]** | Observed by me while preparing this unit. Sandbox: Ubuntu 24.04, gcc 13.3.0, Python 3.12.3, GNU binutils. |
| **[C]** | Computed in Python from the real bytes of a sample. |

I did **not** run gdb for this unit. Every gdb output shown is **[W]**. Gdb commands on the teaching samples are templates with no output claimed. You verify them with exit status, which is **[O]**.

**Timebox (novice, whole procedure):** 60 min.

| Step | Minutes |
| --- | --- |
| Confirm the static view is empty | 10 |
| Locate the buffer and its writer | 20 |
| Break after the writer and read | 15 |
| Verify | 5 |
| Slack | 10 |

> [!question] Entry Prediction  
> You have a stripped program that takes one argument and exits with status 0 for the right secret. `strings -n 4 ./rt | grep -i demo` prints nothing. Which is the best prediction?  
> (a) The secret is not in the program at all.  
> (b) The secret is in the file, but disguised.  
> (c) The secret exists in memory only while the program runs.  
> Then say what goes wrong if you "decode" the stored bytes by trying all 256 single-byte XOR keys.

> [!check]- Answer & Why  
> The best answer is (c), usually combined with (b). In the teaching sample used below, `strings` finds nothing **[O]**. The file holds 25 encoded bytes in `.data`, and the plaintext exists only in a stack buffer after a decode loop runs.
>
> A single-byte XOR brute force fails here. In my sample, 30 of the 256 keys give all-printable output, so "printable" is too weak a test. The best-scoring key gives `3=45 88=0DDF|EQyU]G^BAHS`, which is not text **[C]**. The real key changes with the byte index (`i + 0x37`), and a one-key model cannot express that.

### Conceptual Why + Worked Example

#### Why this works

A program is a recipe, and the secret may only appear as a step of the recipe. If a loop turns encoded bytes into plaintext, the plaintext exists only **after** the loop finishes. Before the loop, the buffer holds encoded bytes. During the loop, it holds a mix of decoded and still-encoded bytes. After the loop, it holds plaintext. Read at the wrong moment and you get the wrong thing.

```mermaid
flowchart LR
  A["File on disk<br/>.data: encoded blob<br/>strings: nothing"] --> B["memcpy into buf<br/>buf = encoded bytes<br/>x/s: garbage"]
  B --> C["Decode loop<br/>buf[i] changes each pass"]
  C -->|"loop exits"| D["First instruction after the loop<br/>buf = plaintext<br/>BREAK HERE, then x/s"]
  D --> E["Compare loop vs argv[1]<br/>verdict = exit status"]
  C -.->|"stop mid-loop"| F["Half decoded<br/>prefix OK, tail garbage"]
```

This is why the exit of the loop is the right place to break, and why the last store inside the loop is the wrong one.

#### Worked Example: picoCTF 2024 "FactCheck" (reverse engineering)

**Provenance.** Public walkthrough by *mathscantor*, "picoCTF 2024 - FactCheck Walkthrough" (`mathscantor.github.io/posts/picoctf/2024/factcheck/`). The binary link given there is `artifacts.picoctf.net/c_titan/187/bin`. The 2024 competition is over. **[Unverified]** whether the link still resolves. The writeup does not state its OS, and Debian 12 ships gdb 13.1-3 (**[Inference]**: seen in another writeup's gdb banner). Re-check with `gdb --version`. picoCTF can personalise hex suffixes per account (two public writeups of a different challenge, "Hurry up! Wait!", print different suffixes, **[Inference]** it may apply here too), so your suffix may differ from the one below.

**Step 1: Static look, and why it fails.** A string search for `picoCTF` finds one hit at `0x00102005`. That is only the prefix `picoCTF{wELF_d0N3_mate_`, and the hit has an xref into `main` **[W]**. The suffix characters are separate tiny strings such as `"0"` and `"5"`. Conditional code decides which ones to append **[W]**. The complete flag never exists in the file.

**Step 2: Decide, and reject alternatives.**

| Artifact signal | Chosen technique | Rejected alternative | Why rejected |
| --- | --- | --- | --- |
| Prefix string only; `main` builds one string by appending pieces after comparisons | Break after the last append and read the buffer | Evaluate every comparison by hand | The writeup shows a long chain of conditions. The CPU has already evaluated them correctly. |
| Same | Same | Reimplement the logic in Python | Needs every fragment and every condition transcribed. Slower than running the program. |

**Step 3: Find the *last* write, by reading the trace.** Four instructions before the final append call **[W]** (the writeup's addresses, `main` at `0x555555555289` once loaded):

```text
0x55555555584c <main+1475>:  lea  rax,[rbp-0x240]  ; rax = address of the string OBJECT (Ghidra calls it local_248)
0x555555555853 <main+1482>:  mov  esi,0x7d         ; 2nd argument: 0x7d is '}' in ASCII
0x555555555858 <main+1487>:  mov  rdi,rax          ; 1st argument: the object being appended to
=> 0x55555555585b <main+1490>: call <string::operator+=@plt>  ; appends '}', the final flag character
```

**Step 4: Break and read.** The writeup sets `b *(main + 0x5d2)`, which is main+1490 (call site) **[W]**. At the hit, `x/gx $rdi` prints `0x7fffffffd530: 0x000055555556b2d0`. The object is a small struct whose first 8 bytes are a pointer to the characters. Then `x/s 0x000055555556b2d0` prints `"picoCTF{wELF_d0N3_mate_e9da2c0e"` **[W]**.

> [!question] Step-4 Pause  
> That output is missing one character compared with a valid flag. Which one, why, and what one gdb command fixes it?

> [!check]- Answer & Why  
> The closing `}` is missing. The breakpoint is *on* the call that appends it, so the call has not yet executed. After `ni` (step over one instruction), `x/s` on the same address prints `"picoCTF{wELF_d0N3_mate_e9da2c0e}"` **[W]**. The lesson is that a buffer read has a timestamp. Always ask "has the last writer run yet?"

**Step 5: The failed path.**

- **Wrong hypothesis:** "If the flag isn't in `strings` output, it isn't in the binary", followed by "so submit what the search found."
- **Evidence that kills it:** the string search finds only the prefix. The complete flag exists only in a heap buffer that `main` builds **[W]**. That buffer is inside the `[heap]` mapping `0x555555559000–0x55555557a000` **[W]**.
- **Misconception corrected:** absence from `strings` means "no contiguous printable run of this text is stored". It does not mean "this text cannot be produced".

**Step 6: A lazier variant, with a caveat.** The writeup also breaks at the function's `ret`, lists the heap with `info proc mappings`, and searches for `pico` **[W]**. This works only if the freed buffer still holds the bytes, and the writeup reports that it does. The writeup is internally inconsistent about the `ret` offset (`main+0x9ca` in prose, `main+1504` in the command), so **[Unverified]**: find your own `ret` with `objdump -d`.

**Stop and re-triage if:** the string you read after the break is still garbage or short. Check your break address against the actual last append. If it still looks wrong after 15 minutes, suspect a second stage (see Boundary Conditions).

#### The static half, in a controlled replica

FactCheck has no encoded blob to inspect. To see concept 3 (the blob alone is insufficient), I built a teaching sample. **It is not a challenge and has no flag.** The source is below. A Debian 12 compiler may lay out code differently, so re-derive every address from your own `objdump`.

```bash
# Base image: debian:12   Packages: gcc, binutils, python3 (apt-get install -y gcc binutils python3 gdb)
# Observed on Ubuntu 24.04 / gcc 13.3.0 [O]
gcc -O0 -g0 -o rt rt.c            # rt.c: 25-byte blob in .data, loop: buf[i] ^= (0x37 + i)
./rt wrong;                      echo "exit=$?"   # -> exit=1
./rt 'demo{decoded_at_runtime}'; echo "exit=$?"   # -> exit=0
strings -n 4 rt | grep -i -E 'demo|decod|runtime'; echo "grep exit=${PIPESTATUS[1]}"   # -> grep exit=1 (no match)
objdump -s -j .data rt           # .data at 0x4010 holds:  535d5455 4058585d 50242426 1c253119 353d273e 22212833 00
```

The blob (`S]TU@XX]P$$&…`) *looks* meaningful but is not. Now read the decode loop line by line, from my `objdump -d -M intel` **[O]**. The buffer `buf` is at `[rbp-0x50]` and the counter `i` is at `[rbp-0x68]`:

```text
11b7 lea   rdx,[rbp-0x50]          ; rdx = &buf[0]
11bb mov   rax,[rbp-0x68]          ; rax = i
11bf add   rax,rdx                 ; rax = &buf[i]            (pointer arithmetic)
11c2 movzx eax,BYTE PTR [rax]      ; eax = buf[i]             (one byte, zero-extended)
11c5 mov   rdx,[rbp-0x68]          ; rdx = i
11c9 add   edx,0x37                ; edx = i + 0x37           <- the INDEX-DEPENDENT key
11cc xor   edx,eax                 ; dl  = buf[i] ^ (i + 0x37) <- decoded byte
11ce lea   rcx,[rbp-0x50]          ; rcx = &buf[0]
11d2 mov   rax,[rbp-0x68]          ; rax = i
11d6 add   rax,rcx                 ; rax = &buf[i]
11d9 mov   BYTE PTR [rax],dl       ; buf[i] = decoded byte    <- the write a watchpoint catches
11db add   QWORD PTR [rbp-0x68],1  ; i = i + 1
11e0 mov   rax,[rbp-0x68]          ; (loop test; the loop is entered by a jmp to here at 11b5)
11e4 add   rax,1                   ; rax = i + 1
11e8 cmp   rax,[rbp-0x58]          ; compare with n (0x19 = 25, stored at 118b)
11ec jb    11b7                    ; unsigned below -> jump BACK: this is the loop
11ee cmp   DWORD PTR [rbp-0x74],1  ; first instruction AFTER the loop: argc vs 1
```

The decoder rule needs three facts from code, not from the blob: the source address `0x4010` (`lea rcx,[rip+0x2e6e]` at `119b`), the length `0x19`, and the key rule `i + 0x37`. A blob-only extraction cannot recover any of them. Stripping removes symbols but not the loop: after `strip`, `nm` reports "no symbols", and the loop is still at `11b7`–`11ec` **[O]**.

### Faded Example

You have `rt_stripped` (`strip -o rt_stripped rt`). From the trace above you know: the decoded buffer is at `[rbp-0x50]`; the loop ends at `11ec`; the verdict loop at `0x1244` runs `cmp cl,al` with `al` loaded from `buf[j]`.

> [!question]  
> Fill in the four blanks:
>
> 1. Which address do you pass to `break *`? (Binary is PIE. Say how gdb treats it.)
> 2. Which gdb command prints the secret at that break, and why does that expression point at the buffer?
> 3. How do you prove the string is right without any website?
> 4. Name a *wrong* break address inside the loop and say what `x/s` would show after 8 iterations.

> [!check]- Answer & Why
>
> 1. `break *0x11ee`, the first instruction after the backward `jb` at `0x11ec`. Gdb accepts file-relative addresses before `run` for PIE binaries and relocates them at start (**[Inference]**, standard gdb behaviour). Confirm on the hit with `set disassembly-flavor intel` and `x/i $pc`, which should show `cmp DWORD PTR [rbp-0x74],0x1`.
> 2. `x/s $rbp-0x50`. At `-O0`, `rbp` stays main's frame pointer after the prologue. Every access in the decode and compare loops uses `[rbp-0x50]` as the base, so that expression is the buffer. Expected string, computed from the real bytes: `demo{decoded_at_runtime}` **[C]**. No gdb output claimed.
> 3. Run `./rt_stripped 'demo{decoded_at_runtime}'; echo $?`. This printed `0` **[O]**, and a wrong argument printed `1`. The program's exit status is the oracle.
> 4. Any address inside the loop, for example `0x11db` after the store. After 8 iterations the buffer would be `demo{decP$$&\x1c%1\x195=\'>"!(3` **[C]**: a good prefix followed by still-encoded bytes. Reading it would tempt you to guess the tail.
>
> To find the buffer without reading the code, run once to the verdict compare, note the address, and restart. Then use `watch *(unsigned char *)ADDR` with a literal address. A hardware watchpoint trips after the writing instruction completes, so `$rip` shows the instruction *after* the store (here `0x11db`). Expect the first hits inside libc's `memcpy`. Continue until `$rip` is back in `main`.

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `x/s` shows a good prefix, then garbage | Break is mid-loop, or the loop is not the last writer | Move the break to the instruction after the loop's backward jump |
| `x/s` shows readable-looking but wrong text | A **second stage** follows | Look for another backward jump below the first loop |
| `x/s` prints an empty string | Buffer not filled yet, or wrong address | Re-read the trace for the buffer base; check you are past the writer |
| Watchpoint never triggers | Address wrong, or the process was restarted with different environment or ASLR | Gdb disables ASLR by default. Re-print the address after each restart |
| Program exits or behaves differently in gdb | `ptrace(PTRACE_TRACEME)` or timing check | Use the bypass techniques from earlier units |

**Multi-stage example (a second teaching sample, [O]/[C]).** In `rt2`, two loops close at `0x11ec` and `0x1227`. After the first loop (`0x11ee`, which is `mov QWORD PTR [rbp-0x68],0x0`, a counter reset), the buffer holds this, with `\` a literal backslash **[C]**:

```text
_`hjvorjZno\b`nZc`m`x
```

It looks like text but is wrong. After the second loop (`0x1229`) it holds `demo{two_stages_here}` **[C]**.

**Stop and re-triage if:**

- After 60 minutes you have no buffer address, or
- The decoded buffer is still garbage after you have moved the break past the last backward jump you can find.

If you cannot run the binary at all, **reimplement the decoder** (ch07.it04). You already have the blob address, length and key rule from the trace.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Part A (unassisted).** You are studying `rt2` with only `objdump` and gdb. Facts from your disassembly **[O]**: two backward jumps, `0x11ec → 0x11b7` and `0x1227 → 0x11f8`. The instruction after the first jump is `mov QWORD PTR [rbp-0x68],0x0`, and after the second it is `cmp DWORD PTR [rbp-0x74],0x1`. You break at `0x11ee` and `x/s $rbp-0x50` prints `_`hjvorjZno\b`nZc`m`x`.  
> (a) Is that the secret? (b) What do you do next, and at which address? (c) How do you verify? (d) What stop-and-re-triage condition applies?
>
> **Part B (transfer).** In a different binary, a loop decodes byte `i`, compares it to `argv[1][i]` immediately, and exits on the first mismatch. A complete plaintext buffer never exists. Why does "break after the decode loop" fail, and what do you do instead?

> [!check]- Answer & Why  
> **A.** (a) No. It is the output of stage 1 only. The characters are the plaintext shifted down by 5 (`d`, `0x64`, appears as `_`, `0x5f`). (b) The counter reset at `0x11ee` marks a second loop. Continue, break at `0x1229` (the first instruction after the second `jb`), and run `x/s $rbp-0x50`. Expected `demo{two_stages_here}` **[C]**. (c) `./rt2 'demo{two_stages_here}'; echo $?` gives `0` **[O]**. (d) The decoded buffer is still garbage past the first loop's exit, so search for another writer before spending the rest of the timebox.
>
> **B.** There is no moment when the whole secret sits in memory, so there is nothing to dump. Instead, stop at the compare instruction each iteration and read the expected byte from the register that holds it (ch06.it01). A gdb command list on that breakpoint can print it. You can force the flags (`set $eflags`) so the loop continues past each mismatch and one run yields every expected byte (**[Inference]**, no output claimed). Alternatively reimplement the decoder offline (ch07.it04). The per-position brute-force approach from earlier units also works, but it costs one run per character.

### Retention Anchors

**Decision triggers**

- The compare reads a stack or heap slot, and `.rodata` / `.data` has no string for it → the secret is built at runtime.
- Find the writer with a watchpoint, then break on the first instruction *after* its backward jump.
- A counter reset right after a loop exit → another stage.

**Invariants**

- Plaintext exists only after its last writer runs. Every buffer read has a timestamp.
- A `strings` miss means "not stored as a printable run". It never means "not producible".
- Verify with a pass/fail oracle (exit status), not by whether the text looks right.

**Error traps**

- Dumping one instruction too early (FactCheck: the missing `}`).
- Dumping mid-loop and guessing the tail.
- Treating the blob as a single-byte XOR when the key depends on `i`.
- Trusting addresses from a writeup instead of your own `objdump`.
- Submitting a suffix from another account's run.

**Next:** ch08.it03 — Bytecode Targets: Python, Java and .NET Under the Same Triage.

## Bytecode Targets: Python, Java and .NET Under the Same Triage

## Bytecode Targets: Python, Java and .NET Under the Same Triage

### Advance Organizer

**Where you are.** Chapter 8 covers targets that fight the native toolchain. This unit covers the mildest case: the artifact is not machine code at all, but *bytecode*. Bytecode is a compact instruction list that a program called a VM (virtual machine, a program that pretends to be a CPU) reads and carries out.

**What you already have.**

- **ch01.it02:** `file` and magic bytes pick the toolchain.
- **ch07.it01:** a check is a per-byte transform followed by a compare, and you invert the transform.
- **ch05.it04:** a decompiler produces hypotheses, not facts.

**The problem.** `file` says "Byte-compiled Python module" or "compiled Java class data", and `objdump`, gdb and ltrace are useless. The question is whether you need a new method. You don't. You need a new *viewing tool* and a new *instruction set*.

**Concepts introduced (budget 4):**

1. Bytecode vs machine code: the VM interprets it, so the trace you annotate is the VM's instructions, not the CPU's.
2. Per-runtime free tools: Python `dis`, Java `javap` plus CFR or jadx, .NET `monodis` plus ILSpy.
3. Decompilers are much more accurate here, but annotating by hand still applies.

> [!warning] Artifact honesty (verified this session)
>
> - picoCTF 2021 **crackme-py** ships as `crackme.py`, a *source* file. Its `bezos_cc_secret` differs per instance (different writeups show different strings), so never copy a writeup's flag.
> - picoCTF 2019 **vault-door-N** ships as `VaultDoorN.java`, also *source*.
> - Neither ships bytecode, so you **compile the retired source yourself** and then treat the result as unseen. That is a legitimate drill, but say so in your notes.
> - No archived retired .NET artifact was verified, so the .NET part is recognition only.

**Timebox (novice, 60 min total):**

| Step | Minutes |
| --- | --- |
| Triage | 5 |
| Python worked example | 20 |
| Java | 20 |
| .NET recognition | 5 |
| Failed path | 10 |

> [!question] Entry Prediction  
> You compile the real `decode_secret()` function from crackme-py into a `.pyc` and run `strings -n 4` on it. Predict which of these appear as readable text: (a) the variable names `rotate_const` and `decoded`, (b) the number 47, (c) the order of the loop's operations.

> [!check]- Answer & Why  
> (a) appears and (b), (c) do not. Names and string constants are stored as text inside the file. A small integer like 47 is stored as a binary number, so it is not text. The operations are opcode *bytes*, which `strings` cannot read. This is the same limit you met with native binaries: `strings` sees data, not logic. The observed output is in the next section.

---

### Concrete-to-Abstract Model

**Concrete case: triage a `.pyc`.**

```bash
# Observed in: Ubuntu 24.04.5 (author's sandbox), python3 3.12.3, file 5.45.
# NOT Debian 12. Your Debian 12 container (debian:12) has python3 3.11.x,
# so the version words below will differ. Run it yourself and compare.
python3 -m py_compile crackme_excerpt.py        # excerpt = verbatim alphabet + decode_secret()
cp __pycache__/crackme_excerpt.cpython-312.pyc target.pyc
file target.pyc
xxd -l 16 target.pyc
```

```text
target.pyc: Byte-compiled Python module for CPython 3.12 or newer, timestamp-based, .py timestamp: Sat Dec  5 12:04:06 2026 UTC, .py size: 740 bytes
00000000: cb0d 0d0a 0000 0000 b6fd 136b e402 0000  ...........k....
```

The first two bytes (`cb 0d`, read little-endian as 3531) are a version label for CPython 3.12. The `0d 0a` that follows is constant across versions. The next 12 bytes are flags and timestamps. The rest is a `marshal` blob, which is Python's own serialisation format.

**Decision: which tool?**

| Signal from `file` | Runtime | Disassembler (free) | Decompiler (free, hypothesis only) |
| --- | --- | --- | --- |
| Byte-compiled Python module for CPython X.Y | CPython | `dis`, run by *the same X.Y* | pycdc, decompyle3, uncompyle6 (check each README for supported versions) |
| compiled Java class data, version N.0 (magic `CA FE BA BE`) | JVM | `javap -c -p` (JDK) | CFR, jadx |
| PE32 executable … **Mono/.Net assembly** | .NET | `monodis` (Debian: `mono-utils`) | ILSpy (`ilspycmd` needs a .NET SDK) |

The .NET row is a trap. It looks like a Windows `.exe`, but `file` names the runtime inside. [Unverified] Quote the exact `file` wording from your own build.

> [!note] Java magic collision  
> `CA FE BA BE` is also the magic of macOS fat binaries, so let `file` disambiguate.

```mermaid
flowchart LR
  subgraph N["Native ELF (ch02 to ch07)"]
    N1["source"] -->|compiler| N2["x86-64 machine code"] --> N3["CPU executes it"]
  end
  subgraph B["Bytecode artifact (this unit)"]
    B1["source"] -->|compiler| B2["bytecode: .pyc / .class / .NET IL"]
    B2 -->|read by| B3["VM: python3 / JVM / .NET runtime"]
    B3 -->|itself runs as| B4["CPU executes the VM"]
  end
  N2 -.->|"gdb / objdump"| T["your annotated trace"]
  B2 -.->|"dis / javap / monodis"| T
```

**Invariant.** The method is unchanged: find the verdict or transform, then annotate it line by line, then invert or bypass it. What changes is the *working area*. Machine code keeps its state in named registers. These VMs keep most of it on a **value stack**: push operands, an operation pops them and pushes a result. Your trace column is therefore "stack after this instruction".

**Why gdb is the wrong lens.** Running `gdb` on `python3` or `java` shows the *VM's* machine code, not the challenge's logic. The challenge's instructions are data that the VM reads.

---

### Worked → Faded Practice + Misconception Repair

**Worked example 1: Python (crackme-py excerpt). Timebox 20 min.**  
*Stop and fall back to the `dis` listing alone if* the decompiler errors out or disagrees with the listing (see the failed path below).

**Step 1: disassemble with the native tool before any decompiler.** Rejected alternative: a decompiler first. Its output looks like source, which invites trust before there is evidence (ch05.it04).

```bash
# Observed in: Ubuntu 24.04.5, python3 3.12.3. Debian 12 (3.11.x) opcode names will differ.
python3 - <<'EOF'
import dis, marshal
with open("target.pyc","rb") as f:
    f.read(16)                 # skip the 16-byte header
    dis.dis(marshal.load(f))
EOF
```

The module level is four instructions: store `alphabet`, make a function, store `decode_secret`, return. The function's listing is the part that matters:

```text
Disassembly of <code object decode_secret at 0x7f4e403410b0, file "crackme_excerpt.py", line 6>:
  6           0 RESUME                   0

 13           2 LOAD_CONST               1 (47)
              4 STORE_FAST               1 (rotate_const)

 16           6 LOAD_CONST               2 ('')
              8 STORE_FAST               2 (decoded)

 19          10 LOAD_FAST                0 (secret)
             12 GET_ITER
        >>   14 FOR_ITER                56 (to 130)
             18 STORE_FAST               3 (c)

 20          20 LOAD_GLOBAL              0 (alphabet)
             30 LOAD_ATTR                3 (NULL|self + find)
             50 LOAD_FAST                3 (c)
             52 CALL                     1
             60 STORE_FAST               4 (index)

 21          62 LOAD_FAST                4 (index)
             64 LOAD_FAST                1 (rotate_const)
             66 BINARY_OP                0 (+)
             70 LOAD_GLOBAL              5 (NULL + len)
             80 LOAD_GLOBAL              0 (alphabet)
             90 CALL                     1
             98 BINARY_OP                6 (%)
            102 STORE_FAST               5 (original_index)

 22         104 LOAD_FAST                2 (decoded)
            106 LOAD_GLOBAL              0 (alphabet)
            116 LOAD_FAST                5 (original_index)
            118 BINARY_SUBSCR
            122 BINARY_OP                0 (+)
            126 STORE_FAST               2 (decoded)
            128 JUMP_BACKWARD           58 (to 14)

 19     >>  130 END_FOR

 24         132 LOAD_GLOBAL              7 (NULL + print)
            142 LOAD_FAST                2 (decoded)
            144 CALL                     1
            152 POP_TOP
            154 RETURN_CONST             3 (None)
```

**Step 2: annotate by hand.** Offsets skip by more than 2 (20 → 30 → 50) because some instructions have hidden cache slots. Don't read that as missing code.

| Offsets | Stack after (top at right) | Meaning |
| --- | --- | --- |
| 2–4 | empty | `rotate_const = 47` |
| 6–8 | empty | `decoded = ""` |
| 10–12 | iterator over `secret` | start a `for` loop |
| 14 `FOR_ITER` | iterator, next char | take the next char, or jump to 130 when exhausted: the loop's exit condition |
| 18 | iterator | `c = next char` |
| 20–60 | method `find` bound to `alphabet`, then `c`, then the result, then stored | `index = alphabet.find(c)` |
| 62–66 | `index + 47` | add the constant |
| 70–98 | `sum`, then `len(alphabet)`, then `sum % len` | modulo the alphabet length |
| 104–126 | `decoded + alphabet[original_index]` | append one char |
| 128 |  | `JUMP_BACKWARD` to 14: a loop is a backward jump with an exit condition, as in ch03 |

The 94 is **not** in the bytecode. It is computed at run time from the string stored at offset 2. That string runs from `!` (0x21) to `~` (0x7e), which is 94 characters.

**Step 3: reconstruction from the trace, then verify.**

```python
ALPHA = "".join(chr(c) for c in range(0x21, 0x7F))
def mine(s): return "".join(ALPHA[(ALPHA.find(c) + 47) % len(ALPHA)] for c in s)
```

Differential test (ch07 habit) against the compiled target, loaded with `SourcelessFileLoader` and no `.py` involved:

```text
# Observed: python3 3.12.3, Ubuntu 24.04.5
len(ALPHA) = 94 | matches target's alphabet: True
A     -> 'p' 'p'
A:4@r -> 'picoC' 'picoC'
involution on 'A': A
mismatches over random inputs: 0
space -> 'O' 'O'
```

The test is a strong check because it covers edge cases: NUL, high-bit characters, and a space. A space is not in the alphabet, so `find` returns −1, yet both versions still agree. The 2000 random inputs ran with a fixed seed (8). Applying the function twice returns the input, because $(x+47)+47 = x+94 \equiv x \pmod{94}$. That is the same "undo by repeating" idea as XOR. On a real instance, the first five characters of your `bezos_cc_secret` should decode to `picoC`.

> [!question] Faded step  
> Without running anything, predict `mine("B")`. Use only: `B` is 0x42 and the alphabet starts at 0x21.

> [!check]- Answer & Why  
> `B` is 0x42, so its index is 0x42 − 0x21 = 33. Then (33 + 47) % 94 = 80, and 0x21 + 80 = 0x71, which is `q`. This follows the same pattern as the observed `A` → `p`. Computing from the trace (index, add 47, wrap at 94) is what the recorded listing lets you do without the source.

---

**Worked example 2: Java (vault-door-1). Timebox 20 min.**  
*Stop and re-read the bytecode if* the decompiler's constants or the number of checks differ from `javap`.

```bash
# Debian 12 container. Plan: openjdk-17-jdk-headless (Debian 12's JDK).
# Observed output: NONE. The author had no JDK in this session, so nothing below is captured.
docker run --rm -it -v "$PWD":/w -w /w debian:12
apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless file
javac VaultDoor1.java && mkdir ../hidden && mv VaultDoor1.java ../hidden/   # treat the class as unseen
file VaultDoor1.class
javap -c -p VaultDoor1
```

The verified source facts are these. `main` reads a line from stdin, strips `picoCTF{` and the final character, and prints "Access granted." or "Access denied!". `checkPassword` is a chain of `password.length() == 32 && password.charAt(i) == 'x' && …`.

**Predicted bytecode shape [Inference from javac conventions, not captured output]:** each comparison is a five-instruction group.

1. `aload_1` pushes `password`.
2. `bipush N` pushes the index.
3. `invokevirtual … String.charAt:(I)C` pops both and pushes a char.
4. `bipush K` pushes the expected char code.
5. `if_icmpne` jumps to the "return false" block if the two values differ.

Small indexes (0–5) use `iconst_N`, and larger ones use `bipush`.

**Decision.** Rejected: brute force, because the per-position structure means reading the table is cheaper than searching. Rejected: gdb, because it would show the JVM's own code and not the challenge's. Count the checks as a differential test that needs no output from me:

```bash
grep -o 'charAt(' ../hidden/VaultDoor1.java | wc -l      # checks in source
javap -c -p VaultDoor1 | grep -c 'String.charAt'         # checks in bytecode
```

The two counts should be equal. Then read each `(index, char-code)` pair from the `bipush` pairs and place it by index into a 32-slot array. Your instance's flag will not match any writeup.

> [!question] Faded step  
> For `password.charAt(7) == 'b'`, write the five-instruction group, including both operands.

> [!check]- Answer & Why  
> `aload_1`, `bipush 7`, `invokevirtual … String.charAt:(I)C`, `bipush 98`, `if_icmpne <false-block>`. Index 7 is above 5, so `bipush` is used rather than an `iconst`. `b` is 0x62 = 98 in the ASCII table you already know. [Inference] Confirm the codegen against your own `javap` output.

---

**Failed path: "the decompiled `.pyc` is the program."**  
Wrong hypothesis: a decompiler's output for a `.pyc` equals the logic. It breaks when the decompiler doesn't support the file's Python version. Evidence you can produce:

```bash
# Observed: Ubuntu 24.04.5, python3 3.12.3. I had no decompiler offline, so this uses a stand-in:
# overwrite the 2 magic bytes with the value for CPython 3.11 (3495 = a7 0d).
python3 -c "d=bytearray(open('target.pyc','rb').read()); d[0:2]=(3495).to_bytes(2,'little'); open('wrongver.pyc','wb').write(d)"
file wrongver.pyc     # -> ...for CPython 3.11, timestamp-based...
python3 wrongver.pyc  # -> RuntimeError: Bad magic number in .pyc file   (exit=1)
```

What this shows: the header is only a label, the interpreter refuses a mismatched one, and `marshal` plus `dis` read the body regardless. Tools that *choose their opcode table from the label* are fragile.

**Kill rule.** Before trusting any decompiled text, check that the constants and operators in your `dis` listing (here: `47`, `%`, `alphabet`, `len`) appear in it. If the decompiler errors, or its constants or operators disagree with `dis`, trust `dis`. Also run `dis` with the *same minor version* as the label. In a Debian 12 container that may mean fetching an older Python image.

> [!note] Version-sensitive spellings  
> [Inference] Opcode names such as `RETURN_CONST` and `END_FOR` first appear in 3.12, and older versions spell calls differently. Diff your own Debian listing against the one above rather than trusting this note.

**Misconception repaired: "bytecode challenges need a different method."** They need a different *tool and instruction set*. You annotated a loop, a transform and a compare, then inverted by reimplementation, exactly as in ch03 and ch07.

---

**.NET recognition drill (5 min, no worked example).**

- The PE `file` line names a Mono/.Net assembly, so choose `monodis` for an IL listing and ILSpy for C#.
- Debian 12's `mono-utils` provides `monodis`. Run `apt-cache policy mono-utils` for the pinned version.
- ILSpy is [Unverified] on Debian 12 without a .NET SDK.
- IL is also a stack machine, so the annotation column is the same.
- Depth over coverage: a verified retired .NET artifact earns its own unit.

---

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two sentences: why is "break main, step with `stepi`" the wrong first move on a `.class` file, and what takes its place?

> [!check]- Answer & Why  
> gdb would trace the JVM's own machine instructions, while the challenge's logic is *data* those instructions read. What takes its place is a bytecode listing (`javap -c -p`) annotated with the value stack. That is the same trace artifact as ch03, taken one level up.

> [!question] Novel application  
> `file` reports "Byte-compiled Python module for CPython 3.10". Your container's Python is 3.11, and the decompiler you tried printed a traceback. State your first three moves and which output you trust.

> [!check]- Answer & Why  
> (1) Get a 3.10 interpreter, for example an official `python:3.10` Docker image, so `dis` matches the label. (2) Run `dis` through `marshal` as above and annotate the loop and the compare. (3) Reimplement and run a differential test against the `.pyc` on random inputs including edge characters. Trust `dis`, because the decompiler failed and its text, even from another tool, is only a hypothesis. A 3.11 interpreter would refuse the file with "Bad magic number", as the failed-path run showed.

---

### Retention Anchors

**Core primitives**

- `file` plus the magic bytes name the runtime.
- Disassemble with the native tool first. Use `dis` (same minor version), `javap -c -p`, or `monodis`.
- Annotate a *stack column*, not registers.

**Causal edges**

- The VM interprets the bytecode, so the trace is of the VM's instructions, not the CPU's. This is why gdb is the wrong lens.
- A decompiler picks its opcode table from the version label, so a version mismatch produces errors or misleading text.
- A transform that is its own inverse, such as ROT47 on 94 characters, means one function both encodes and decodes.

**Boundary conditions**

- Both retired artifacts ship as source here, so you build the bytecode yourself, and flags are per-instance.
- Timebox 60 min. If a decompiler fails on obfuscated bytecode, fall back to the disassembly listing.
- Debian 12 versions (Python 3.11.x, OpenJDK 17) differ from the observed Python 3.12.3 output above.

## Control-Flow Obfuscation and a Toy Custom VM

## Control-Flow Obfuscation and a Toy Custom VM

### Advance Organizer

**Where you are.** Chapter 8 covers targets that resist plain reading. Packers hid the code (ch08.it01). Runtime decoding hid the data (ch08.it02). In this unit the check itself is data: a small interpreter runs a byte string, and that byte string is the program.

**Prerequisites, one line each.**

- **ch08.it02:** a secret built at runtime is read by breaking *after* the code that builds it.
- **ch05.it03:** you slice backward from the failure string to the compare, then to the data feeding it.
- **ch07.it02:** a per-position transform such as `b ^ i` is undone by writing its inverse per index.

**Terms, defined once.**

- **Bytecode:** a byte string of instructions for a made-up processor.
- **Virtual machine (VM):** a native program that reads bytecode and performs each instruction.
- **Opcode:** the byte that says which instruction. **Operand:** the bytes after it that carry its arguments.
- **Handler:** the native code that performs one opcode.
- **vpc:** the VM's own "next instruction" pointer. It is a plain variable inside the native program, not the CPU's `rip`.
- **Control-flow obfuscation:** hiding the logic by making the native control-flow graph (the map of basic blocks and the jumps between them) identical for every program. The real branches live in the bytecode.

**The problem.** In Ghidra's Function Graph a VM looks like a wheel: one hub (the dispatcher) and many short spokes (handlers), whatever the check does. Reading the wheel never reveals the check.

**New ideas (three).**

1. The dispatch loop: fetch the opcode, jump through a table, loop back.
2. Logging the (opcode, operand) trace to recover the program running inside.
3. Reduction: writing that program as a short Python function.

**Artifacts, labelled honestly.**

| Role | Artifact | Provenance |
| --- | --- | --- |
| Real challenge | RCTF 2018 "Simple VM" (retired). CTFtime task 6136, writeup 10138 by Aurel300 / EmpireCTF | The VM facts below come from that public writeup's decompiled switch and instruction listing, which I re-notated. I did **not** run this binary. Its attachment was a Google Drive link, and [Unverified] it still resolves. |
| Teaching build | `tvm.c`, 25 lines, authored for this unit | Not a CTF challenge, no flag. It exists so you can read real machine code of a dispatcher, because the writeup shows only decompiler output. I compiled and ran it. |

**Environment for everything I ran:** Ubuntu 24.04.5 container, gcc 13.3.0, binutils 2.42, Python 3.12.3. On Debian 12 or Kali install `apt-get install -y gcc binutils python3 gdb`. The shapes should match but addresses may differ. [Unverified] on Debian 12. `gdb` was **not** installed in my container, so the one gdb script below is marked as not executed.

**Timebox for the real artifact:** 120 minutes. If after 40 minutes you still have no opcode table, log every dispatch and look for repeating patterns.

> [!question] Entry Prediction  
> Every VM instruction, whatever it does, must pass through one place in the native code. Suppose you set **one** breakpoint there.
>
> 1. Roughly how many breakpoints do you need to watch the *entire* VM program run?
> 2. Which two things do you read at each stop to reconstruct the program?
> 3. Name one thing this tells you that reading all the handlers would not.

> [!check]- Answer & Why
>
> 1. **One.** The dispatcher is a single loop, and the handlers jump back to it. A breakpoint there fires once per VM instruction.
> 2. **The opcode** (which instruction) and **its operand bytes** (its arguments). The vpc is also useful, because it gives you jump targets and instruction lengths.
> 3. **Which program is running.** Handlers describe what each instruction *can* do. They never say which instructions the bytecode actually uses, in what order, or with what arguments. The program is data.

### Concrete-to-Abstract Model

#### Concrete: a dispatcher you can read in machine code

`tvm.c` is an accumulator VM. It has one register `acc` and 8 opcodes. Its bytecode is the 7 bytes `01 05 04 07 03 03 00`.

```bash
# Base: Ubuntu 24.04.5 · gcc 13.3.0 · binutils 2.42   (Debian 12: apt-get install -y gcc binutils)
cat > tvm.c <<'EOF'
#include <stdint.h>
static const uint8_t prog[] = { 0x01,0x05, 0x04,0x07, 0x03,0x03, 0x00 };
int main(void) {
    unsigned pc = 0; uint8_t acc = 0;
    for (;;) {
        switch (prog[pc]) {
        case 0x00: return acc;
        case 0x01: acc = prog[pc+1];  pc += 2; break;   /* LDI  */
        case 0x02: acc = (uint8_t)(acc - prog[pc+1]); pc += 2; break; /* SUBI */
        case 0x03: acc ^= prog[pc+1]; pc += 2; break;   /* XORI */
        case 0x04: acc += prog[pc+1]; pc += 2; break;   /* ADDI */
        case 0x05: acc = (uint8_t)((acc << prog[pc+1]) | (acc >> (8 - prog[pc+1]))); pc += 2; break; /* ROLI */
        case 0x06: acc = (uint8_t)-acc; pc += 1; break; /* NEG  */
        case 0x07: pc += 1; break;                      /* NOP  */
        default:   return 255;
        }
    }
}
EOF
gcc -O0 -no-pie -fcf-protection=none -o tvm tvm.c
./tvm; echo "exit=$?"
objdump -d -M intel --no-show-raw-insn tvm | awk '/<main>:/,/ret/'   # excerpt below
```

Observed: `exit=15`. Excerpt of the disassembly:

```
  401115:	mov    eax,DWORD PTR [rbp-0x4]
  401118:	lea    rdx,[rip+0xee5]        # 402004 <prog>
  40111f:	movzx  eax,BYTE PTR [rax+rdx*1]
  401123:	movzx  eax,al
  401126:	cmp    eax,0x7
  401129:	ja     401236 <main+0x130>
  40112f:	mov    eax,eax
  401131:	lea    rdx,[rax*4+0x0]
  401139:	lea    rax,[rip+0xecc]        # 40200c <prog+0x8>
  401140:	mov    eax,DWORD PTR [rdx+rax*1]
  401143:	cdqe
  401145:	lea    rdx,[rip+0xec0]        # 40200c <prog+0x8>
  40114c:	add    rax,rdx
  40114f:	jmp    rax
```

#### Line-by-line annotation (read this before any decompiler)

| Addr | Instruction | What it does and why |
| --- | --- | --- |
| `401115` | `mov eax,[rbp-0x4]` | `[rbp-0x4]` is a local slot. It holds the **vpc**, so `eax = vpc`. |
| `401118` | `lea rdx,[rip+0xee5]` | `lea` computes an address without loading. `rdx = &prog` (`0x402004`). |
| `40111f` | `movzx eax, byte [rax+rdx]` | **Fetch:** `eax = prog[vpc]`, the opcode. |
| `401126` | `cmp eax,0x7` | Is the opcode above 7? The constant is the **highest valid opcode**. |
| `401129` | `ja 401236` | Unsigned "above" jumps to `default` (the `return 255` path). This is a bounds check. |
| `401131` | `lea rdx,[rax*4]` | `rdx = opcode * 4`. Table entries are 4 bytes each. |
| `401139` | `lea rax,[rip+0xecc]` | `rax = 0x40200c`, the table base. |
| `401140` | `mov eax,[rdx+rax]` | `eax = table[opcode]`, a 32-bit value. |
| `401143` | `cdqe` | Sign-extend it to 64 bits. The entry is a **signed offset**. |
| `40114c` | `add rax,rdx` | `rax = table base + offset` = the handler's address. |
| `40114f` | `jmp rax` | **Dispatch.** An indirect jump, since the target is a register value. |

A handler such as XORI at `401198` ends with `jmp 40123d`. That address holds `jmp 401115`, the loop back to the fetch.

The table is not absolute pointers. `objdump -s` shows 4-byte relative offsets:

```bash
# Same container as above
objdump -s -j .rodata tvm
```

```
 402000 01000200 01050407 03030000 45f1ffff
 402010 4ef1ffff 6df1ffff 8cf1ffff abf1ffff
 402020 c7f1ffff 1bf2ffff 24f2ffff
```

The first four bytes are a system constant. After them come the 7 bytecode bytes, then 1 padding byte. The table starts at `0x40200c`. Its first entry `45 f1 ff ff` is little-endian `0xfffff145`, which is −0xEBB. Add that to `0x40200c` and you get `0x401151`, the handler for opcode 0. A Python decode of the table and the bytecode gave:

```
opcode 0x00 -> handler 0x401151      opcode 0x04 -> handler 0x4011b7
opcode 0x01 -> handler 0x40115a      opcode 0x05 -> handler 0x4011d3
opcode 0x02 -> handler 0x401179      opcode 0x06 -> handler 0x401227
opcode 0x03 -> handler 0x401198      opcode 0x07 -> handler 0x401230
00: LDI 5     02: ADDI 7     04: XORI 3     06: HALT       acc at HALT = 15
```

#### Structural diagram

```mermaid
flowchart TD
  F["fetch: op = code[vpc]"] --> B{"op above MAX?"}
  B -- yes --> D0["default: halt or no-op"]
  B -- no --> T["table[op] gives handler address"]
  T --> J["jmp handler (the one indirect jump)"]
  J --> H1["handler A: update VM registers, advance vpc"]
  J --> H2["handler B: ..."]
  J --> H3["handler C: may overwrite vpc (VM branch)"]
  H1 --> F
  H2 --> F
  H3 --> F
```

#### Invariant

> **The native control flow is the same loop for every VM program. The program's control flow lives in the data: handlers that overwrite the vpc are its `if`s and `goto`s.**

So the places to look are the single indirect jump and the bytecode bytes. The 24 handlers are secondary. Time for this section: about 25 minutes for a novice.

### Worked → Faded Practice + Misconception Repair

#### Worked example: RCTF 2018 "Simple VM"

**Step 1. Recognize it (the decision).**

| Signal in the artifact | Candidate technique | Verdict |
| --- | --- | --- |
| A `while(1)` around `switch(vm_code[pc])` with 24 tiny cases. The pc advances by constants such as 1, 5 and 9. Input arrives via `getchar`. | **Dispatcher logging** | Chosen |
| A blob exists, but it is the *program*, not the answer. | Break after the decode (ch08.it02) | Rejected. It gives you bytes you cannot read without opcode meanings. |
| The bytecode is statically visible in the file image. | Write a full disassembler first | Rejected as a first move. It needs every handler understood up front. It is a good second step once a trace has told you the formats. |
| Native code is plain, with nothing to unpack. | Unpacking | Not indicated by the writeup's plain code at `0x400896`. |

A recognition cue for a stripped copy is a bounds-check constant just before an indirect jump. In `tvm` it was `cmp eax,0x7` for 8 entries. Here the switch spans opcodes `0x00` to `0x18`, so [Inference] you would expect `0x18` or an equivalent subtract.

**Step 2. Build the opcode table from the trace, not from reading.** The writeup's listing gives each instruction's address. Instruction length is simply the next address minus this one, so operand sizes fall out of the gaps. By my count the listing touches 18 of the 24 handlers. These are the ones I need, in my notation. `C` is the accumulator and `G` a second register; the writeup calls them `cond` and `global`. `M[...]` is the byte array that holds both code and data. `imm32` is a 4-byte little-endian operand.

| Op | Len | Effect | Op | Len | Effect |
| --- | --- | --- | --- | --- | --- |
| `01` | 5 | `vpc = imm32` | `10` | 1 | `G = C` |
| `03` | 5 | `C = M[imm32]` | `11` | 5 | `C += imm32` |
| `04` | 5 | `M[imm32] = C` | `12` | 1 | `C = M[G]` |
| `05` | 5 | `G = M[imm32]` | `13` | 1 | `C = M[C]` |
| `06` | 5 | `M[imm32] = G` | `15` | 5 | `G = imm32` |
| `08` | 1 | `C = ~(G & C)` (NAND) | `16` | 1 | `M[G] = C` |
| `0A` | 1 | `C = getchar()` | `17` | 1 | `C = C - G` |
| `0B` | 1 | `putchar(C)` | `18` | 5 | `if C != 0: vpc = imm32` |
| `0E` | 1 | `G += 1` | `0C` | 9 | `if M[a] != 0: M[a] -= 1, vpc = b` |

NAND means AND, then NOT. An opcode with no table entry behaves as a 1-byte no-op. The writeup also warns that byte reads must use the right sign handling (`movsx` vs `movzx`), a classic decompiler error.

**Step 3. Annotate one loop iteration.** `k` is the counter at `M[0x140]`, which starts at `0x20`. `c` is the input byte at index $i$. The input buffer starts at `0x111`, so address `0x111 + i` holds `input[i]`.

| vpc | Op | Effect | State and reason |
| --- | --- | --- | --- |
| `55` | 03 | `C = M[0x140]` | `C = k` |
| `5a` | 10 | `G = C` | `G = k` |
| `5b` | 11 | `C += 0xf1` | `C = 0x20+i+0xf1 = 0x111+i`, a pointer into the input |
| `60` | 13 | `C = M[C]` | `C = c = input[i]` |
| `61` | 04 | `M[0x143] = C` | save `c` |
| `66` | 08 | NAND | $t_1 = \lnot(k \land c)$ |
| `67` | 04 | `M[0x141] = C` | save $t_1$ |
| `6c` | 10 | `G = C` | `G = t1` |
| `6d` | 03 | `C = M[0x140]` | `C = k` |
| `72` | 08 | NAND | $t_2 = \lnot(t_1 \land k)$ |
| `73` | 04 | `M[0x142] = C` | save $t_2$ |
| `78` | 03 | `C = M[0x141]` | **dead load**, overwritten next line |
| `7d` | 03 | `C = M[0x143]` | `C = c` |
| `82` | 08 | NAND | $t_x = \lnot(t_1 \land c)$, with `G` still $t_1$ |
| `83` | 10 | `G = C` | `G = tx` |
| `84` | 03 | `C = M[0x142]` | `C = t2` |
| `89` | 08 | NAND | $r = \lnot(t_x \land t_2)$ |
| `8a` | 04 | `M[0x144] = C` | save `r` |
| `8f` | — | no-op | opcode with no handler |
| `90`–`9b` | 03,11,10,03 | `C = M[0x140]`, `C += 0xf1`, `G = C`, `C = M[0x144]` | `G = 0x111+i`, `C = r` |
| `a0` | 16 | `M[G] = C` | `input[i] = r`, an **in-place overwrite** |
| `a1`–`a7` | 05,0E,06 | `G = M[0x140]`, `G += 1`, `M[0x140] = G` | `k += 1` |
| `ac` | 0C | loop back to `55` | repeats once per flag character |

**Step 4. Reduce it to one identity.** Four NANDs in this arrangement should equal XOR. Instead of trusting algebra, I brute-forced all 65,536 pairs.

```bash
# Base: Ubuntu 24.04.5 · Python 3.12.3   (Debian 12: apt-get install -y python3)
python3 - <<'EOF'
nand=lambda a,b:(~(a&b))&0xff
def chain(c,k):
    t1=nand(k,c); t2=nand(t1,k); tx=nand(t1,c); return nand(tx,t2)
print("NAND chain == c^k for all 65536 (c,k):", all(chain(c,k)==c^k for c in range(256) for k in range(256)))
EOF
```

Observed: `NAND chain == c^k for all 65536 (c,k): True`.

**Step 5. Slice backward from the verdict (ch05.it03 applied inside the VM).** The compare loop runs at `b6` to `d3`. It reads `M[5+i]` (the expected byte) and `M[0x111+i]` (the transformed input), does `C = C - G`, and executes `ce: if C != 0 goto 0x160`. The slice runs verdict, then subtract, then the two loads, then the in-place write at `a0`, then the XOR chain. The transform is therefore **XOR with index-dependent key `0x20 + i`**, the ch07.it02 pattern in disguise.

Here is the reduction. The writeup places the expected bytes 5 bytes into the code image, where the compare loop reads `M[5+i]`.

```python
def check(inp: bytes) -> bool:               # reduction of the whole VM program
    return len(inp) == 32 and all((c ^ (0x20 + i)) == e
                                  for i, (c, e) in enumerate(zip(inp, EXPECTED)))
```

#### Getting the same trace on a binary you hold

```bash
# Base: Debian 12 / Kali, gdb from apt.  [Unverified: NOT executed by me, gdb was not installed in my container.]
# Addresses are for my tvm build; -O0 keeps vpc and acc in [rbp-4] and [rbp-5].
cat > log.gdb <<'EOF'
set pagination off
break *0x401126
commands
  silent
  printf "vpc=%u op=%#04x operand=%#04x acc=%#04x\n", *(unsigned*)($rbp-4), $eax, *(unsigned char*)(0x402005 + *(unsigned*)($rbp-4)), *(unsigned char*)($rbp-5)
  continue
end
run
EOF
gdb -batch -x log.gdb ./tvm
```

I derived what you should see from the decode above, and I did not capture it. There should be four stops: vpc 0, 2, 4, 6 with opcodes `01`, `04`, `03`, `00`, and `acc` going 0, 5, 12, 15. The operand column is meaningless for `HALT`. On a stripped, optimized binary the vpc lives in a register. Find the `movzx` that loads the opcode, break right after it, and log that register.

**Oracle bonus (ch06.it03).** In the listing, a mismatch leaves the compare loop immediately. Each correct leading character therefore adds one more pass of the 10-instruction compare body. A hit count on the dispatcher breakpoint is the instruction-count oracle, now counted in VM instructions.

#### The failed path: "read every handler first"

**Wrong hypothesis.** "I must understand all the handlers before the trace means anything."

**Evidence that kills it.**

- In `tvm`, the program uses 4 distinct opcodes out of 8. Handlers `02`, `05`, `06` and `07` never run for this input.
- In the real listing, 28 VM instructions in one loop body use only 18 distinct opcodes. A table of 18 single-instruction facts says nothing about the check. Only the *order* in the trace reveals that `66` to `89` assemble an XOR.
- A commenter on the CTFtime writeup reported about four hours to solve it, after first guessing six to eight.

The saving here is smaller than in `tvm`, because the handlers are tiny. It grows quickly when handlers are long. For a hard example, the FLARE-On 2019 #11 "vv_max" write-up by washi1337 reports about a day.

#### Misconception repair

**Claim:** "The VM's logic must be understood from the dispatcher's code alone."

**Refutation.** I changed one byte of `tvm` (the `LDI` operand `5` to `9`) and compared the two binaries:

```bash
# Same container as above
python3 -c "
d=bytearray(open('tvm','rb').read()); d[0x2004+1]=0x09; open('tvm2','wb').write(d)"
chmod +x tvm2; ./tvm; echo "tvm exit=$?"; ./tvm2; echo "tvm2 exit=$?"
bash -c 'diff <(objdump -d -M intel tvm | tail -n +3) <(objdump -d -M intel tvm2 | tail -n +3) >/dev/null && echo "disassembly identical: yes"'
cmp -l tvm tvm2 | wc -l
```

Observed: `tvm exit=15`, `tvm2 exit=19`, `disassembly identical: yes`, and `1` differing byte. The code is identical and the behaviour differs, so the code cannot tell you the behaviour. The dispatcher tells you how instructions run. Only the bytecode and its trace tell you what runs.

#### Faded step

> [!question] Faded Step: invert the check  
> The 32 expected bytes, transcribed from the writeup (they sit 5 bytes into the code image), are:
>
> `10 18 43 14 15 47 40 17 10 1d 4b 12 1f 49 48 18 53 54 01 57 51 53 05 56 5a 08 58 5f 0a 0c 58 09`
>
> Complete the inverse in Python. Where do you need to be careful, and what two sanity checks would you run on your result?
>
> 
>
```python
EXPECTED = bytes.fromhex("...")
flag = bytes(e ^ ____ for i, e in enumerate(EXPECTED))
```

> [!check]- Answer & Why  
> **Blank:** `(0x20 + i)`. XOR is its own inverse (`a ^ k ^ k == a`), so the encoder `c ^ (0x20+i)` is inverted by XORing with the same index-dependent key.
>
> **Care points:** the key depends on the position `i`, so a single constant would fail after byte 0. The counter must start at `0x20`, which I took from the writeup's listing.
>
> **Observed** (Python 3.12.3): `len = 32`, all bytes printable ASCII, all characters in `0-9a-f`, and the first four are `09a7`. The writeup shows the flag format `RCTF{...}` around a 32-hex-character body, so the shape matches. These checks confirm the *shape* only. [Unverified] against the binary itself, since I could not run it. The full proof is differential testing: feed your answer to the real binary and check the pass/fail path.

### Exit Check (Production & Transfer)

> [!question] Check 1: causal production  
> (a) Explain why one breakpoint at the dispatcher recovers the whole VM program, and why reading the handlers cannot. (b) In `tvm`, you change the **XORI operand** at file offset `0x2009` from `0x03` to `0x0f`. Predict the exit status and how many bytes of machine code change. Verify by running it.

> [!check]- Answer & Why  
> (a) Every VM instruction passes through the single `jmp rax`, so the breakpoint fires once per instruction and each stop gives opcode, operand and vpc. Handlers define what each opcode *can* do. They hold no bytes of the program.
>
> (b) `5 + 7 = 12`, then `12 ^ 15 = 3`. **Exit status 3**, and **zero** bytes of machine code change, because only the data byte at `0x2009` changes. I ran it and observed `tvm3 exit=3`.

> [!question] Check 2: transfer  
> A new VM binary shows nothing from `strings`. Its bytecode blob looks like random bytes at rest, and a small function XOR-decodes it with a 1-byte key at startup, before the dispatcher loop begins. Where do you place the logging breakpoint, and what would extracting the blob statically have given you?

> [!check]- Answer & Why  
> Break at the **dispatcher**, as before. It runs after the decode, so the opcodes it sees are already plain and you do not need the key. A static dump of the blob gives only the encoded bytes. You would also have to reproduce the decode (ch08.it02). [Inference] If the VM decodes each instruction lazily just before executing it, a whole-blob dump never exists at all, and the dispatcher log still works.

### Retention Anchors

**Core primitives**

- The dispatch loop: fetch `code[vpc]`, bounds check, table lookup, one indirect jump, loop back.
- The log: (vpc, opcode, operand bytes) per dispatch, with instruction length read off the gaps between vpc values.
- Reduction: the trace becomes pseudo-code, then a short Python function.

**Causal edges**

- A single dispatcher makes native control flow identical for every program, so the program lives only in data.
- The bounds-check constant gives the opcode-table size.
- A loop in the trace means one body can be annotated once and applied to all iterations.
- Backward slicing from the compare, applied to the trace, exposes the transform. Here it was an XOR whose key depends on the index.

**Boundary conditions**

- A trace shows only the **executed path**. The fail and success code at `0x160` and `0x176` never appeared in the writeup's listing.
- One input shows one path. Re-trace with a different input if the check could branch.
- Sign handling matters: `movsx` vs `movzx` on byte reads is a common error.
- My dispatcher annotation is from a teaching build, and the Simple VM handler facts come from a writeup, not from a run by me. Confirm both against your own binary and gdb.

## Chapter 8 Synthesis: Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs

Every unit in this chapter answers the same question: **where is the real program right now, and at what moment is it readable?** A packer hides code on disk. A runtime decoder hides data until its last writer runs. Bytecode hides the program behind an interpreter. A custom VM hides it inside data. In each case you find the moment or layer where it becomes readable, then check your result with an independent test.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Unknown target: file, strings, sections"] --> B{"What does triage say?"}
  B -->|"Few strings, tiny code, UPX! marker"| C["Packed: real code hidden on disk"]
  B -->|"Magic bytes name a runtime"| H["Bytecode: a VM interprets it"]
  B -->|"Normal ELF, expected string missing"| F["Runtime-decoded secret"]
  C --> D["upx -t, then upx -d"]
  D -->|"Works"| G["Unpacked image"]
  D -->|"Refuses or output will not run"| E["Let stub run, catch last syscall, dump at OEP"]
  E --> G
  G -->|"Strings only partly useful"| F
  F --> F2["Watchpoint on the writer, break after its backward jump"]
  F2 --> V["Verify with a pass/fail oracle: exit status"]
  H --> H2["Native disassembler: dis, javap -c -p, monodis. Annotate a stack column"]
  H2 --> V
  H -->|"VM is custom and inside the binary"| K["Dispatch loop: fetch, bounds check, table lookup, one indirect jump"]
  K --> L["Trace vpc, opcode, operands"]
  L --> M["Reduce to pseudo-code, then a short Python function"]
  M --> V
  F2 -.->|"Same trick: key depends on index i"| M
```

**How to read it:** Triage picks the branch. Packing sits upstream of everything else, because you must get the real code out before you can look for runtime-decoded data or a VM inside it. All three branches end at the same checkpoint: a pass/fail oracle, not "the text looks right."

### Side-by-Side Discrimination Table

| Choice | Use A when… | Use B when… | Typical failure mode |
| --- | --- | --- | --- |
| **`upx -d` vs. dump at the OEP** | **A:** the `UPX!` marker is present and `upx -t` passes. | **B:** `upx -d` refuses or its output will not run, or the marker is wiped. Let the stub run, catch its last syscall, and dump. | Using A on a tampered file and stopping. Or reading the 2,354-byte stub as "the program." |
| **Packed vs. runtime-decoded** | **A (packed):** few strings *and* no sections *and* a tiny code area after the entry point. Code is hidden. | **B (runtime-decoded):** the file looks normal, but the compare reads a stack or heap slot with no matching string in `.rodata` or `.data`. Data is hidden. | Treating a `strings` miss as "not packed" or as "no secret." It only means "not stored as a printable run." |
| **Break before vs. after the decode** | **A (before):** you want to see the encoded blob and the decoder's inputs. | **B (after):** you want plaintext. Break on the first instruction *after* the writer's backward jump. | Dumping one instruction early (the missing `}`) or mid-loop and guessing the tail. |
| **gdb vs. the native bytecode tool** | **A (gdb):** the VM is part of the target, as in a toy custom VM. The dispatcher is native code you can trace. | **B (`dis`, `javap -c -p`, `monodis`):** a standard runtime executes the bytecode. gdb would show the VM's CPU instructions, not the program's. | Attaching gdb to a Python or Java target and drowning in interpreter internals. |
| **Decompiler vs. disassembly listing** | **A (decompiler):** the version label matches the bytecode and nothing is obfuscated. | **B (listing):** the decompiler errors, or the output reads oddly. A version mismatch picks the wrong opcode table. Fall back to the listing. | Trusting decompiled text from a mismatched version. Spending past the 60-minute timebox on a failing tool. |
| **One-trace reading vs. multi-trace** | **A:** the check is a straight pipeline (transform, then compare). One trace shows it all. | **B:** the check could branch, or handlers never ran. Re-trace with a different input. | Assuming the fail/success code you never saw does not exist. A trace shows only the executed path. |
| **Single-byte XOR vs. index-dependent key** | **A:** every output byte uses the same key byte. | **B:** the key depends on `i`. A backward slice from the compare exposes this. | Brute-forcing one key byte and getting garbage. Or using `movsx` where `movzx` is needed, so bytes above `0x7f` break. |

### Interleaved Practice Set

> [!question] Problem 1: Two layers, one binary  
> A challenge ELF has no section headers, very few strings, and a `UPX!` marker. You run `upx -t`, then `upx -d`. The unpacked file runs and prints a failure message, but `strings` shows only one of the two expected messages. In `objdump`, the password check compares your input against a stack buffer that nothing in `.rodata` or `.data` accounts for.  
> (a) What is your next move for each problem, in order?  
> (b) A teammate says "the missing message means the unpack failed." Respond.

> [!check]- Answer & Why  
> (a) Unpack first, because code you cannot read cannot be analysed. Then treat the stack buffer as a runtime-decoded secret. Put a watchpoint on the buffer to find its writer, then break on the first instruction after the writer's backward jump and read the buffer there. Check the result with the exit status, not by whether the text looks plausible.  
> (b) The unpack didn't fail. The program runs and behaves correctly, and `strings` is not all-or-nothing: one of two messages survived because only that one is stored as a printable run. The other is built at runtime. A `strings` miss means "not stored printably," never "not producible."  
> **Why:** this problem layers two hiding techniques. Packing hides code, runtime decoding hides data, and removing the first does not remove the second.

> [!question] Problem 2: The stub, the sizes, and the proof  
> A teammate dumps process memory at the start of a UPX-packed program and gets 2,354 bytes. They say, "That's tiny, so the program is a tiny keygen." They also say your `upx -d` output (1,002,408 bytes) must be wrong because their friend's was 1,006,877 bytes. Using `strace`, how do you settle both claims, and what is your proof?

> [!check]- Answer & Why  
> In `strace`, find the stub's reservation `mmap`, which gives the image's start and length (here `0x400000` and `929792`). Then find the first control transfer into the freshly mapped, executable range. That is the OEP (here `0x401c90`, `_start`). The 2,354 bytes are the stub's bookkeeping, not the program. Dump from the reserved range instead.  
> The size difference is expected: output sizes vary across UPX versions, so size alone proves nothing. The proof is behavioural. Two independent methods (`upx -d` and the dump) should produce the same code bytes, and the program should behave identically on both.  
> **Why:** two error traps are in play here: reading the stub as the program, and trusting output sizes across versions.

> [!question] Problem 3: "Just attach gdb"  
> You are handed a file whose magic bytes say it is compiled Python bytecode. A teammate attaches gdb and reports thousands of unfamiliar instructions. They then try a decompiler built for a different Python minor version and get errors. Later they find the flag-check ends with a transform that, on 94 printable characters, undoes itself when applied twice.  
> (a) Explain why gdb was the wrong lens.  
> (b) What should they do instead?  
> (c) How does the self-inverse transform help?

> [!check]- Answer & Why  
> (a) gdb traces the **CPU** executing the Python VM, not the program the VM interprets. The program's logic exists only as bytecode data.  
> (b) Name the runtime from `file` and the magic bytes. Disassemble with `dis` using the same minor version as the bytecode. A decompiler picks its opcode table from the version label, so a mismatch gives errors or misleading text. Annotate a **stack column**, not registers. If a decompiler still fails, fall back to the disassembly listing. On Debian 12, expect Python 3.11.x, not the 3.12.3 seen in the chapter's output, so check your own version.  
> (c) A transform that is its own inverse (ROT47 on 94 characters is the example) means one function both encodes and decodes. Apply that same function to the stored target data to recover the expected input.  
> **Why:** this combines the "VM interprets, so the trace is of the VM" causal edge with the version-mismatch edge.

> [!question] Problem 4: A trace that looks too clean  
> You log a toy VM's dispatcher as (vpc, opcode, operand bytes) for one wrong input. The vpc values run 0x00, 0x02, 0x05, 0x06 and then loop back to 0x02 several times before a compare and exit. You see no success or fail handler in the log. Your reduction shows an XOR against a constant, and brute-forcing that one byte gives garbage.  
> (a) How do you get each instruction's length from the log?  
> (b) Why might the handlers be missing, and what do you do?  
> (c) What probably went wrong with the XOR, and what else could corrupt bytes above `0x7f`?  
> (d) What should you confirm yourself?

> [!check]- Answer & Why  
> (a) Read lengths from the gaps between consecutive vpc values (here 2, 3 and 1 bytes). The numbers are illustrative.  
> (b) A trace shows only the executed path, and one input shows one path. Re-trace with a different input if the check could branch. Do not conclude the handlers don't exist.  
> (c) Backward-slice from the compare to see what actually feeds it. The key probably depends on the loop index `i`, so it is not a single-byte XOR. Because the trace shows a loop, annotate the body once and apply it to every iteration. Sign handling is the other suspect: `movsx` where the code needs `movzx` mangles bytes above `0x7f`.  
> (d) The dispatcher annotation is from a teaching build and the Simple VM handler facts come from a writeup, not a run of your own. Confirm both against your own binary in gdb, and verify the final answer with the exit-status oracle.  
> **Why:** this connects trace limits, index-dependent keys, and "don't trust addresses from a writeup."

### Novel Transfer Challenge

> [!question] The wiped marker  
> You receive a small ELF called `loader`. `file` reports almost no sections. `strings` finds just a few lines. There is no `UPX!` marker, and `upx -t` reports that the file is not packed by UPX. When you run it with a wrong input it prints a short failure message. Under `strace` you see a large reservation `mmap` followed by repeated `mmap`/`mprotect` pairs. Once you dump the result, you find a dispatch loop with a bounds check on an opcode byte read from a blob, and the final compare reads a heap slot.  
> Write your attack plan in order, name which chapter idea justifies each step, and say what you would not trust until verified.

> [!check]- Answer & Why
>
> 1. **Don't take "no marker" as "not packed."** The decision trigger for "nothing recognisable" is `strace`, and the reservation `mmap` followed by `mmap`/`mprotect` pairs is the stub's fingerprint. A missing `UPX!` marker, and `upx -t` failing, do not prove the file is unpacked. *(Packed Binaries)*
> 2. **Read the image's start and length off the reservation `mmap`.** Find the OEP as the first control transfer into the freshly mapped, executable range. Let the stub run and dump from there. *(Packed Binaries)*
> 3. **Check the dump by behaviour.** `upx -d` isn't an option here, so use a second check: the dump should behave identically to the original on the same inputs, with the same exit status. Ignore the stub's bookkeeping. *(Packed Binaries)*
> 4. **Recognise the dispatch loop.** Fetch `code[vpc]`, bounds check, table lookup, one indirect jump, loop back. The program is in the opcode blob, not the native control flow. The bounds-check constant gives the opcode-table size. The VM is native code here, so gdb *is* the right lens for tracing it (unlike Python or Java bytecode). Log (vpc, opcode, operands) at the dispatch jump. *(Custom VM)*
> 5. **Reduce the trace.** Annotate the loop body once, backward-slice from the compare, and write a short Python function. Expect an index-dependent transform, and watch for `movsx` vs `movzx`. *(Custom VM, Runtime-Decoded Secrets)*
> 6. **Find the plaintext.** The compare reads a heap slot, and no string accounts for it. Put a watchpoint on the slot to find its last writer, then read it on the first instruction *after* that writer's backward jump. If a counter resets right after a loop exit, there is another stage. *(Runtime-Decoded Secrets)*
> 7. **Re-trace with a second input** to check for branches you didn't see. A trace shows only the executed path. *(Custom VM)*
> 8. **Verify with the exit status.** Submit only a result produced from your own run of the target, not a suffix from someone else's run or a flag that merely looks right.
>
> **Don't trust until verified:** any address or handler detail copied from a writeup (check with your own `objdump` and gdb), the stub's size as the program's size, and any "looks plausible" plaintext.  
> **Why:** the task needs all four units in sequence: get past the hiding layer (packing), recognise a non-native VM, trace it, and recover data that exists only after its last writer runs. The shared invariant is that the program is readable only at a specific moment or layer, and an oracle confirms you found it.


# Capstone: The Unseen Binary Under a Clock

## The RE Triage Protocol and Timebox Rules

## The RE Triage Protocol and Timebox Rules

> [!warning] Provenance and verification  
> Every command below is real and runnable on `debian:12`. This unit was written **without executing them**, so I describe the *signal* each command should produce instead of pasting output. Capture your own output and compare it to the signal. Where a fact comes from public documentation rather than a run, it is labelled `[Unverified]` until you reproduce it.  
> **Hazard:** an unseen binary is untrusted code. Run it only inside the throwaway container below, with networking off.

### Advance Organizer

**Where this fits.** Chapters 1–8 gave you tools: `file`, `strings`, `ltrace`, `strace`, gdb, Ghidra, solvers, unpackers and bytecode decompilers. This capstone unit teaches you to choose among them under a clock.

**The problem it solves.** In a jeopardy CTF (a contest with many independent challenges worth points), the usual loss is time spent on the wrong technique, not a missing skill. This unit gives you three tools:

1. **A first-10-minutes decision tree** keyed on what the artifact shows you.
2. **A stop-and-re-triage condition** for each technique. *Re-triage* means redoing the quick classification because new evidence arrived.
3. **A rule for the endgame:** reimplement the check, bypass it, or abandon the challenge.

**Refreshers.**

- ch08.it04: a toy VM runs bytecode through a dispatch loop, so you trace the VM's instructions, not the host CPU's.
- ch06.it04: anti-debugging checks such as `ptrace(PTRACE_TRACEME)` and timing reads change behaviour when you watch.
- ch05.it04: a decompiler produces a hypothesis about the code, which you must confirm against a trace.

**Unit timebox:** 45 minutes (about 20 reading, 25 on the exit checks).

> [!question] Entry Prediction  
> You get an unseen 64-bit Linux ELF (the Linux executable format) with 45 minutes. It is dynamically linked and not stripped. It reads a line from stdin and prints "Access granted" or "Access denied". Before reading further, commit to your first three commands, in order, and your first stop condition (what would make you abandon your first tool).
>
> > [!check]- Answer & Why  
> > Expected: `file` (plus `sha256sum`), then `strings -n 6`, then `ltrace` with a test input. Stop condition: no comparison call appears with your input in it.  
> > Why: each command costs seconds and each narrows the next choice. Many novices pick Ghidra or gdb first because they feel "serious". That is the misconception this unit corrects. The costs are measured in minutes, so the cheapest oracle goes first.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: one artifact, two ways to spend an afternoon

The artifact is the **IOLI crackme0x00**. It is a small public teaching crackme set, mirrored in many places and not tied to any live contest. Download it from an archive you trust and record its hash yourself (`sha256sum`). This unit asserts no hash.

Set up the tools once, with network on:

```dockerfile
# Dockerfile — base image: debian:12 (bookworm)
FROM debian:12
RUN dpkg --add-architecture i386 && apt-get update \
 && apt-get install -y --no-install-recommends \
    file binutils ltrace strace gdb xxd upx-ucl libc6:i386 \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t re-triage .
docker run --rm -it --network none \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD/chal:/chal:ro" re-triage bash
dpkg -s ltrace gdb upx-ucl | grep -E '^(Package|Version)'   # record versions
```

`libc6:i386` is there because the IOLI binaries are 32-bit. `SYS_PTRACE` is needed because `ltrace`, `strace` and `gdb` all use the kernel's process-tracing call, `ptrace`.

**Path A, the tempting one.** Open Ghidra, auto-analyse, find `main`, read pseudo-C, work out the password check. For a novice this is realistically 30–120 minutes.

**Path B, the triage one.**

```bash
cd /chal
file ./crackme0x00 && sha256sum ./crackme0x00     # 30 s
strings -n 6 ./crackme0x00 | head -40             # 1 min
echo test | ltrace ./crackme0x00 2>&1 | head -30  # 1 min; ltrace prints to stderr
```

Signal to look for: a line shaped like `strcmp("test", "<some string>")` with a non-zero result. The first argument is your input and the second is the expected value, both in the clear. Widely documented, `[Unverified until you run it]`: the expected string for this binary is `250381`. Feed it back in and check with `echo $?` and the printed verdict.

#### Representational: the trace explains why `ltrace` sees the secret

The snippet below is **schematic**, built to teach the shape. It is not a capture from any binary. It is the 64-bit form of what the 32-bit IOLI binary does with stack arguments.

| Line | Meaning |
| --- | --- |
| `lea rdi, [rbp-0x20]` | `rdi` (argument 1) = address of the input buffer, a local slot at `rbp-0x20` |
| `lea rsi, [rip+0x...]` | `rsi` (argument 2) = address of the expected string in `.rodata` |
| `call strcmp@plt` | calls the library comparison through the PLT (procedure linkage table: the stub the dynamic linker fills in) |
| `test eax, eax` | `eax` holds the return value, 0 if equal; `test` sets ZF from it |
| `jne fail` | the verdict branch: non-zero means mismatch |

`ltrace` places a breakpoint on that PLT stub and prints `rdi` and `rsi` as strings. It reads your two operands for you, so the decompiler is not needed.

#### Abstract: the invariant

> **Rule 1 (cost ordering):** run techniques in order of increasing cost, and let each result select the next. A tool earns its place by what the artifact's signals say, not by how powerful it is.  
> **Rule 2 (every procedure has an exit):** each technique carries a condition that, when true, sends you back to triage.

#### The first-10-minutes decision tree

```mermaid
flowchart TD
  A["0-2 min: file, sha256sum, ls -l"] --> B{"file says?"}
  B -->|"Java class / Python bytecode / .NET"| C["Bytecode path: javap+CFR, python dis, ILSpy. Stop if VM dispatch loop -> log opcode trace"]
  B -->|"ELF or PE, native code"| D["2-5 min: strings -n 6"]
  D --> E{"Signals?"}
  E -->|"UPX! marker, few imports, odd section names"| F["Packed: upx -d. If refused, break after stub, dump memory"]
  E -->|"Message strings and strcmp/memcmp imports"| G["5-8 min: ltrace + strace with test input"]
  E -->|"No message strings, secret decoded at runtime"| H["gdb: break after decode loop, x/s the buffer"]
  G --> I{"ltrace result?"}
  I -->|"Compare args in the clear"| J["Reimplement: the flag is the input or is derived trivially"]
  I -->|"ptrace returns -1 or timing flags"| K["Anti-debug: bypass via catch syscall ptrace or LD_PRELOAD, then rerun G"]
  I -->|"Nothing useful (static binary, custom loop)"| L["Ghidra xref from verdict string, then gdb trace"]
  L --> M{"Check is invertible or solvable?"}
  M -->|"XOR/add/rotate/table, or small constraints"| J
  M -->|"Hash or large nonlinear state, no oracle"| N["Park the challenge"]
```

### First-Principles Mechanism & Misconceptions

**Why cost ordering works.** Every technique costs two things: setup time and the chance of a dead end. Cheap tools answer a binary question ("is the secret visible?") in seconds. Expensive tools answer broad questions ("what does all of this code do?") in hours. You want the narrow answer first, because a *yes* skips the expensive step entirely.

**Why each technique needs a stop condition.** Without one, a failed tool still looks like progress. You keep reading pseudo-C and each function seems nearly meaningful. A stop condition is a pre-committed observation, made while calm, that says "this path is dead".

> [!question] Misconception Refutation: Predict → Refute → Repair  
> **Predict.** Someone says: "Ghidra shows everything, so using it first can't lose anything." Predict what goes wrong on the IOLI crackme0x00 path.
>
> > [!check]- Answer & Why  
> > **Refute.** It loses time, not information. On this binary, `ltrace` (about 1 minute) already prints the expected string. The decompiler would show the same string after analysis and reading, plus type and size noise you then have to distrust (ch05.it04).  
> > **The failed hypothesis.** "The password is computed, so I must read the code." The evidence that kills it is a single `ltrace` line with both `strcmp` operands in the clear.  
> > **Repair.** Order by cost and let the artifact choose the next tool. A powerful tool belongs *after* the cheap oracles have failed. This is the failed path of spending two hours in a decompiler on a binary `ltrace` solves in 30 seconds.

**Boundary conditions where the cheap tool fails:**

- **Statically linked binary:** `ltrace` hooks the PLT, and a static binary has none, so it prints almost nothing. A silent `ltrace` here is not evidence of "no check", only of a blind tool.
- **Custom compare loop:** a hand-written per-byte loop never calls `strcmp`. Move to gdb or Ghidra.
- **Anti-debug:** `ltrace` and `strace` use `ptrace`, so a `PTRACE_TRACEME` self-check fails under them (ch06.it04). Look for `ptrace(...)` returning `-1` in `strace`.

#### Per-technique stop-and-re-triage conditions

Timeboxes are for a novice and are upper bounds.

| Technique | Fires on | Timebox | Stop and re-triage if |
| --- | --- | --- | --- |
| `strings -n 6` | any native binary | 3 min | very few strings, a `UPX!` marker, or no message strings |
| `ltrace` | dynamic ELF with compare imports | 5 min | no input-derived compare after 2 different inputs; binary is static; `ptrace` fails |
| `strace` | any ELF | 3 min | no `read` of your input (it uses a file or argv) |
| `upx -d` | UPX markers | 10 min | `upx -d` refuses (header modified) → manual unpack |
| gdb break at compare | stripped or custom loop | 15 min | expected bytes only appear after a decode loop → break after it |
| Ghidra xref | message strings present | 20 min | no xref to the string, or the decompiler contradicts your trace → trust the trace |
| bytecode tool | `file` names a runtime | 10 min | names are obfuscated or a dispatch loop appears → log the opcode trace |
| solver (BitVec model) | tedious but invertible check | 20 min | model includes a hash or nonlinear state → stop |
| bypass (patch/`LD_PRELOAD`) | anti-debug, or flag printed on success | 10 min | the flag is derived from your input, so a bypass won't produce it |

#### Choosing: reimplement, bypass or abandon

| Choose | When | Why |
| --- | --- | --- |
| **Reimplement** | the flag *is* the input that passes, or is derived invertibly from it | you need the correct input value, and writing the inverse and checking it against the binary proves it |
| **Bypass** | the program prints or decrypts the flag itself once past a gate (anti-debug, a date check) | patching the gate costs less than inverting what follows |
| **Abandon (park)** | the only route is a hash or large nonlinear state with no oracle, or you've spent 2× a technique's timebox with no new evidence | in jeopardy, an unsolved challenge costs only time; sinking more in is the loss |

> [!example] Worked decision: bypass versus reimplement  
> A bypass that flips `jz` to `jnz` gets you "Access granted". If the flag was the password you typed, you still don't have it, because the patched binary accepts *any* input. Bypass only wins when success *prints* the flag.

### Contrasting Cases

| Case | Signals | Next tool | Alternative rejected, and why |
| --- | --- | --- | --- |
| **A. IOLI crackme0x00** (public crackme set) | dynamic 32-bit ELF, message strings, `strcmp` import | `ltrace` | Ghidra first: costs 30+ min to learn what 1 min gives |
| **B. UPX-packed sample** (reproduce: `cp /bin/true /tmp/p && upx /tmp/p` in the container) | `strings` shows the UPX marker text; few imports | `upx -d`, then re-triage | `ltrace` on the packed file: it sees the stub's calls, not the real program (ch08.it01) |
| **C. ptrace self-check** (ch06.it04 pattern) | `strace` shows `ptrace(PTRACE_TRACEME)` returning `-1 EPERM` | bypass the check (`catch syscall ptrace` in gdb, or `LD_PRELOAD`), then retry the oracle | reading the whole binary: the check is one syscall, found in seconds from the trace |
| **D. Bytecode** (`file` says compiled Java class or Python byte-compiled) | runtime named in `file` output | `javap`+CFR, `python dis` | native-code gdb: you'd trace the VM, not the program (ch08.it04) |
| **Non-example** | **statically linked** stripped ELF | `ltrace` gives nothing | the right tool under the wrong precondition. Re-triage to gdb with `catch syscall read` |

> [!question] Failed-path check  
> In Case C, the learner ran `ltrace` and got an early "debugger detected" exit. They concluded the binary is "too protected" and parked it. What did they misread?
>
> > [!check]- Answer & Why  
> > They treated a **tool failure** as **artifact difficulty**. The exit is the anti-debug check firing, and it is the cheapest piece of the challenge to defeat. Re-triage means asking "which of my tools did the binary notice?" rather than "is this too hard?".

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back, state Rule 1 and say why a silent `ltrace` on a static binary does not mean "no comparison exists".
>
> > [!check]- Answer & Why  
> > Rule 1: order techniques by increasing cost, and let each result choose the next. `ltrace` works by hooking calls routed through the PLT. A static binary has no PLT entries, so nothing triggers the hook. The silence reflects the tool's blind spot, not the artifact's behaviour.

> [!question] 2. Discrimination: five signal profiles  
> These profiles are *archetypes* built from the signals above, not captures. For each, name the next tool, a stop condition, and one alternative you reject.
>
> 1. `file`: dynamic ELF, not stripped. `strings`: "Enter key:", "OK", "Wrong". `ltrace`: `strcmp(<input>, <string>)`.
> 2. `file`: statically linked, stripped. `strings`: very few strings, one containing UPX text.
> 3. `file`: dynamic ELF. `ltrace`: exits at once. `strace`: `ptrace(PTRACE_TRACEME)` returning `-1`.
> 4. `file`: "compiled Java class data".
> 5. `file`: dynamic ELF. `strings` shows "Correct!". `ltrace` shows only `fgets` and `puts`, no compare call.
>
> > [!check]- Answer & Why
> >
> > 1. `ltrace` already did it, so reimplement/enter the string. Reject Ghidra: the secret is visible. Stop if the string fails (then check for a transform on your input first).
> > 2. `upx -d`; stop if it refuses, then manual unpack by dumping after the stub. Reject `ltrace`: it sees the stub only.
> > 3. Bypass `ptrace` (`catch syscall ptrace`, set `rax`), then rerun `ltrace`. Stop if timing checks flag single-stepping. Reject full static reading: it's one syscall.
> > 4. `javap`/CFR decompile (free). Stop if names are obfuscated or a dispatch loop appears, then log the opcode trace. Reject native gdb: you'd trace the JVM.
> > 5. A custom compare loop. Take the xref from "Correct!" up to the verdict branch, then trace in gdb. Reject more `ltrace`: it has no compare call to show. Stop if the xref list is empty (the string is built at runtime), then break after the decode loop.

> [!question] 3. Novel transfer  
> A new unseen ELF is dynamic, and `ltrace` shows `memcmp(<your 8 bytes>, <8 bytes>, 8)` where the second operand does not match anything in `strings`. Which tool is next, and does your plan reimplement or bypass?
>
> > [!check]- Answer & Why  
> > `ltrace` printed the expected bytes (shown escaped), so you already hold the comparand. `strings` misses them because they aren't printable text. Next: check whether they are the answer directly or the *output* of a per-byte transform on the input. If the bytes are exactly what you must type, reimplement. If the expected array differs from the printed verdict logic, break just before the compare and read both with `x/8xb`. Don't open the decompiler yet.

> [!question] 4. Spiral link (ch06.it04 and ch01.it03)  
> Why does `strace` show a different `ptrace` result from running the binary without it, and what does that imply for your triage order?
>
> > [!check]- Answer & Why  
> > A process can be traced by only one tracer. `strace` is that tracer, so a `PTRACE_TRACEME` call inside the binary fails with `-1`. Your *own triage tools* can trip anti-debug checks. Run the binary once with no tracer to see its true behaviour before you read a traced failure as "the check is hard".

### Retention Anchors

- **Primitive:** triage ordering = cost ascending (`file` → `strings` → `ltrace`/`strace` → gdb/Ghidra → solver).
- **Causal edge:** artifact signals → technique → result → either the next technique or re-triage.
- **Causal edge:** a tool's blind spot (static binary, packed stub, tracer collision) yields silence, and silence is not evidence.
- **Primitive:** reimplement when the flag is the input; bypass when success prints the flag; abandon when a hash or no oracle remains, or 2× timebox passes with no new evidence.
- **Refuted misconception:** "the most powerful tool first is safest." The cheap oracle first is the faster path, as with `ltrace` solving crackme0x00 in about a minute against hours of decompiler reading.
- **Next:** ch09.it02, a guided capstone run on a retired binary.

## Guided Capstone: Full Pipeline on a Retired Binary

## Guided Capstone: Full Pipeline on a Retired Binary

### Advance Organizer

**Goal.** You will run the whole reverse-engineering pipeline once, on real retired challenge binaries, with a notebook and a hint ladder. You finish with a `validate()` function that agrees with the binary, and the flag your own copy prints.

**Prerequisites (one-line refreshers).**

- *ch09.it01, RE Triage Protocol:* in the first ten minutes, read the file's signals (type, stripped or not, packed or not), choose one toolchain, and set a timebox.
- *ch07.it04, Reimplement and Differential-Test the Check:* rewrite the check as your own function, then run it and the binary on many inputs. Any disagreement means you misunderstood something.

**When this applies.** You have an unseen executable, a pass/fail check somewhere inside it, and a clock.

**Three new ideas** (everything else is reused):

1. **The pipeline:** identify → interrogate → trace → slice → invert → reimplement.
2. **The notebook:** a running log of hypotheses, each paired with the test that could kill it.
3. **The hint ladder:** hints come in stages (artifact type, then method, then answer). Taking one costs you a notebook entry.

**Artifacts (both are retired picoCTF 2022 Reverse Engineering challenges, 300 points).** The competition ran March 15–29, 2022 and has ended, so nothing here is live. [github](https://github.com/HHousen/PicoCTF-2022)

| Role | Challenge | Pin this |
| --- | --- | --- |
| Worked example | `Bbbbloat` (challenge page: play.picoctf.org/practice/challenge/255) | `sha256sum` of your download |
| Guided capstone | `unpackme` (file `unpackme-upx`), found by name in the picoCTF practice gym | `sha256sum` before *and* after unpacking [scrapbox](https://scrapbox.io/cist-it/Bbbbloat) |

**Pin and verify.** Two published write-ups of `unpackme` report different unpacked file sizes (1006445 bytes vs 1002408 bytes) and different flag suffixes. So picoCTF hands out per-download builds. **Copy the method from write-ups, never the numbers or flags.** Your sha256 is your artifact's identity. [github](https://printn.github.io/posts/unpackme-picoctf)[ctftime](https://ctftime.org/writeup/32825)

```bash
# Base image: debian:bookworm (Debian 12)
# Packages: gdb binutils ltrace upx-ucl file python3
# Versions: [Unverified] I expect gdb 13.x, binutils 2.40, upx-ucl 3.96, python3 3.11 on bookworm.
#           Record yours: gdb --version; upx -V | head -1; python3 --version
docker run --rm -it -v "$PWD/chal:/chal" --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined debian:bookworm bash
apt-get update && apt-get install -y gdb binutils ltrace upx-ucl file python3
# Observed output: yours to record. (ptrace needs the two flags above inside Docker.)
# If `upx -d` later refuses your file: get a newer UPX from upstream (free, GPL) and label it as such.
```

**Timebox (novice planning budget, 3 hours total).**

| Stage | Budget | Stop and re-triage if… |
| --- | --- | --- |
| Identify | 10 min | you cannot say "packed / stripped / plain" |
| Interrogate | 20 min | no notebook entry names a hypothesis about the check |
| Trace | 45 min | you cannot point at the instruction that separates success from failure |
| Slice + invert | 45 min | you have not isolated what the compared value depends on |
| Reimplement + differential test | 40 min | `validate()` disagrees with the binary and you have no new hypothesis |
| Buffer | 20 min | — |

**Hard rule: at minute 30, if your notebook has no hypothesis about the check, stop.** Run the cheap oracles you skipped (`ltrace`, `strace`, a breakpoint at `scanf`), then take hint stage 1.

---

> [!question] Entry Prediction  
> You run `strings -n 8 ./target | grep picoCTF` and get nothing. A teammate says, "Then the flag isn't in the binary, move on." Give **two different reasons** the flag could still be recoverable from this file. Then name the **one observation** that tells the two reasons apart.

> [!check]- Answer & Why  
> **Reasons:** (1) The file is *packed*: compressed with a tool that unpacks itself at run time, so the real text is not visible on disk. (2) The flag is *encoded*: the file holds scrambled bytes, and the program unscrambles them only when the check passes. Both challenges in this unit turn out to use encoding, and `unpackme` uses packing as well.
>
> **Separating observation:** check the signals from triage: `file`, `readelf -S` (odd section names, few sections) and the file size. Then run the program under `ltrace` and `strace`. A packed file looks wrong *before* it runs (UPX leaves tell-tale section names). An encoded flag only shows up when you reach the success path.
>
> **Why the teammate is wrong:** `strings` shows only runs of printable bytes. Absence from `strings` tells you nothing about whether the program can *produce* the flag. Never let a negative from one cheap tool end a hypothesis.

---

### Conceptual Why + Worked Example

#### Why this order

Each stage is cheap and wide first, then expensive and narrow. Each produces the input the next one needs.

```mermaid
flowchart LR
  A["1 Identify<br/>file, readelf -S, sha256sum<br/>OUT: packed? stripped?"] --> B["2 Interrogate<br/>strings, ltrace, strace<br/>OUT: input channel, verdict message"]
  B --> C["3 Trace<br/>gdb: break at read, step to the cmp/jz<br/>OUT: the verdict branch"]
  C --> D["4 Slice<br/>walk data-flow backward from the cmp<br/>OUT: what the compared value depends on"]
  D --> E["5 Invert<br/>undo the transform<br/>OUT: accepted input or decoded flag"]
  E --> F["6 Reimplement<br/>validate() + differential test<br/>OUT: proof you understand"]
  F -. "disagreement = new hypothesis" .-> C
  B -. "minute 30, no hypothesis" .-> G["Re-triage: run skipped oracles, take hint 1"]
  G --> B
```

Skipping ahead fails predictably. If you open the decompiler at minute 2, you have no question to ask it. If you reimplement before slicing, you copy filler code that never touched the verdict.

#### The notebook

One row per hypothesis, written **before** the test. "Killed" is a result, not a failure.

| Time | Hypothesis | Test that could falsify it | Result | Status |
| --- | --- | --- | --- | --- |

#### The hint ladder

| Stage | What it gives | What you must write before taking it |
| --- | --- | --- |
| 1 Artifact type | What kind of thing this is | Your current best guess, and what you already ran |
| 2 Method | Which technique to apply | The observation you *expect* that technique to produce |
| 3 Answer | The result | Your own derivation of it, from your own trace |

> **Misconception corrected: "following hints is the same as solving."** A hint you cannot re-derive is borrowed knowledge. You have solved a step only when you can state the observation that would have proved the step *wrong*. If you took stage 2 and cannot say what it would have shown, log the step as **unowned** and redo it.

#### Worked example: `Bbbbloat` (retired, public)

**Step 1: Identify.** Run `file bbbbloat` and `sha256sum bbbbloat`.

- **Trigger:** any unseen file.
- **Observed:** a published session found the binary stripped, meaning its function names were removed. Record your own `file` line. [scrapbox](https://scrapbox.io/cist-it/Bbbbloat)
- **Rejected:** opening Ghidra now. You have no hypothesis yet, so you would not know what to look for.

**Step 2: Interrogate.** Run `strings` and `ltrace`.

- **Observed (published):** `strings` showed no flag. A library-call trace showed a `printf`, then `__isoc99_scanf` (the C function that reads a formatted value), then `puts` with the failure message when the input was wrong. The prompt reads "What's my favorite number?". [scrapbox](https://scrapbox.io/cist-it/Bbbbloat)
- **Why `%d` is missing from `strings`:** the format string `%d` is 2 characters long, and `strings` defaults to a 4-character minimum. This is the "what it cannot see" lesson from triage.
- **Decision:** the input is read as a number, and no `strcmp` appears. So the verdict is *not* a library string comparison. It lives in the program's own code. Hypothesis H1 below dies here.

| Time | Hypothesis | Test that could falsify it | Result | Status |
| --- | --- | --- | --- | --- |
| 0:12 | H1: input is compared to a secret with `strcmp` | `ltrace` shows `strcmp` args | no `strcmp` in trace | **killed** |
| 0:15 | H2: check is a number compare inside `main` | break after `scanf`, read the next `cmp` | see Step 3 | open |

**Step 3: Trace (read the instructions before any decompiler).** Break at `main`, step to just after `scanf`. In a stripped binary you find `main` from the call chain above `scanf`, or from `_start` (its first argument to `__libc_start_main` is the address of `main`). Compare the verdict region, quoted from the published session; your addresses will differ:

```asm
; Syntax: Intel (set disassembly-flavor intel). Source: published session (Debian-family gdb, PIE base 0x555555554000)
0x5555555554c8: mov eax, DWORD PTR [rbp-0x40]
0x5555555554cb: cmp eax, 0x86187
0x5555555554d0: jne 0x555555555583
```

Line by line:

1. `mov eax, [rbp-0x40]` loads 4 bytes from a stack slot 0x40 bytes below the frame base into `eax`, the lower half of `rax`. The session found this slot is the address given to `scanf` as its second argument, so `eax` now holds *the number you typed*.
2. `cmp eax, 0x86187` subtracts without saving the result and only sets flags. `0x86187` is an *immediate*, a number written inside the instruction. `ZF` (zero flag) becomes 1 exactly when the two are equal.
3. `jne` means "jump if not equal", that is, if `ZF` is 0. The session found its target is the `puts` that prints the failure message. So **falling through** (equal) leads to the success path, which uses `fputs`.

This is the verdict branch. H2 is confirmed: the whole check is `typed number == 0x86187`.

**Step 4: Slice.** The session noticed many instructions between `scanf` and the compare that never touch the input slot, and suspected they were padding (the challenge name is the joke). A *backward slice* starts at the compared register and follows only the writes that feed it: `eax` ← `[rbp-0x40]` ← `scanf`'s buffer. Everything else is filler you may skip. *Rejected:* reading top to bottom, which spends your timebox on decoys. [scrapbox](https://scrapbox.io/cist-it/Bbbbloat)

**Step 5: Decompiler as cross-check.** Ghidra's pseudo-C for this binary: `if (local_48 == 0x86187)` on the success side, calling a helper then `fputs`, else `puts("Sorry, that's not it!")`. The two write-ups name the slot differently (`[rbp-0x40]` vs `local_48`) because they were different downloads. **Match the shape, not the numbers.** [ctftime](https://ctftime.org/writeup/32824)

**Step 6: Invert, reimplement.** There is nothing to invert; the immediate is the answer: `0x86187` = `549255` (confirmed by Python). Your `validate(n)` is `n == 549255`. Run it against the real binary:

```bash
# Base image: debian:bookworm; python3 from apt. Run next to your ./bbbbloat
python3 - <<'EOF'
import subprocess
def binary_says_yes(n):
    out = subprocess.run(["./bbbbloat"], input=f"{n}\n", capture_output=True,
                         text=True, timeout=5).stdout
    return "Sorry, that's not it!" not in out
def validate(n): return n == 549255
for n in [0, 1, 549254, 549255, 549256, -549255, 549255 + 2**32]:
    print(n, validate(n), binary_says_yes(n))
EOF
# Observed: yours to record. Any row where the last two columns differ is a bug in YOUR model.
```

> **Decision recorded: reimplement or bypass?** Reimplement is trivial here, and the binary prints its own flag once you type the number. Rewriting the flag-decoding helper would be wasted time. **Your flag differs from every write-up's.** That is expected.

#### Failed path (named for this unit)

**Wrong hypothesis H3:** "The success-path constants shown by the decompiler *are* the flag text." Published `Bbbbloat` pseudo-C has the constant `local_20 = 0x4e603234363266`. Written as bytes in memory order (little-endian: lowest byte first), that is `66 32 36 34 32 60 4e`, or `f2642\`N`. **Test that could falsify it:** a flag ends with` }`(0x7d). The last byte here is`N` (0x4e).  
**Result:** fails, so H3 is **killed**. The bytes are encoded.  
**Misconception corrected:** committing to "I found the data, so I'm done" without a test that could say no. [ctftime](https://ctftime.org/writeup/32824)

---

### Faded Example

**Guided capstone artifact: `unpackme-upx`.** You have not seen it. Work in your notebook first. Open hints only after writing your pre-hint entry. Every answer block below also names the observation you should have made yourself.

> [!question] Step F1: Identify.   
> You have `unpackme-upx`. `strings -n 8` shows almost nothing readable, and the file is small for a program that prints text. Write down (a) your hypothesis, (b) the test, and (c) the tool you would try. Do this **before** opening a hint.

> [!tip]- Hint 1 (artifact type)  
> The challenge name ends in a tool's name, and that tool is a *packer*, a program that compresses an executable and wraps it in a small stub that decompresses it in memory on launch.

> [!tip]- Hint 2 (method)  
> That packer has a free, open-source unpacker mode. Run it on a **copy** of the file.

> [!check]- Answer & Why  
> **Hypothesis:** packed with UPX. **Test:** the unpacker either succeeds or refuses; `readelf -S` should show UPX-style section names rather than ordinary `.text`/`.rodata`. **Do:**
>
> 
>
```bash
# Base image: debian:bookworm, package upx-ucl (version: record yours)
cp unpackme-upx work.elf && sha256sum unpackme-upx work.elf
upx -d work.elf && file work.elf && sha256sum work.elf
```
>
> **Published observation (UPX 4.2.2, one build):** the output reported 1006445 bytes from 379188, a 37.68% ratio, format linux/amd64, "Unpacked 1 file." Your sizes may differ. **Why unpack first:** compressed bytes are high-entropy noise; static analysis of them is useless until the stub's work is undone. **If `upx -d` fails** (modified UPX): stop. That is a manual-unpack case (find the original entry point, dump memory after the stub runs). Re-triage rather than burning the clock. [github](https://printn.github.io/posts/unpackme-picoctf)

> [!question] Step F2: Interrogate + hypothesis.   
> Run the unpacked copy once with a wrong number. It prints the prompt "What's my favorite number?" and, for a wrong guess, "Sorry, that's not it!" From `Bbbbloat`, write the hypothesis you will test next and the observation that would kill it.

> [!check]- Answer & Why  
> **Hypothesis:** the verdict is `cmp <4-byte int>, <immediate>` after a `scanf("%d")`, with `jne` to the failure message. **Killer:** `ltrace` showing a `strcmp` (kills the "number" idea), or a compare against a *register* instead of a constant (the constant is computed, so slice backward further). **Why it is a hypothesis and not a guess:** it names an observation that can refute it.

> [!question] Step F3: Trace, then slice.   
> Break just after `scanf` returns. Find the instruction that separates success from failure and write the three lines you expect, annotated line by line like the `Bbbbloat` trace. Only afterwards compare with the decompiler.

> [!tip]- Hint 2 (method)  
> Same shape as `Bbbbloat`: one `mov` from a stack slot, one `cmp` against an immediate, one conditional jump. Read the immediate in hex, then convert to decimal.

> [!check]- Answer & Why  
> **Your trace should contain:** a `mov eax, [rbp-X]`, a `cmp eax, IMM`, and a `jne FAIL` or `jz`/`je`, whose target prints the failure message. (`[Inference]` that your build matches this shape; your own trace is the evidence.) **Cross-check (published Ghidra pseudo-C):** the success branch is `local_44 == 0xb83cb`. `0xb83cb` = `754635` (confirmed by Python). **Why trace first:** the decompiler can show a wrong type or merged variable; your annotated instructions are the primary evidence. The pseudo-C is derived from them, not the reverse. [github](https://printn.github.io/posts/unpackme-picoctf)

> [!question] Step F4: Invert the flag production.   
> The success branch passes five stack constants to a function the decompiler named `rotate_encrypt`, then prints the result. Published constants, in memory order (little-endian), are:  
> `0x4c75257240343a41`, `0x30623e306b6d4146`, `0x6865666430486637`, `0x36636433` (4 bytes), `0x4e` stored as 2 bytes.  
> (a) Turn the first constant into bytes. (b) Test whether it is plaintext. (c) Using the known flag prefix `picoCTF{`, determine the transform. Your own build's constants may differ.

> [!tip]- Hint 1 (artifact type)  
> The name says *rotate*: each printable character is shifted by a fixed amount within the printable ASCII range (33 to 126, that is 94 symbols), wrapping around.

> [!tip]- Hint 2 (method)  
> One known pair fixes the shift: the first encoded byte must decode to `p`. Then test the shift on the other seven bytes; if any fails, the hypothesis is dead.

> [!check]- Answer & Why  
> **(a)** `0x4c75257240343a41` → bytes `41 3a 34 40 72 25 75 4c` → `A:4@r%uL`. **(b)** Plaintext hypothesis fails: it does not start with `picoCTF{`. (Failed-path logic again: a test that could say no said no.) **(c)** `A` is 65 and `p` is 112. In the 94-symbol range, 65 − 33 = 32 and 112 − 33 = 79, a shift of 47. Check it on the other seven bytes: all land on `icoCTF{`. This is a one-parameter keyspace (94 candidates), so brute force with the `picoCTF{` predicate would also find it. Because 47 + 47 = 94, applying the same shift twice returns the original. This is the "ROT47" family, so encode and decode are the same function.

> [!question] Step F5: Reimplement and verify.   
> Fill the blank so that `decode()` reproduces the flag, and name the one printed check that shows the shift is self-inverse.

```python
# Base image: debian:bookworm, python3. Pure function: output is identical across Python 3.x.
consts = [(0x4c75257240343a41, 8), (0x30623e306b6d4146, 8),
          (0x6865666430486637, 8), (0x36636433, 4), (0x4e, 2)]
blob = b"".join(v.to_bytes(n, "little") for v, n in consts)
def shift(c, k=47):
    return ___ if 33 <= c <= 126 else c     # <- fill this in
def decode(b): return bytes(shift(c) for c in b)
print(decode(blob))
print(decode(decode(blob)) == blob)
def validate(n): return n == 754635
```

> [!check]- Answer & Why  
> **Blank:** `33 + ((c - 33 + k) % 94)`. **Observed** (Python 3.12.3, scratch Ubuntu 24 sandbox; this is a pure function, so Debian 12's python3 prints the same): `b'picoCTF{up><_m3_f7w_5769b54e}\x00'` then `True`. The trailing `\x00` is the NUL terminator, the 2-byte store of `0x4e`: `}` then NUL. **Why `"little"`:** x86-64 stores the lowest byte at the lowest address, so the constant's byte order is reversed in memory. This flag matches one published write-up; a different download printed a different suffix, so **your** constants decode to **your** flag. Differential test: run `validate` and the binary over the Step-6 input list from `Bbbbloat`, and confirm only your confirmed number passes. [ctftime](https://ctftime.org/writeup/32825)

---

### Boundary Conditions & Failure Modes

| Symptom | What it means | Action (and stop condition) |
| --- | --- | --- |
| `upx -d` refuses | Modified or newer-format packing | Stop; this needs manual unpacking. Re-triage, then consider abandoning if >30 min |
| Compare is against a computed value, not a constant | Verdict depends on transforms upstream | Slice further back; if state grows to a hash-like mix, do not try to invert it by hand |
| No `strcmp` in `ltrace` | Not a library string check | Trace the program's own code (as in `Bbbbloat` Step 2) |
| Your constants differ from the write-up | Different build of the challenge | Keep the method; re-derive the shift from *your* bytes |
| `validate()` and binary disagree on edge input | Model is wrong, not the binary | New notebook row; do not "fix" the binary's output |
| You took hint 2 before writing a hypothesis | You are following, not solving | Mark the step *unowned*; redo it from your own trace |
| No hypothesis at minute 30 | Triage stalled | Run skipped oracles (`ltrace`, `strace`, breakpoint at `scanf`), then hint 1 |

> [!warning] Edge cases are part of the model.  
> `scanf("%d")` reads *decimal* into a 32-bit signed int. Hex-looking text, negative numbers, and values larger than 32 bits can behave differently from your `n == K`. Predict, then record the binary's real answer. Do not assume.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (close the hints).   
> Using only your notebook for `unpackme`, write the `validate()` function and a **six-input differential test list**. Each input must target a different way your model could be wrong. State what each one tests, and write down your *predicted* binary behaviour before running it.

> [!check]- Answer & Why  
> `validate(n)` is `n == 754635`. Suggested inputs:
>
> 1. `754635`: the expected pass.
> 2. `754634` and `754636`: off-by-one on either side (catches a misread constant).
> 3. `-754635`: sign handling.
> 4. `754635 + 2**32`: 32-bit wrap. Predict whether the binary treats it as out of range; `[Unverified]` until you run it, because overflow in `%d` is not something to assume.
> 5. `0xb83cb` as text: `%d` reads decimal, so I would predict it parses as `0` and fails (confirm by running it).
> 6. An empty line or non-numeric text: what the binary does when `scanf` reads nothing.
>
> **Why six different tests:** passing on the same kind of input six times proves nothing. A differential test earns its value from *distinct* hypotheses about where the model could break.

> [!question] Transfer (novel case, different binary).   
> Back to `Bbbbloat`. Its published pseudo-C contains the constant `0x4e603234363266`, the last in a run of locals. You have **not** been told how it is encoded. Using only what you learned in F4, hypothesise a transform, state a test that could falsify it, and decode the constant.

> [!check]- Answer & Why  
> **Bytes (little-endian):** `66 32 36 34 32 60 4e` = `` f2642`N ``. **Hypothesis:** same rotation family as `unpackme`. **Falsifying test:** the last byte `N` must decode to `}`, since flags end with it. Under the 47 shift: `N`(78) → 78 − 33 = 45; 45 + 47 = 92 < 94, so 92 + 33 = 125 = `}` ✓. **Full decode (confirmed by Python):** `7aeca1}`. **Cross-check:** the published `Bbbbloat` flag from the ctftime write-up ends in the same `7aeca1}`. **Honest limit:** this confirms only the tail constant. `[Unverified]` that the helper function is ROT47 for the *whole* flag, and the rest of your build's constants differ anyway. **Why it transfers:** unfamiliar bytes plus a known format constraint gives you a one-byte test that can kill the hypothesis before you decode anything else. [ctftime](https://ctftime.org/writeup/32824)

---

### Retention Anchors

**Decision triggers (recognition before recall).**

| You see… | Do… | Not… |
| --- | --- | --- |
| Few strings, small file, odd section names | Try the known unpacker on a copy | Disassemble compressed bytes |
| `scanf` then no `strcmp` in `ltrace` | Trace the program's own compare | Keep hunting for a string oracle |
| Constants in memory that don't start with the flag prefix | Test a transform against the prefix byte | Declare them plaintext |
| `cmp reg, immediate` after reading input | Convert the immediate, test it | Rewrite unrelated filler code |
| Minute 30, no hypothesis | Run skipped oracles, take hint 1 | Open more tools |

**Invariants.**

- Every hypothesis in the notebook has a test that could kill it, written before running it.
- The annotated trace is the evidence; pseudo-C is a cross-check.
- A hint you cannot re-derive from your own observation is not yet *yours*.
- Copy the method from a write-up, never its numbers or flags.

**Error traps.**

- Treating "not in `strings`" as "not in the binary".
- Skipping the 32-bit signed edge cases in the differential test.
- Reimplementing filler code that never touched the verdict.
- Believing hint-following equals solving.

**Next unit:** ch09.it03, an unseen binary where you decide the order yourself.

## Unaided Cold-Start on an Unseen Binary

## Unaided Cold-Start on an Unseen Binary

### Advance Organizer

**Goal.** You get a binary you have never seen and no prompts. Within 3 hours you reconstruct its flag-checking logic well enough to reimplement the check or bypass it. Then you write a post-mortem that says where the time went.

**Refresher (ch09.it02).** You ran the full pipeline (identify, interrogate, trace, slice, invert, reimplement) on a retired binary while a guide prompted each step. Here every prompt is removed.

**When this applies.** The artifact's provenance is unknown, the verdict logic is hidden, and a clock is running.

**New ideas (three):**

1. Unassisted end-to-end execution.
2. The post-mortem.
3. The evidence-based write-up of the check's behaviour.

Everything else is reused. The timebox rules come from ch09.it01, and the pipeline comes from ch09.it02.

**Rules of the run.**

- Allowed: your own notebook, man pages, tool documentation, and your earlier units.
- Not allowed: public writeups of the held-out binary, and anyone's help.
- The sealed hint ladder stays sealed until the hard stop. Its stages are artifact-type hint, then method hint, then answer.
- Clock: **3:00 hard stop.** The post-mortem (about 30 more minutes) is written either way.

> [!warning] Provenance of this unit  
> I did not execute any command below while preparing it. I therefore print **no** tool output. Each command block names its base image and packages, and says "Observed output: yours to record". The only facts about the worked-example binary come from public writeups, cited where used. Anything I derived myself is tagged `[Inference]`.

> [!question] Entry Prediction  
> You have a never-seen 64-bit Linux executable that reads a flag from stdin. Your last three wins came from `strings` and `ltrace`. Predict three things:  
> (a) what your first 15 minutes should produce;  
> (b) what happens if you skip straight to `ltrace` because "it looks like a crackme";  
> (c) at 2:55 you have three killed hypotheses and no flag. Did the method fail?

> [!check]- Answer & Why  
> (a) The first 15 minutes produce a **classification** and a **dated notebook**, not a flag. The classification covers file type, stripped or not, linked how, whether packing signals are present, and the input channel. Every later choice depends on it, which is the "triage fork" you already know.  
> (b) On this kind of binary the shortcut is a trap. If the program checks one character at a time through a function and never does a whole-string compare, `ltrace` has no `strcmp` to show. Without a stop condition, the next hour goes to re-running the same oracle. This is the "looked familiar" failure path.  
> (c) No. The method's outputs are *evidence-backed eliminations* and a *write-up*. Three hypotheses killed with logged evidence is a successful run of the method, and it is exactly what the post-mortem consumes. Failing to finish measures the binary, your speed, or your triage. It does not measure whether the method works.

---

### Conceptual Why + Worked Example

#### Why the protocol works

Three artifacts make an unaided run reliable:

- **The clock** forces a re-triage at fixed checkpoints, so one bad idea cannot eat the afternoon.
- **The notebook** stores a *prediction* before each test. A test that confirms nothing then still kills something.
- **Evidence IDs** (E1, E2, …) tie every later claim in the write-up to something you observed.

```mermaid
flowchart TD
  A["Clock starts: hash the file, mount read-only"] --> B["Triage: file, readelf -S, strings, ltrace, strace"]
  B --> C{"Artifact class?"}
  C -->|"native ELF"| D["Find the verdict branch"]
  C -->|"bytecode"| E["Per-runtime decompiler"]
  C -->|"packed or runtime-built secret"| F["Unpack or dump after the decode"]
  D --> G["Annotated trace, then slice back to the input buffer"]
  E --> G
  F --> G
  G --> H["Write hypothesis + a prediction in the notebook"]
  H --> I["Cheapest test"]
  I -->|"prediction holds"| J["Invert or patch, then differential test"]
  I -->|"prediction fails"| K["Log killed hypothesis + evidence"]
  K --> H
  J --> L["Clock checkpoint: reimplement, bypass, or abandon"]
  L --> M["Post-mortem written either way"]
```

#### Setup (do this before the clock starts)

**Base image:** `debian:bookworm` (Debian 12). **Packages:** `binutils file gdb ltrace strace xxd python3`; `upx-ucl` and `python3-z3` are optional. Ghidra runs on your host (free, Apache-2.0, needs JDK 17+, pin 11.x).

```dockerfile
FROM debian:bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils file gdb ltrace strace xxd python3 python3-z3 upx-ucl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t re-cold .
docker run --rm -it --network none --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD/chal:/chal:ro" re-cold bash
# inside: work on a copy; the mount stays read-only
mkdir /work && cp /chal/* /work/ && cd /work && chmod +x ./*
sha256sum /chal/*
dpkg-query -W gdb binutils ltrace strace file xxd python3
```

Observed output: yours to record as E0 (digest and package versions). `--network none` keeps an unknown binary off the network. The two `docker run` flags let gdb attach to a process inside the container. Without them gdb commonly warns that it cannot disable address randomization.

#### Worked example: CSAW Quals 2019 `beleaf` (retired)

A public archive lists this as a 50-point task tagged *reverse* in CSAW CTF Qualification Round 2019. A study blog links the source at github.com/osirislab/CSAW-CTF-2019-Quals, under rev/beleaf. This is **not** your held-out binary. It shows the run you will do unaided, with the decisions visible. [ctftime](https://ctftime.org/task/9208)[github](https://sigchill.github.io/study_blog/ctfs/beleaf-csaw19-ctf)

**Step 1: Triage (target 0:00–0:15).** Run these in the container.

```bash
file beleaf
readelf -S beleaf | head -40
strings -n 6 beleaf | head -60
ltrace ./beleaf < /dev/null ; echo $?
strace -f ./beleaf < /dev/null 2>&1 | tail -20
```

Observed output: yours to record as E1–E5. **Before running, write predictions.** Here are mine, each with its source:

- **P1:** ELF with a low address range. Both public walkthroughs quote addresses like `0x8e0` and `0x201020`, which is what an unrelocated PIE image looks like `[Inference]`.
- **P2:** Imports include `puts`, `strlen`, a stdin reader, and `exit`, matching what the address walkthrough describes (strlen, a compare loop, puts of Incorrect!, exit). [ctftime](https://ctftime.org/writeup/16550)
- **P3:** Helper functions are unnamed. A writeup calls the checker `sub_7fa`, an auto-generated name, so the binary is probably stripped `[Inference]`. Expect `break main` to fail and file addresses to be needed. [ctftime](https://ctftime.org/writeup/16549)
- **P4:** No readable flag in `strings`. The lookup table is described as an array of 4-byte integers (`int32_t bst[300]`). ASCII values stored in 4 bytes, little-endian, leave three NUL bytes between letters, so `strings -n` cannot see them `[Inference]`. [ctftime](https://ctftime.org/writeup/16549)

*Rejected:* jumping to Ghidra without triage. You would not know whether P3 holds, so you could not tell a name you recovered from a name that was never there.

---

### Worked Example (continued): from verdict to reimplementation

**Step 2: Interrogate the verdict channel (target 0:15–0:30).** Run `./beleaf` with a wrong input, then `echo $?`. The public reconstruction has the failure path print "Incorrect!" and call exit(1), so predict status 1. The learner's own notes (E6) decide whether the *message* or the *status* is the verdict channel. [ctftime](https://ctftime.org/writeup/16550)

**Step 3: Anchor on the verdict (target 0:30–0:50).** Two equivalent routes are available. The Ghidra route is Defined Strings, then the xref of the failure message, then up to the deciding branch. The first writeup gives the message address as `puts(0xa7b)`. The gdb route follows. [github](https://cesena.github.io/2019/09/17/beleaf/)

**Base image:** `debian:bookworm`, `gdb`. Observed output: yours to record.

```bash
gdb -q ./beleaf
(gdb) set disassembly-flavor intel
(gdb) break puts
(gdb) run
#   type a wrong string; if the stop is not the verdict message, `continue`
(gdb) x/s $rdi
(gdb) x/gx $rsp
(gdb) info proc mappings
```

At the first instruction of `puts`, `rsp` points at the return address, which is where the failing `call` sits. Subtract the load base from `info proc mappings` and compare against the offsets in the table below. Allow a few bytes of difference, because the return address is *after* the call.

*Rejected:* reading from `_start` down to `main`. It works, but it takes about 20 minutes to reach a point the message xref reaches in two.

---

### Worked Example (continued): the annotated trace comes first

**Step 4: Annotate before you decompile (target 0:50–1:20).** The table pairs each address range with its meaning from a public walkthrough that was lifted by Binary Ninja. Its author warns that the ranges may not include every instruction of the described action. My predictions for the instruction shape are in the third column. Reproduce them with `objdump -d -M intel --start-address=0x8e0 --stop-address=0x9c0 beleaf` and edit them where the real instructions disagree. [ctftime](https://ctftime.org/writeup/16549)

| Offset range | Public-record meaning | Predicted instruction-level shape `[Inference]` |
| --- | --- | --- |
| `0x8e0..0x8ef` | the flag string is read from stdin into a stack buffer | a call to a stdin reader with `rdi`/`rsi` holding an address like `[rbp - N]`; after it returns, `x/s` on that slot shows what you typed |
| `0x8fb..0x912` | the length is taken with strlen and compared against 32 | `call strlen`, result in `rax` stored to a local slot, then `cmp …, 0x20`. `size_t` is unsigned, so expect `ja`/`jbe`, not `jg`/`jl`. A mismatch here is a finding |
| `0x92a`, `0x93e..0x94e` | counter `i` starts at 0; character `c = flag[i]` is loaded | a counter stored to a `[rbp - offset]` slot; a byte load at `[buffer + i]`. Sign- or zero-extension matters for high-bit characters |
| `0x950` | the checker is called on `c` | `c` in `edi`, result in `eax` |
| `0x955..0x97d` | the result is compared with `check_array[i]`, an array of 8-byte integers | an address of the form `[base + i*8]`, so the table's 8-byte element width shows up as a scale of 8 |
| `0x986..0x990`, `0x91b` | failure blocks: print "Incorrect!" then exit(1) | a call to `puts` and then a call to `exit` |
| `0x9b4` | the success message | the only `puts` reached when the loop finishes [ctftime.org +6](https://ctftime.org/writeup/16550) |

**Step 5: Only now, the decompiler.** Compare Ghidra's pseudo-C with your table and confirm that they agree. The first writeup records a typical error: the decompiler typed the table array wrongly, and the author had to re-parse it as 4-byte integers. This matches your annotation, which has an 8-byte array and a 4-byte one. When your trace and the decompiler disagree, the trace wins. [github](https://cesena.github.io/2019/09/17/beleaf/)

---

### Worked Example (continued): hypotheses, inversion, and the failed path

**Step 6: Slice back from the compare.** The left side of the compare depends on `flag[i]`, and the right side is constant data. If the left side can be inverted, you do not need the tree walk at all. You need only to know the function's *shape*: it walks an array, moving to `2i+1` when the character is smaller and `(i+1)*2` when larger, and returns the index where the character matched. That is a **table lookup**, so its inverse is a direct read: `flag[i] = table[expected[i]]`. It is an established kind of per-byte transform from earlier units. [github](https://cesena.github.io/2019/09/17/beleaf/)

**The failed path (the wrong hypothesis this unit corrects).** **H1: "the expected array is the flag under a per-byte XOR key."** One public writeup reports the first expected values as 1, 9, 11, 27 and states that value 1 corresponds to the letter 'f'. Assume the flag starts `flag{`. Only the 1 ↔ 'f' pairing is stated, and the rest is the hypothesis under test. Then: [github](https://sigchill.github.io/study_blog/ctfs/beleaf-csaw19-ctf)

| i | char | expected | char ⊕ expected |
| --- | --- | --- | --- |
| 0 | `f` = 0x66 | 0x01 | 0x67 |
| 1 | `l` = 0x6c | 0x09 | 0x65 |
| 2 | `a` = 0x61 | 0x0b | 0x6a |
| 3 | `g` = 0x67 | 0x1b | 0x7c |

A single XOR key would give one constant in the last column. It gives four different values, so H1 is dead. The first two rows kill it, which is under a minute of work once you have dumped four expected values. The same four values kill the other arithmetic guesses too (add a constant, index-dependent keys). That is the lesson, and the exit check asks you to do it yourself.

**Alternatives costed and rejected:**

| Option | Cost | Verdict |
| --- | --- | --- |
| Brute-force the whole input | $95^{33} \approx 10^{65}$ guesses | impossible by search-space size |
| Per-position oracle (count instructions per guess) | at most $33 \times 95 = 3135$ runs plus a gdb script | feasible, but about an hour of scripting for a novice; reading the loop is cheaper |
| Bypass (flip the verdict jump) | minutes | rejected. The program asks for the flag, so the task is to create an input (the flag) that prints "correct". A bypass changes the verdict without producing the string [github](https://cesena.github.io/2019/09/17/beleaf/) |

**Step 7: Reimplement and prove it.** Read the two arrays straight from the file. Take each array's section address and section offset from `readelf -S`, and compute `file_offset = vaddr - section_Addr + section_Off`. The writeup places the table at address `0x201020`. You must locate the expected array yourself. [ctftime](https://ctftime.org/writeup/16550)

**Base image:** `debian:bookworm`, `python3`. Observed output: yours to record.

```python
import struct, sys
elf = open(sys.argv[1], "rb").read()
bst_off, exp_off, n = (int(x, 0) for x in sys.argv[2:5])
exp = struct.unpack_from(f"<{n}q", elf, exp_off)               # 8-byte signed, little-endian
chars = [struct.unpack_from("<i", elf, bst_off + 4*j)[0] for j in exp]   # 4-byte table reads
print(bytes(chars))   # raises ValueError if any entry is -1 or > 255: a built-in sanity check
```

Then run differential tests. Feed the candidate with `printf '%s\n' "$CAND'' | ./beleaf`. Also feed mutants: flip one character at positions 0, 16 and 32, drop the last character, and append one. Record the verdict message and `echo $?` for each in the notebook.

**A source disagreement worth testing.** One writeup says the length gate is exactly 0x21 = 33. Another reconstructs it as `len > 0x20`. The "append one character" mutant is the experiment that separates them, and only the binary can settle it. Both sources cannot be trusted to the byte, so you test. [github](https://cesena.github.io/2019/09/17/beleaf/)[ctftime](https://ctftime.org/writeup/16550)

---

### Worked Example (continued): the model post-mortem

A post-mortem is a table, not an apology. Sketch for a run of this binary, where **target** times are my schedule rather than measurements:

| Block | Target | Actual | Technique chosen | Better choice? |
| --- | --- | --- | --- | --- |
| Triage | 0:15 | *(yours)* | five-command sweep | n/a |
| Verdict branch | 0:50 | *(yours)* | message xref | gdb `break puts` as a cross-check |
| Slice | 1:20 | *(yours)* | address-range table | n/a |
| Invert | 1:50 | *(yours)* | table read | the oracle: costlier |

| Hypothesis | Evidence that killed it | Minutes spent | Cheaper test that would have killed it |
| --- | --- | --- | --- |
| H1: XOR key on expected values | four differing key bytes (0x67, 0x65, 0x6a, 0x7c) | *(yours)* | two values and the flag-format prior |
| H0: `ltrace` will show the compare | no whole-string `strcmp` in the described loop `[Inference]; not run here` | *(yours)* | read the loop shape before choosing the oracle |

**Evidence-based write-up (skeleton).** Each sentence carries an evidence ID.

- Input arrives on stdin (E2).
- A length gate runs before the loop (E7).
- Each character goes through a lookup (E9).
- Each result is compared with an 8-byte constant array (E10).
- The first failure ends the program with status 1 (E6).
- My reimplementation agrees with the binary on N of N tests (E12).

---

### Faded Example

**Case: picoCTF 2022 "Fresh Java"** (retired; 200 points). Public record: a Java program run as `java KeygenMe`, which asks for a key and prints "Valid key" on success. One solver decompiled it to text, extracted the single-quoted characters, reversed their order, and verified with the program. [github](https://hhyleung.github.io/writeups/picoctf-2022-reverse)[github](https://hhyleung.github.io/writeups/picoctf-2022-reverse)

Steps 1 and 2 are given. You fill the rest.

1. **Triage signal.** `file` on the class file reports Java class data and `strings` shows readable method names `[Inference]`. Bytecode, not machine code: the trace is of the VM's instructions.
2. **Tool.** `javap -c` shows raw bytecode. CFR or jadx (free) give decompiled source, and decompilers are far more accurate on bytecode.
3. **Blank A.** What shape do you search the decompiled text for, and which shell tool extracts it?
4. **Blank B.** The extracted characters are in source order. What must you check before submitting?
5. **Blank C.** Name one wrong hypothesis carried over from native ELF triage, and the evidence that kills it quickly.
6. **Blank D.** What is your proof of understanding?

> [!question]  
> Fill blanks A–D in your own words before opening the answer.

> [!check]- Answer & Why  
> **A.** Look for character literals compared to key positions, and extract them with a pipeline of the kind the solver used (`grep` for the quote character, then `cut`). The structure of a keygen-style check is one comparison per key position, so literals are the data.  
> **B.** Check the *order*. Source order is not key order. The solver reversed the characters, so that ordering was a discovery and not an assumption. Verify by running `java KeygenMe` on your reconstruction and seeing the success message.  
> **C.** "`ltrace` the program to find a `strcmp`." You would see the JVM starting and many syscalls, while the check runs inside the VM and never as a visible libc compare `[Inference]`. The kill is a 2-minute run that shows no useful `strcmp` argument.  
> **D.** Differential testing: your key accepted, plus one-character mutants rejected, plus a length edge case.

---

### Boundary Conditions & Failure Modes

| Signal in your notebook | What it means | Re-triage to |
| --- | --- | --- |
| few imports, high-entropy section, odd section names | probably packed | `upx -d` if it is UPX; otherwise run to the original entry point and dump memory |
| no strings, empty xrefs for the messages | secret built or decoded at runtime | break after the decode loop, then `x/s` or dump |
| `strace` shows `ptrace(PTRACE_TRACEME)` failing under gdb | anti-debug check | `catch syscall ptrace` and set `rax`, or an `LD_PRELOAD` shim |
| behaviour changes when you single-step; `rdtsc` or `clock` calls | timing check | stop stepping; use breakpoints only |
| `file` says bytecode, or a dispatch loop dominates the trace | a VM is interpreting | log the (opcode, operand) trace and reduce it to a short Python function |
| compare operands come from hashes or large nonlinear state | a solver will not invert it | sanity-check your model; if it stays hard, consider abandoning |
| `ltrace`/`strace` shows sockets | the binary may only be a client | reread the challenge text before spending time on the check |
| 50 minutes with no verdict branch address | a triage error | go back to the triage table and ask which signal you missed |

**Decision at 2:30.** If you hold a candidate input, spend the last half hour on differential tests. If you hold the verdict branch but no candidate, **bypass** (patch the jump on a copy and confirm with `objdump`). If you hold neither, **abandon the hypothesis, not the run**. Write down what you know, and use the remaining time on the post-mortem.

**Misconception refuted.** "If I did not finish, the method failed" is false. A run that ends at the hard stop with a clean hypothesis log has done what the method asks.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Part A: unassisted problem.** Pin the held-out binary: **picoCTF 2022 "Bbbbloat"** (picoGym archive). A public CTF archive lists it as a Reverse Engineering challenge worth 300 points in picoCTF 2022, and picoGym's list includes it among the 2022 reverse-engineering challenges. `[Unverified]` assumption: ch09.it02 did not use picoGym, since the context packet does not name its archive. If it did, ask for a substitute from a different archive. I have not verified a second pin.  
> [ctftime](https://ctftime.org/writeup/32824)[github](https://djm89uk.github.io/picogym_re.html)  
> Do the following:
>
> 1. Download the binary on your host and record `sha256sum` as E0. A free picoGym account is needed.
> 2. Mount it read-only into the container above.
> 3. Do **not** search for or read any writeup of it.
> 4. Run the three-hour cold start.
> 5. Submit the notebook, a working reimplementation or bypass, and the post-mortem, whether or not you finished.

> [!check]- Answer & Why  
> A passing submission shows these observable facts:
>
> - A written classification within about 15 minutes, with predictions made before the first commands.
> - A verdict branch identified by address and tied to a message string.
> - An annotated trace that comes before any decompiler output.
> - At least one logged killed hypothesis, with the evidence and the cheaper test that would have killed it sooner.
> - A reimplementation or bypass verified by differential tests, including length and high-bit edge cases.
> - A post-mortem table with actual times against the targets.
>
> The rubric scores **process evidence**, not the flag, because that is the capstone's claim: an operator's work is checkable even when the binary wins.

> [!question]  
> **Part B: transfer.** A classmate writes: "I did not finish `beleaf` in 3 hours, so the method does not work." Their notebook shows triage done at 0:12, the verdict branch found at 1:10, and 50 minutes spent on "the expected values are the flag plus a constant" and then "…plus `i*k`". Using the four values reported earlier (1, 9, 11, 27) and the flag prefix `flag`:  
> (a) Kill "add a constant" in one line.  
> (b) Kill "add `i*k` plus a constant".  
> (c) Rewrite their post-mortem in evidence form.

> [!check]- Answer & Why  
> **(a)** `0x66 − 0x01 = 0x65` but `0x6c − 0x09 = 0x63`. One constant would give equal values, and these differ, so the hypothesis is dead after two pairs.  
> **(b)** Solve $c$ from $i=0$: $102 + c \equiv 1$, so $c \equiv -101$. From $i=1$: $108 - 101 + k = 9$, so $k = 2$. Check $i=2$: $97 - 101 + 4 = 0$, but the expected value is 11. A linear key cannot fit, so it is dead after three pairs.  
> **(c)** "Triage complete at 0:12 (E1–E5). Verdict branch at 1:10, later than the 0:50 target, because I read from the entry point instead of using the message xref. H1 (add constant) and H2 (add `i*k`) were both killed by the same four values in under 5 minutes. I spent 50 minutes because I never wrote predictions down. Next time: dump the expected array at minute 20 and test arithmetic hypotheses against the flag prefix before reading any function."  
> Why: the data to kill both guesses was available early. The loss was process (no prediction log, a slower anchor), not method.

---

### Retention Anchors

**Decision triggers**

- A familiar-looking file does not skip triage. The triage table runs first, every time.
- No verdict branch at 50 minutes means re-triage.
- No candidate at 2:30 means choose between bypass and abandoning the hypothesis, and write the post-mortem either way.

**Invariants**

- A prediction is written before every test, and an evidence ID is attached to every claim.
- The trace comes before the decompiler. When they disagree, the trace wins.
- Reimplementation is the proof, tested differentially, with edge cases for length, NUL bytes and high-bit characters.

**Common error traps**

- Reading a writeup's phrasing as fact. Two writeups gave different length rules, and only the binary settles it.
- Treating "I did not finish" as "the method failed".
- Assuming the first oracle that worked last time will work again. Check what the binary compares before choosing it.

**Next unit (ch09.it04).** It is a spiral audit that re-derives the stack and calling convention unaided. Your post-mortem lines about where you stalled while reading arguments and frames are its input.

## Spiral Audit: Re-Derive the Stack and Calling Convention Unaided

## Spiral Audit: Re-Derive the Stack and Calling Convention Unaided

**Evidence status.** The disassembly listings in this unit are observed output (Ubuntu 24.04, gcc 13.3.0, GNU objdump 2.42, x86-64). Every register and stack value is **[Inference]**: I derived it by hand from those listings and did not observe it in gdb. gdb was not installed in my environment and I had no network to install it. I cannot verify what gdb prints on your machine, so your session is what confirms or kills each prediction below.

### Advance Organizer

**Where you are.** This is the last audit before the capstone. The unseen binary under a clock will not give you time to look up how `call` or `ret` works. Everything you read in ch09.it03 (annotated traces, argument registers, frame offsets) has to be producible from memory.

**Prerequisites, one line each.**

- ch04.it01: `call` pushes a return address and `ret` pops it into `rip`.
- ch04.it02: a frame is `push rbp; mov rbp, rsp`, with locals at negative offsets from `rbp`.
- ch04.it03: the first integer arguments go in `rdi`, `rsi`, `rdx`, and the result comes back in `rax`.
- ch03.it01: `mov` loads and stores, and `[rbp-0x18]` is address arithmetic.
- ch09.it03: the cold-start workflow.

**Problem solved.** Old notes feel like knowledge because you can follow them. This unit tests production. You will build a stack-and-registers table for one call from your own gdb session, with your notes closed.

**Artifact note.** The artifact is a self-written 8-line drill, not a retired CTF challenge. An audit needs a binary you have not memorised, and I cannot verify output for a specific archived binary here. The method is the same on any retired challenge ELF.

> [!question] Entry Prediction  
> Close all notes. Before any listing, commit to answers for a function `f` called as `call f`, where `rsp` equals $P$ just before the call.
>
> 1. What is `rsp` after the `call` executes, and what is stored at `[rsp]`?
> 2. When `f` reaches its `ret` (frame already torn down), what are `rsp` and `[rsp]`?
> 3. After `ret` executes, what are `rip` and `rsp`?
> 4. Which register carries the result?
>
> > [!check]- Answer & Why
> >
> > 1. `rsp` is $P - 8$, and `[rsp]` is the address of the instruction right after the `call`. The stack grows downward and `call` is a push of the return address plus a jump.
> > 2. The same: `rsp` is $P - 8$ and `[rsp]` is that return address. A function that balances its own pushes and pops leaves `rsp` where `call` put it. That balance is why `ret` can find its way home.
> > 3. `rip` is the return address and `rsp` is $P$. `ret` is a pop into `rip`, so it undoes the push.
> > 4. `rax`, by the System V AMD64 convention.
> >
> > If you missed 1 to 3, the gap is ch04.it01. If you missed 4, the gap is ch04.it03.

### Concrete-to-Abstract Model

**Concrete case.** Build the drill binary.

```bash
# Base image (yours):   debian:12   (bookworm)
# Packages (yours):     gcc, gdb, binutils   -> record `gcc --version`, `gdb --version`, `objdump --version`
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y gcc gdb binutils

cat > drill.c <<'EOF'
long mix(long a, long b) {
    long t = a * 3;
    return t + b;
}
int main(void) {
    long r = mix(7, 5);
    return (int)r;
}
EOF
gcc -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -o drill drill.c
./drill; echo "exit=$?"
```

**Observed (Ubuntu 24.04, gcc 13.3.0-6ubuntu2~24.04.1; I did not test Debian 12):** `exit=26`.

Each flag removes one distraction you already know. `-no-pie` fixes addresses, `-fno-stack-protector` removes the canary, `-fcf-protection=none` removes `endbr64`, and `-O0` keeps the frame pointer. **[Unverified]** On Debian 12's gcc, instruction bytes or offsets may differ slightly. If your `objdump` differs from mine, use yours for every step. The method is the point.

```bash
objdump -d -M intel drill | sed -n '/<mix>:/,/ret/p;/<main>:/,/ret/p'
```

**Observed output:**

```
0000000000401106 <mix>:
  401106: 55                    push   rbp
  401107: 48 89 e5              mov    rbp,rsp
  40110a: 48 89 7d e8           mov    QWORD PTR [rbp-0x18],rdi
  40110e: 48 89 75 e0           mov    QWORD PTR [rbp-0x20],rsi
  401112: 48 8b 55 e8           mov    rdx,QWORD PTR [rbp-0x18]
  401116: 48 89 d0              mov    rax,rdx
  401119: 48 01 c0              add    rax,rax
  40111c: 48 01 d0              add    rax,rdx
  40111f: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  401123: 48 8b 55 f8           mov    rdx,QWORD PTR [rbp-0x8]
  401127: 48 8b 45 e0           mov    rax,QWORD PTR [rbp-0x20]
  40112b: 48 01 d0              add    rax,rdx
  40112e: 5d                    pop    rbp
  40112f: c3                    ret
0000000000401130 <main>:
  401130: 55                    push   rbp
  401131: 48 89 e5              mov    rbp,rsp
  401134: 48 83 ec 10           sub    rsp,0x10
  401138: be 05 00 00 00        mov    esi,0x5
  40113d: bf 07 00 00 00        mov    edi,0x7
  401142: e8 bf ff ff ff        call   401106 <mix>
  401147: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  40114b: 48 8b 45 f8           mov    rax,QWORD PTR [rbp-0x8]
  40114f: c9                    leave
  401150: c3                    ret
```

**Reading the call encoding.** `e8 bf ff ff ff` is a call whose distance is stored as a signed 32-bit number, `0xffffffbf` = −0x41. The next instruction is at `0x401147`, and 0x401147 − 0x41 = 0x401106, which is `mix`. The return address is therefore `0x401147`, and you can read it off the listing without running anything.

**Structural model.** Call $S_0$ the value of `rsp` at the first instruction of `main`, before its `push`. The stack is a column of 8-byte slots. High addresses are at the top.

```mermaid
flowchart TB
  A["S0 : main's return address, into libc"]
  B["S0-0x08 : main's saved rbp"]
  C["S0-0x10 : main local r  at rbp-0x8"]
  D["S0-0x18 : unused padding, main rsp after sub 0x10"]
  E["S0-0x20 : return address 0x401147, pushed by call"]
  F["S0-0x28 : mix saved rbp. rsp = rbp = here"]
  G["S0-0x30 : mix local t  at rbp-0x8"]
  H["S0-0x38 : unused  at rbp-0x10"]
  I["S0-0x40 : mix a  at rbp-0x18"]
  J["S0-0x48 : mix b  at rbp-0x20"]
  A --> B --> C --> D --> E --> F --> G --> H --> I --> J
```

**Invariants.**

1. `call` pushes the address after itself, so `rsp` drops by 8.
2. After the prologue, `rbp == rsp`, `[rbp]` is the caller's `rbp`, and `[rbp+8]` is the return address.
3. Locals and spilled arguments sit at `rbp - k`, in the order the compiler allocated them. That order is not the order of your source.
4. `ret` restores `rsp` to its pre-call value.

### Worked -> Faded Practice + Misconception Repair

**Worked example: `mix`, line by line [Inference].** The state is after each instruction, with $S_0$-relative addresses.

| Addr | Instruction | State after | Why |
| --- | --- | --- | --- |
| 401106 | `push rbp` | `rsp = S0-0x28`; slot S0-0x28 holds S0-0x8 | Saves main's frame pointer. `rsp` was `S0-0x20` after `call`. |
| 401107 | `mov rbp, rsp` | `rbp = S0-0x28` | Anchors the new frame. |
| 40110a | `mov [rbp-0x18], rdi` | slot S0-0x40 = 7 | A store of the first argument, which is in `rdi`. |
| 40110e | `mov [rbp-0x20], rsi` | slot S0-0x48 = 5 | A store of the second argument. |
| 401112 | `mov rdx, [rbp-0x18]` | `rdx = 7` | A load. It overwrites `rdx`, which is allowed because `rdx` is caller-saved. |
| 401116 | `mov rax, rdx` | `rax = 7` | Register copy. |
| 401119 | `add rax, rax` | `rax = 14` | `rax` now holds 2a. |
| 40111c | `add rax, rdx` | `rax = 21` | 2a + a. There is no `imul` here, so this is how `a * 3` was compiled. |
| 40111f | `mov [rbp-0x8], rax` | slot S0-0x30 = 21 | This is `t`. |

**Faded step.** Close the answer and fill in the remaining rows from the listing.

> [!question]  
> (a) For `401123`, `401127`, `40112b`, `40112e` and `40112f`, give `rdx`, `rax`, `rsp`, `rbp` after each one executes. Skip a column if the instruction does not touch it.  
> (b) In `main`, what are `rsp` and `rbp` after `leave` at `40114f`? `leave` means `mov rsp, rbp` then `pop rbp`.
>
> > [!check]- Answer & Why  
> > (a)
> >
> > - `401123`: `rdx = 21`, loaded back from `t`.
> > - `401127`: `rax = 5`, which is `b` reloaded.
> > - `40112b`: `rax = 26` (0x1a), which is the return value. `add` also sets the flags.
> > - `40112e`: `rbp = S0-0x8` (main's frame pointer restored) and `rsp = S0-0x20`.
> > - `40112f`: `ret` pops `[S0-0x20] = 0x401147` into `rip`, and `rsp = S0-0x18`.
> >
> > The structure works because `pop rbp` leaves `rsp` pointing at the return address.
> >
> > (b) `rsp` becomes `S0-0x8` (from `rbp`), then `pop rbp` makes it `S0`. `rbp` becomes the caller's original value, the one main saved. The following `ret` pops the libc return address from `[S0]`.

**Confirm in gdb.** I cannot verify the output, so no output is shown here. Write each prediction in a blank table first and then run this session.

```bash
gdb -q ./drill
(gdb) set disassembly-flavor intel
(gdb) break *0x401130            # main entry
(gdb) run
(gdb) p/x $rsp                   # this value is S0; write it down
(gdb) break *0x401142            # the call
(gdb) continue
(gdb) info registers rdi rsi rsp rbp rip
(gdb) stepi                      # now inside mix
(gdb) x/i $rip
(gdb) x/gx $rsp                  # predicted: 0x401147
(gdb) stepi
(gdb) stepi
(gdb) info registers rsp rbp     # predicted: equal
(gdb) break *0x40112f
(gdb) continue
(gdb) info registers rax rsp rbp rip
(gdb) x/gx $rsp
(gdb) stepi
(gdb) info registers rip rsp
```

**Misconception 1: "I can still do this because I can follow my old notes."** Following is recognition. Auditing is production. The kill condition is simple: if your table needs the notes open, the cell is a gap, not a pass.

**Misconception 2 (the failed path): "mix works like main."** Wrong hypothesis: *"mix does `sub rsp, N`, and its locals sit just above `rsp`. `a` is the first slot, at `[rbp-0x8]`."* Notice that this learner recalled the register order correctly (`rdi`, then `rsi`) and still got the frame wrong.

The listing kills the hypothesis two ways.

- No `sub rsp` appears between `401106` and `40112f`.
- `a` is stored at `[rbp-0x18]` and `b` at `[rbp-0x20]`, while `t` took `[rbp-0x8]`. Offsets follow allocation order, not argument order.

The consequence is that `rbp-0x18` is below `rsp`. This is legal because `mix` calls nothing, and the ABI lets such leaf functions use the 128 bytes below `rsp` (the red zone) without lowering it. **[Inference]** In gdb, `p/x $rbp-0x18` should come out lower than `p/x $rsp`, and `x/gd $rbp-0x18` should show 7. If those values disagree with the prediction, trust gdb and find the instruction you misread.

**Decision record.**

| Signal | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Unseen ELF, not stripped | `objdump -d` then gdb | Ghidra decompile first | Pseudo-C hides the frame, which is what you are auditing. |
| You need runtime `rsp` and `rdi` | gdb with `break *ADDR` | Reading disassembly only | Values and addresses exist only at run time. |

### Exit Check (Production & Transfer)

Build `drill2.c` and run it.

```c
long mix(long a, long b) { long t = a * 3; return t + b; }
long wrap(long x, long y, long z) { long u = mix(x, y); return u - z; }
int main(void) { long r = wrap(9, 4, 2); return (int)r; }
```

The same flags apply: `gcc -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -o drill2 drill2.c`. **Observed on Ubuntu 24.04, gcc 13.3.0:** `./drill2; echo $?` printed `29`. `mix` is unchanged from the listing above and sits at `401106`. Here are the new functions.

```
0000000000401130 <wrap>:
  401130: 55                    push   rbp
  401131: 48 89 e5              mov    rbp,rsp
  401134: 48 83 ec 28           sub    rsp,0x28
  401138: 48 89 7d e8           mov    QWORD PTR [rbp-0x18],rdi
  40113c: 48 89 75 e0           mov    QWORD PTR [rbp-0x20],rsi
  401140: 48 89 55 d8           mov    QWORD PTR [rbp-0x28],rdx
  401144: 48 8b 55 e0           mov    rdx,QWORD PTR [rbp-0x20]
  401148: 48 8b 45 e8           mov    rax,QWORD PTR [rbp-0x18]
  40114c: 48 89 d6              mov    rsi,rdx
  40114f: 48 89 c7              mov    rdi,rax
  401152: e8 af ff ff ff        call   401106 <mix>
  401157: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  40115b: 48 8b 45 f8           mov    rax,QWORD PTR [rbp-0x8]
  40115f: 48 2b 45 d8           sub    rax,QWORD PTR [rbp-0x28]
  401163: c9                    leave
  401164: c3                    ret
0000000000401165 <main>:
  401165: 55                    push   rbp
  401166: 48 89 e5              mov    rbp,rsp
  401169: 48 83 ec 10           sub    rsp,0x10
  40116d: ba 02 00 00 00        mov    edx,0x2
  401172: be 04 00 00 00        mov    esi,0x4
  401177: bf 09 00 00 00        mov    edi,0x9
  40117c: e8 af ff ff ff        call   401130 <wrap>
  401181: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  401185: 48 8b 45 f8           mov    rax,QWORD PTR [rbp-0x8]
  401189: c9                    leave
  40118a: c3                    ret
```

> [!question]  
> With `S0` defined as `rsp` at `main`'s first instruction (`401165`), predict the following before touching gdb.
>
> 1. Right after `stepi` steps into `mix` from the call at `401152`: `rip`, `rsp`, and `[rsp]`.
> 2. `wrap`'s `rbp` after its prologue.
> 3. At `401152`, what do `rdi` and `rsi` hold?
>
> > [!check]- Answer & Why  
> > **[Inference]** The values are derived by hand from the listing. Build the chain from `main`:
> >
> > - `main` pushes (`S0-0x8`) and runs `sub rsp,0x10` (`S0-0x18`).
> > - `call wrap` pushes the return address, so `rsp = S0-0x20` and `[rsp] = 0x401181`.
> > - `wrap` pushes `rbp` (`S0-0x28`), sets `rbp = S0-0x28`, then `sub rsp,0x28` makes `rsp = S0-0x50`.
> >
> > 1. `call mix` pushes again: `rip = 0x401106`, `rsp = S0-0x58`, `[rsp] = 0x401157`.
> > 2. `rbp = S0-0x28`.
> > 3. `rdi = 9` and `rsi = 4`. The listing shows `mov rdi, rax` after loading `x` into `rax`, and `mov rsi, rdx` after loading `y` into `rdx`.
> >
> > If the `rsp` chain was wrong, return to ch04.it01. If the `rbp` offsets were wrong, return to ch04.it02. If the argument registers were wrong, return to ch04.it03.

> [!question]  
> `main` loads `z = 2` into `rdx` and calls `wrap`. `wrap` stores it at `[rbp-0x28]` before calling `mix`. Why is that spill necessary? Predict the exit status from the listing alone, then confirm it with `echo $?`.
>
> > [!check]- Answer & Why  
> > `rdx` is caller-saved. `mix` may overwrite it, and it actually does so at `401112`. If `wrap` kept `z` only in `rdx`, `z` would be lost across the call.
> >
> > The status follows from `mix(9, 4) = 9*3 + 4 = 31`, then 31 − 2 = **29**, which matches my observed run.
> >
> > If you attributed the spill to "the compiler being wasteful", re-read ch04.it03 on who must preserve what.

**Scoring and routing.** Count your wrong predictions across both exit-check questions and the earlier blocks.

| Wrong predictions | Action |
| --- | --- |
| 0 or 1 | Pass. Move on to the capstone. |
| More than 1 | **Stop and re-triage.** Return to the named unit (ch04.it01, it02, it03, or ch03.it01) and repeat it on a **new** binary. For example, change `mix` to take three arguments and keep one local. I have not run that variant, so you are the observer. |

**Timebox: 90 minutes for a novice.**

| Phase | Minutes |
| --- | --- |
| Build and read the listing | 10 |
| Write the blank table and make predictions with notes closed | 25 |
| gdb confirmation | 25 |
| Annotate each instruction | 15 |
| Score and route | 15 |

If one phase runs at double its time, stop and start the repair for the gap you hit.

### Retention Anchors

- **Core primitives:**
  - `call` pushes the address of the next instruction and `ret` pops it into `rip`.
  - A frame is `push rbp; mov rbp, rsp`, and afterward `[rbp]` is the saved `rbp` and `[rbp+8]` is the return address.
  - Arguments arrive in `rdi`, `rsi`, `rdx`, and the result leaves in `rax`.
  - Locals and spilled arguments are at `rbp - k`.
- **Causal edges:**
  - The stack grows downward, so a push lowers `rsp`.
  - A balanced function leaves `rsp` as `call` set it, and that is why `ret` finds the return address.
  - Caller-saved registers can be overwritten by the callee, so a value needed after a call must be spilled to memory.
  - Allocation order, not source order, decides frame offsets.
- **Boundary conditions:**
  - A leaf function may skip `sub rsp` and use the red zone, so locals can be below `rsp`.
  - With PIE or ASLR, absolute addresses change, so use $S_0$-relative offsets.
  - Under `-O2`, offsets may hang off `rsp` instead of `rbp`.
  - A different gcc version may produce different bytes. Trust your own listing.
- **Honesty rule:** a prediction counts only if you wrote it before gdb ran. gdb is the oracle, and your notes are not.

## Chapter 9 Synthesis: Capstone: The Unseen Binary Under a Clock

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unseen binary, clock starts"] --> B["Cheap triage: file, strings"]
    B --> C["Dynamic oracles: ltrace, strace"]
    C -->|"signal found"| E["Hypothesis plus written prediction"]
    C -->|"silence"| D["Name the blind spot: static, packed, tracer collision"]
    D -->|"pick a tool that can see"| E
    E --> F["gdb trace, with Ghidra as cross-check"]
    S["Stack and calling convention: args, frame, return value"] --> F
    F --> G{"Verdict branch located?"}
    G -->|"no, at the 50 min mark"| B
    G -->|"yes"| H{"What does success give you?"}
    H -->|"flag is the input"| I["Reimplement or invert the check"]
    H -->|"program prints the flag"| J["Bypass, if output does not depend on input"]
    H -->|"hash or no oracle, or 2x timebox with no new evidence"| K["Abandon"]
    I --> L["Differential test with edge cases"]
    J --> M["Confirm the flag output"]
    L --> N["Post-mortem: evidence IDs and stall points"]
    M --> N
    K --> N
    N -->|"stalls on args or frames"| S
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode if you confuse them |
| --- | --- | --- | --- |
| **`ltrace` (A) vs `strace` (B)** | You want library calls and their arguments, such as `strcmp` | You want system calls, including from static binaries | Reading empty `ltrace` output as "no comparison happens". The compare may be inlined or statically linked. |
| **Silence (A) vs negative evidence (B)** | The tool could not have seen the event | The tool could see it, and a control test shows that it does | Discarding a correct hypothesis because a blind tool said nothing |
| **Packed (A) vs stripped (B)** | Few strings and odd sections: unpack a copy first | Symbols are gone but code is readable: analyze it | Disassembling compressed bytes, or hunting for an unpacker that isn't needed |
| **Trace (A) vs decompiler (B)** | You need what happened for this input | You need a map of paths you have not run yet | Trusting pseudo-C types or signedness over the executed instructions |
| **Reimplement (A) vs bypass (B)** | The flag is the input | Success itself prints the flag | Patching a branch and getting "Correct!" with no flag |
| **Re-triage (A) vs abandon (B)** | A skipped oracle or untested signal remains | A hash or no oracle remains, or 2× timebox passed with nothing new | Quitting too early, or sinking hours into a dead line |
| **Following a hint (A) vs owning it (B)** | You are unblocking a guided run | You can re-derive it from your own observation | Believing you can solve the next unseen binary when you cannot yet |
| **`[rbp]` (A) vs `[rbp+8]` (B)** | You want the saved `rbp` | You want the return address | Misreading the frame and misplacing every offset after it |
| **Argument register (A) vs spill slot (B)** | At function entry, read `rdi`, `rsi`, `rdx` | After a call, read the value saved at `rbp - k` | Treating a clobbered register as still holding your input |

### Interleaved Practice Set

Write your answer before opening each one. Run any unknown binary only in a disposable VM, because `ltrace`, `strace` and gdb all execute it.

> [!question] Problem 1: The quiet binary  
> `file` reports a statically linked, stripped x86-64 ELF. `strings` shows `Wrong` and `Correct` but nothing flag-like. `ltrace` shows no comparison. A teammate concludes, "No `strcmp`, so it must be hashing."
>
> In gdb you stop at an unnamed call. `rdi` points to a stack buffer, `rsi` points to 16 bytes in `.rodata`, and `rdx = 0x10`. After the call you see `test eax, eax` followed by `jne` to the `Wrong` path.
>
> What is wrong with the teammate's claim, what is your hypothesis, and what test could kill it?

> [!check]- Answer & Why  
> **The claim:** `ltrace` cannot see calls inside a static binary. Its silence says nothing about hashing.
>
> **Hypothesis:** the call is `memcmp`-like, comparing 16 bytes, with return value 0 meaning equal. The argument registers and the branch suggest this, but they do not prove it.
>
> **Test, with the prediction written first:** enter 16 distinct characters such as `ABCDEFGHIJKLMNOP`, then dump `x/16bx $rdi` and `x/16bx $rsi`.
>
> - If `rdi` holds your characters unchanged, the `rsi` bytes are the expected input.
> - If `rdi` holds different bytes, a transform runs before the compare. Trace it. Distinct characters also reveal any reordering.
> - If changing one input byte scrambles most of the output, reconsider hashing or encryption.
>
> If the `rsi` bytes do not begin with the flag prefix, do not declare them plaintext.

> [!question] Problem 2: Frame, then inverse  
> Let $S_0$ be `rsp` at the first instruction of `check`. The function calls nothing.
>
> 
>
```
push rbp
mov  rbp, rsp
mov  QWORD PTR [rbp-0x18], rdi
mov  DWORD PTR [rbp-0x4], 0
; loop body, i = counter, rax = input + i
movzx eax, BYTE PTR [rax]
xor   eax, 0x2a
add   eax, 3
; al is compared with table[i]; mismatch fails
```
>
> The table begins `6c 81 6f 54`. Success prints only `Correct!`.
>
> 1. Give the $S_0$-relative addresses of the return address, the input pointer and the counter.
> 2. There is no `sub rsp`. Is that a problem?
> 3. Reimplement or bypass? Decode the four bytes.

> [!check]- Answer & Why  
> **1.** After `push rbp`, `rbp` $= S_0 - 8$.
>
> - Return address: `[rbp+8]` $= S_0$.
> - Input pointer: `[rbp-0x18]` $= S_0 - 0x20$.
> - Counter: `[rbp-0x4]` $= S_0 - 0xc$.
>
> **2.** No. This is a leaf function using the red zone, so its locals can sit below `rsp`.
>
> **3.** Reimplement, because the flag is the input. Undo the operations in reverse order: $p = ((t - 3) \bmod 256) \oplus \texttt{0x2a}$. The result is `CTF{`.
>
> **Trap:** applying XOR first and then subtracting 3 still gives `C` for the first byte, but gives `0xa8` for the second. One matching byte does not validate an inverse.

> [!question] Problem 3: It only fails when watched  
> Run normally, a dynamically linked binary prompts for a password. Under `ltrace` it exits at once, and the last interesting line is `ptrace(0, 0, 1, 0) = -1`. You are at minute 35 with no password hypothesis, and you are about to open Ghidra and a solver together.
>
> What happened, and what are your next two moves?

> [!check]- Answer & Why  
> **What happened:** this is a tracer collision. Request 0 is `PTRACE_TRACEME`, which fails because `ltrace` is already tracing the process. The program detects that and exits before it reaches the password logic.
>
> **Move 1:** write the finding down with an evidence ID, plus a prediction: "If the `ptrace` result reads as 0, the prompt will appear under the debugger."
>
> **Move 2:** test it in gdb. Use `catch syscall ptrace`, continue to the syscall's *return* stop, run `set $rax = 0`, then continue toward the input read and the compare.
>
> A solver is premature because you have no constraints to give it. Ghidra can help you find other anti-debug checks, but the trace remains the evidence. In a guided run, minute 30 with no hypothesis would also mean taking hint 1. In an unaided run, your next hard checkpoint is 50 minutes without a verdict branch.

> [!question] Problem 4: The test suite passed  
> The trace of a check shows:
>
> 
>
```
movsx eax, BYTE PTR [rdx]      ; next input byte
add   DWORD PTR [rbp-0x8], eax ; running total
; after the loop:
cmp   DWORD PTR [rbp-0x8], 0x2d9
```
>
> Your Python model does `total += byte` and then tests `total == 0x2d9`. It matches the binary on 10,000 random printable inputs. A writeup says the length must be 8.
>
> Is your model proven? What do you test next?

> [!check]- Answer & Why  
> **Not proven.** `movsx` sign-extends, so a byte of `0x80` or above contributes $b - 256$. Python's `bytes` values are unsigned. Printable ASCII never exercises that difference.
>
> **Fix:** `total = (total + (b - 256 if b >= 128 else b)) & 0xffffffff`.
>
> **Test next:** high-bit bytes, a total that goes negative, embedded NULs, and lengths 0, 7, 8, 9 and very long. Respect how input arrives: `argv` cannot carry an embedded NUL, and string functions stop at the first one.
>
> **Length:** the writeup is a lead, not evidence. Find the length compare in this binary, or show by trace that none exists. The target is `0x2d9` = 729, and many inputs can share a sum, so look for further constraints before calling any candidate the flag.

### Novel Transfer Challenge

> [!question] The patch that "worked"  
> A stripped PIE binary built with `-O2` takes its input as `argv[1]`. `ltrace` shows only `strlen` and `puts`. Inside the check, `rdi` points to your input, and the length must be 4:
>
> 
>
```
mov eax, DWORD PTR [rdi]
xor eax, 0x5a5a5a5a
cmp eax, 0x7b2c6928
jne fail
; success: for i in 0..19
;     out[i] = enc[i] ^ input[i & 3]
; out is at [rsp+0x10], then puts(out)
```
>
> `enc` begins `31 67 30 5a`. A teammate enters `AAAA`, forces the branch, gets garbage, and declares the binary a decoy.
>
> 1. Why is the output garbage?
> 2. Recover the input.
> 3. Name an independent check on your answer.
> 4. How do you break and inspect `out` despite PIE and `-O2`?
> 5. What refinement does the bypass rule need?

> [!check]- Answer & Why  
> **1.** The input is also the decryption key. Forcing the branch skips the check but still decrypts with `AAAA`.
>
> **2.** x86-64 is little-endian, so the immediate corresponds to memory bytes `28 69 2c 7b`. XOR each with `0x5a` to get `72 33 76 21`, which is **`r3v!`**. Reading the immediate left to right would give the reversed string.
>
> **3.** Assuming the flag starts with `CTF{`, XOR that prefix with `31 67 30 5a`. This also gives `r3v!`. The two derivations use different data, so their agreement is strong evidence. Then run the unpatched binary with that argument, quoted as `'r3v!'` so the shell leaves `!` alone.
>
> **4.** Use `starti`, read the load base with `info proc mappings`, and break at base plus the instruction's file offset. Break at the call to `puts` and run `x/s $rdi`, or `x/20bx $rsp+0x10`. Do not expect an `rbp`-based frame, and trust the offsets in your own listing.
>
> **5.** Bypass when success prints the flag **and the printed bytes do not depend on the input you skipped validating**. Here they do, so solve the check and let the program decrypt.

