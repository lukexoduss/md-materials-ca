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
