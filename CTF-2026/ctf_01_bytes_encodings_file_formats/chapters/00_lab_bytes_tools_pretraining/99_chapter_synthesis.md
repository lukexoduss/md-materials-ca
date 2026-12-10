## Chapter 0 Synthesis: Lab, Bytes & Tools (Pretraining)

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  subgraph LAB["Unit 1: Lab and CTF mechanics"]
    A["Pinned container: digest + dpkg -s versions"] -->|"makes output comparable"| B["Differences from the manual are real deltas"]
    B -->|"differs: stop and log"| LOG["Solve log: timestamps + 5-min checkpoints"]
    TB["Timebox"] --> LOG
    LOG -->|"flat checkpoints"| ZP["Measurable zero-progress signal"]
    RX["Flag regex: prefix + braces"] -->|"objective stop"| DONE["Done only when the regex matches"]
  end

  subgraph LOOK["Units 2 and 5: Look at bytes"]
    BLOB["Unknown blob"] --> XXD["xxd then head"]
    XXD --> HEXC["Hex column is truth, gutter is lossy"]
    HEXC --> TXT["Mostly dots = binary, mostly letters = text"]
    XXD --> FS["file and strings: quick signals only"]
    FS -->|"file says data, or strings flat after 60 s"| XXD2["xxd of head and tail"]
  end

  subgraph COMPUTE["Unit 3: Compute on bytes"]
    PY["Python bytes: b[i] is an int, b[i:j] is bytes"] --> SM["Shift right 4 = high nibble, mask with 0x0f = low nibble"]
  end

  subgraph MULTI["Unit 4: Multi-byte fields"]
    FIELD["Field = offset + width + byte order, all from the spec"] --> ST["struct or int.from_bytes"]
    FIELD -->|"wrong order"| WN["Plausible but wrong number"]
    WN --> WS["Wrong skip distance"]
    WS --> WL["Every later field misread"]
    ST --> SC["Self-consistency: hops land on the file size"]
    SC -->|"kills a bad order hypothesis"| FIELD
  end

  HEXC -->|"need to compute, not just look"| PY
  HEXC -->|"offset column says where a field starts"| FIELD
  SM --> FIELD
  ST --> CUT["dd bs=1 skip=a count=n, range [a, a+n)"]
  CUT --> V["Verify with a second method"]
  V --> DONE
  ZP -->|"re-triage"| XXD
  A -.->|"leave pinned image after 10 min: note the delta"| B
```

Read it left to right as one workflow. The lab rules (Unit 1) wrap the whole loop: look with `xxd` (Units 2 and 5), compute in Python (Unit 3), interpret fields (Unit 4), cut with `dd`, verify, and stop only when the regex matches.

### Side-by-Side Discrimination Table

| Pair (A vs B) | Reach for A when | Reach for B when | Failure mode if you pick wrong | Discriminating check |
| --- | --- | --- | --- | --- |
| `xxd` vs Python `bytes` | You only need to **look** at an unknown blob | You need to **compute** (offsets, lengths, nibbles, round trips) | Doing hand arithmetic on long fields, or writing code before you have seen the data | Ask: "Am I looking or computing?" |
| Hex column vs gutter | You need the true byte values | You want a quick text-or-binary impression | Reading a gutter dot as a literal period or as `00` | `2e` (period) and `0a` (LF) both show as `.` only if non-printable, so check the hex |
| `file`/magic vs your own read | **After** you have your own answer, as a checker | Never first | Reading `data` as "random" (it only means no rule matched) | Did you form a hypothesis from `xxd` before running `file`? |
| `strings` vs `xxd` of head and tail | Text runs are plausible and signal appears quickly | `strings` shows nothing useful after 60 s | Burning time reading noise | Check the clock, not your hope |
| `b[i]` vs `b[i:j]` | You want one byte as an `int` | You want a run of bytes as `bytes` | `b'AB'[0]` is `65`, not `b'A'`; an out-of-range slice gives `b''` silently | `type()` the result |
| `str`/text mode vs `bytes`/`'rb'` | Text you know is text | **Any** unknown file | Silent newline translation (CRLF), or a decode error on non-UTF-8 bytes | Round trip with `.hex()` and `bytes.fromhex()`, then `==` |
| `>` (big) vs `<` (little) | The spec says big-endian | The spec says little-endian | A plausible wrong number, then a wrong skip, then every later field wrong | Self-consistency: hops land on the file size, lengths fit inside the file |
| `struct` vs `int.from_bytes` | Several adjacent fields in one fixed record | A single field from a slice | Native alignment padding sneaking in without an explicit prefix | `calcsize` equals the bytes you meant to consume |
| `dd` skip/count vs the hex offset column | You need bytes `[a, b)`, using `bs=1` and decimal numbers | n/a (it is a conversion step) | Typing hex `24` as decimal `24`, forgetting `bs=1`, or an off-by-one on the end | Verify with a second method, such as a Python slice |
| Pinned image vs prebuilt fallback | Pull or build finishes within 10 minutes | Pull or build passes 10 minutes | Losing time to the pull, or silently comparing against the manual from a different environment | Did you write the delta in the log? |

### Interleaved Practice Set

Try each problem on paper first. Everything needed is in the chapter's earlier units, but the problems deliberately mix them.

> [!question] Problem 1: The toy `CTF1` file  
> A spec says: bytes 0–3 are the magic `CTF1`, byte 4 is a version, bytes 5–6 are the payload length (width 2), then the payload follows. It does **not** say the byte order of the length. The file is 16 bytes. You see:
>
> 
>
```
00000000: 4354 4631 0100 0966 6c61 677b 6162 637d  CTF1...flag{abc}
```
>
> **(a)** Offsets 4, 5 and 6 all show as `.` in the gutter. Are they the same byte? Which column do you trust?  
> **(b)** Read the length field both ways. Which order survives a self-consistency check?  
> **(c)** Write the `struct` format for the 7-byte header (with its `calcsize`), and a `dd` command that cuts the payload.  
> **(d)** The flag regex is `flag\{[a-z]+\}`. When do you stop?

> [!check]- Answer & Why  
> **Units blended:** hex/xxd layout, endianness/struct, `dd`, flag regex.
>
> **(a)** No. The hex column gives `01`, `00`, `09`, which are three different non-printable bytes (version 1, NUL, tab). The gutter is lossy, so the hex column is the truth.
>
> **(b)** Big-endian `00 09` gives 9. Little-endian `09 00` gives `0x0900` = 2304. The header is 7 bytes, so 7 + 9 = 16 matches the file size exactly. A length of 2304 cannot fit in a 16-byte file. Self-consistency rejects little-endian, not how "reasonable" 9 looks. Note that `00 09` is asymmetric, so it can discriminate (a pair like `00 00` could not).
>
> **(c)** `'>4sBH'` is 4 + 1 + 2 = 7 bytes, and the explicit `>` means no alignment padding. `struct.unpack('>4sBH', data[:7])` gives `(b'CTF1', 1, 9)`. The payload is the half-open range [7, 16), so `dd if=toy.bin bs=1 skip=7 count=9`. Confirm with a second method: `data[7:16]`.
>
> **(d)** When the extracted bytes `flag{abc}` match the regex. Readable-looking text alone is not a stop condition.

> [!question] Problem 2: Minute 12 in the lab  
> You start pulling the pinned image at minute 0. At minute 12 it is still pulling. You switch to a prebuilt image. Your first check, `xxd sample.bin | head -n 1`, shows `0d0a` at a position where the manual's output shows `0a`. You have decoded a chain by hand and it produced the readable text `next: look at the tail`. You have no regex match. Your log shows no new facts at your minute-10 and minute-15 checkpoints.
>
> **(a)** What should have happened at minute 10, and what do you write down now?  
> **(b)** Why is the `0d0a` versus `0a` difference not something to shrug off?  
> **(c)** Is `next: look at the tail` your answer?  
> **(d)** What does the log let you say at minute 15, and what does Chapter 0 prescribe as the exact next action?

> [!check]- Answer & Why  
> **Units blended:** pinned container, solve log/checkpoints, hex layout (CR/LF), regex stop, shell triage.
>
> **(a)** A pull or build that passes 10 minutes means switching to the prebuilt image and noting the delta. You are past that point, so switch now (you already did) and record in the log that you left the pinned image, plus the digest and `dpkg -s` versions of what you are actually running. Leaving the pinned image weakens comparability with the manual, so the delta must be written down.
>
> **(b)** Observed output that differs from the manual's means stop and log. `0d 0a` is CRLF and `0a` is LF, so it is one extra byte, and one extra byte shifts every later offset by one. That would make a `dd` skip silently wrong. You cannot tell from here whether it is a real delta in the file or an artifact of the environment switch, so you log it instead of assuming.
>
> **(c)** No. The regex is the objective stop, and "readable" cannot end the chain. It is a hint, not a flag.
>
> **(d)** Two flat checkpoints in a row are a measurable zero-progress signal, so "I've put so much time into this" becomes a fact rather than a feeling. I cannot verify that Chapter 0 prescribes one specific action after zero progress. The closest stated rule is from the shell unit: if `strings` shows no signal after 60 s, switch to `xxd` of the head and tail. Using the log as evidence for a re-triage fits that habit.

> [!question] Problem 3: Debug a teammate's script  
> A capture begins with the bytes `48 69 0d 0a`. Your teammate writes:
>
> 
>
```python
data = open('capture.bin', 'r').read()   # line 1
print(data[0] == b'H')                    # line 2
raw = bytes.fromhex('48690d0')            # line 3
```
>
> **(a)** What is wrong with each line?  
> **(b)** With `b = bytes.fromhex('48690d0a')`, give `len(b)`, `b[0]`, `b[0:1]`, `b[2:]`, `b[1] >> 4`, `b[1] & 0x0f`, and the 8-digit binary of `b[0]`.  
> **(c)** If the byte `0x69` ('i') loses its `0x20` bit, which character results?

> [!check]- Answer & Why  
> **Units blended:** bytes vs str, indexing, nibbles, ASCII case bit, CRLF.
>
> **(a)** Line 1: text mode translates newlines silently (`0d 0a` comes back as a single `\n`) and raises on non-UTF-8 bytes. Use `'rb'` for any unknown file. Line 2: `data[0]` is an `int` (72) in `'rb'` mode, or a `str` in text mode, and `str` and `bytes` never mix. Compare with `0x48` or use `data[0:1] == b'H'`. Line 3: seven hex digits is an odd count, and `bytes.fromhex` needs an even number, so it raises `ValueError`.
>
> **(b)** `len(b)` is 4. `b[0]` is `72`. `b[0:1]` is `b'H'`. `b[2:]` is `b'\r\n'`. `b[1] >> 4` is `6` and `b[1] & 0x0f` is `9` (`0x69` has nibbles 6 and 9). `format(b[0], '08b')` gives `'01001000'`, while `bin(b[0])` gives `'0b1001000'`, which is 7 digits because it has no padding.
>
> **(c)** `0x69` is `0110 1001`. The `0x20` bit is `0010 0000`, and clearing it gives `0100 1001` = `0x49` = `I`.

> [!question] Problem 4: Cutting a field by offset  
> A spec says: a 4-byte **little-endian** length sits at offset `0x24`. The file is 512 bytes. `xxd firmware.bin` shows this line:
>
> 
>
```
00000020: 6162 6364 2c01 0000 0000 0000 0000 0000  abcd,...........
```
>
> **(a)** Which byte of this line starts the field, and what is its offset in decimal?  
> **(b)** Write the `dd` command and the half-open range it covers.  
> **(c)** Compute the value read both ways. Which fits the file?  
> **(d)** A teammate ran `dd if=firmware.bin bs=1 skip=24 count=4`. What went wrong?  
> **(e)** Name a second method to verify your cut.

> [!check]- Answer & Why  
> **Units blended:** xxd offset column, `dd`, endianness, Python verification.
>
> **(a)** `0x24 = 0x20 + 4`, so it is the 5th byte of that line (index 4). The decimal offset is 36. The gutter shows a comma there because `0x2c` is printable, which is a reminder to read the hex column.
>
> **(b)** `dd if=firmware.bin bs=1 skip=36 count=4` covers [36, 40), and the last byte is at offset 39 (`0x27`). The bytes are `2c 01 00 00`.
>
> **(c)** Little-endian: `0x0000012c` = 1×256 + 2×16 + 12 = **300**. Big-endian: `0x2c010000` = 738,263,040, far larger than a 512-byte file, so it is rejected. The spec already named the order here, so this is a sanity check rather than a discovery.
>
> **(d)** They typed the hex offset `24` as decimal. Decimal 24 is `0x18`, so they cut [24, 28), which is 12 bytes too early. The xxd offset column is hex and `dd` counts in plain decimal, so convert first.
>
> **(e)** `int.from_bytes(data[36:40], 'little')` should give 300, or `struct.unpack('<I', data[36:40])[0]`. Do the hand decode once and the tool once, and be able to predict the tool's answer before you run it.

### Novel Transfer Challenge

> [!question] The unfamiliar `ZX2` file  
> You have never seen this format. The task sheet gives only this spec:
>
> - Bytes 0–2: the magic `ZX2`.
> - Byte 3: a byte-order flag. `01` means all multi-byte fields are little-endian, `02` means big-endian.
> - Bytes 4–7: record count (4 bytes).
> - Then `count` records, each **6 bytes**: a 2-byte id followed by 4 bytes of data.
> - The flag is the concatenation of the data parts. The flag regex is `flag\{[a-z0-9_]+\}`.
>
> The file is 26 bytes. You are at minute 3 of a timebox.
>
> 
>
```
00000000: 5a58 3202 0000 0003 0001 666c 6167 0002  ZX2.......flag..
00000010: 7b68 6578 0003 5f34 327d                 {hex.._42}
```
>
> **(a)** What is your first move, and why not run a magic-style detector first?  
> **(b)** Determine the byte order and the record count, and show why the other order fails.  
> **(c)** Write a `dd` command that cuts the second record (index 1). Give its offsets and its six bytes in hex.  
> **(d)** Sketch Python that assembles the flag and checks it, and say when you stop.  
> **(e)** What goes in the log?

> [!check]- Answer & Why  
> **Units blended:** lab mechanics (regex, log, checkpoint), xxd layout, bytes in Python, endianness/struct, `dd`.
>
> **(a)** `xxd file | head`, which has already been done above. Magic-style detection (`file`) is a checker for after you have your own answer. If it says `data`, that only means no rule matched, and it would not teach you the layout anyway.
>
> **(b)** Byte 3 is `02`, so the spec says big-endian. Bytes 4–7 are `00 00 00 03`, which is 3. Read as little-endian they would be `0x03000000` = 50,331,648 records, which is absurd for a 26-byte file. Self-consistency also confirms big-endian: header 8 + 3 × 6 = 26, which equals the file size. (In this scenario the spec defines byte 3. Some real formats also declare their order inside the file, as in the ELF example from the endianness unit.)
>
> **(c)** Record *i* starts at 8 + 6*i*, so record 1 covers [14, 20): `dd if=zx2.bin bs=1 skip=14 count=6`. The bytes are `00 02 7b 68 65 78` (id 2, data `{hex`). Offset 14 is `0x0e`, so the record straddles two xxd lines: the id sits at the end of the first line and the data at the start of the second.
>
> **(d)** One way to do it:
>
> 
>
```python
import re, struct
data = open('zx2.bin', 'rb').read()
e = '>' if data[3] == 2 else '<'
count = struct.unpack(e + 'I', data[4:8])[0]        # 3
assert 8 + 6 * count == len(data)                    # 26: self-consistency
payload = b''.join(data[8 + 6*i + 2 : 8 + 6*i + 6] for i in range(count))
print(payload)                                       # b'flag{hex_42}'
print(re.fullmatch(rb'flag\{[a-z0-9_]+\}', payload)) # match object, not None
```
>
> Fragments like `flag` and `{hex` in the gutter are readable but do not satisfy the regex. You stop only when the assembled `flag{hex_42}` matches. As a second check, `dd` the other records and compare with the Python slices.
>
> **(e)** A timestamped line such as "minute 3: byte 3 = 02, so big-endian; count = 3; 8 + 18 = 26 matches the file size; assembled `flag{hex_42}`, regex matched." Add the checkpoint at minute 5, and note any difference from the manual, if one existed, instead of assuming it is harmless.
