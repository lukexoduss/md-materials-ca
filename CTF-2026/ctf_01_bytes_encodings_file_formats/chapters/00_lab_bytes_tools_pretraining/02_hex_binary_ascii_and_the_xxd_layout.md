## Hex, Binary, ASCII and the xxd Layout

### Advance Organizer

In ch00.it01 you pinned a container, set a timebox, and kept a solve log. This unit uses all three. Run everything in the pinned container, time each conversion, and log the numbers.

**The schema for this unit:** one byte has three notations (binary, hex, decimal), one lookup table (ASCII) assigns text meaning to some byte values, and one dump format (`xxd`) shows the bytes and their ASCII rendering side by side.

**Specimen:** the credential sample from RFC 7617 (HTTP Basic authentication), the same family of header as the `Authorization: Basic …` you already know. Before Base64 encoding, that credential is the 19-byte text `Aladdin:open sesame`. We append `\r\n` (the line ending HTTP uses) to make 21 bytes.

This is a public spec sample, not a retired CTF challenge. Challenge-based examples start in later units, where there are files and encodings to attach them to.

> [!question] Entry Prediction  
> Before scrolling, predict two things for `Aladdin:open sesame\r\n`: (a) how many hex digits the dump will use for those 21 bytes, and (b) what the right-hand gutter will show for the last two bytes.

> [!check]- Answer & Why  
> (a) 42 hex digits, because every byte is exactly two hex digits (21 × 2). (b) Two dots. `\r` and `\n` are control bytes, not printable characters, so the gutter has no glyph for them. You will see the real dump below.

### Chunked Structure & Dual Coding

**Chunk group A: one byte, three notations.** A byte is 8 bits. Split it into two 4-bit halves called **nibbles** (half a byte). A nibble has 16 possible values, so one hex digit (`0–9`, `a–f`) names one nibble, and a byte is exactly two hex digits. Bit weights inside a nibble are 8-4-2-1, left to right.

| 0–3 | 4–7 | 8–b | c–f |
| --- | --- | --- | --- |
| 0 = 0000 | 4 = 0100 | 8 = 1000 | c = 1100 (12) |
| 1 = 0001 | 5 = 0101 | 9 = 1001 | d = 1101 (13) |
| 2 = 0010 | 6 = 0110 | a = 1010 (10) | e = 1110 (14) |
| 3 = 0011 | 7 = 0111 | b = 1011 (11) | f = 1111 (15) |

**Chunk group B: ASCII.** ASCII is a table assigning characters to byte values. `xxd` only draws the printable ones.

| Byte range | What it is | Gutter shows |
| --- | --- | --- |
| `0x00`–`0x1f` | Control bytes, including `00` NUL (null), `0a` LF (line feed), `0d` CR (carriage return) | `.` |
| `0x20`–`0x7e` | 95 printable characters. Landmarks: `20` space, `30`–`39` digits, `41`–`5a` upper-case, `61`–`7a` lower-case | the character itself |
| `0x7f` | DEL (delete) | `.` |
| `0x80`–`0xff` | Outside ASCII | `.` |

Upper and lower case differ by exactly one bit, worth `0x20`: `A` is `0x41` and `a` is `0x61`.

```mermaid
flowchart LR
  subgraph LINE["one xxd line"]
    O["offset<br/>00000010:<br/>position of first byte on this line, in hex"]
    H["hex columns<br/>616d 650d 0a<br/>2 digits = 1 byte = the truth"]
    G["gutter<br/>ame..<br/>printable: the character, else a dot"]
  end
  O --> H
  H -->|"same bytes, lossy view"| G
```

Real output follows. These commands are not in your lab image yet. Run `dpkg -s xxd` there and record your version.

> **Environment for all outputs below:** Ubuntu 24.04.5 LTS sandbox, package `xxd` 2:9.1.0016-1ubuntu7.20. The course image is Debian stable or Kali-rolling, so confirm the layout matches in your pinned container. I expect it to, since the xxd format is long-standing [Inference]. No licensed tools or hardware are needed.

#### Worked Example: read a dump cold

```bash
printf 'Aladdin:open sesame\r\n' | xxd
```

```
00000000: 416c 6164 6469 6e3a 6f70 656e 2073 6573  Aladdin:open ses
00000010: 616d 650d 0a                             ame..
```

1. **Offset first.** `00000010` is hex for 16, so line 2 starts at byte 16. Line 1 held 16 bytes, which is why the offsets step by 16.
2. **Hex columns.** `41 6c 61 64` is `A l a d`. Check one by hand. `6c` is `0110 1100`, which is 6×16+12 = 108, and 108 falls in `61`–`7a`, so it is lower-case `l`.
3. **Gutter.** `ame` are printable. The two dots sit exactly where the hex column says `0d 0a`.
4. **Length.** 16 + 5 = 21 bytes, which matches our count (19 + 2).

The space between `open` and `sesame` is `20`. It is printable, so the gutter shows a real blank (`open ses`). Spaces are invisible in the gutter, so confirm them in the hex column.

> **Binary view of the same bytes.** `xxd -b` prints binary instead of hex and uses 6 bytes per line, so the offsets step by 6 (`06`, `0c`). The offset still counts bytes.
>
> 
>
```bash
printf 'Aladdin:open sesame\r\n' | xxd -b | head -3
```
>
> 
>
```
00000000: 01000001 01101100 01100001 01100100 01100100 01101001  Aladdi
00000006: 01101110 00111010 01101111 01110000 01100101 01101110  n:open
0000000c: 00100000 01110011 01100101 01110011 01100001 01101101   sesam
```
>
> Compare `6c` with `01101100` and `20` with `00100000`. The bytes are the same, so hex is a notation, not a different kind of data.

#### Faded Example 1: finish the conversion

> [!question]  
> Complete this for the byte `0x65`: high nibble `6` → `0110`; low nibble `5` → ____; full byte ____; decimal 6×16+5 = ____; range check against `61`–`7a` → ____ case; character ____.

> [!check]- Answer & Why  
> `0101`; `01100101`; 101; lower; `e`. This matches the `e` in `sesame` in the dump above. Each nibble converts independently, which is why the 16-entry table is all you need to memorise.

#### Faded Example 2: read a short last line

Here is the last line of a dump of an unknown 39-byte blob:

```
00000020: 101c 6a13 0000 00                        ..j....
```

> [!question]  
> (a) What is the offset in decimal? (b) How many bytes are on this line, and what is the total blob length? (c) Which byte is `j`, and which range tells you it is a letter? (d) Name two different reasons a byte can appear as `.` here.

> [!check]- Answer & Why  
> (a) `0x20` = 32. (b) 7 bytes, so 32 + 7 = 39. (c) `6a`, in `61`–`7a`. (d) `10`, `1c`, `13` and `00` are control bytes below `0x20`. A byte at or above `0x7f` would also print as `.`. The hex column is the only place you can tell these apart.

#### Timebox and stop condition

Budget 25 minutes for a novice:

- 5 minutes: read the two tables above and recite the nibble table.
- 15 minutes: 20 hand conversions at 45 seconds or less each.
- 5 minutes: read the dumps in this unit cold.

**Drill:** convert each byte of `Aladdin:open sesame` by hand (19 bytes), plus `0d`, into binary, decimal and character. Then check against `xxd -b`. Log two times in your solve log: hand per byte, tool per byte.

**Stop and re-triage if** any hand conversion takes more than 45 seconds after 10 repetitions. Stop converting and drill only the 16-entry nibble table until you can recite it in under 60 seconds.

I'm not using CyberChef's magic mode here. It would hide the very skill this unit builds, and you could not tell whether its output was right.

### Discriminative Contrast

| Twin A | Twin B | How to tell them apart |
| --- | --- | --- |
| Gutter `.` = real period (`2e`) | Gutter `.` = any non-printable byte | Read the hex column beside it |
| `0a` LF | `0d` CR | Both are dots. `0d 0a` together is the CRLF line ending |
| Byte `0x30` (character `0`) | Byte `0x00` (NUL) | `30` is printable and `00` is not |
| `A` `0x41` | `a` `0x61` | They differ by `0x20` (one bit) |
| Offset `00000010:` | A byte value | The offset is a position (16), not file content |
| Text dump | Binary dump | Compare the gutter and the hex column. See below |

**Failed path.** The hypothesis is "a `.` in the gutter is a literal period." This is wrong, and a real dump kills it:

```bash
printf 'example.com\n' | xxd
```

```
00000000: 6578 616d 706c 652e 636f 6d0a            example.com.
```

The gutter shows two dots, but they are different bytes. The first is `2e`, a real period. The last is `0a`, a line feed. Only the hex column distinguishes them. This also refutes the misconception that **the gutter shows the real characters**. The gutter has at most 95 glyphs to cover 256 values, so it is lossy and the hex column is the truth.

**Text vs binary.** Here is an unknown blob (the RFC string, compressed with gzip 1.12). The compression step belongs to a later unit, and other gzip versions may produce different header bytes [Inference].

```bash
printf 'Aladdin:open sesame' | gzip -n -9 | xxd
```

```
00000000: 1f8b 0800 0000 0000 0203 73cc 494c 49c9  ..........s.ILI.
00000010: ccb3 ca2f 48cd 5328 4e2d 4ecc 4d05 00f8  .../H.S(N-N.M...
00000020: 101c 6a13 0000 00                        ..j....
```

About two-thirds of the gutter is dots. The few letters (`ILI`, `N-N`) appear by chance. Treat the blob as binary. This is a triage rule of thumb that later units sharpen.

We reject "just open it in a text editor." An editor hides NUL and CRLF bytes, so you would miss exactly the bytes that matter.

```mermaid
flowchart TD
  A["Dump the blob with xxd"] --> B{"Gutter mostly letters, digits, punctuation?"}
  B -- "yes" --> C["Treat as text. Still scan hex for 0d 0a and 00"]
  B -- "no, mostly dots" --> D["Treat as binary. Do not open in a text editor"]
  C --> E["Any dot that matters? Read its hex byte: 2e is a period, 00 0a 0d are not"]
  D --> E
```

### Exit Check (Retrieval & Discrimination)

> [!question]
>
> 1. Convert `0x73` by hand to binary, decimal and character. Then run `printf 's' | xxd -b` to verify. State which was faster for you and why.

> [!check]- Answer & Why  
> `0111 0011`, 115, `s`. After the drill, hand conversion of one byte is plausibly as fast as typing a command, but this timing is your own to log. The tool wins on volume (dozens of bytes). Hand wins for 1–4 bytes mid-dump, and it is the only way to verify the tool.

> [!question]  
> 2. Given `00000010: 616d 650d 0a ame..`, state the offset in decimal, the number of bytes on the line, which bytes are dots, and the total file length.

> [!check]- Answer & Why  
> 16; 5 bytes; `0d` and `0a`; 21 bytes. The offset counts bytes from the start, so length = last offset + bytes on the last line.

> [!question]  
> 3. In `6578 616d 706c 652e 636f 6d0a`, which gutter dot is a real period, and how do you know?

> [!check]- Answer & Why  
> The `.` after `example` is `2e`, which is in the printable range. The final `.` is `0a`. The rule is that a dot is ambiguous until you read its hex.

> [!question]  
> 4. `M` is `0x4d`. Write its lower-case partner in hex and binary, and say which bit changed.

> [!check]- Answer & Why  
> `0x6d` (`m`). `0100 1101` → `0110 1101`. The bit worth `0x20` flipped from 0 to 1. This is the same `m` you saw in `sesame`.

> [!question]  
> 5. A dump's gutter is `..........s.ILI.` over most of its length. Text or binary, and why not "open it in an editor"?

> [!check]- Answer & Why  
> Binary, because dots dominate and the letters are coincidental. An editor hides NUL and CRLF bytes, which you need to see.

### Retention Anchors

- **One byte = two hex digits = two nibbles = 8 bits.** Nibble weights are 8-4-2-1.
- **Printable ASCII is `0x20`–`0x7e` (95 values).** Digits are `30`–`39`, upper-case `41`–`5a`, lower-case `61`–`7a`. Case flips with the bit worth `0x20`.
- **Control bytes:** `00` NUL, `0a` LF, `0d` CR. `0d 0a` is CRLF.
- **Contrast pairs:** `.` as `2e` vs `.` as non-printable; `0x30` ('0') vs `0x00` (NUL); the offset (position) vs a byte value; hex (notation) vs binary (same bytes, different notation).
- **xxd line = offset, hex columns, gutter.** The hex column is the truth and the gutter is lossy.
- **Decision rule:** a gutter that is mostly dots means binary; mostly letters means text. We reject the text editor because it hides NUL and CRLF.
- **Stop-and-re-triage trigger:** more than 45 seconds per hand conversion after 10 reps means drill the 16-entry nibble table first.
- **Failed path:** "a gutter dot is a literal period." Killed by `2e` vs `0a` in `example.com`.
