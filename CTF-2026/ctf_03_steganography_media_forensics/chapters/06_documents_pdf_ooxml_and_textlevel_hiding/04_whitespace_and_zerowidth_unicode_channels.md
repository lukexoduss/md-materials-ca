## Whitespace and Zero-Width Unicode Channels

### Advance Organizer

**Goal:** Take a text file that looks blank or normal, make its invisible characters visible, map each symbol to bits, and rebuild the bytes.

**Refreshers**

- *ch00.it02 (bit masks, shifts, bit planes):* a byte is 8 bits, and packing bits into bytes MSB-first means the first bit read becomes the highest-weight bit.
- *ch01.it02 (Tier 0):* `strings` prints runs of printable ASCII, so it is blind to anything outside that range.

**Terms you need**

- A **code point** is the number Unicode assigns to a character, written like `U+2003`.
- **UTF-8** stores that number as 1 to 4 bytes. A plain space is 1 byte (`20`). U+2003 (EM SPACE, a wide space) is 3 bytes (`e2 80 83`).
- A **zero-width character** draws nothing but still occupies bytes.
- A **homoglyph** is a different code point that looks like another letter, such as Cyrillic `е` (U+0435) standing in for Latin `e` (U+0065).

**Applies when:** a text, document-text, or pasted-text artifact looks empty or ordinary but its byte count or behaviour disagrees with what you see.

**Timebox:** 20 minutes for a novice. **Stop and re-triage if** `cat -A` and a code-point census show only ordinary characters.

Reference characters, produced by running the commands (GNU coreutils 9.4 and Python 3.12.3 on Ubuntu 24; Debian bookworm ships coreutils 9.1, same `-A` behaviour, not re-run there):

| Code point | Name | UTF-8 bytes | `cat -A` prints |
| --- | --- | --- | --- |
| U+0020 | SPACE | `20` | (a space) |
| U+2003 | EM SPACE | `e2 80 83` | `M-bM-^@M-^C` |
| U+200B | ZERO WIDTH SPACE | `e2 80 8b` | `M-bM-^@M-^K` |
| U+200C | ZERO WIDTH NON-JOINER | `e2 80 8c` | `M-bM-^@M-^L` |
| U+200D | ZERO WIDTH JOINER | `e2 80 8d` | `M-bM-^@M-^M` |
| U+202C | POP DIRECTIONAL FORMATTING | `e2 80 ac` | `M-bM-^@M-,` |
| U+FEFF | ZERO WIDTH NO-BREAK SPACE | `ef bb bf` | `M-oM-;M-?` |
| U+0435 | CYRILLIC SMALL LETTER IE | `d0 b5` | `M-PM-5` |

`cat -A` marks each byte at or above `0x80` with an `M-` prefix, tabs as `^I`, and line ends as `$`. Anything that prints `M-` is not ASCII.

### Entry Prediction

> [!question] Entry Prediction  
> You are given `whitepages.txt`, a challenge file whose editor view looks completely blank. Before running anything, predict what `cat` and `strings` print. Then name the one cheap command that would let you make progress.

> [!check]- Answer & Why  
> Both print nothing useful. Published writeups report that `cat` showed nothing and that `strings` gave the same empty-looking result. The channel is made of characters you cannot see, so the first move is to make characters visible, not to decode. `cat -A` or `xxd` does that for pennies. Guessing a decoder first would be roulette, because you would not yet know what symbols exist. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/WhitePages)

### Conceptual Why + Worked Example

**Why this works.** A text file stores code points, not pictures. Two characters can render identically and still be different numbers, so the difference lives in the bytes. Any hidden-text scheme needs two things:

1. At least two symbols a reader cannot tell apart.
2. A rule mapping each symbol to a bit (or to a digit, if there are more than two symbols).

So the procedure has a fixed order: see the symbols, count them, map them, pack them, check the result.

**Worked example: picoCTF "WhitePages"** (Forensics, 250 points, retired). A writeup collection lists it under picoCTF 2019 with John Hammond as author. Flags are per-player, so no flag is reproduced here. The file is mirrored in a public writeup repository: `github.com/Nightxade/ctf-writeups/tree/master/assets/CTFs/picoCTF/whitepages.txt`. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)

**Step 0: Setup.** Base image `debian:bookworm`. The evidence stays read-only, with a hash before and after.

```bash
sha256sum evidence/whitepages.txt          # record this value
docker run --rm -it -v "$PWD/evidence:/evidence:ro" debian:bookworm bash
# inside the container:
apt-get update && apt-get install -y --no-install-recommends xxd python3
dpkg-query -W -f='${Package} ${Version}\n' coreutils xxd python3   # record the exact versions
```

I have not recorded the exact bookworm revision strings. Capture them in your transcript.

**Step 1: `cat -A /evidence/whitepages.txt | head -c 200`**

- *Why now:* it is the cheapest command that exposes non-ASCII bytes.
- *Expected output:* `M-bM-^@M-^C` sequences mixed with plain spaces, per the reference table. The writeups did not report this view.
- *Rejected:* `strings` (blind to non-ASCII), and `binwalk`, `zsteg` and `steghide` (they hunt binary-format carriers, and this is plain text).

**Step 2: `xxd /evidence/whitepages.txt | head -5`**

- *Why now:* it shows exact byte values, which confirms what `cat -A` suggested.
- *Observed (reported, not re-run here):* the dump repeats two patterns, `e2 80 83` and `20`. A file of plain spaces would show only `20`, so a 3-byte pattern appearing means the characters are different. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)

**Step 3: census.** Count every unusual character instead of guessing.

```python
# census.py : read-only; prints how often each unusual character occurs
import sys
from collections import Counter
text = open(sys.argv[1], encoding="utf-8").read()
unusual = [c for c in text if ord(c) > 126 or ord(c) < 32 or c == " "]
for ch, n in Counter(unusual).most_common():
    print(f"U+{ord(ch):04X}  count={n}")
```

*Observed (reported):* the file is composed of just two characters, U+2003 and the ASCII space. Two symbols means one bit per symbol. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)

### Worked Example, Continued

**Step 4: map, pack, check.**

```python
# decode2.py : two symbols -> bits -> bytes. CAPS are the parameters you choose.
import sys
text = open(sys.argv[1], encoding="utf-8").read()
ZERO, ONE = "\u2003", " "      # if the output is garbage, swap these two
bits = "".join("0" if ch == ZERO else "1" for ch in text if ch in (ZERO, ONE))
usable = len(bits) - len(bits) % 8
data = bytes(int(bits[i:i+8], 2) for i in range(0, usable, 8))
ok = sum(32 <= b < 127 or b in (9, 10, 13) for b in data)
print(f"bits={len(bits)} leftover={len(bits)-usable} printable={ok}/{len(data)}")
print(data.decode("ascii", errors="replace"))
```

- *Why two polarities:* nothing in the file says which symbol is 0. One writeup used U+2003 as 0 and space as 1, and advises trying both. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)
- *Why the swap is cheap to judge:* ASCII bytes are below `0x80`. Flipping every bit sets the top bit of every byte, so the wrong polarity gives a printable ratio near zero. The right one gives a readable result.
- *Observed (reported):* the decoded text is a fake public-records page ending in the flag. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/WhitePages.html)
- *Plausibility check:* the printable ratio, plus the flag shape `picoCTF{...}`.

**Hypothesis ledger**

- *Claim:* the file is blank padding.
- *Supporting artifact:* the editor view, a weak one.
- *Falsifying artifact:* `xxd` shows two distinct byte patterns, one of them 3 bytes.

```mermaid
flowchart TD
  A["Text file looks blank or normal"] --> B["cat -A: any M- sequences, ^I, or trailing spaces before $?"]
  B -- "No" --> C["Code-point census: any non-ASCII character?"]
  C -- "No" --> S["Stop: ordinary text. Log the bounded null result and re-triage"]
  B -- "Yes" --> D["Census: count each distinct symbol"]
  C -- "Yes" --> D
  D --> E{"How many distinct symbols form the pattern?"}
  E -- "2" --> F["1 bit per symbol: try both polarities"]
  E -- "4" --> G["2 bits per symbol: base-4 digits"]
  E -- "Other" --> H["Read group size off the dump, then base N"]
  F --> I["Pack bits into bytes, MSB first"]
  G --> I
  H --> I
  I --> J["Plausibility check: printable ratio, magic bytes, flag shape"]
```

**The two misconceptions, refuted.**

- *"Visually identical means identical."* The em-space and ASCII-space gaps in WhitePages look the same on screen. The census separates them.
- *"Steganography needs a binary file."* This one is plain text.

### Faded Example

**Artifact:** YauzaCTF 2021 "Lorem Ipsum" (retired). The challenge file is a Lorem Ipsum excerpt. A writeup reports that the bytes between words were zero-width characters, which a vim view revealed. The writeup's **teaching illustration** of the scheme is not data from the challenge file. It uses four symbols as base-4 digits in increasing order: U+200C=0, U+200D=1, U+202C=2, and a fourth symbol. The writeup prints that fourth symbol as "U+FFEF", but Python reports U+FFEF as unassigned, so the intended character is probably U+FEFF [Inference]. Trust your own census, not the writeup's typing. [github](https://cpurcell31.github.io/2021/09/02/YauzaCTF-2021.html)

The illustration encodes `a` (97) as U+200D U+202C U+200C U+200D, which gives digits 1 2 0 1.

> [!question] Faded Example  
> The same illustration encodes the letter `b` as **U+200D U+202C U+200C U+202C**.
>
> 1. What does `cat -A` print for these four characters?
> 2. Write the four base-4 digits.
> 3. Compute the value, $1\cdot4^3 + \_\cdot4^2 + \_\cdot4^1 + \_\cdot4^0$, and convert it to a character.
> 4. Before decoding the real file, which two parameters must you read off the census and dump?

> [!check]- Answer & Why
>
> 1. `M-bM-^@M-^MM-bM-^@M-,M-bM-^@M-^LM-bM-^@M-,`. Each character is one `e2 80 xx` triple, and only the last byte differs.
> 2. Digits 1, 2, 0, 2.
> 3. $1\cdot64 + 2\cdot16 + 0\cdot4 + 2\cdot1 = 98$, which is `b`. It differs from `a` only in the last digit, 2 instead of 1.
> 4. The symbol alphabet (which code points appear, and how many) and the group size (how many symbols per letter). Count the run between visible words. The writeup's illustration uses four symbols per letter, yet it also describes 8-symbol blocks in the file, and I could not confirm why [Unverified]. That gap is the point: group size is an observation from the dump, never an assumption.

### Boundary Conditions & Failure Modes

**Symptoms of a wrong parameter**

- *Printable ratio near zero:* swap polarity or the digit order.
- *Right length but wrong text:* try LSB-first bit packing.
- *Leftover bits (`leftover` greater than 0):* look for framing, such as a header or terminator, or for a wrong group size.

**False positives**

- A single U+FEFF at the very start of a file is a byte-order mark (BOM, a file-start marker), not a payload.
- U+200C and U+200D appear in legitimate Persian, Indic and emoji text. A handful is not evidence, but a long, regular pattern between words is.
- U+00A0 (non-breaking space) is common in text copied from web pages.

**Ways to destroy the evidence**

- Always read the original bytes with `encoding="utf-8"`.
- Never work from a screenshot or a re-pasted copy. Some editors and chat tools normalise or strip these characters.

**A third family: ASCII-only whitespace**

- *Signal:* spaces and tabs at line ends. `cat -A` shows them as spaces before `$` and as `^I`.
- *Tool:* SNOW, which is free and open source. Debian packages it as `stegsnow` [Unverified for bookworm].

**Homoglyphs**

- *Signal:* non-ASCII letters (`M-P...` in `cat -A`) inside otherwise English words. One possible scheme uses Latin versus lookalike as the bit at each eligible letter [Inference].

**Stop and re-triage if** `cat -A` and the census show only ordinary characters and no trailing space or tab runs. That is a null result bounded by the probes you ran, not proof of absence. Log it and move to the other carriers (metadata, structure).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check  
> **Problem.** The writeup's base-3 illustration uses U+200B=0, U+200C=1, U+200D=2 and encodes `b` as: U+200B U+200B U+200B U+200C U+200B U+200C U+200D U+200D. Decode it. This is a teaching illustration, not challenge data.
>
> **Transfer.** NahamCon 2022 "No Space Between Us" (retired). A writeup reports that, besides ordinary text, there are line breaks and several occurrences of U+200C and U+200D. State your first three actions in order and what each rules in or out. Also say what you would do about not knowing which symbol is 0. [infosecwriteups](https://infosecwriteups.com/nahamcon-2022-ctf-write-up-no-space-between-us-challenge-887965280f77)

> [!check]- Answer & Why  
> **Problem.** The digits are 0 0 0 1 0 1 2 2, so $1\cdot3^4 + 0\cdot3^3 + 1\cdot3^2 + 2\cdot3^1 + 2\cdot3^0 = 81+0+9+6+2 = 98$, which is `b`. Leading zeros are padding, and every letter uses 8 digits in this scheme.
>
> **Transfer.**
>
> 1. `cat -A` on the original file. U+200C and U+200D print as `M-bM-^@M-^L` and `M-bM-^@M-^M`. This confirms the characters are really there.
> 2. The code-point census. Exactly two symbols form the pattern, so the channel is 1 bit per symbol. Check that no BOM or other noise is mixed in.
> 3. Decode with U+200C=0, U+200D=1 in 8-bit groups, then swap and judge both by printable ratio and flag shape.
>
> Do not trust "two symbols" until the census shows nothing else is hiding. The polarity question is settled by the plausibility check, never by guessing.

### Retention Anchors

**Decision triggers**

- A text artifact whose size or behaviour disagrees with its appearance: run `cat -A`, then the census.
- Exactly 2 symbols: bits, with both polarities. Exactly 4: base-4 digits.

**Invariants**

- See the characters before choosing a decoder.
- Parameters (alphabet, group size, polarity, bit order) come from the dump or the plausibility check, never from memory.
- Evidence stays read-only, hashed before and after.

**Error traps**

- Decoding from a pasted or rendered copy.
- Treating a lone BOM or ZWNJ as a payload.
- Trusting a writeup's typed code point over your own census.
- Reading a clean `cat -A` as proof that nothing is hidden.

**Next Steps**

- Next unit: ch07.it01, *Writing the Fixed Sweep Table in Integrated Sweep: Dispatch, Recursion, and Unaided Production*.
- **Related Topics:** ch00.it02 bit packing, ch01.it02 Tier 0 strings and metadata.
