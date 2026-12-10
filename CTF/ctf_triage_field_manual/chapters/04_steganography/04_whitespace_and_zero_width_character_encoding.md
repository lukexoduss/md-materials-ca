## Whitespace and Zero-Width Character Encoding

### Overview

Whitespace and zero-width character steganography hides data by encoding it into characters that are invisible or nearly invisible in normal rendering — trailing spaces and tabs at line ends, sequences of spaces/tabs mapped to binary, or true zero-width Unicode characters (zero-width space, zero-width joiner, zero-width non-joiner) inserted between or within visible text. Unlike image or audio stego, this technique hides data in plain text, source code, or any text-based file, making it especially relevant to source code dumps, chat logs, configuration files, and web page content in CTF challenges.

**Key Points**
- Two broad families: **ASCII whitespace stego** (spaces/tabs, typically trailing on lines or between words, mapped to binary) and **Unicode zero-width stego** (invisible Unicode code points inserted inline, invisible regardless of rendering engine)
- ASCII whitespace stego is visible in a hex/byte view but invisible in normal text rendering; Unicode zero-width stego is invisible in both normal rendering *and* casual reading, requiring codepoint-level inspection to even notice
- Common tool: **Snow** (whitespace steganography tool) for trailing-space encoding; zero-width stego is commonly associated with tools/techniques nicknamed "zero-width" encoders or the specific Unicode range used by certain steganography libraries
- These techniques are format-agnostic — they can be hidden inside any text medium: source code comments, commit messages, README files, HTML, JSON, chat transcripts, even URLs

### File and Artifact Identification

**Key Points**
- No special magic bytes to check — any plain text file, source file, or text-bearing document is a candidate
- The tell is **usually** structural: lines with unexpected trailing whitespace, inconsistent line lengths in a hex/byte view, or an unusually high character count relative to visible content
- Copy-pasting suspicious text into a plain hex viewer or byte-count tool immediately surfaces invisible characters that visual inspection alone will miss

**Tool-and-Command Cheatsheet**
```bash
cat -A file.txt                      # shows trailing whitespace as $, tabs as ^I
sed -n 'l' file.txt                  # unambiguous whitespace/control char display
xxd file.txt | less                  # raw byte view, spot unexpected 0x20/0x09 patterns
wc -c file.txt                       # total byte count vs visible-character expectation
python3 -c "
with open('file.txt', 'rb') as f:
    data = f.read()
print(len(data), 'bytes total')
print(repr(data[:200]))              # repr reveals \t, trailing spaces, and unicode escapes
"
```

### Decision Tree

```mermaid
flowchart TD
    A[Text-based artifact received] --> B{Visual inspection shows anything odd?}
    B -->|Trailing whitespace visible or line lengths inconsistent| C[Suspect ASCII whitespace stego]
    B -->|Text looks completely normal| D{Copy text and check byte length vs visible char count}
    D -->|Byte count exceeds expected visible character count| E[Suspect zero-width Unicode stego]
    D -->|Counts match| F{Any known stego tool hinted by challenge context?}
    F -->|Yes| G[Use that specific tool for extraction]
    F -->|No| H[Reconsider - may not be text-stego; check other categories]
    C --> I[Run cat -A or sed -n l to visualize whitespace explicitly]
    I --> J{Pattern of spaces/tabs at line ends or between tokens?}
    J -->|Yes, consistent binary-like pattern| K[Map space/tab to 0/1, decode]
    J -->|No clear pattern| L[Try Snow tool directly - handles common whitespace stego conventions]
    E --> M[Inspect codepoints with Python/hexdump -C on UTF-8 bytes]
    M --> N{Zero-width characters found - U+200B, U+200C, U+200D, U+FEFF etc?}
    N -->|Yes| O[Map codepoint sequence to binary, decode]
    N -->|No unusual codepoints| H
    K --> P[Validate decoded output - readable flag?]
    O --> P
    G --> P
    P -->|Yes| Q[Submit]
    P -->|No, still garbage| R[Reconsider bit-mapping order or character-to-bit assignment]
```

### Ordered Investigative Questions

1. **Does the file/text have any visible irregularity** — inconsistent line lengths, trailing spaces visible in an editor with whitespace rendering enabled, or unusual gaps between words? — a fast first-pass filter even before tooling.
2. **What is the raw byte count of the suspicious text versus what a normal reading would expect?** — a text block that "reads" as 50 characters but is 400 bytes long has roughly 350 bytes of something invisible.
3. **Is the invisible content ASCII whitespace (space/tab) or true Unicode zero-width characters?** — this determines whether a simple `cat -A` reveals it directly or whether codepoint-level Python inspection is required.
4. **If ASCII whitespace, is the encoding at line-ends (trailing spaces per line = one bit or one character) or inline (spaces/tabs between words as a binary stream)?** — different encodings require different parsing logic.
5. **If Unicode zero-width, which specific codepoints are present, and how many distinct ones?** — 2 distinct invisible codepoints suggests binary (0/1) encoding; more than 2 suggests a larger alphabet (e.g., base64-like encoding using zero-width variants).
6. **Where in the file/message does the invisible content appear** — is it clustered in one location, or distributed throughout? — clustering suggests a single encoded block; distribution might mean per-character or per-word encoding tied to visible content.
7. **Is there a known convention this matches** (Snow's line-ending format, a documented zero-width-stego library's specific codepoint mapping)? — recognizing the tool/library saves reverse-engineering the scheme from scratch.

### ASCII Whitespace Encoding — Mechanics

The simplest and most common convention: trailing spaces and tabs appended to the end of each line, where a space represents one bit value and a tab represents the other (or vice versa), read line-by-line to reconstruct a bitstream.

$$\text{bit}_i = \begin{cases} 0 & \text{if line } i \text{ ends in space} \\ 1 & \text{if line } i \text{ ends in tab} \end{cases}$$

Grouped into bytes (typically 8 bits per character, MSB or LSB first depending on the encoder), this reconstructs the hidden ASCII message.

**Tool-and-Command Cheatsheet**
```bash
# Snow — purpose-built whitespace steganography tool
snow -C -p "password" file.txt        # extract with Snow's default line-ending convention

# Manual line-ending extraction (space=0, tab=1 example)
python3 -c "
with open('file.txt', 'rb') as f:
    lines = f.read().split(b'\n')

bits = ''
for line in lines:
    stripped = line.rstrip(b' \t')
    trailing = line[len(stripped):]
    if trailing.endswith(b'\t'):
        bits += '1'
    elif trailing.endswith(b' '):
        bits += '0'

chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
message = ''.join(chr(int(b, 2)) for b in chars if len(b) == 8)
print(message)
"
```

### Unicode Zero-Width Encoding — Mechanics

True zero-width characters render as nothing, regardless of font or platform, because their Unicode category explicitly defines zero display width. The most commonly abused codepoints:

| Character | Codepoint | Name |
|---|---|---|
| ZWSP | U+200B | Zero Width Space |
| ZWNJ | U+200C | Zero Width Non-Joiner |
| ZWJ | U+200D | Zero Width Joiner |
| BOM/ZWNBSP | U+FEFF | Zero Width No-Break Space |
| Word Joiner | U+2060 | Word Joiner |

A typical scheme maps two distinct invisible codepoints to binary 0 and 1, inserts the resulting bitstream between or within visible words, and reconstructs the message by scanning for and decoding only those specific codepoints while ignoring all visible text.

**Tool-and-Command Cheatsheet**
```python
# Detect and extract zero-width characters from a UTF-8 text
text = open("suspicious.txt", encoding="utf-8").read()

zw_chars = {
    '\u200b': '0',   # ZWSP
    '\u200c': '1',   # ZWNJ
}

bits = ''.join(zw_chars[c] for c in text if c in zw_chars)
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
message = ''.join(chr(int(b, 2)) for b in chars if len(b) == 8)
print(message)
```

```bash
# Quick codepoint inventory of a text file to spot unusual invisible characters
python3 -c "
import unicodedata
text = open('suspicious.txt', encoding='utf-8').read()
seen = {}
for c in text:
    if unicodedata.category(c) in ('Cf', 'Zs') and c not in (' ', '\n', '\t'):
        seen[hex(ord(c))] = seen.get(hex(ord(c)), 0) + 1
print(seen)
"

# Online/offline zero-width detection tools also exist; a manual Python scan is the most reliable for CTF
grep -P "[\x{200B}\x{200C}\x{200D}\x{FEFF}\x{2060}]" -o suspicious.txt   # requires PCRE-enabled grep
```

### Example

**Example**
A short message is provided in a challenge chat log:

```
Meeting​ confirmed​ for​ Tuesday​.
```

This looks like an entirely ordinary sentence. Running a codepoint inventory:

```python
import unicodedata
text = open("message.txt", encoding="utf-8").read()
seen = {}
for c in text:
    if unicodedata.category(c) == 'Cf':
        seen[hex(ord(c))] = seen.get(hex(ord(c)), 0) + 1
print(seen)
```

**Output**
```
{'0x200b': 24, '0x200d': 16}
```

Two distinct zero-width codepoints (`U+200B` and `U+200D`) are present, appearing 40 times combined — consistent with a 5-byte binary-encoded message (40 bits ÷ 8 bits/char = 5 characters) hidden between the visible words.

```python
zw_map = {'\u200b': '0', '\u200d': '1'}
bits = ''.join(zw_map[c] for c in text if c in zw_map)
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
message = ''.join(chr(int(b, 2)) for b in chars)
print(message)
```

**Output**
```
z1pit
```

**[Inference]** A 5-character output that isn't itself flag-shaped commonly indicates either a partial extraction (wrong codepoint pairing, missed characters at message boundaries) or that the decoded content is a second-stage artifact (a password, a filename, a short code) rather than the flag itself — in this pattern, re-checking bit order (LSB vs MSB first) and confirming every zero-width instance in the file was captured (not just a truncated sample) are the first troubleshooting steps before concluding extraction failed entirely.

### Red Herrings and Misdiagnosis Traps

- **Assuming a file "looks clean" in a text editor means no whitespace stego is present** — most editors and terminals render trailing spaces, tabs, and zero-width characters identically to nothing at all; visual inspection in a standard editor is close to useless for this category without explicitly enabling whitespace/invisible-character display.
- **Checking only for one codepoint family and stopping** — a file might use ZWSP/ZWJ, or might use a completely different invisible-character set (Mongolian vowel separator U+180E, various tag characters in the U+E0000 range used in some more obscure encoding schemes); a negative result for the common pair doesn't rule out the broader category.
- **Assuming trailing whitespace at line-ends is accidental/formatting noise** — especially in source code or config files, trailing whitespace is often auto-stripped by editors, so its deliberate *presence and consistency* across many lines is itself the anomaly worth investigating, not something to dismiss as sloppy formatting.
- **Decoding with the wrong bit order and concluding the technique isn't in play** — a garbled decode from correctly-identified invisible characters is very often just an MSB/LSB or character-mapping (which symbol = 0 vs 1) mismatch, not proof the hypothesis is wrong.
- **Overlooking that copy-pasting between environments can silently strip or mangle invisible characters** — if working from a copy-pasted version of challenge text rather than the original file/download, some zero-width characters may already be lost in transit; always work from the original raw file/download when possible.

### Getting Unstuck Checklist

- Text looks completely ordinary and no obvious tool hint exists → run a full byte-count-vs-visible-character-count comparison as a fast universal screen before assuming this category doesn't apply.
- `cat -A` shows nothing unusual → the file may use Unicode zero-width characters instead of ASCII whitespace; switch to Python codepoint-category scanning (category `Cf`, Format characters) rather than a plain hex/text tool.
- Zero-width characters found but decode to garbage → try swapping which codepoint maps to 0 vs 1, try MSB-first vs LSB-first bit grouping, and check whether a third invisible codepoint (word/message separator) was mistakenly included in the bitstream.
- Whitespace found only at some lines, not all → the message may be shorter than the file's line count; only lines with actual trailing whitespace carry bits, blank/unmodified lines should be skipped rather than treated as zero-bits.
- Suspect the technique but can't find any invisible characters at all → reconsider the source; if working from a rendered webpage, PDF, or copy-paste rather than a raw text/source file, invisible characters may have been stripped upstream — get the rawest possible version of the artifact.
- Confirmed extraction and decoding logic are both correct but output still isn't a flag → treat the decoded string as an intermediate artifact and check it against other categories (it may be Base64, hex, or a password for a further-encrypted file).

### Related Topics

- **Steganography — Polyglot Files** (another format-tolerance-exploiting hiding technique, applied to binary rather than text formats)
- **Cryptography — Encoding Chains** (when decoded whitespace/zero-width output is itself Base64, hex, or further encoded)
- **Forensics — Metadata Extraction and Analysis** (checking document properties/comments for similar invisible-content patterns in non-plaintext formats)
- **OSINT — Social-Footprint Tracing** (zero-width character fingerprinting is also used as a real-world technique for leak-tracing/watermarking text, relevant background for advanced challenges)
- **Web Exploitation — XSS** (zero-width and whitespace tricks occasionally appear as payload obfuscation techniques in web-context challenges)