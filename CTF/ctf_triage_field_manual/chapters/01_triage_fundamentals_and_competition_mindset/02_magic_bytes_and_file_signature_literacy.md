## Magic Bytes and File Signature Literacy

### Why Signatures Matter Before Anything Else

The first ten seconds of any forensics or stego challenge should be spent identifying what a file actually is, not what its extension claims it is. Challenge authors routinely strip, rename, or falsify extensions specifically to punish contestants who trust `file.jpg` at face value. A signature check is cheap, fast, and eliminates an entire category of misdiagnosis before it costs you time.

### Core Identification Steps

1. Run a hex dump of the first 32 bytes and compare against known magic byte tables.
2. Run `file` and treat its output as a strong hint, not ground truth — it can be fooled by crafted headers.
3. Check the file extension against the detected type; a mismatch is itself a signal, not noise.
4. If the header is unrecognized or garbled, check for a truncated/prepended-junk file before assuming exotic format.
5. Compute entropy on suspect files — near-random entropy across the whole file suggests encryption or compression; localized high-entropy regions suggest embedded/appended data.

### Tool-and-Command Cheatsheet

```
file suspicious_file
xxd suspicious_file | head -n 5
hexdump -C suspicious_file | head -n 5
binwalk suspicious_file
binwalk -e suspicious_file          # extract embedded/appended data
exiftool suspicious_file
strings -n 8 suspicious_file | head -n 50
```

Common magic bytes worth memorizing cold:

| Bytes (hex) | ASCII | Format |
|---|---|---|
| `FF D8 FF` | ÿØÿ | JPEG |
| `89 50 4E 47` | .PNG | PNG |
| `47 49 46 38` | GIF8 | GIF |
| `25 50 44 46` | %PDF | PDF |
| `50 4B 03 04` | PK.. | ZIP (also docx/xlsx/jar/apk) |
| `52 61 72 21` | Rar! | RAR |
| `7F 45 4C 46` | .ELF | ELF binary |
| `4D 5A` | MZ | PE/Windows executable |
| `1F 8B` | — | GZIP |
| `42 4D` | BM | BMP |

### Branching Decision Tree

```mermaid
flowchart TD
    A[Run file + xxd on target] --> B{Header matches extension?}
    B -- Yes --> C{Entropy uniform across file?}
    B -- No --> D[Trust header over extension - retag mentally]
    D --> C
    C -- Yes, high --> E[Suspect encryption/compression - go to Crypto or Archive branch]
    C -- No, localized spike --> F[Suspect embedded/appended data - run binwalk -e]
    C -- Low/normal --> G[Likely plain media/text - proceed to format-specific triage]
    F --> H{Extracted data has its own valid header?}
    H -- Yes --> I[Recurse: identify extracted file as new artifact]
    H -- No --> J[Treat as raw payload - try strings, entropy, known stego tool per format]
```

### Investigative Question Order

1. Does the header match a known signature at all, or is it garbage/random?
2. If it matches, does it match the stated extension?
3. Is the file size plausible for its claimed type (a 40KB "video" is suspicious)?
4. Does `binwalk` find a second signature anywhere past offset 0?
5. Does entropy analysis show a flat high plateau (whole-file crypto) or a step change (appended data)?

### Common Red Herrings and Misdiagnosis Traps

- Trusting the extension over the byte-level header — the single most common beginner mistake.
- Assuming `file` output is authoritative; it uses the same signature tables you can check yourself and can be spoofed by a crafted first few bytes.
- Stopping after finding *one* embedded file with `binwalk` when multiple payloads are nested or concatenated.
- Treating a valid-looking header as proof of a fully valid file — headers can be correct while the body is corrupted, truncated, or has a second file appended after the logical EOF marker.
- Ignoring trailing bytes after the format's defined end-of-file marker (e.g., data appended after PNG's IEND chunk) — this is one of the most common places challenge data hides.

### Getting Unstuck Checklist

- Re-run `xxd`/`hexdump` on the *last* 32 bytes, not just the first — trailing appended data is a classic hiding spot.
- Try `binwalk -e` even if the header looked "normal" — normal headers don't rule out appended payloads.
- If `file` gives a vague answer like `data`, compute entropy before assuming encryption; low-entropy "data" can just be a stripped/nonstandard header.
- Cross-check against an online or local magic-byte reference table if the header is unfamiliar — don't guess.
- If multiple signatures appear in one file, extract each and recurse the entire identification process on every extracted artifact independently.

**Related Topics**
- Entropy Analysis and Distinguishing Encryption from Compression
- Polyglot File Detection and Exploitation
- Extension Spoofing and Header Reconstruction
- Trailing Data and Appended Payload Extraction
- `binwalk` Signature Database Customization