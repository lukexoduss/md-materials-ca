## Archive and Compressed File Recovery

### Overview

Archive and compressed file challenges test whether a competitor can identify container formats from raw bytes, repair or bypass corruption/encryption, and recursively unpack nested archives to reach a hidden flag. The core skill is treating every file as a byte stream first and a filename extension second — CTF authors routinely rename, truncate, concatenate, or password-protect archives to break naive tooling.

### File/Artifact Identification

**Key Points**
- Never trust the extension. A `.jpg` may be a renamed `.zip`; a `.zip` may have a corrupted local header but a valid central directory.
- Identification is layered: magic bytes → container structure → compression method → encryption presence.

**Magic byte / signature table**

| Format | Hex Signature (offset 0) | ASCII | Notes |
|---|---|---|---|
| ZIP | `50 4B 03 04` | `PK\x03\x04` | Empty archive: `PK\x05\x06`; spanned: `PK\x07\x08` |
| RAR4 | `52 61 72 21 1A 07 00` | `Rar!...` | |
| RAR5 | `52 61 72 21 1A 07 01 00` | `Rar!...` | |
| 7-Zip | `37 7A BC AF 27 1C` | `7z...` | |
| GZIP | `1F 8B` | | Single-file stream, often wraps tar |
| BZIP2 | `42 5A 68` | `BZh` | |
| XZ | `FD 37 7A 58 5A 00` | | |
| TAR | none reliable at offset 0 | `ustar` at offset 257 | POSIX tar magic is mid-file |
| ZSTD | `28 B5 2F FD` | | |
| LZ4 | `04 22 4D 18` | | |
| CAB | `4D 53 43 46` | `MSCF` | |
| ISO9660 | `43 44 30 30 31` at offset 32769 | `CD001` | |

**Command cheatsheet**
```bash
file suspicious.bin
xxd suspicious.bin | head -5
hexdump -C suspicious.bin | head -5
binwalk suspicious.bin
```

### Decision Tree

```mermaid
flowchart TD
    A[Unknown file] --> B{file / xxd magic match?}
    B -- ZIP sig --> C{Opens with unzip -l?}
    B -- RAR sig --> D{Opens with unrar l?}
    B -- 7z sig --> E{Opens with 7z l?}
    B -- gzip/bz2/xz sig --> F[Decompress stream, re-identify inner file]
    B -- No match / garbage header --> G{Entropy high across file?}

    C -- Yes, no password --> H[Extract normally]
    C -- Password prompt --> I[Go to Password/Encryption branch]
    C -- Error: bad header/CRC --> J[Go to Corruption Repair branch]

    D -- Yes --> H
    D -- Password prompt --> I
    D -- Error --> J

    E -- Yes --> H
    E -- Password prompt --> I
    E -- Error --> J

    F --> K{Inner file is another archive?}
    K -- Yes --> A
    K -- No --> L[Analyze inner file by its own type]

    G -- High entropy, no known sig --> M[Go to Embedded/Carving branch]
    G -- Low/medium entropy --> N[Check for truncated/prepended-junk header]
    N --> J

    H --> O{Extracted content is another archive?}
    O -- Yes --> A
    O -- No --> P[Proceed to file-type-specific analysis]
```

### Investigative Question Sequence

1. **What does `file` report, and does it match the extension?** — Mismatch is itself a signal the challenge wants you to notice.
2. **Does the archive list its contents without extracting?** (`unzip -l`, `7z l`, `unrar l`) — Confirms structural validity before you commit to extraction.
3. **Is a password required?** — Determines whether you go down the cracking/known-plaintext path or straight to extraction.
4. **Does extraction succeed cleanly, or throw CRC/header errors?** — Routes to repair tooling vs. normal analysis.
5. **Is the extracted content itself a recognized format, or another archive?** — CTF archives are frequently nested 3–10 layers deep; always loop back to identification.
6. **Is there more data after the archive's logical end-of-file marker?** — Trailing data after ZIP's End of Central Directory or appended data after a gzip stream is a classic hiding spot.

### Tool-and-Command Cheatsheet

**Key Points**

*ZIP*
```bash
unzip -l archive.zip                 # list without extracting
unzip archive.zip                    # extract
unzip -P password archive.zip        # known password
zipinfo -v archive.zip               # verbose metadata, per-entry flags
python3 -c "import zipfile; zipfile.ZipFile('a.zip').extractall()"
```

*RAR*
```bash
unrar l archive.rar
unrar x archive.rar
unrar x -pPASSWORD archive.rar
```

*7-Zip*
```bash
7z l archive.7z
7z x archive.7z
7z x -pPASSWORD archive.7z
```

*Gzip / Bzip2 / XZ*
```bash
gunzip -k file.gz            # -k keeps original
bunzip2 -k file.bz2
unxz -k file.xz
zcat file.gz | file -        # identify inner stream without writing to disk
```

*Tar combos*
```bash
tar -tvf file.tar            # list
tar -xvf file.tar
tar -xzvf file.tar.gz
tar -xjvf file.tar.bz2
tar -xJvf file.tar.xz
```

*Password cracking*
```bash
zip2john archive.zip > hash.txt && john hash.txt
rar2john archive.rar > hash.txt && john hash.txt
7z2john.pl archive.7z > hash.txt && john hash.txt
fcrackzip -u -D -p rockyou.txt archive.zip
john --wordlist=rockyou.txt hash.txt
```

*Recursive/blind unpacking*
```bash
binwalk -e suspicious.bin                # extract everything binwalk recognizes
binwalk --dd='.*' suspicious.bin         # force extraction of all signatures
foremost -i suspicious.bin -o carved/    # carve archives from raw disk/blob
```

### Corruption Repair Branch

**Key Points**
- ZIP is the most repair-friendly format because the **End of Central Directory (EOCD)** record at the file's tail is the real index; local file headers can be wrong and still extract via the central directory.
- A common CTF trick: correct the local header's compressed/uncompressed size or CRC fields, or fix a flipped "encrypted" bit.

```mermaid
flowchart TD
    A[unzip reports error] --> B{Error type}
    B -- "bad zipfile offset"/EOCD not found --> C[Search for PK\x05\x06 manually, truncate/pad file to align]
    B -- CRC mismatch on extract --> D[Try zip -FF or 7z x; ignore CRC and recover raw stream]
    B -- Unexpected end of stream --> E[File truncated: check if size matches Content-Length elsewhere, look for split archives .z01/.zip.001]
    C --> F[python3 zipfile with strict=False, or rebuild EOCD by hand]
    D --> G[Manually inflate raw deflate stream with Python zlib.decompressobj]
```

```bash
zip -FF broken.zip --out fixed.zip     # fix zip, tolerant repair
zip -F broken.zip --out fixed.zip      # lighter repair pass
7z x -tzip broken.zip                  # force zip type, often more tolerant than unzip
python3 -c "
import zlib
data = open('rawstream.bin','rb').read()
d = zlib.decompressobj(-15)  # raw deflate, no zlib/gzip header
print(d.decompress(data))
"
```

For gzip specifically, a missing/corrupt header can be bypassed by decompressing the raw DEFLATE stream directly (skip the 10-byte gzip header, ignore the CRC32 trailer).

### Password / Encryption Branch

**Key Points**
- ZIP has two encryption schemes: legacy **ZipCrypto** (weak, plaintext-attackable) and **AES-256** (via WinZip/7z extension, requires brute force or the actual password).
- Distinguish them: `zipinfo -v` shows the encryption method per entry.

```mermaid
flowchart TD
    A[Password-protected archive] --> B{ZipCrypto or AES?}
    B -- ZipCrypto --> C{Do you have ANY unencrypted copy of one file inside, or a known-plaintext fragment?}
    C -- Yes --> D[Known-plaintext attack: bkcrack]
    C -- No --> E[Brute force / dictionary: fcrackzip, john]
    B -- AES --> F{Password likely weak/reused from challenge story?}
    F -- Yes --> G[Wordlist attack: zip2john + john/hashcat mode 13600]
    F -- No --> H[Look elsewhere in challenge for the password: steg, metadata, other files]
```

```bash
# Known-plaintext attack against ZipCrypto
bkcrack -C encrypted.zip -c known_inner_file -p known_plaintext_copy
bkcrack -C encrypted.zip -c target_file -k <keys_from_above> -d recovered_file

# AES-256 ZIP brute force via hashcat
zip2john archive.zip > hash.txt
hashcat -m 13600 hash.txt rockyou.txt

# 7z AES brute force
7z2john.pl archive.7z > hash.txt
hashcat -m 11600 hash.txt rockyou.txt
```

### Nested/Recursive Archive Handling

**Example**

A common CTF pattern: `flag.zip` → contains `layer2.rar` → contains `layer3.tar.gz` → contains `flag.txt`.

```bash
#!/bin/bash
# Recursive auto-extractor for nested archive chains
mkdir -p work && cp "$1" work/current
cd work
while true; do
    f=$(file current)
    case "$f" in
        *Zip*) unzip -o current -d extracted ;;
        *RAR*) unrar x -o+ current extracted/ ;;
        *gzip*) gunzip -c current > extracted_file; mkdir -p extracted; mv extracted_file extracted/out ;;
        *7-zip*) 7z x current -oextracted -y ;;
        *) echo "No more known archive layers, inspect manually"; break ;;
    esac
    next=$(find extracted -type f | head -1)
    [ -z "$next" ] && break
    cp "$next" current
done
```

Prefer `binwalk -e --dd='.*'` as a fast blind alternative when you don't want to hand-write the loop, especially when layers are disguised with wrong extensions.

### Embedded/Carving Branch (No Recognized Signature)

When entropy is uniformly high and no signature matches, the archive may be **embedded inside another file** (appended to a JPEG, hidden in unused disk sectors) rather than standalone.

```bash
binwalk file.jpg                       # look for PK\x03\x04 offset inside the JPEG
dd if=file.jpg bs=1 skip=<offset> of=carved.zip   # carve from that offset to EOF
foremost -t zip,rar,7z -i file.jpg -o out/
scalpel file.jpg -o out/               # signature-based carver, config-driven
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Wrong extension trap**: spending time trying to "fix" a `.zip` that `file` actually reports as `Rar archive data` — always trust the magic bytes over the name.
- **Decoy password prompt**: some archives are ZipCrypto-"encrypted" with a trivially crackable/empty password purely to force use of `bkcrack`/`fcrackzip`, not to hide real security — don't assume AES-256 brute force is required until confirmed via `zipinfo -v`.
- **CRC errors that aren't corruption**: a "bad CRC" on extraction sometimes means the archive is intentionally encrypted and the tool is misreporting it as corruption — check for an encryption flag before assuming bit-rot.
- **Chasing the wrong nested branch**: when an archive contains multiple files, competitors often extract and analyze the first file exhaustively while the flag path is in a sibling file — list full contents (`unzip -l`, not just extraction) before deep-diving any single entry.
- **Ignoring trailing/appended data**: ZIP and gzip formats tolerate garbage before the stream start and, in ZIP's case, additional data after EOCD; tools that "successfully" extract may still be missing a second concatenated archive appended to the same file.
- **rockyou.txt tunnel vision**: not every password is in a generic wordlist — check the challenge name, description, and other files in the challenge bundle for a bespoke password before burning time on brute force.

### Getting Unstuck Checklist

- Re-run `file`, `xxd`, and `binwalk` from scratch — assume your first identification could be wrong.
- Diff the file size against what the format's header claims (e.g., ZIP local header uncompressed size field) to spot silent truncation.
- Check for a **second EOCD** or trailing bytes past the reported archive end (`tail -c` combined with a manual `PK\x05\x06` search).
- Try opening the "same" archive with a different tool — `unzip`, `7z`, and Python's `zipfile` have different tolerance for malformed structures, and one often succeeds where another fails.
- If password-protected, re-check every other file/asset in the challenge (image metadata, README, challenge title/flavor text) for a hidden password string.
- Consider whether the "archive" is actually a **polyglot** (valid archive + valid image/PDF simultaneously) — inspect with `binwalk` for multiple embedded signatures rather than assuming a single format.
- If stuck on extraction, skip straight to raw carving with `dd`/`foremost`/`scalpel` — you don't always need a clean extraction if you only need the flag bytes.
- Step away from CLI extraction and grep the raw archive bytes directly for the flag format string (`grep -a "FLAG{" archive.zip`) — sometimes the flag isn't compressed at all and sits in a header/comment field.

**Related Topics**
- Forensics — Disk Image Analysis and Partition Recovery
- Forensics — Memory Dump (RAM) Analysis
- Forensics — File Carving from Raw/Unallocated Space
- Forensics — Metadata Extraction and EXIF Analysis
- Cryptography — Known-Plaintext and Weak-Key Attacks (ZipCrypto deep dive)
- Steganography — Polyglot File Construction and Detection