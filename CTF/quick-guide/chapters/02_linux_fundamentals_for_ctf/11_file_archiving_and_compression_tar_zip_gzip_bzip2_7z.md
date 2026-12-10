## File Archiving and Compression: tar, zip, gzip, bzip2, 7z

---

### Underlying Concept: Archiving vs. Compression

These are two distinct operations that are frequently combined but are not the same thing.

**Archiving** is the process of combining multiple files and directories into a single file, preserving metadata: file names, paths, permissions, ownership, timestamps, and symlinks. An archive format alone does not reduce size — it is a container.

**Compression** is the process of encoding data using fewer bits than the original representation, exploiting statistical redundancy in the data. Compression operates on a stream of bytes and produces a smaller stream. It knows nothing about file boundaries or metadata.

Most tools in this category do one or both:

| Tool | Archives | Compresses | Notes |
|---|---|---|---|
| `tar` | Yes | No (natively) | Delegates to gzip/bzip2/xz/zstd |
| `gzip` | No | Yes | Single-file only |
| `bzip2` | No | Yes | Single-file only |
| `xz` | No | Yes | Single-file only |
| `zip` | Yes | Yes | Both in one format |
| `7z` | Yes | Yes | Both in one format, multiple algorithms |

This distinction matters in CTF because a `.tar.gz` file is a `gzip`-compressed `tar` archive — two layers. Forensics challenges frequently nest formats, sometimes intentionally obscuring content behind multiple compression layers.

#### How Lossless Compression Works (Conceptual)

All tools here use lossless compression — the original data is exactly recoverable. The core algorithms:

**Deflate** (used by gzip, zip): combines LZ77 (a sliding window dictionary that replaces repeated byte sequences with back-references) with Huffman coding (variable-length prefix codes — frequent symbols get shorter codes).

**BWT + Huffman** (used by bzip2): applies a Burrows-Wheeler Transform (a reversible permutation that groups similar characters together), then Move-To-Front encoding, then Huffman coding. Slower but typically better compression ratio than deflate on text.

**LZMA / LZMA2** (used by 7z, xz): a chain-based variant of LZ with a very large sliding window (up to 4GB) and a range coder instead of Huffman. Highest compression ratio among common tools; significantly slower.

Compression ratio depends heavily on data entropy. Already-compressed data (JPEG, MP3, encrypted files) compresses poorly or not at all — attempting to compress random bytes may slightly *increase* size due to header overhead.

---

### `tar` — Tape Archive

`tar` was originally designed for sequential tape backup. It concatenates files into a single byte stream with headers between each file. By itself it does not compress — it is a pure archiving tool that has grown flag-based compression delegation.

#### Conceptual Structure of a tar Archive

```
┌─────────────────────────────────────┐
│  512-byte header block (file A)     │  ← name, size, mode, uid, mtime, checksum
├─────────────────────────────────────┤
│  file A content (padded to 512b)    │
├─────────────────────────────────────┤
│  512-byte header block (file B)     │
├─────────────────────────────────────┤
│  file B content                     │
├─────────────────────────────────────┤
│  two 512-byte zero blocks (EOF)     │
└─────────────────────────────────────┘
```

`tar` reads this sequentially — it was designed for tape where random access is impossible. This means extracting a single file from the middle requires reading past all preceding files.

#### Core Flags

`tar` flags can be written with or without leading dashes. Both `tar -xvf` and `tar xvf` work.

```bash
tar -c   # create archive
tar -x   # extract archive
tar -t   # list contents (table of contents)
tar -r   # append files to existing archive
tar -u   # update (append if newer)

tar -f archive.tar   # specify archive filename (almost always required)
tar -v               # verbose: print each file as processed
tar -p               # preserve permissions (default for root; explicit for non-root)
tar -C /target/dir   # change to directory before extracting
                     # extracts relative to /target/dir instead of CWD

tar --strip-components=1
# Remove N leading path components on extraction
# e.g., archive has ./project/src/file.c
# --strip-components=1 extracts to src/file.c
```

#### Compression Flags (Delegation)

```bash
tar -z   # gzip   (.tar.gz or .tgz)
tar -j   # bzip2  (.tar.bz2)
tar -J   # xz     (.tar.xz)
tar -a   # auto-detect compression from file extension
```

#### Common Operations

```bash
# Create compressed archive
tar -czvf archive.tar.gz /path/to/dir/
# -c : create
# -z : compress with gzip
# -v : verbose
# -f : file name follows

# Extract to current directory
tar -xzvf archive.tar.gz

# Extract to specific directory
tar -xzvf archive.tar.gz -C /tmp/extract/

# List contents without extracting
tar -tzvf archive.tar.gz

# Extract single file from archive
tar -xzvf archive.tar.gz ./path/inside/archive/file.txt
# Specify the path exactly as shown in -t output

# Create tar.bz2
tar -cjvf archive.tar.bz2 ./dir/

# Extract tar.xz
tar -xJvf archive.tar.xz

# Append file to existing (uncompressed) tar
tar -rvf archive.tar newfile.txt
# Note: cannot append to compressed archives

# Exclude files
tar -czvf archive.tar.gz ./dir/ --exclude='*.log' --exclude='.git'
```

#### CTF Pattern: Suspicious tar Archives

tar archives preserve **setuid/setgid bits** and **symlinks**. A maliciously crafted tar may contain:

- Symlink pointing outside the extraction directory (path traversal): `../../../../etc/cron.d/malicious`
- Hardlinks to sensitive files
- Setuid binaries

Inspect before extracting:
```bash
tar -tvf suspicious.tar | grep -E '^[lh]|[sS]'
# l : symlink entries
# h : hardlink entries
# s/S in permission field: setuid/setgid
```

---

### `gzip` — GNU Zip

`gzip` compresses a **single file**, replacing it with a `.gz` version. It does not archive — cannot bundle multiple files. Used in combination with `tar`.

```bash
gzip file.txt
# Compresses file.txt → file.txt.gz
# Deletes original by default

gzip -k file.txt
# -k : keep original file (do not delete)

gzip -d file.txt.gz
# -d : decompress (equivalent to gunzip)

gunzip file.txt.gz
# Convenience alias for gzip -d

gzip -c file.txt > file.txt.gz
# -c : write to stdout, don't modify input
# Useful in pipelines

gzip -l file.txt.gz
# -l : list compression stats: compressed size, original size, ratio, filename

gzip -v file.txt
# -v : verbose — show compression ratio

gzip -1 file.txt   # fastest compression, worst ratio
gzip -9 file.txt   # slowest compression, best ratio
# Default is -6
```

#### gzip File Format (Magic Bytes)

```
Offset  Value   Meaning
0-1     1f 8b   Magic number (identifies gzip)
2       08      Compression method (deflate)
3       flags
4-7     mtime
8       compression flags
9       OS
```

In CTF forensics, `file` and `xxd | head` let you identify disguised gzip files regardless of extension:

```bash
xxd mystery_file | head -2
# Look for: 1f 8b at offset 0
file mystery_file
# gzip compressed data, ...
```

---

### `bzip2` — Block-sorting Compressor

`bzip2` uses Burrows-Wheeler Transform + Huffman coding. Better compression ratio than gzip on most data, notably slower, same limitation of single-file only.

```bash
bzip2 file.txt
# Produces file.txt.bz2, deletes original

bzip2 -k file.txt
# -k : keep original

bzip2 -d file.txt.bz2
# -d : decompress

bunzip2 file.txt.bz2
# Alias for bzip2 -d

bzip2 -v file.txt
# -v : verbose, show compression ratio per block

bzip2 -1 to -9
# Compression level: block size from 100k to 900k
# Larger block = better compression, more memory
```

#### Magic Bytes

```
42 5a 68   →   "BZh"   (bzip2 signature)
```

---

### `xz` — LZMA/LZMA2 Compressor

`xz` provides the highest compression ratio among these tools at the cost of CPU and memory. Commonly used for distributing large source archives (Linux kernel, etc.).

```bash
xz file.txt
# Produces file.txt.xz, deletes original

xz -k file.txt
# -k : keep original

xz -d file.txt.xz
# -d : decompress

unxz file.txt.xz
# Alias for xz -d

xz -l file.txt.xz
# -l : list info: compression ratio, integrity check type

xz -0 to -9
# Compression preset levels
# -6 is default; -9 uses up to 674 MB RAM during compression

xz -T 4 file.txt
# -T : threads (use 4 cores for compression)
```

#### Magic Bytes

```
fd 37 7a 58 5a 00   →   "\xFD7zXZ\x00"
```

---

### `zip` — Compressed Archive Format

Unlike `tar+gzip`, `zip` archives and compresses simultaneously, storing each file compressed independently. This allows random access — extracting one file from a zip does not require decompressing the others. The format is standard across all OS platforms, which is why it remains common in CTF challenge file distribution.

#### Zip Structure

```
┌──────────────────────────────────┐
│  Local file header + data (A)    │  ← each file has its own header + compressed data
├──────────────────────────────────┤
│  Local file header + data (B)    │
├──────────────────────────────────┤
│  ...                             │
├──────────────────────────────────┤
│  Central directory               │  ← index of all files + offsets
├──────────────────────────────────┤
│  End of central directory record │  ← points to central directory
└──────────────────────────────────┘
```

The central directory at the end is the primary index. This design allows appending files without rewriting the archive, and enables random access. It is also the reason you can `unzip -l` quickly without full decompression.

#### Core Operations

```bash
# Create
zip archive.zip file1.txt file2.txt
zip -r archive.zip ./directory/
# -r : recursive

# Extract
unzip archive.zip
unzip archive.zip -d /target/dir/
# -d : extract to specified directory

# List contents
unzip -l archive.zip
# Shows: length, date, time, name

# Test integrity without extracting
unzip -t archive.zip
# -t : test — decompress to /dev/null and verify CRC

# View specific file without extracting
unzip -p archive.zip path/inside/file.txt
# -p : pipe to stdout

# Add to existing archive
zip archive.zip newfile.txt
# Appends (updates if file exists)

# Update only if newer
zip -u archive.zip file.txt
# -u : update

# Delete from archive
zip -d archive.zip file_to_remove.txt
# -d : delete entry
```

#### Password-Protected Zip

```bash
# Create with password
zip -e archive.zip files/
# -e : encrypt (prompts for password)

zip -P "password" archive.zip files/
# -P : specify password on command line (visible in process list — avoid)

# Extract with password
unzip -P "password" archive.zip

# Crack with john
zip2john archive.zip > zip.hash
john zip.hash --wordlist=/usr/share/wordlists/rockyou.txt

# Crack with hashcat
# Mode 13600 for WinZip AES, 17200/17210 for PKZIP
hashcat -m 17210 zip.hash /usr/share/wordlists/rockyou.txt
# -m 17210 : PKZIP (Mixed Multi-File)
```

#### Zip Encryption Types

There are two encryption schemes in zip, with very different security properties:

**ZipCrypto (legacy):** A stream cipher based on CRC. **Weak** — vulnerable to known-plaintext attack if you know 12 bytes of the plaintext. In CTF, if you know the contents of any file in the archive (e.g., a standard header, a common file like `LICENSE`), use `bkcrack`:

```bash
bkcrack -C archive.zip -c target.txt -p known_plaintext.txt
# -C : encrypted zip
# -c : ciphertext file inside zip
# -p : known plaintext file
# Recovers the 3 internal keys, then decrypts without needing password
```

**AES-256 (WinZip AES / Zip 2.0+):** Strong. No known-plaintext shortcut. Requires password cracking.

#### Magic Bytes

```
50 4b 03 04   →   "PK\x03\x04"   (local file header signature)
50 4b 05 06   →   "PK\x05\x06"   (end of central directory)
```

`PK` stands for Phil Katz, the creator of PKZIP.

---

### `7z` — 7-Zip

`7z` supports multiple compression algorithms (LZMA, LZMA2, PPMd, BZip2, Deflate) and container formats (7z, zip, tar, gzip, bzip2, xz, cab, iso, and many others). In CTF, it is primarily useful as a universal decompressor for obscure or mixed formats.

#### Core Operations

```bash
# Create .7z archive
7z a archive.7z files/
# a : add to archive

# Create with specific format
7z a archive.zip files/
# Format inferred from extension; can also use -t switch:
7z a -tzip archive.zip files/
# -t : force format type

# Extract preserving paths
7z x archive.7z
# x : extract with full paths

# Extract flat (no directories)
7z e archive.7z
# e : extract without path info

# Extract to directory
7z x archive.7z -o/target/dir/
# -o : output directory (no space between -o and path)

# List contents
7z l archive.7z
# l : list with details

# Test integrity
7z t archive.7z

# With password
7z x archive.7z -pSECRET
# -p : password (no space between -p and password)

# Crack with john
7z2john archive.7z > 7z.hash
john 7z.hash --wordlist=/usr/share/wordlists/rockyou.txt

# hashcat mode 11600 for 7-Zip
hashcat -m 11600 7z.hash /usr/share/wordlists/rockyou.txt
```

#### 7z as Universal Extractor

`7z` handles many formats beyond its own:

```bash
7z x file.iso     # ISO images
7z x file.cab     # Windows cabinet
7z x file.deb     # Debian packages (extracts outer ar)
7z x file.rpm     # RPM packages
7z x file.dmg     # macOS disk images (partially)
7z x file.rar     # RAR archives
```

In CTF forensics, when `file` identifies a format and standard tools reject it, try `7z x` as a fallback.

---

### Identifying Compressed Files by Magic Bytes

This is a core forensics/steganography skill. Files are frequently renamed or have extensions stripped.

```bash
file unknown_file
# Uses magic byte database to identify format

xxd unknown_file | head -4
# Manual inspection of first bytes
```

| Magic Bytes (hex) | ASCII | Format |
|---|---|---|
| `1f 8b` | `.`+`.` | gzip |
| `42 5a 68` | `BZh` | bzip2 |
| `fd 37 7a 58 5a 00` | `\xFD7zXZ\x00` | xz |
| `50 4b 03 04` | `PK..` | zip (and docx, xlsx, jar, apk) |
| `37 7a bc af 27 1c` | `7z\xBC\xAF'` | 7z |
| `1f 9d` | — | compress (.Z) |
| `52 61 72 21 1a 07` | `Rar!..` | RAR v4 |
| `52 61 72 21 1a 07 01 00` | `Rar!....` | RAR v5 |

---

### Worked CTF Walkthrough Pattern: Nested Compression Challenge

A common forensics challenge pattern: a file with no extension or a misleading extension that contains multiple nested layers of compression.

```bash
# Step 1: Identify the file
file mystery
# mystery: gzip compressed data, was "data2.bin"

# Step 2: Decompress, preserving original
cp mystery mystery.gz
gunzip mystery.gz
# Results in: mystery (the decompressed data2.bin)

file mystery
# mystery: bzip2 compressed data

mv mystery mystery.bz2
bunzip2 mystery.bz2

file mystery
# mystery: POSIX tar archive (GNU)

tar -xvf mystery
# Extracts contents...

file extracted_file
# extracted_file: Zip archive data

unzip extracted_file

file inner_file
# inner_file: ASCII text
cat inner_file
# flag{nested_compression_101}
```

**Automating the stripping loop** — when you know there are many layers:

```bash
#!/bin/bash
f="$1"
while true; do
    type=$(file -b "$f")
    echo "[*] $f : $type"
    case "$type" in
        *gzip*)     mv "$f" "$f.gz" && gunzip "$f.gz" && f="${f}" ;;
        *bzip2*)    mv "$f" "$f.bz2" && bunzip2 "$f.bz2" && f="${f}" ;;
        *XZ*)       mv "$f" "$f.xz" && unxz "$f.xz" && f="${f}" ;;
        *Zip*)      unzip -o "$f" && break ;;
        *tar*)      tar -xf "$f" && break ;;
        *ASCII*|*UTF*)  echo "[+] Done:" && cat "$f" && break ;;
        *)          echo "[!] Unknown type, stopping" && break ;;
    esac
done
```

[Inference] Behavior of this script may vary depending on how `file` reports output on your system; test and adjust `case` patterns accordingly.

---

### Compression in Other CTF Contexts

**Steganography:** Zip files can contain steganographic content. Some tools hide data in the comment field of the central directory or in the space between the last local file data and the start of the central directory ("zip comment" and "slack space").

```bash
unzip -z archive.zip
# -z : print zip comment
```

**Polyglot files:** A file can simultaneously be a valid image (JPEG) and a valid zip archive, since JPEG is read from the beginning and zip is read from the end (central directory). CTF challenges use this to hide zip contents inside images:

```bash
cat image.jpg archive.zip > polyglot.jpg
# polyglot.jpg is a valid JPEG and a valid zip
unzip polyglot.jpg
# unzip reads from end-of-file, finds the zip central directory, extracts normally
```

**Password-protected zip with known plaintext:** If the zip uses ZipCrypto and you know the exact bytes of any file inside (e.g., a `README` with predictable content, or a file that's publicly available), use `bkcrack` as shown above. The known-plaintext attack requires only 12 bytes of known plaintext at a known offset.

---

**Related Topics**

- `bkcrack`: known-plaintext attack against ZipCrypto-encrypted zip files
- `fcrackzip`: faster zip password cracker optimized for short passwords
- `zstd`: Facebook's Zstandard — modern compressor with better speed/ratio tradeoff than gzip; increasingly common in CTF challenge files
- `lz4`: extremely fast compression, low ratio — used in memory forensics and container layers
- RAR format and `unrar`/`rar` tools: common in CTF file distribution
- `binwalk`: automated extraction of embedded files and compressed streams from firmware and binary blobs
- `foremost` / `scalpel`: file carving based on magic bytes — recovers files from raw disk images
- Zip polyglot and JPEG/Zip dual-format challenges
- `zlib` (the library behind gzip deflate): directly relevant when reversing binary formats that embed compressed data
- Docker image layers: each layer is a gzip-compressed tar archive — relevant in container escape and forensics CTF categories
- Python `zipfile`, `tarfile`, `gzip` modules for scripted extraction in CTF automation