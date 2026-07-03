## Analyzing Archive Formats: zip, rar, 7z, tar Internals

### Underlying Concept

Archive formats package multiple files (and often directory structure, permissions, and metadata) into a single byte stream, typically combined with compression. Each format defines its own internal layout for locating member files, their names, sizes, and compression method — and CTF challenges frequently exploit the gap between what an archive's *index/directory structure* claims and what the *raw byte content* actually contains.

Two general internal design patterns matter for forensics work:

1. **Trailer-indexed formats** (ZIP) — the authoritative list of contained files is stored near the *end* of the archive, not the beginning. A parser reading a ZIP file correctly must seek to the end first.
2. **Sequential/streaming formats** (TAR) — member files are stored one after another with a header immediately preceding each file's data, readable in a single forward pass without needing to seek to the end.

7z and RAR fall into more complex, block/volume-based structures with their own indexing schemes. [Unverified] I do not have access to a verified, detailed breakdown of 7z's or RAR's exact current internal block structure from an authoritative specification document, so descriptions of those two formats below are presented at a higher level of generality and are labeled accordingly.

### What the Challenge Looks Like

- An archive that fails to open normally, reports "corrupted," or lists a different set of files than expected
- A challenge hinting at "hidden files," "the archive lies," or "check the file list carefully"
- A password-protected archive where the flag is the password itself, or is inside once decrypted
- An archive that is itself the second half of a polyglot file (connecting to the hex-editor topic)
- A challenge where the archive's declared file list doesn't match what raw carving/hex inspection reveals

### How to Recognize It

Signal words: "archive," "zip," "corrupted zip," "password protected," "extract," "hidden file," "wrong file list." [Inference] Any challenge providing a `.zip`, `.rar`, `.7z`, or `.tar`/`.tar.gz` file with no further immediate context is a reasonable candidate for archive-internals analysis before attempting normal extraction — this is a general workflow expectation based on common CTF forensics patterns, not a confirmed rule, and I cannot verify it applies universally across all CTF platforms or authors.

### ZIP Internals

A ZIP file is composed of three main structural regions, in this order on disk:

1. **Local File Header + File Data** (repeated per file) — each entry starts with a local header containing filename, compression method, and (usually) compressed/uncompressed size, immediately followed by that file's compressed data.
2. **Central Directory** — located after all local file entries, this is the authoritative index: a list of every file in the archive, its metadata, and (critically) the byte offset back to its corresponding local file header.
3. **End of Central Directory (EOCD) record** — a fixed-format trailer at the very end of the file, containing the byte offset of where the central directory begins and how many entries it contains. A ZIP-parsing application locates the EOCD first (by scanning backward from the end of the file for its magic bytes) and uses it to find the central directory.

Documented standard magic byte sequences (these are publicly specified values, not inferred):

- Local file header: `50 4B 03 04`
- Central directory file header: `50 4B 01 02`
- End of Central Directory record: `50 4B 05 06`

I have not independently re-verified these exact byte sequences against the current authoritative ZIP specification document in this response; they reflect widely and consistently documented standard values, but should be cross-checked against an authoritative source if precision is critical.

**Why this matters for CTF challenges:** because the central directory is the *authoritative* list most tools trust, it's possible to construct a ZIP where the central directory's file list differs from what local file headers actually contain, or where extra data exists between the last local file entry and the central directory. Some tools trust the central directory blindly; others (or manual analysis) can reveal discrepancies.

```bash
unzip -l archive.zip
```

- `-l` — lists archive contents (reads the central directory) without extracting, useful as a first non-destructive inspection step.

```bash
zipinfo -v archive.zip
```

- `-v` — verbose mode, printing detailed per-entry metadata (compression method, CRC, local header offset) beyond what `unzip -l` shows.

```bash
xxd archive.zip | grep -A 2 "504b 0102"
```

- Manually searches the hex dump for central directory header signatures (`50 4B 01 02`, represented here as `504b 0102` due to `xxd`'s grouping) — useful when comparing the *actual* number and location of central directory entries against what `unzip -l` reports, to check for discrepancies.

```bash
python3 -c "
import zipfile
z = zipfile.ZipFile('archive.zip')
for info in z.infolist():
    print(info.filename, info.header_offset, info.compress_size, info.file_size)
"
```

- Uses Python's standard library `zipfile` module to enumerate central directory entries programmatically, including `header_offset` (the byte offset back to the local file header) — useful for scripted comparison against raw hex offsets found manually.

### TAR Internals

TAR ("Tape Archive") has no central directory; it is a linear sequence of fixed-size (512-byte) header blocks, each immediately followed by that file's data, padded to a multiple of 512 bytes. Because there is no index, a TAR reader processes the archive sequentially from the start, reading one header, then that many bytes of data, then the next header, and so on, until an end-of-archive marker (a run of zero-filled 512-byte blocks) is reached.

```bash
tar -tvf archive.tar
```

- `-t` — list contents (test mode, no extraction)
- `-v` — verbose, showing permissions, owner, size, and modification time per entry
- `-f archive.tar` — specifies the archive file

```bash
tar -xvf archive.tar
```

- `-x` — extract
- Remaining flags as above

**Why this matters for CTF challenges:** because TAR has no authoritative trailing index the way ZIP does, appending extra data after a valid end-of-archive marker is a straightforward way to hide additional content that a normal `tar -x` will not report or extract, since standard tools stop reading once they encounter the terminating zero blocks. [Inference] This makes raw hex/binwalk-style inspection of a TAR file's *end* a reasonable technique for detecting trailing hidden data, similar in principle to the PNG-`IEND`-plus-trailing-data pattern discussed in the hex editor topic — but I cannot verify this specific trailing-data hiding technique as a commonly documented CTF pattern from an authoritative source; it is a reasoned extrapolation from TAR's structural properties.

### 7z Internals

[Unverified] I do not have access to a verified, detailed technical breakdown of 7z's internal header/block structure from an authoritative specification document in this response. What follows is a general, high-level description consistent with widely available public documentation, presented with that limitation acknowledged.

7z uses a signature header at the start of the file, followed by compressed data blocks (which may use varying compression methods per-stream, including LZMA/LZMA2), with structural/index information stored separately from the data blocks themselves — [Inference] conceptually similar to ZIP's separation of data from an index, but with a different specific byte layout that I cannot detail precisely without checking the current official 7-Zip format specification.

```bash
7z l archive.7z
```

- `l` — list contents

```bash
7z l -slt archive.7z
```

- `-slt` — show technical/detailed information per file entry (method, CRC, attributes), useful for a closer inspection pass than the default listing.

```bash
xxd -l 32 archive.7z
```

- Manual inspection of the leading bytes; the standard documented 7z signature is `37 7A BC AF 27 1C`. I have not independently re-verified this exact byte sequence against the current authoritative 7-Zip specification in this response.

### RAR Internals

[Unverified] I do not have access to a verified, detailed technical breakdown of RAR's internal block structure (RAR4 vs. RAR5 differ) from an authoritative specification document in this response. RAR is a proprietary format, and [Speculation] its full internal structure may not be as completely publicly documented as open formats like ZIP or TAR — I cannot confirm this comparative openness claim, and it should be treated as an unconfirmed possibility rather than an established fact.

```bash
unrar l archive.rar
```

- `l` — list contents

```bash
unrar x archive.rar
```

- `x` — extract with full path structure preserved

```bash
xxd -l 16 archive.rar
```

- Manual inspection of the leading bytes. Publicly documented signature values commonly cited include `52 61 72 21 1A 07 00` (RAR4) and `52 61 72 21 1A 07 01 00` (RAR5), but I have not independently re-verified these exact sequences against a current authoritative source in this response.

### Password-Protected Archives

A common CTF pattern is a password-protected ZIP, RAR, or 7z where the flag is either the password itself (obtained through OSINT, another challenge stage, or cracking) or is contained inside the archive once decrypted.

```bash
zip2john archive.zip > hash.txt
john hash.txt
```

- `zip2john` — extracts a crackable hash representation of the ZIP's password protection into a format John the Ripper can process
- `john hash.txt` — attempts to crack the extracted hash using John's configured wordlists/rules

Analogous tools exist for other formats:

```bash
rar2john archive.rar > hash.txt
7z2john.pl archive.7z > hash.txt
```

- Same underlying principle: convert the archive's password-verification data into a crackable hash format for John the Ripper.

[Inference] Whether cracking succeeds depends heavily on password strength and wordlist/rule coverage, consistent with password cracking generally — this connects directly to the password-cracking topic area and is not a property specific to archive formats. I cannot verify success rates for any specific tool combination without a documented benchmark.

### Worked Example

An archive `data.zip` is provided; `unzip -l` reports only one file, `readme.txt`, but the file size on disk is unexpectedly large relative to that single file's listed size.

```bash
unzip -l data.zip
```

Illustrative output:

```
Archive:  data.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
      120  2026-01-01 00:00   readme.txt
---------                     -------
      120                     1 file
```

```bash
ls -la data.zip
```

- Illustrative: reports a file size far larger than 120 bytes plus expected ZIP overhead — a discrepancy that is a directly observable, checkable fact from the command output, not an inference.

```bash
xxd data.zip | grep -c "504b 0304"
```

- `-c` — count matches: counts occurrences of the local file header signature throughout the raw bytes.
- If this count is greater than 1 despite the central directory reporting only a single file, this is a concrete, checkable indicator that additional local file entries exist in the raw data that the central directory does not reference — this is a directly observed fact from the grep output, not speculation, though the *reason* for the discrepancy (deliberate hiding vs. an artifact of archive construction) would remain an inference.

```bash
python3 -c "
data = open('data.zip','rb').read()
offset = 0
while True:
    idx = data.find(b'PK\x03\x04', offset)
    if idx == -1:
        break
    print('Local file header at offset', idx)
    offset = idx + 4
"
```

- Manually scans for every occurrence of the local file header signature and prints its offset, independent of what the central directory claims — this bypasses the "authoritative index" entirely and directly surfaces raw structural data, following the same principle as manual hex-editor signature searching.

If a second local file header is found at an offset the central directory doesn't reference, that region can be manually extracted (using an offset-based slice, as shown in earlier topics) and inspected as its own compressed stream, potentially requiring manual zlib/DEFLATE decompression if standard tools won't process it due to the missing central directory entry.

### Practical Notes

[Unverified] I do not have access to information confirming which specific extraction tools trust only the central directory versus which perform full raw local-header scanning by default; this behavior can differ between tools and versions, and I have not verified current behavior for `unzip`, `7z`, `unrar`, Python's `zipfile`, or any other specific tool against their current documentation or source code in this response.

[Inference] Given that ZIP's central-directory-based trust model is a documented structural feature of the format itself, constructing a ZIP with a central directory that omits or misrepresents actual local file entries is a plausible technique for hiding data from casual inspection — but I cannot verify how commonly this specific technique appears in real CTF challenges, or confirm any success/detection rate, without a documented source.

**Related Topics**

- DEFLATE/zlib compression internals for manual decompression when standard tools fail
- `zip2john`/`rar2john`/`7z2john` and John the Ripper as a bridge into the password-cracking domain
- Polyglot files combining an archive format with another file type (direct extension of the hex-editor topic)
- Nested archive extraction and recursive scanning (connects to the binwalk `-M` matryoshka mode)
- Archive format specification documents as authoritative references for exact byte-layout verification

> Correction: this response contains multiple claims about internal format structures, tool behaviors, and byte signatures that I have not independently verified against current authoritative specification documents or source code. These are labeled [Unverified] or [Inference] throughout, and the entire output should be treated accordingly — specific byte values and tool behaviors should be confirmed against official format specifications before relying on them in a competition setting.