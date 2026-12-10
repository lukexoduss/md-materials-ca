---
deck: Tech::CA-CTF::Magic-Bytes
tags: [ctf, magic-bytes, forensics, stego]
status: approved
---

<!-- anki-mod: 1796870286 -->
<!-- anki-hash: 01b5da960f -->
<!-- anki-id: 1796870286448 -->
Q: [T1 Prefix] `89 50 4E 47` → Format?  
A: PNG image (`?PNG`).  
Extra: `50 4E 47` is ASCII `PNG`, and `0x89` has its high bit set to catch 7-bit ASCII/text corruption immediately.
---
<!-- anki-mod: 1796870286 -->
<!-- anki-hash: f2c6050874 -->
<!-- anki-id: 1796870286593 -->
Q: [T1 Prefix] `FF D8 FF` → Format?  
A: JPEG image.  
Extra: In JPEG's marker protocol, `FF D8` is Start of Image (SOI) and the third `FF` begins the first segment marker (such as `E0` JFIF or `E1` EXIF).
---
<!-- anki-mod: 1796870286 -->
<!-- anki-hash: bf863d994e -->
<!-- anki-id: 1796870286720 -->
Q: [T1 Prefix] `47 49 46 38` → Format?  
A: GIF image (`GIF8`).  
Extra: Pure ASCII: `47 49 46 38` = `GIF8`, always followed by `7a` (`GIF87a`) or `9a` (`GIF89a`, the animated/transparent 1989 spec).
---
<!-- anki-mod: 1796870286 -->
<!-- anki-hash: b261c445b6 -->
<!-- anki-id: 1796870286838 -->
Q: [T1 Prefix] `42 4D` → Format?  
A: Windows Bitmap (`BMP`).  
Extra: ASCII `BM` for "BitMap" (introduced in OS/2 and Windows 3.0); bytes `0x02..0x05` immediately store the total file size in little-endian.
---
<!-- anki-mod: 1796870286 -->
<!-- anki-hash: 04809de7e1 -->
<!-- anki-id: 1796870286969 -->
Q: [T1 Prefix] `49 49 2A 00` or `4D 4D 00 2A` → Format?  
A: TIFF image (`II*` little-endian or `MM*` big-endian).  
Extra: `II` = Intel (little-endian), `MM` = Motorola (big-endian), and `0x002A` (`42`, ASCII `*`) is a tribute to *The Hitchhiker's Guide to the Galaxy*.
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: 70c296088a -->
<!-- anki-id: 1796870287092 -->
Q: [T1 Prefix] `52 49 46 46` → Format?  
A: RIFF container (`RIFF` — check offset `+8` for `WAVE`, `WEBP`, or `AVI `).  
Extra: Microsoft/IBM's Resource Interchange File Format spells `RIFF` in ASCII, followed by a 4-byte size and a 4-byte subtype at offset `8`.
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: 2e38f1f900 -->
<!-- anki-id: 1796870287211 -->
Q: [T1 Prefix] `50 4B 03 04` → Format?  
A: ZIP archive (or ZIP-based container like `.docx`, `.xlsx`, `.apk`, `.jar`).  
Extra: `50 4B` = `PK` for **Phil Katz**, creator of PKZIP; `03 04` marks a Local File Header.
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: 4b7c798ac4 -->
<!-- anki-id: 1796870287337 -->
Q: [T1 Prefix] `1F 8B` → Format?  
A: Gzip compressed stream (`.gz`).  
Extra: Think **"1F 8B = 1 File, 8-bit"** (single-file DEFLATE wrapper, RFC 1952); byte `0x02` is almost always `0x08` (compression method = DEFLATE).
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: 70af0fdf61 -->
<!-- anki-id: 1796870287466 -->
Q: [T1 Prefix] `78 9C` (or `78 01` / `78 DA`) → Format?  
A: Raw zlib stream (DEFLATE with 2-byte zlib header, no file wrapper).  
Extra: `7` = 32 KiB window, `8` = DEFLATE (`0x78`), and the second byte (`01` fast, `9C` default, `DA` best) is chosen so `(CMF*256 + FLG) % 31 == 0`.
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: 4c55bf61f7 -->
<!-- anki-id: 1796870287622 -->
Q: [T1 Prefix] `42 5A 68` → Format?  
A: bzip2 archive (`BZh`).  
Extra: ASCII `BZh` = **B**urrows–Wheeler **Z**ip + **H**uffman coding, followed by `'1'`..`'9'` for block size (`100k`–`900k`).
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: e893b85ef0 -->
<!-- anki-id: 1796870287766 -->
Q: [T1 Prefix] `FD 37 7A 58` → Format?  
A: xz compressed stream (`ý7zX`).  
Extra: `37 7A` is ASCII `7z` (LZMA2 shares lineage with 7-Zip), prefixed by `0xFD` so it isn't mistaken for plain text, and continued with `XZ\0`.
---
<!-- anki-mod: 1796870287 -->
<!-- anki-hash: dd7b2e7344 -->
<!-- anki-id: 1796870287892 -->
Q: [T1 Prefix] `37 7A BC AF` → Format?  
A: 7-Zip archive (`.7z`).  
Extra: Starts with literal ASCII `37 7A` (`"7z"`) followed by `BC AF 27 1C` (non-ASCII guard bytes chosen by Igor Pavlov).
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: ec3665d2db -->
<!-- anki-id: 1796870288013 -->
Q: [T1 Prefix] `28 B5 2F FD` → Format?  
A: Zstandard (`.zst`) compressed frame.  
Extra: Notice `28 B5 2F FD` is little-endian `0xFD2FB528`, designed by Yann Collet (also author of LZ4) to be non-text and collision-free.
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: b9da0e55a5 -->
<!-- anki-id: 1796870288136 -->
Q: [T1 Prefix] `52 61 72 21` → Format?  
A: RAR archive (`Rar!`).  
Extra: Literal ASCII `Rar!` (Eugene Roshal's **R**oshal **AR**chive), followed by `1A 07 00` (RAR4) or `1A 07 01 00` (RAR5).
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: d20191c2a6 -->
<!-- anki-id: 1796870288269 -->
Q: [T1 Prefix] `25 50 44 46` → Format?  
A: PDF document (`%PDF`).  
Extra: `%` (`0x25`) is PostScript's comment character — PDF evolved from PostScript, so `%PDF-1.x` / `%PDF-2.0` is literally a version comment.
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: 48ea7efb7f -->
<!-- anki-id: 1796870288394 -->
Q: [T1 Prefix] `D0 CF 11 E0` → Format?  
A: Microsoft OLE2 / Compound File Binary Format (legacy `.doc`, `.xls`, `.ppt`, `.msg`).  
Extra: Read `D0 CF 11 E0` in hex-speak as **"D0C F11E"** ("DOCFILE") — a deliberate pun by Microsoft engineers.
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: 974068af7d -->
<!-- anki-id: 1796870288518 -->
Q: [T1 Prefix] `53 51 4C 69` → Format?  
A: SQLite 3 database (`SQLi...`).  
Extra: First 4 bytes of the 16-byte ASCII header `"SQLite format 3\0"` — unmistakable in any `xxd` dump.
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: 0b3550f029 -->
<!-- anki-id: 1796870288641 -->
Q: [T1 Prefix] `7F 45 4C 46` → Format?  
A: Linux/Unix ELF binary (`\x7fELF`).  
Extra: `0x7F` (DEL) prevents treating a binary as ASCII text, followed by literal `ELF` (Executable and Linkable Format).
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: f098524986 -->
<!-- anki-id: 1796870288771 -->
Q: [T1 Prefix] `4D 5A` → Format?  
A: Windows/DOS PE or MZ executable (`MZ`).  
Extra: Initials of **Mark Zbikowski**, one of MS-DOS's lead architects — still preserved at byte 0 of every Windows `.exe`/`.dll`.
---
<!-- anki-mod: 1796870288 -->
<!-- anki-hash: 307858cc24 -->
<!-- anki-id: 1796870288897 -->
Q: [T1 Prefix] `CA FE BA BE` → Format?  
A: Java `.class` bytecode **or** Universal (Fat) Mach-O binary.  
Extra: Classic hex-speak **"CAFEBABE"**; Java used it for `.class` files and NeXTSTEP/macOS independently used it for multi-arch Fat binaries.
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: 6d3540d6fc -->
<!-- anki-id: 1796870289037 -->
Q: [T1 Prefix] `CF FA ED FE` or `FE ED FA CF` → Format?  
A: 64-bit Mach-O executable (macOS/iOS).  
Extra: Read big-endian as **"FEEDFACF"** (`FEEDFACE` = 32-bit Mach-O, `FEEDFACF` = 64-bit Mach-O); `CF FA ED FE` is the little-endian byte-swap on x86_64/ARM64.
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: 508e5c262c -->
<!-- anki-id: 1796870289168 -->
Q: [T1 Prefix] `00 61 73 6D` → Format?  
A: WebAssembly binary (`.wasm`).  
Extra: `\0asm` (NUL + ASCII `asm`) mirrors `\x7fELF`, followed by 4-byte little-endian version `01 00 00 00`.
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: e4e74faede -->
<!-- anki-id: 1796870289288 -->
Q: [T1 Prefix] `D4 C3 B2 A1` or `A1 B2 C3 D4` → Format?  
A: Classic PCAP packet capture (`.pcap`).  
Extra: Memorize the descending/ascending nibble ladder **`A1-B2-C3-D4`** (BE) / **`D4-C3-B2-A1`** (LE, most common on x86); swaps also reveal timestamp endianness.
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: bf3a9bb28e -->
<!-- anki-id: 1796870289411 -->
Q: [T1 Prefix] `0A 0D 0D 0A` → Format?  
A: PCAPNG (next-generation packet capture).  
Extra: Palindromic **`\n\r\r\n`** (`0A 0D 0D 0A`) — chosen for the Section Header Block specifically to detect CRLF/LF line-ending mangling across platforms.
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: f96928c613 -->
<!-- anki-id: 1796870289534 -->
Q: [T1 Prefix] `4F 67 67 53` → Format?  
A: Ogg media container (`.ogg`, Vorbis/Opus).  
Extra: Pure ASCII `OggS` ("Ogg Stream" — named after the Netrek tactic *ogging*, adopted by Xiph.Org).
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: 0d488baec4 -->
<!-- anki-id: 1796870289659 -->
Q: [T1 Prefix] `66 4C 61 43` → Format?  
A: FLAC lossless audio (`.flac`).  
Extra: Literal mixed-case ASCII `fLaC` (**F**ree **L**ossless **A**udio **C**odec).
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: 604572a6e7 -->
<!-- anki-id: 1796870289790 -->
Q: [T1 Prefix] `49 44 33` → Format?  
A: MP3 audio with ID3v2 metadata tag (`ID3`).  
Extra: ASCII `ID3` precedes the audio frames; raw untagged MP3 frames instead start with sync bits `FF FB` (or `FF F3` / `FF F2`).
---
<!-- anki-mod: 1796870289 -->
<!-- anki-hash: b88137c95e -->
<!-- anki-id: 1796870289923 -->
Q: [T1 Prefix] `1A 45 DF A3` → Format?  
A: Matroska (`.mkv`) or WebM (`.webm`) container (EBML header).  
Extra: Both `.mkv` and `.webm` use EBML (Extensible Binary Meta Language), whose root Element ID is always `1A 45 DF A3`.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: bffd374f49 -->
<!-- anki-id: 1796870290065 -->
Q: [T2 Trap] `file` or `xxd` shows `PK\x03\x04` (`50 4B 03 04`), but it's not a normal `.zip` archive. What else could it be in a CTF?  
A: `.docx` / `.xlsx` / `.pptx` (OOXML), `.jar` (Java), `.apk` (Android), `.odt`, or `.epub`.  
Extra: All of these are ZIP containers internally — `unzip -l` reveals `word/document.xml`, `META-INF/MANIFEST.MF`, or `AndroidManifest.xml`.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: 6e23b17a42 -->
<!-- anki-id: 1796870290194 -->
Q: [T2 Trap] A file starts with `52 49 46 46` (`RIFF`). Where do you look to know whether it is WAV, WebP, or AVI?  
A: Offset `+8` (`4` bytes after `RIFF` + `4`-byte chunk size): `WAVE`, `WEBP`, or `AVI `.  
Extra: Bytes `4..7` are just the little-endian file size minus 8, so the actual media format tag always sits at `0x08..0x0B`.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: 46d6f72e2f -->
<!-- anki-id: 1796870290311 -->
Q: [T2 Trap] Why does a `.tar` archive look like plain text at offset `0`, and where is its real magic?  
A: Offset `0` is the 100-byte filename string; the magic `ustar` (`75 73 74 61 72`) lives at offset `0x101` (`257`).  
Extra: **U**nix **S**tandard **TAR** (POSIX.1-1988) places metadata fields sequentially before the `ustar` indicator at byte 257.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: 5a091394c9 -->
<!-- anki-id: 1796870290432 -->
Q: [T2 Trap] Why do `.mp4` and `.mov` files start with `00 00 00 18` (or `1C`/`20`) instead of an ASCII name?  
A: Bytes `0..3` are the big-endian box size; the ASCII magic `ftyp` (`66 74 79 70`) sits at offset `0x04`.  
Extra: ISO Base Media File Format uses `(size, 4-char type)` atoms, so `ftypisom` / `ftypmp42` / `ftypqt  ` starts at byte `4`.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: 38e9bc0a3e -->
<!-- anki-id: 1796870290557 -->
Q: [T2 Trap] Why does an `.iso` disk image start with `32 KiB` of zeros, and where is its magic?  
A: ISO 9660 leaves the first 16 sectors (`0x8000` bytes) reserved; `CD001` (`43 44 30 30 31`) sits at `0x8001`.  
Extra: Byte `0x8000` is volume descriptor type `0x01` (Primary Volume Descriptor), immediately followed by `"CD001"` at `0x8001`.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: 6726d7f0a7 -->
<!-- anki-id: 1796870290692 -->
Q: [T2 Trap] Where is the magic signature of an `ext2`/`ext3`/`ext4` Linux filesystem image?  
A: `53 EF` (little-endian `0xEF53`) at offset `0x438` (`1080`).  
Extra: Boot block = `1024` bytes (`0x400`), superblock starts at `0x400`, and `s_magic` (`0xEF53`, "Extended Filesystem") is at superblock offset `0x38` → `0x438`.
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: a3e667b3a0 -->
<!-- anki-id: 1796870290812 -->
Q: [T2 Trap] Both Java `.class` and Universal Fat Mach-O start with `CA FE BA BE`. How do you distinguish them at offset `+4`?  
A: Fat Mach-O has a small architecture count (`00 00 00 02`..`00 00 00 05`); Java `.class` has `minor_version` + `major_version` (e.g. `00 00 00 3D` for Java 17 = `61`, `0x34`+ for Java 8+).  
Extra: Java `major_version` starts at `45` (`0x2D`, JDK 1.1) and increments by 1 per release (`Java 8 = 52 = 0x34`, `Java 21 = 65 = 0x41`).
---
<!-- anki-mod: 1796870290 -->
<!-- anki-hash: bbf71e2fe8 -->
<!-- anki-id: 1796870290940 -->
Q: [T2 Trap] How do you distinguish a `.gz` file (`1F 8B 08`) from a raw zlib stream (`78 9C`) during carving?  
A: `1F 8B 08` has the full gzip header (flags, mtime, OS, CRC32 trailer); `78 9C` is raw 2-byte zlib (often embedded inside PNG `IDAT`, PDF `/FlateDecode`, or `.git` objects).  
Extra: `zlib.decompress(data)` handles `78 9C`, whereas `zlib.decompress(data, 16+zlib.MAX_WBITS)` or `gzip.decompress(data)` is needed for `1F 8B`.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: 8b9ba0ddb1 -->
<!-- anki-id: 1796870291065 -->
Q: [T2 Trap] In a JPEG header (`FF D8 FF ??`), what do `E0`, `E1`, and `DB` as the 4th byte mean?  
A: `E0` = `APP0` (JFIF), `E1` = `APP1` (EXIF/XMP metadata), `DB` = `DQT` (Define Quantization Table — common in stripped/camera JPEGs).  
Extra: Don't insist on `FF D8 FF E0` when carving or repairing JPEGs — `FF D8 FF E1` and `FF D8 FF DB` are equally valid!
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: 2131591533 -->
<!-- anki-id: 1796870291188 -->
Q: [T2 Trap] You see `0A 0D 0D 0A` at offset `0` vs `D4 C3 B2 A1`. Which is PCAPNG and how do you confirm endianness?  
A: `0A 0D 0D 0A` is **PCAPNG**; check offset `+8` for `4D 3C 2B 1A` (LE) or `1A 2B 3C 4D` (BE) — the Byte-Order Magic.  
Extra: Classic PCAP encodes endianness in byte 0 (`D4 C3 B2 A1` vs `A1 B2 C3 D4`), whereas PCAPNG uses symmetric `0A 0D 0D 0A` at `0` and puts endianness at `+8`.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: 3c1e53237e -->
<!-- anki-id: 1796870291312 -->
Q: [T2 Trap] Two files both have `49 49 2A 00` or `4D 4D 00 2A` at offset 0, yet `file` calls one a camera RAW (e.g., `.dng`/`.cr2`/`.nef`) and the other `.tif`. Why?  
A: Many camera RAW formats are **TIFF-based** (`II*` / `MM*` IFD structure) with proprietary tags or extra magic after byte 8 (e.g., Canon `.cr2` puts `CR` at offset `+8`).  
Extra: Always check `exiftool` when you see `II*` or `MM*` — camera RAWs often hide thumbnails and GPS metadata in TIFF IFDs.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: ee6e8859bf -->
<!-- anki-id: 1796870291439 -->
Q: [T2 Trap] In a ZIP file, what is the difference between `50 4B 03 04`, `50 4B 01 02`, and `50 4B 05 06`?  
A: `03 04` = Local File Header (before each file), `01 02` = Central Directory Header (index near the end), `05 06` = End of Central Directory (EOCD, at the very tail).  
Extra: Mnemonic: **`3-4` = file data, `1-2` = directory index, `5-6` = end of archive**. In ZIP-repair CTFs, tampered flags often differ between `03 04` and `01 02`.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: b92fe41c1a -->
<!-- anki-id: 1796870291563 -->
Q: [T2 Trap] How do RAR4 and RAR5 headers differ?  
A: RAR4 is 7 bytes: `52 61 72 21 1A 07 00`; RAR5 is 8 bytes: `52 61 72 21 1A 07 01 00`.  
Extra: Both start with `Rar!\x1a\x07`; RAR5 simply bumps the version byte from `00` to `01 00`.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: e01a050867 -->
<!-- anki-id: 1796870291683 -->
Q: [T2 Trap] What are the three Unicode Byte Order Marks (BOMs) that can sit in front of a real file's magic bytes or text?  
A: `EF BB BF` (UTF-8), `FF FE` (UTF-16 LE), `FE FF` (UTF-16 BE).  
Extra: `FE FF` reads like `"FEFF"` in big-endian; `FF FE` is its little-endian swap. Always strip or account for BOMs if a text/script file fails to parse.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: d38e2856bc -->
<!-- anki-id: 1796870291806 -->
Q: [T3 Repair] What is the exact 8-byte PNG header, and what does each part guard against?  
A: `89 50 4E 47 0D 0A 1A 0A`.  
Extra: `89` (high bit catches 7-bit stripping) + `50 4E 47` (`PNG`) + `0D 0A` (DOS CRLF) + `1A` (DOS Ctrl-Z EOF) + `0A` (Unix LF) — every byte tests a classic transfer bug.
---
<!-- anki-mod: 1796870291 -->
<!-- anki-hash: 03279e4c61 -->
<!-- anki-id: 1796870291931 -->
Q: [T3 Repair] What are the first required chunk and the exact 8-byte trailer (`IEND` + CRC) of a valid PNG?  
A: First chunk type after byte 8: `IHDR` (`49 48 44 52`, length `00 00 00 0D`); exact 12-byte end of file: `00 00 00 00 49 45 4E 44 AE 42 60 82`.  
Extra: `IEND` always has length `0` (`00 00 00 00`), type `49 45 4E 44` (`IEND`), and constant CRC-32 `AE 42 60 82` — ideal for carving PNGs out of raw blobs.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: b99d1e10e5 -->
<!-- anki-id: 1796870292057 -->
Q: [T3 Repair] What are the SOI header and EOI trailer bytes for carving/repairing a JPEG?  
A: Header (SOI + marker start): `FF D8 FF`; Trailer (EOI): `FF D9`.  
Extra: Note that embedded EXIF thumbnails inside a JPEG also have their own `FF D8 ... FF D9` pair, so don't stop carving at the first `FF D9` without checking!
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: 33fe7bed1c -->
<!-- anki-id: 1796870292189 -->
Q: [T3 Repair] What are the exact 6-byte GIF89a header and 2-byte GIF trailer?  
A: Header: `47 49 46 38 39 61` (`GIF89a`); Trailer: `00 3B` (`;` terminator).  
Extra: `3B` is ASCII `;` (end-of-GIF trailer); `00` closes the preceding image data sub-block.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: e706c0c095 -->
<!-- anki-id: 1796870292310 -->
Q: [T3 Repair] What are the PDF header prefix and trailer marker?  
A: Header: `25 50 44 46 2D` (`%PDF-`, e.g. `%PDF-1.7`); Trailer: `25 25 45 4F 46` (`%%EOF`).  
Extra: Incremental updates append new `%%EOF` markers, so a single PDF can legitimately contain multiple `%%EOF` strings.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: 600d6fc19f -->
<!-- anki-id: 1796870292437 -->
Q: [T3 Repair] Write the three 4-byte `PK` header signatures in a ZIP archive (Local, Central Directory, EOCD).  
A: Local: `50 4B 03 04`; Central Dir: `50 4B 01 02`; EOCD: `50 4B 05 06`.  
Extra: `PK` (`50 4B`) + `03 04` / `01 02` / `05 06` — knowing all three lets you repair a zeroed header or carve backwards from EOCD.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: 901adb44a9 -->
<!-- anki-id: 1796870292567 -->
Q: [T3 Repair] Write the 4-byte ELF magic and the meanings of ELF bytes `4` (`EI_CLASS`) and `5` (`EI_DATA`).  
A: Magic: `7F 45 4C 46`; Byte `4`: `01`=32-bit, `02`=64-bit; Byte `5`: `01`=little-endian, `02`=big-endian.  
Extra: Mnemonic: **`1` = small/little (32-bit, LE), `2` = big (64-bit, BE)**. So standard x86_64 Linux ELF starts with `7F 45 4C 46 02 01 01`.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: b5fe6fcecd -->
<!-- anki-id: 1796870292691 -->
Q: [T3 Repair] In a Windows PE executable, what is at offset `0x00`, offset `0x3C`, and what magic does `0x3C` point to?  
A: `0x00`: `4D 5A` (`MZ`); `0x3C`: 4-byte LE `e_lfanew` offset; at `e_lfanew`: `50 45 00 00` (`PE\0\0`).  
Extra: DOS stub runs if executed in DOS; modern Windows reads the pointer at `0x3C` to jump straight to the `PE\0\0` COFF header.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: 65f6860118 -->
<!-- anki-id: 1796870292808 -->
Q: [T3 Repair] Write the 3-byte Gzip header prefix (magic + compression method).  
A: `1F 8B 08` (ID1=`0x1F`, ID2=`0x8B`, CM=`0x08` DEFLATE).  
Extra: Followed at byte `0x03` by flags (`FLG`), `0x04..0x07` by 4-byte mtime, and `0x08..0x09` by XFL + OS byte.
---
<!-- anki-mod: 1796870292 -->
<!-- anki-hash: 56079c3979 -->
<!-- anki-id: 1796870292937 -->
Q: [T3 Repair] Write the full 6-byte 7-Zip (`.7z`) header signature.  
A: `37 7A BC AF 27 1C`.  
Extra: ASCII `7z` (`37 7A`) + 4 guard bytes `BC AF 27 1C` (right after come 2 version bytes, usually `00 04`).
---
<!-- anki-mod: 1796870293 -->
<!-- anki-hash: 49ad65b75e -->
<!-- anki-id: 1796870293065 -->
Q: [T3 Repair] Write the full 6-byte xz (`.xz`) header signature.  
A: `FD 37 7A 58 5A 00`.  
Extra: `0xFD` + ASCII `"7zXZ"` + NUL (`0x00`). Notice `37 7A` (`7z`) is shared with 7-Zip, while `58 5A 00` (`XZ\0`) makes it `.xz`.
---
<!-- anki-mod: 1796870293 -->
<!-- anki-hash: 8d5dfc63d1 -->
<!-- anki-id: 1796870293211 -->
Q: [T3 Repair] Write the exact 16-byte SQLite 3 file header.  
A: `53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00` (`"SQLite format 3\0"`).  
Extra: Pure 15-char ASCII string + NUL terminator (`0x00`); bytes `16..17` immediately store the big-endian page size.
---
<!-- anki-mod: 1796870293 -->
<!-- anki-hash: ef2e1d86f2 -->
<!-- anki-id: 1796870293340 -->
Q: [T3 Repair] Write the full 8-byte OLE2 / Compound File (`.doc`/`.xls`/`.ppt`) header.  
A: `D0 CF 11 E0 A1 B1 1A E1`.  
Extra: `"D0C F11E"` (`D0 CF 11 E0`) followed by `A1 B1 1A E1` — all 8 bytes are constant for every OLE2 compound file.
---
<!-- anki-mod: 1796870293 -->
<!-- anki-hash: ae76d6fbfb -->
<!-- anki-id: 1796870293466 -->
Q: [T3 Repair] Write the exact 4-byte magic for classic little-endian PCAP and for PCAPNG.  
A: Classic PCAP (LE, microsecond): `D4 C3 B2 A1` (nanosecond LE: `4D 3C B2 A1`); PCAPNG: `0A 0D 0D 0A`.  
Extra: Remember **`A1 B2 C3 D4`** backwards for x86 PCAP (`D4 C3 B2 A1`), and the symmetric CRLF-guard **`0A 0D 0D 0A`** for PCAPNG.
