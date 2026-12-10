---
deck: Tech::CA-CTF::ctf_01_bytes_encodings_file_formats
tags: [weave, ch04]
status: draft
---

<!-- anki-mod: 1796868184 -->
<!-- anki-hash: 93a864f0ab -->
<!-- anki-id: 1796868184380 -->
<!-- status: approved -->
[Ch4 / PNG chunk walking]  
Q: A walker sits at the start of a PNG chunk (its length field) at offset `pos`. Why is `next = pos + 12 + length` and not `pos + length`?  
A: Because `length` counts only the data field. The 4-byte length, 4-byte type and 4-byte CRC are 12 bytes of overhead around it.  
Extra: Adding only `length` lands you inside the chunk, and every later "type" you read is garbage.
---
<!-- anki-mod: 1796868184 -->
<!-- anki-hash: 7bc9a9e204 -->
<!-- anki-id: 1796868184560 -->
<!-- status: approved -->
[Ch4 / PNG CRC scope]  
Q: What bytes are fed into a PNG chunk's CRC-32 check?  
A: The 4 type bytes followed by the data bytes, excluding the length field and the CRC itself.  
Extra: The length is left out because it only describes the data, and the CRC protects the content that the type labels.
---
<!-- anki-mod: 1796868184 -->
<!-- anki-hash: 8ab6ec2e07 -->
<!-- anki-id: 1796868184699 -->
<!-- status: approved -->
[Ch4 / PNG vs gzip byte order]  
Q: Contrast how a PNG chunk CRC and a gzip trailer CRC-32 are stored on disk.  
A: PNG stores its CRC big-endian. gzip stores its CRC-32 little-endian.  
Extra: Reading one with the other's byte order gives a plausible 32-bit value that never matches, so you wrongly conclude the data is corrupt.
---
<!-- anki-mod: 1796868184 -->
<!-- anki-hash: a5f37ec04e -->
<!-- anki-id: 1796868184870 -->
<!-- status: approved -->
[Ch4 / PNG IHDR layout]  
Q: What is the data layout of a valid `IHDR` chunk, and what does that fix its length at?  
A: Width (4 bytes), height (4 bytes), then five 1-byte fields: bit depth, color type, compression, filter and interlace. That makes 13 bytes.  
Extra: A first chunk that is not `IHDR` with length 13 means the header is damaged, so stop walking and go to repair (ch05.it01).
---
<!-- anki-mod: 1796868185 -->
<!-- anki-hash: a2dc53ac2e -->
<!-- anki-id: 1796868185102 -->
<!-- status: approved -->
[Ch4 / PNG walking vs viewing]  
Q: Why is "my image viewer opens it" not a verdict on a PNG's structure?  
A: Viewers are tolerant. They may skip bad CRCs or ignore data after `IEND`, so success or failure tells you little about which chunks are intact.  
Extra: A file that claims to be PNG should be walked chunk by chunk, checking length, type and CRC, before you decide anything.
---
<!-- anki-mod: 1796868185 -->
<!-- anki-hash: b12d4d9e91 -->
<!-- anki-id: 1796868185386 -->
<!-- status: approved -->
[Ch4 / PNG tooling offsets]  
Q: `pngcheck -v` reports `IHDR` at offset 0x0c, but your walker reports offset 8. Which is wrong?  
A: Neither. `pngcheck` reports the offset of the type field, and the walker reports the offset of the length field. They differ by 4.  
Extra: The first chunk's length field sits right after the 8-byte signature, so a chunk's type offset is always its walker offset + 4. Mixing the two skews every comparison.
---
<!-- anki-mod: 1796868185 -->
<!-- anki-hash: 2434693b5d -->
<!-- anki-id: 1796868185624 -->
<!-- status: approved -->
[Ch4 / PNG checker sanity]  
Q: Your CRC checker reports a failure on every chunk of a PNG. What do you do before concluding the file is corrupt?  
A: Run the checker on a known-good PNG.  
Extra: A uniform failure points to a bug in your checker, such as the wrong CRC scope or byte order, because real damage rarely hits every chunk.
---
<!-- anki-mod: 1796868185 -->
<!-- anki-hash: 28f5c39b1a -->
<!-- anki-id: 1796868185874 -->
<!-- status: approved -->
[Ch4 / ZIP reading from the end]  
Q: Why do you locate the ZIP's EOCD first instead of scanning from byte 0?  
A: The EOCD sits at the end and yields `cd_size` and `cd_off`. These locate the central directory, which holds the authoritative entries, so the file can be parsed even when its front is modified.  
Extra: Local headers are not self-sufficient (flag `0x0008` can zero their sizes), so the central directory is the source of truth.
---
<!-- anki-mod: 1796868186 -->
<!-- anki-hash: 03051e64ac -->
<!-- anki-id: 1796868186093 -->
<!-- status: approved -->
[Ch4 / ZIP shift recovery]  
Q: A ZIP has bytes prepended, so its stored offsets are stale. How do you compute the shift?  
A: The central directory's expected position is `eocd_pos - cd_size`, and the shift is that minus `cd_off`. Add the shift to each entry's `lho`.  
Extra: Prepending changes absolute positions but not lengths, which is why lengths can be trusted. A clean ZIP has shift 0.
---
<!-- anki-mod: 1796868186 -->
<!-- anki-hash: 85346ed1d3 -->
<!-- anki-id: 1796868186309 -->
<!-- status: approved -->
[Ch4 / ZIP boundary: missing EOCD]  
Q: No EOCD signature appears in the last 65,557 bytes of a file that claims to be ZIP. What is the likely situation?  
A: The file is truncated, so stop parsing and go to the repair stage (ch05.it03).  
Extra: The window is 22 fixed bytes plus a maximum 65,535-byte comment. An EOCD anywhere earlier is not the real one.
---
<!-- anki-mod: 1796868186 -->
<!-- anki-hash: 922c450f41 -->
<!-- anki-id: 1796868186492 -->
<!-- status: approved -->
[Ch4 / ZIP vs PNG endianness]  
Q: Contrast integer byte order in ZIP structures and PNG chunks.  
A: ZIP integers are little-endian (`<` in Python `struct`). PNG integers are big-endian (`>`).  
Extra: A walker ported between formats with the wrong format character yields huge, nonsensical lengths on the very first field.
---
<!-- anki-mod: 1796868186 -->
<!-- anki-hash: b5197e2ab6 -->
<!-- anki-id: 1796868186743 -->
<!-- status: approved -->
[Ch4 / ZIP data start]  
Q: Once you have a corrected `lho`, how do you find where an entry's compressed data begins?  
A: Read the local header at the corrected `lho`, then data start = `lho + 30 + name_len + extra_len`, using the lengths from the local header itself.  
Extra: The local header's name and extra lengths may differ from the central directory's, so use the local ones to step over the variable fields.
---
<!-- anki-mod: 1796868186 -->
<!-- anki-hash: 05a7a82a8c -->
<!-- anki-id: 1796868186957 -->
<!-- status: approved -->
[Ch4 / ZIP compression method 8]  
Q: Why does `zlib.decompress` fail on method-8 ZIP entry data unless you set `wbits=-15`?  
A: Method 8 stores raw DEFLATE with no zlib header or checksum, and `wbits=-15` tells zlib to expect that.  
Extra: The default expects a 2-byte zlib header, so it rejects raw streams.
---
<!-- anki-mod: 1796868187 -->
<!-- anki-hash: f09146f222 -->
<!-- anki-id: 1796868187183 -->
<!-- status: approved -->
[Ch4 / JPEG marker walking]  
Q: At a JPEG marker `FF xx` (not SOI, EOI, or inside scan data) at offset `pos`, how do you find the next marker?  
A: `next = pos + 2 + LEN`, where `LEN` is the 2-byte big-endian length that follows the marker.  
Extra: `LEN` counts its own 2 bytes but not the 2 marker bytes. That is why the +2 is added separately.
---
<!-- anki-mod: 1796868187 -->
<!-- anki-hash: e84243dbc5 -->
<!-- anki-id: 1796868187419 -->
<!-- status: approved -->
[Ch4 / JPEG markers without length]  
Q: Which two JPEG markers have no length field, and why does this matter to a walker?  
A: `FF D8` (SOI) and `FF D9` (EOI). A walker must not read a length after them, or it will consume the following bytes as part of the length.  
Extra: Every other marker segment is length-prefixed, which is what makes jumping safe.
---
<!-- anki-mod: 1796868187 -->
<!-- anki-hash: 54da03b380 -->
<!-- anki-id: 1796868187701 -->
<!-- status: approved -->
[Ch4 / JPEG scan data and byte stuffing]  
Q: Why can you trust that an unescaped `FF D9` after the scan is the real end of the image?  
A: In entropy-coded data a real `FF` byte is stored as `FF 00`, so no genuine `FF D9` can occur inside the scan.  
Extra: Length-driven jumps also skip nested thumbnails, so the `EOI` you reach belongs to the outer image.
---
<!-- anki-mod: 1796868187 -->
<!-- anki-hash: dd9ed8117c -->
<!-- anki-id: 1796868187921 -->
<!-- status: approved -->
[Ch4 / JPEG logical vs physical end]  
Q: `tail` shows data after a JPEG's final bytes, but the image displays fine. What explains this, and what do you check?  
A: Viewers decode only up to `EOI`, so appended bytes never reach the screen. Walk the markers to the true `EOI` and treat everything after it as trailing data.  
Extra: `tail` shows the physical end of the file and the walker gives the logical end. The difference is the trailing payload.
---
<!-- anki-mod: 1796868188 -->
<!-- anki-hash: 1f1e048250 -->
<!-- anki-id: 1796868188140 -->
<!-- status: approved -->
[Ch4 / JPEG walker vs last FF D9]  
Q: Why can "the last `FF D9` in the file" differ from the walker's `EOI`?  
A: If the trailing bytes contain another JPEG (or any data holding `FF D9`), the last occurrence belongs to that payload, not to the outer image.  
Extra: Trust the walker's `EOI`; searching from the end can cut the file in the wrong place.
---
<!-- anki-mod: 1796868188 -->
<!-- anki-hash: 446d49d913 -->
<!-- anki-id: 1796868188302 -->
<!-- status: approved -->
[Ch4 / JPEG damage vs appended data]  
Q: A JPEG segment length points past EOF. Is this evidence of appended data?  
A: No. It indicates damage, so stop and re-triage instead of carving.  
Extra: Appended data lives after a valid `EOI`; a segment that overruns the file means the structure itself is broken.
---
<!-- anki-mod: 1796868188 -->
<!-- anki-hash: f2ccd3b46f -->
<!-- anki-id: 1796868188488 -->
<!-- status: approved -->
[Ch4 / PNG vs JPEG end markers]  
Q: Contrast how PNG and JPEG announce the end of the image.  
A: PNG ends with an explicit `IEND` chunk carrying length and CRC. JPEG has only the `EOI` marker, which you reach by walking.  
Extra: In both cases, anything after the logical end is trailing data. PNG just makes the end self-describing.
---
<!-- anki-mod: 1796868188 -->
<!-- anki-hash: 4e06fa2a20 -->
<!-- anki-id: 1796868188654 -->
<!-- status: approved -->
[Ch4 / Carving by signature]  
Q: A signature scan returns 282 hits for a file that contains one embedded MP3. How do you decide which hits are real?  
A: Validate each hit by parsing its next header field and checking that it is self-consistent. Reject hits that fail, and count only validated objects.  
Extra: Short magic bytes occur by chance in compressed or high-entropy data, so a signature alone is weak evidence.
---
<!-- anki-mod: 1796868188 -->
<!-- anki-hash: f86274a93a -->
<!-- anki-id: 1796868188806 -->
<!-- status: approved -->
[Ch4 / Carving end boundary]  
Q: Why carve an embedded object using its own length fields instead of copying from its signature to EOF?  
A: A format's own structure decides where it ends. Copying to EOF includes unrelated trailing bytes, and a tolerant decoder succeeding on the result does not prove the carve is correct.  
Extra: For a JPEG the logical end is `FF D9` plus 2; for a PNG it is the end of `IEND`.
---
<!-- anki-mod: 1796868189 -->
<!-- anki-hash: bffd594c65 -->
<!-- anki-id: 1796868189005 -->
<!-- status: approved -->
[Ch4 / Polyglots]  
Q: Two validated carved objects overlap in byte range. What should you suspect, and how do you count them?  
A: A polyglot, where one byte range is valid as two formats. Count the overlapping objects once.  
Extra: ZIP offsets refer to the original file's byte 0, which is why a ZIP prepended with other data still parses once the shift is applied.
---
<!-- anki-mod: 1796868189 -->
<!-- anki-hash: 91d72314c2 -->
<!-- anki-id: 1796868189193 -->
<!-- status: approved -->
[Ch4 / Carving triage limits]  
Q: Your scan yields more than 5 distinct validated objects. What do you do, and why?  
A: Stop and re-triage the file as a whole.  
Extra: That many real objects suggests a container or an archive format, not a few embedded payloads.
---
<!-- anki-mod: 1796868189 -->
<!-- anki-hash: a56d23ee14 -->
<!-- anki-id: 1796868189384 -->
<!-- status: approved -->
[Ch4 / Reliance on `file` and binwalk]  
Q: `file` reports one format and binwalk finds nothing else. Why can't you conclude there is no embedded data?  
A: `file` labels only by the first matching signature, and binwalk's silence can mean its signatures missed the object, not that it is absent.  
Extra: An oversized or high-entropy remainder after the logical end is the cue to scan the whole file yourself.
