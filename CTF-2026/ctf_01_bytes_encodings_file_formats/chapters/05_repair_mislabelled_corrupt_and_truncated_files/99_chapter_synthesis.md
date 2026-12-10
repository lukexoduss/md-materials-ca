## Chapter 5 Synthesis: Repair: Mislabelled, Corrupt and Truncated Files

Every repair in this chapter follows the same loop: triage, make the smallest justified change, then validate with a check that is independent of the tool you used. The four units differ in what the evidence points to, not in that loop.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Suspect file"] --> B["Triage: file, xxd first 8 bytes, chunk walker"]
  B --> C{"First 8 bytes match spec?"}
  C -->|"yes"| D["Rename only. cmp proves bytes unchanged"]
  C -->|"no"| E{"Trailer intact? IEND at the end"}
  E -->|"yes"| F["Corrupt: same-length header patch, conv=notrunc"]
  E -->|"no"| G["Truncated: decode the prefix you have"]
  D --> H{"Walker result"}
  F --> H
  H -->|"IHDR only BAD, CRC bytes intact"| I["CRC oracle: search the changed field, stored CRC is the target"]
  H -->|"length false or walker stops early"| J["Resync by tags: IDAT data is tag+4 to next_tag-8"]
  H -->|"all chunks OK"| K["Validate content separately"]
  I --> K
  J --> K
  G --> K
  K --> L["Independent check: walker, expected raw size, flag regex"]
  F -. "3 patches and file says data" .-> J
  I -. "no hit up to 65,535" .-> B
  G -. "first 1 KB fails to decode" .-> M["Re-triage frame type: ch03.it03"]
```

**Reading the map:** the first 8 bytes decide whether you rename or patch. The walker then decides whether the damage is in a field (CRC oracle) or in the chunk table (resync). A missing tail sends you down the truncation path. Every path ends at an independent check, never at a tool saying "OK".

### Side-by-Side Discrimination Table

| Move | Use when | Evidence that justifies it | Must preserve | Failure mode if misapplied |
| --- | --- | --- | --- | --- |
| **Rename only** (it01) | First 8 bytes already match the spec | `xxd` shows the correct signature and the walker is clean | Every byte (`cmp` shows no difference) | Believing a fixed extension means a fixed file. A structural break remains. |
| **Header patch** (it01) | First 8 bytes wrong, trailer (`IEND`) intact | Signature mismatch, and the walker finds chunks after the header | File length (`conv=notrunc`, same-length slice) | Rewriting instead of repairing, or guessing bytes the spec does not define. |
| **CRC oracle** (it02) | IHDR is the only BAD chunk and the stored CRC looks intact | `computed` ≠ `expected` on IHDR only | The stored CRC (it is the target, never the thing you edit) | Calling the file unrecoverable. Patching the CRC to turn the tool green. Blaming width because the picture looks skewed. |
| **Tag resync** (it04) | A chunk's `8 + length + 4` exceeds the bytes left, or zlib says `incorrect data check` | A false length field. The data CRC is still valid because the CRC does not cover the length. | The IDAT payload bytes (tag+4 to next_tag-8) | Decompressing only the first IDAT, off-by-four on the tag, or assuming `IEND` exists. |
| **Truncation recovery** (it03) | The tail is missing (gzip trailer, ZIP central directory, `IEND`) | Stream ends early, `d.eof` is False, and a size field is nonsense | Nothing to patch. Read front to back and keep the prefix. | Expecting to recover lost data. Treating `crc_ok=False` on a partial member as corruption. Trusting `file(1)` sizes. |

**Confusable pairs to remember:**

- **Rename vs. patch:** the bytes are right or they are wrong. `cmp` after a rename must show no difference.
- **CRC oracle vs. resync:** the oracle is for a *field* whose CRC bytes survived. Resync is for a *length* that lies. The CRC does not cover the length, so a bad length leaves a valid CRC.
- **Corrupt vs. truncated:** corrupt files have an intact trailer. Truncated files do not, and their lost region is gone for good.
- **Tool "OK" vs. proof:** `file` and library checks are hints. The walker, the expected raw size and your flag regex have the last word.

### Interleaved Practice Set

> [!question] **Problem 1: Two files, two verdicts**  
> You have two suspects. `note.dat` starts with `89 50 4E 47 0D 0A 1A 0A`. `pic.png` starts with `88 50 4E 47 0D 0A 1A 0A` and ends with the bytes `49 45 4E 44 AE 42 60 82`.  
> For each file, decide *rename* or *patch*. Then give the command (or check) that proves you changed only what you intended. A teammate says "`file` now reports PNG for `pic.png`, so we are done." Respond.

> [!check]- Answer & Why
>
> - **`note.dat`: rename only.** The first 8 bytes already match the PNG spec. After `mv note.dat note.png`, run `cmp` against a saved copy to show the bytes did not change. A rename changes the name, never the bytes.
> - **`pic.png`: corrupt, patch the header.** The first byte is `88` instead of `89`, and the `IEND` trailer is intact, so the file is damaged but not truncated. Patch one byte in place: `echo 89 | xxd -r -p | dd of=pic.png bs=1 count=1 conv=notrunc`. Check that `dd` reports 1 byte copied. Use `xxd -r -p` instead of `printf '\x..'`, which misbehaves under dash. `conv=notrunc` keeps the file the same length.
> - **Teammate's claim:** `file` can say PNG while the structure is broken. Run the chunk walker. It gets the last word.

> [!question] **Problem 2: The skewed picture**  
> After your patch in Problem 1, the walker reports every chunk OK except IHDR: `computed` ≠ `expected`. The CRC bytes look intact. The image previews as skewed, so a colleague says "the width is wrong, and just overwrite the CRC with the computed value so the tool goes green."  
> What do you do instead, how long should it take, and when do you stop?

> [!check]- Answer & Why
>
> - **Do not patch the CRC.** `expected` is the stored value, which makes it your *target*. Overwriting it only silences the tool and hides the damage.
> - **Search the changed field.** Build the 17 bytes the CRC covers (`IHDR` plus the 13 data bytes, not the length). Try each candidate width from 1 to 65,535 and compare its CRC to the stored value. At about 0.17 µs per candidate that is roughly 11 ms. A hit gives you the original width.
> - **"Looks skewed" is not evidence.** Skew suggests width, but the CRC match is the proof.
> - **Stop condition:** no hit up to 65,535 means stop and re-triage the CRC field instead of widening the search blindly.
> - **Validate separately.** A match proves header bytes only. Decompress the IDAT data and check the length against `height × (1 + width × bytes_per_pixel)`.

> [!question] **Problem 3: Three patches in, still `data`**  
> A different file: `file` says `data`, and your walker stops early. You have already made three header patches and nothing improved. The walker's last line says one chunk needs `8 + length + 4` bytes but fewer remain. `zlib.decompressobj().decompress()` on the first IDAT's payload returns 119,944 bytes with `eof = False`. The image is expected to be 281,970 raw bytes.  
> What is your next move, and what mistakes will you avoid?

> [!check]- Answer & Why
>
> - **Stop patching.** Three patches plus `data` plus an early-stopping walker means you are out of it01 scope. Move to resync (ch05.it04).
> - **Diagnosis:** the length field is false. The data CRC is still valid because the CRC covers type plus data, not the length, so you must locate chunks by their tags instead of by length.
> - **Resync:** search for every `IDAT` tag. Each payload runs from `tag+4` to `next_tag-8`, since the 8 bytes before the next tag are the previous CRC and the next length. For the last chunk, use end-of-file if there is no `IEND`.
> - **Join all IDAT payloads into one zlib stream.** The 119,944 bytes with `eof = False` came from decoding only the first one.
> - **Validate** against the expected raw size of 281,970 bytes (`height × (1 + width × bytes_per_pixel)`). Do not accept `file(1)` or a library "OK" as proof.
> - **Traps:** an off-by-four on the tag (8196 instead of 8192) is caught when you re-run the walker. Do not assume `IEND` exists.

> [!question] **Problem 4: The half-downloaded ZIP**  
> A ZIP transfer was cut at 70%. There is no central directory (`50 4B 01 02`) and no end record (`50 4B 05 06`). The first local header (`50 4B 03 04`) has flag bit 3 (`0x08`) set, so its sizes read as zero. The flag format is known, and you decode the member's raw DEFLATE stream with `zlib.decompressobj(wbits=-15)`.  
> How do you locate the data? What results are *expected* rather than alarming? What counts as success? When do you stop?

> [!check]- Answer & Why
>
> - **Locate the data:** the local header is 30 fixed bytes, then the name, then the extra field, then the data. Compute `30 + name_len + extra_len` from that header. You cannot jump by `csize`, because bit 3 zeroed it.
> - **Decode:** feed the bytes to `decompressobj(wbits=-15)` (raw DEFLATE for ZIP, whereas gzip uses `wbits=31`). DEFLATE reads front to back, so a cut stream yields an exact prefix of the output.
> - **Expected, not alarming:** `d.eof` is False, and `crc_ok=False` on the deliberately partial member. The central directory only indexes what the local headers already say, so losing it loses checks, not data.
> - **Success** is your flag-format regex matching the recovered output, not a valid CRC.
> - **Boundary:** if the flag was in the lost 30%, no tool can return it.
> - **Stop and re-triage** if the first 1 KB fails to decode. The break is early or the frame is wrong, so go back to ch03.it03. Silent zero output means too little input, while an error plus zero output means a wrong frame.

### Novel Transfer Challenge

> [!question] **A format you have not repaired before: the WAV that stops early**  
> You get `clip.bin`, 480,044 bytes long. Its first 12 bytes are `52 49 46 46 xx xx xx xx 57 41 56 45` (`RIFF`, a 4-byte size, `WAVE`). The `RIFF` size field says 1,920,036, and the `data` chunk size field at offset 40 says 1,920,000. Audio players play the start of the clip and then stop. The file is 16-bit mono, so each sample is 2 bytes. The WAV format has **no CRC** anywhere. A teammate suggests searching for the "right" values with a checksum oracle, and another suggests re-encoding the audio with a repair tool.
>
> Using only ideas from this chapter, state your triage, what you would change (if anything), what you would not, and how you decide you are done.

> [!check]- Answer & Why
>
> - **Triage:** `RIFF…WAVE` matches the spec, so this is a **rename-only** case (`.bin` → `.wav`). Prove it with `cmp`. A wrong extension was never the real problem.
> - **Diagnosis:** the file is **truncated**, not corrupt. It is 480,044 bytes against a claimed 1,920,044 (1,920,036 + 8), so the sizes describe the original file, not the one you have. This is the same pattern as `file(1)` reading random bytes as a gzip ISIZE after truncation: after damage, never trust a size field.
> - **No oracle available:** with no CRC there is nothing to search against, so the "checksum oracle" idea does not transfer. The idea that does transfer is that you need an independent target, and here the target is arithmetic from the spec. For the canonical 44-byte header, `data` size is file length − 44 = 480,000, and `RIFF` size is file length − 8 = 480,036. Both are derived from the spec, not guessed, and 480,000 is a multiple of 2 bytes per sample.
> - **Minimal edit:** if a tool needs sane headers, patch only those two 4-byte fields, same length, with `conv=notrunc` (or a same-length `bytearray` slice). The tail audio is gone and no patch brings it back. Re-encoding rewrites the whole file, which breaks "repair is not rewriting". If you only need the samples, read 480,000 bytes from offset 44 and leave the header alone.
> - **Done when:** an independent check passes. The size fields equal the file length arithmetic, and the audio decodes through its full length without errors. A player that merely opens the file is a hint, not proof.
> - **Scope guard:** if the header is not the plain 44-byte layout, so extra chunks you cannot account for from the spec, you must guess to proceed. That means you have left this chapter's scope, so stop and re-triage.
