## Polyglots: ZIP Read From the End

### Advance Organizer

**Where this fits.** In ch02.it01 and ch02.it02 you learned that PNG and JPEG each have a *logical end* (the `IEND` chunk, the `FFD9` marker). Everything after that end is a **remainder**, meaning bytes the image parser never reads. Your sweep already measures that remainder: file size minus the end of the parsed region.

**The problem this unit solves.** Once the remainder is non-empty, you need a fast, reasoned way to ask "is there an archive in there?" You also need to understand why the answer is often *yes, and standard tools already read it*, even though the file is "an image".

**What you will be able to do:**

- Predict what `unzip -l` does on an image-plus-ZIP file.
- Find the ZIP's **End-of-Central-Directory (EOCD)** record by hand.
- Explain why prepending bytes does not break the archive.

**Refresher (one line each).**

- *CTF01 archives:* a ZIP stores each file with its own header, plus an index at the end (we meet it properly below).
- *ch02.it01:* PNG's logical end is the end of the `IEND` chunk.
- *ch02.it02:* JPEG's logical end is `FFD9` (EOI).

**Timebox: 20 minutes for a novice.** **Stop and re-triage if** no `PK\x05\x06` signature appears in the last 64 KiB of the file. Why 64 KiB: the EOCD is 22 bytes plus an optional comment, and the comment's length is a 2-byte field, so the signature can sit at most 65,557 bytes from the end.

---

> [!question] Entry Prediction  
> `combined.png` is a valid 8×8 PNG (77 bytes) with a ZIP archive (198 bytes) glued directly after it. `file combined.png` says "PNG image data". You run `unzip -l combined.png`. Which happens, and why?  
> (a) Error: "not a zipfile", because the file starts with PNG bytes.  
> (b) It lists the archive's contents, perhaps with a warning.  
> (c) It lists nothing until you remove the first 77 bytes.
>
> Write down your choice and one sentence of reasoning, then open the answer.

> [!check]- Answer & Why  
> **(b).** `unzip` does not start at byte 0 looking for a ZIP signature. It starts at the *end* of the file, finds the EOCD record, and follows offsets from there. The PNG bytes in front are never consulted. The tool does notice that the offsets don't line up with the file start and prints a warning. Exit code is 1 (a warning, not a failure). You will see the real output below.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: the evidence, with a stated reason for every command

**Evidence provenance.** I could not download a retired challenge file in this environment (no network from the shell). So the worked example uses a **constructed reference sample**. Retired real-world instances of the same pattern are pointed to in *Contrasting Cases*. Repeat the steps below on those files once you have them.

**Environment actually observed:** Ubuntu 24.04 container. Tools: `UnZip 6.00 of 20 April 2009, by Debian`, `Zip 3.0`, `file-5.45`, `xxd 2023-10-25`, `Python 3.12.3`. The task asks for a Debian/Kali base. I did **not** run on Debian/Kali, though these are the same Info-ZIP 6.0 lineage [Unverified that output is byte-identical there]. In your pinned image, record `dpkg -s unzip | grep Version` as the first line of your transcript.

**Build the sample (audit-level code; you can follow it, you don't need to write it yet).**

```python
import zlib, struct
def chunk(t, d):
    c = struct.pack(">I", len(d)) + t + d              # length, type, data
    return c + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)  # + CRC32
w = h = 8
raw = b"".join(b"\x00" + bytes([(x*32) % 256 for x in range(w)]) for y in range(h))
png = (b"\x89PNG\r\n\x1a\n"
       + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(raw))
       + chunk(b"IEND", b""))
open("cover.png", "wb").write(png)
```

```bash
printf 'training payload: polyglot demo\n' > note.txt
zip -q payload.zip note.txt
cat cover.png payload.zip > combined.png      # prefix + archive, nothing stripped
sha256sum cover.png payload.zip combined.png
```

Observed:

```
f6e6895ab7704b022226075ed82b2dc3a441cdce7e62c4974809fba122f53f09  cover.png
d139d9036bc3dddb951a9322d855e35217d0591c38c657a1f93f991e4eb7cc07  payload.zip
87955c7fb09021606095d126c41179303f37187cb2ce656b6d78705f298b9d31  combined.png
```

(Your `payload.zip` hash will differ because ZIP stores a timestamp. `cover.png` should match.) Sizes: 77 + 198 = 275 bytes.

#### Worked Example: the sweep slice, one reason per step

| # | Command | **Stated reason (before running)** | Observed |
| --- | --- | --- | --- |
| 1 | `file combined.png` | Type vs extension: does the header match the name? | `PNG image data, 8 x 8, 8-bit grayscale, non-interlaced` |
| 2 | `grep -obUaP 'IEND' combined.png` | Where does the parsed region end? (spiral: ch02.it01) | `69:IEND` |
| 3 | arithmetic | `IEND` type at 69, +4 type bytes, +4 CRC bytes = **77**. File is 275, so the remainder is 275 − 77 = **198** bytes. | Remainder is non-empty → trigger |
| 4 | `grep -obUaP 'PK\x05\x06' combined.png` | The remainder is large enough to hold an archive. ZIP readers anchor on the EOCD signature, so find that. | `253:PK` (two unprintable bytes follow) |
| 5 | `xxd -s 253 -l 22 -g1 combined.png` | Read the 22-byte EOCD itself. | see below |
| 6 | `unzip -l combined.png` | Predict first, then confirm that a standard tool agrees. | see below |

Step 3 also gave a free cross-check: 198 equals the size of `payload.zip`. The remainder is *exactly* the archive.

Step 5 (observed):

```
000000fd: 50 4b 05 06 00 00 00 00 01 00 01 00 4e 00 00 00  PK..........N...
0000010d: 62 00 00 00 00 00                                b.....
```

Step 6 (observed; stdout and stderr shown separately, as the shell delivered them):

```
# stdout
Archive:  combined.png
  Length      Date    Time    Name
---------  ---------- -----   ----
       32  2026-12-04 11:36   note.txt
---------                     -------
       32                     1 file
# stderr
warning [combined.png]:  77 extra bytes at beginning or within zipfile
  (attempting to process anyway)
# exit code: 1
```

Extraction without stripping anything also worked: `unzip -p combined.png note.txt` printed `training payload: polyglot demo` (exit code 1 again).

**Alternatives rejected, and why.**

- *`binwalk -e`:* free and legitimate, but not installed in my environment, and it answers a broader question than the one we have. We have a specific trigger (a remainder), so we run the specific, one-command probe.
- *`strings combined.png`:* cheap, but it only hints (it showed `note.txt` in the middle of otherwise opaque bytes). It cannot tell you that the structure is a readable archive.
- *Cut the first 77 bytes off, then `unzip`:* needs an offset you don't have yet, and the experiment shows it is unnecessary.

#### Faded Example 1 (you complete the decode)

> [!question] Decode the EOCD  
> Using `50 4b 05 06 | 00 00 | 00 00 | 01 00 | 01 00 | 4e 00 00 00 | 62 00 00 00 | 00 00`:  
> (i) What is the central directory's **size** in bytes? (ii) Its **offset field**? (iii) How long is the archive comment?  
> Hint: ZIP integers are little-endian.

> [!check]- Answer & Why  
> (i) `4e 00 00 00` reads little-endian as 0x0000004e = **78**. (ii) `62 00 00 00` is 0x00000062 = **98**. (iii) `00 00` = **0**, so the EOCD is exactly 22 bytes. Check: 253 + 22 = 275 = end of file. The EOCD is a fixed-offset record, so the struct format `<4sHHHHIIH` (4+2+2+2+2+4+4+2 = 22 bytes) reads it in one call.

#### Representational: where the offsets point

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 230" role="img" aria-labelledby="t1">  
<title id="t1">(svg_diagram) Byte layout of combined.png: PNG prefix, ZIP local entry, central directory, EOCD, with offset arrows (not to scale)</title>  
<rect x="10" y="60" width="130" height="50" fill="`#dbe7f5`" stroke="#333" />  
<text x="75" y="82" text-anchor="middle" font-size="13" fill="#111">PNG (ends at IEND)</text>  
<text x="75" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 0–76</text>  
<rect x="140" y="60" width="190" height="50" fill="`#e6f2dc`" stroke="#333" />  
<text x="235" y="82" text-anchor="middle" font-size="13" fill="#111">ZIP local entry</text>  
<text x="235" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 77–174</text>  
<rect x="330" y="60" width="210" height="50" fill="`#fdf0d0`" stroke="#333" />  
<text x="435" y="82" text-anchor="middle" font-size="13" fill="#111">Central directory</text>  
<text x="435" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 175–252</text>  
<rect x="540" y="60" width="170" height="50" fill="`#f6d9d9`" stroke="#333" />  
<text x="625" y="82" text-anchor="middle" font-size="13" fill="#111">EOCD (22 B)</text>  
<text x="625" y="99" text-anchor="middle" font-size="11" fill="#111">bytes 253–274</text>  
<path d="M625,58 C625,20 440,20 440,56" fill="none" stroke="#333" marker-end="url(#ar)" />  
<text x="530" y="16" text-anchor="middle" font-size="11" fill="currentColor">① size = 78, offset field = 98</text>  
<path d="M400,112 C400,150 240,150 240,114" fill="none" stroke="#333" marker-end="url(#ar)" />  
<text x="320" y="168" text-anchor="middle" font-size="11" fill="currentColor">② local-header offset field = 0</text>  
<text x="10" y="205" font-size="12" fill="currentColor">Reader computes prefix = 253 − 78 − 98 = 77; every stored offset is shifted by 77 (②: 0 + 77 = 77).</text>  
</svg>

#### Abstract: the invariant

> **ZIP offsets are measured from the start of the archive, not the start of the file. A reader finds the archive's end (the EOCD), works backward by `cd_size` to find the central directory, compares that with the stored `cd_offset`, and the difference is the prefix to add to every offset.**

Concretely: $\text{prefix} = \text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset} = 253 - 78 - 98 = 77$. Observed: the same 77 that `unzip` reported, and the same 77 where `PK\x03\x04` (the first local header) sits.

---

### First-Principles Mechanism & Misconceptions

#### Why reading from the end makes prefixes harmless

Think of a ZIP as a book with the **index at the back**. To use it, you open the *last* page, find the index, and the index says "chapter 1 is 98 pages before this point". If someone glues an unrelated pamphlet on the front, the index still works if you count from the index's own position instead of from the cover. That is what the prefix calculation does.

**Boundary conditions:**

- **Order matters for what other tools say.** `file` reads the *start*, so it reports PNG. A PNG viewer also needs its signature at byte 0, so the ZIP must come *after* the image if the file is to stay a viewable image. That is why polyglots are usually "image first, archive after".
- **EOCD must be near the end.** Because the comment can be up to 65,535 bytes, the search window is bounded. That bound is your stop condition.
- **Exit code 1 is a warning, not "failed".** Reading the warning text, not just `$?`, is the information-bearing step.

**Polyglot** = one file that is valid in two formats at once. Here the two parsers anchor at opposite ends (PNG at the start, ZIP at the end), so neither needs the other's bytes.

#### Hypothesis ledger (this unit's entry)

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| "`combined.png` is also a ZIP archive." | EOCD signature at offset 253; `unzip -l` lists `note.txt` | `unzip -l` reports "End-of-central-directory signature not found" (observed on plain `cover.png`: exit code 9, and `grep` for `PK\x05\x06` returns nothing, exit 1) |

#### Misconception refutations (Predict → Refute → Repair)

**Misconception 1 — "An image cannot also be an archive."**

- *Predict:* the file starts with PNG magic, so `unzip` should reject it.
- *Refute:* `unzip -l combined.png` listed `note.txt`; `file` said only "PNG".
- *Repair:* a file's type is what each *parser* can walk. `file` shows one view, from the front. Other parsers have other anchors.

**Misconception 2 — "The image prefix must be stripped before the archive can be read."**

- *Predict:* offsets inside the ZIP would be wrong, so extraction would fail.
- *Refute:* `unzip -p combined.png note.txt` extracted the content with the prefix intact. The tool computed the 77-byte shift itself.
- *Repair:* ZIP offsets are archive-relative and recoverable from the EOCD position. Stripping is never a prerequisite for reading.

> [!question] Predict, then check  
> After step 6 you see `77 extra bytes at beginning or within zipfile`. Which two numbers from the EOCD, plus one position, let you reproduce "77" by hand?

> [!check]- Answer & Why  
> `cd_size` (78), `cd_offset` (98), and the EOCD position (253): $253 - 78 - 98 = 77$. The tool's number is not magic; it is the gap between where the central directory *is* (175) and where the archive *claims* it is (98).

---

### Contrasting Cases

All "observed" rows are from the reference sample above.

| Case | `file` says | `unzip -l` | Why |
| --- | --- | --- | --- |
| **A. PNG + ZIP** (`combined.png`) | PNG image data | Lists `note.txt`; warning "77 extra bytes"; exit 1 | EOCD at end; prefix = 77 |
| **B. ZIP + PNG** (`zipfirst.bin` = `payload.zip` + `cover.png`) | Zip archive data | Lists `note.txt`; **no warning**; exit 0 | ZIP bytes start at 0, so computed prefix is 0. The trailing PNG is just bytes after the EOCD. |
| **C. Plain PNG** (`cover.png`) | PNG | `End-of-central-directory signature not found`; exit 9 | No EOCD anywhere → **re-triage trigger** |
| **D. Non-example: PNG + gzip** (`cat cover.png p.gz`) | PNG image data | n/a: `gzip -t` says `not in gzip format`, exit 1 | gzip reads from the **front** and demands its magic at byte 0; there is no end-anchored index to rescue it |

Case B is a wrinkle worth noticing: a ZIP before an image still opens in `unzip` but is no longer a *viewable* PNG, because the PNG signature is no longer at byte 0 [Inference: I did not open B in an image viewer; this follows from the PNG signature rule].

**Real retired instances of the pattern** (writeups only; I did not retrieve the challenge files, so I do not quote any tool output from them):

- **TJCTF 2026, "check-the-fine-print" (Forensics).** A public writeup describes a PNG with a ZIP archive appended after the IEND chunk, containing 248 tiny PNG images; it notes binwalk spots the archive immediately. [github](https://yuri08-qa210.github.io/tjctf-2026/forensics/3-write-up/)
- **CDDC 2019 Qualifiers, "UnZip" (Forensics).** The writeup describes a password-protected ZIP that also contains a PNG header when viewed in a hex dump, extracted either by splitting on the PNG header in Python or with foremost. That is case B's shape (ZIP first). [github](https://www.github.com/zst-ctf/cddc_qualifiers-2019-writeups/blob/master/Solved/UnZip)

**Practice instruction:** on either file, run steps 1–6 in order and write the reason before each command. If step 4 finds nothing in the last 64 KiB, stop and re-triage.

#### Branch table: probe result → next step

| Result | Meaning | Next step |
| --- | --- | --- |
| EOCD found, `unzip -l` lists files (warning or not) | Archive readable in place | `unzip` the members you need; run the plausibility check on what comes out |
| EOCD found, `unzip -l` asks for a password | Archive exists, members encrypted | Record the finding; look for a key elsewhere in the file (metadata, strings); don't guess blindly |
| No EOCD in the last 64 KiB | Hypothesis falsified within this bound | Re-triage: go back to the coverage ledger and pick the next unexplained anomaly |

A null here only means "no ZIP *anchored by an EOCD in the last 64 KiB*". It says nothing about other containers.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: in what order does a ZIP reader use the **EOCD**, the **central directory**, and the **local headers**, and which one does it find first? Then state, in one sentence, why a prepended image doesn't break this.

> [!check]- Answer & Why  
> EOCD first (found by scanning back from the end of the file), then the central directory (located using the EOCD's size and offset), then the local headers (located using each central-directory entry's offset). Offsets are relative to the archive start, and the reader can recover the shift as $\text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset}$, so a prefix only changes that one subtraction.

> [!question] 2. Discrimination  
> You have a file whose `file` output says "Zip archive data" and whose extension is `.jpg`. Which of cases A–D in the table is it most like, and does `unzip -l` need a stripped copy?

> [!check]- Answer & Why  
> Case B (ZIP first): `file` reads the front, which is ZIP bytes. No stripping is needed. `unzip -l` works directly. The `.jpg` extension is just a type-vs-extension mismatch (a sweep step 1 finding), and it does not change how `unzip` anchors on the EOCD.

> [!question] 3. Novel transfer (computation, not a tool run)  
> Suppose a different cover image is **1,077 bytes** long (1,000 bytes larger than ours) and the same 198-byte `payload.zip` is appended. Assume the archive's internals are unchanged (central directory still 78 bytes, `cd_offset` field still 98). (a) Where does the EOCD start? (b) What prefix would a reader compute? (c) Would your 64 KiB search window still catch it?

> [!check]- Answer & Why  
> (a) Total length = 1,077 + 198 = 1,275; the EOCD is the last 22 bytes, so it starts at 1,275 − 22 = **1,253** (the original 253 + 1,000). (b) $1253 - 78 - 98 = \mathbf{1077}$, the new cover's length. (c) Yes: the EOCD is 22 bytes from the end, far inside 65,557. The `cd_offset` field is unchanged because it is archive-relative. Only the *position* of the EOCD changes, which is the whole point.

> [!question] 4. Spiral link (ch02.it01 / ch02.it02)  
> A JPEG has `FFD9` ending at byte offset 12,000 (so the parsed region is 12,001 bytes: offsets 0–12,000) and the file is 12,480 bytes. Name the first measurement, the number it gives, and which byte pattern you would look for next and *why that pattern*.

> [!check]- Answer & Why  
> Remainder = 12,480 − 12,001 = **479 bytes**. Next you look for `PK\x05\x06` (the EOCD), not just `PK\x03\x04`, because the EOCD is what ZIP readers actually anchor on. Its presence in the tail is what makes `unzip -l` work even if the archive does not begin exactly at 12,001. Same logic as `IEND` for PNG, with `FFD9` as the JPEG boundary.

---

### Retention Anchors

**Primitives**

- **EOCD:** 22-byte record, signature `PK\x05\x06`, near the end; fields little-endian (`<4sHHHHIIH`).
- **Polyglot:** one file valid in two formats because the parsers anchor at opposite ends.
- **Prefix formula:** $\text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset}$ (observed: 253 − 78 − 98 = 77).

**Causal edges**

- Remainder after `IEND`/`FFD9` > 0 → test for `PK\x05\x06` in the last 64 KiB → if found, `unzip -l` in place.
- ZIP offsets are archive-relative → a prepended prefix changes only the one subtraction → no stripping required.
- `file` reads from the front → it reports one format even when a second is present.

**Refuted misconceptions**

- ❌ "An image cannot also be an archive" → killed by `unzip -l` listing `note.txt` from a `.png`.
- ❌ "The prefix must be stripped first" → killed by `unzip -p` extracting from the unmodified file.
- ❌ "gzip would behave the same" → killed by `not in gzip format` (front-anchored).

**Stop and re-triage if** no EOCD in the last 64 KiB, or you are past 20 minutes. Log the result in the coverage ledger as "ZIP/EOCD: absent within 64 KiB", not "no hidden data".

**Next:** ch02.it04, *Carving by Offset and Validating by Re-parse*.
