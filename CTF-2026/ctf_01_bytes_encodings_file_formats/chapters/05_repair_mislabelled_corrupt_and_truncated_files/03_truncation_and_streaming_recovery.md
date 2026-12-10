## Truncation and Streaming Recovery

> **Lab provenance (read first).** Every output below was observed in this session on **Ubuntu 24.04.5**, with `gzip 1.12-1ubuntu3.2`, `python3 3.12.3-0ubuntu2.1`, `unzip 6.0-28ubuntu4.1` and `zip 3.0-13ubuntu0.2`. Your pinned lab image is Debian stable or Kali-rolling. These tools behave the same there, but I did not run them there `[Inference]`. Run `dpkg -s gzip python3 unzip zip | grep -E '^(Package|Version)'` and record the versions in your solve log. The sample is Debian's `/usr/share/common-licenses/GPL-3` (35,149 bytes, SHA-256 `3972dc97…b36986`) plus `Apache-2.0`, `MPL-2.0` and `GPL-2` from the same directory. These are public lab samples, **not** retired CTF challenges. I did not verify a specific retired challenge for this technique, so I cite none rather than invent one. Replacing the lab sample with a damaged file from a retired challenge you have archived is the transfer task in the Exit Check.

### Advance Organizer

**Where you are:** Chapter 5, Repair. You have already learned to *identify* a blob (ch03.it03), *read a gzip's* 10-byte header and 8-byte trailer (ch03.it02), and *read a ZIP from the end* (ch04.it02). This unit covers files that were cut short.

**Refreshers (one sentence each):**

- **gzip:** a 10-byte header, a DEFLATE body, then an 8-byte trailer holding the CRC32 and the ISIZE of the original data.
- **ZIP:** the end-of-central-directory record (`50 4B 05 06`) is found from the *end* of the file and points at the central directory, which lists every member.
- **zlib and raw DEFLATE:** a frame wraps the DEFLATE body, and ZIP stores raw DEFLATE with no frame (`wbits=-15`).

**Problem solved:** A challenge hands you a download that stopped at 70%, or a ZIP whose tail was chopped off. The first decoder prints an error. The tempting move is to declare the file useless. This unit gives you a tool that outputs the data *before* the break, and a way to rebuild a ZIP's member list without its tail.

**Three new ideas (the whole budget):**

1. A *streaming decompressor* hands back the data decoded so far, even if the input ends early.
2. A missing gzip trailer is a missing *checksum*, not missing *data*.
3. A ZIP with no end record can be rebuilt by scanning forward for local file headers (`50 4B 03 04`).

**Timebox:** 40 minutes for a novice. **Stop and re-triage if** the first 1 KB fails to decode. That means the break is early or the frame is wrong, so return to ch03.it03 identification.

> [!question] Entry Prediction  
> A gzip file is cut off at about 70% of its length, so the 8-byte trailer is gone and so is the last 30% of the body. You run `gzip -dc cut.gz > out.txt`. Predict three things: (a) will `out.txt` be empty or contain data, (b) will the exit code be 0, and (c) roughly what fraction of the original text will you see?

> [!check]- Answer & Why  
> (a) It contains data. (b) The exit code is non-zero (observed: `exit=1`) and gzip prints `unexpected end of file`. (c) About the same fraction as you kept, near 70% (observed: 24,455 of 35,149 bytes = 69.6%).
>
> **Why:** DEFLATE decodes left to right and each output byte depends only on earlier input, so a decoder can emit everything it has fully understood before the input runs out. The error is gzip noticing, *after* writing that output, that the stream never reached its end marker. The error reports the problem, and the output was already written.

### Concrete-to-Abstract Model

**Concrete case.** `GPL-3.gz` is 12,130 bytes. I kept the first 8,491 (70%):

```bash
# Base: Ubuntu 24.04.5 (lab: Debian/Kali). gzip 1.12-1ubuntu3.2
gzip -9 -k GPL-3                       # -k keeps the input, so the name goes in the header (FNAME)
head -c 8491 GPL-3.gz > cut.gz         # 8491 = floor(12130 * 70 / 100)
file cut.gz
gzip -dc cut.gz > out_gz.txt; echo "exit=$?"
wc -c out_gz.txt
```

Observed:

```
cut.gz: gzip compressed data, was "GPL-3", last modified: Fri Dec  4 06:05:09 2026, max compression, from Unix, original size modulo 2^32 301112840
gzip: cut.gz: unexpected end of file
exit=1
24455 out_gz.txt
```

The `original size modulo 2^32 301112840` is a nonsense number. `file(1)` reads the *last 4 bytes of whatever file it was given* as ISIZE. On the intact file those bytes are `4d 89 00 00`, which is `0x0000894d` = 35,149, the true size. On the cut file they are random body bytes. This follows the earlier rule that `file` reports guesses from a signature database, not truth.

**Structural diagram.** Each box is a region of the file, and the arrows show what a decoder needs.

```mermaid
flowchart LR
  H["10-byte header
1F 8B 08 ... + FNAME"] --> B1["DEFLATE body
first 70%"]
  B1 --> B2["DEFLATE body
last 30% (CUT)"]
  B2 --> T["8-byte trailer
CRC32 + ISIZE (CUT)"]
  B1 -. "decoded, emitted" .-> OUT["24,455 bytes of text"]
  B2 -. "never arrives" .-> ERR["error: unexpected end"]
  T -. "only checks" .-> CHK["CRC32 / length check"]
```

**Invariant.** Decoding is a one-way flow from the front of the stream. *Output exists up to the last byte the decoder fully understood.* The trailer sits at the end, so it only *verifies* the output and never *produces* it. Losing it removes the proof of correctness and leaves the data intact.

> [!question] Diagram Retrieval  
> Look at the structural diagram. Which regions of the file produced the 24,455 bytes of text, and what job does the lost trailer do?

> [!check]- Answer & Why  
> The 10-byte header and the surviving first 70% of the DEFLATE body produced the text (the dotted "decoded, emitted" arrow). The trailer holds the CRC32 and ISIZE, so its only job is to check the output after the fact (the dotted "only checks" arrow).
>
> **Why:** the arrows from the body to the output and from the trailer to the check point to different places. Data flows from the front of the stream, and the trailer is a verification record at the end. Losing it costs you the proof of correctness, not the bytes already decoded.

**Now the streaming tool.** `zlib.decompressobj` (Python standard library) keeps decoder state between calls. It does not insist the stream be complete the way a one-shot `zlib.decompress` does. This script is short enough to audit line by line:

```python
# salvage_gz.py  (Python 3.12.3)
import sys, zlib
data = open(sys.argv[1], 'rb').read()
d = zlib.decompressobj(wbits=31)          # 31 = 16 + 15: expect a gzip header + trailer
out = b''
try:
    for i in range(0, len(data), 1024):   # feed 1 KB at a time
        out += d.decompress(data[i:i+1024])
except zlib.error as e:
    print("zlib.error:", e, file=sys.stderr)
print("in:", len(data), "out:", len(out), "eof:", d.eof, "unused:", len(d.unused_data), file=sys.stderr)
sys.stdout.buffer.write(out)
```

Line-by-line rationale:

- **`wbits=31`.** The value 31 is 16 + 15, which tells zlib to expect a *gzip* wrapper. Without it, zlib looks for a zlib header (`78 9C`) and fails on `1F 8B`. This is the frame distinction from ch03.it03.
- **1 KB feeding.** The decoder keeps state between calls, so each chunk continues where the previous one stopped. Chunking mimics a download that is still arriving, and it also shows exactly *where* output starts to appear.
- **`d.eof`.** This flag is `True` only if the decoder saw the end-of-stream marker. It is the machine-readable form of gzip's complaint.

```bash
python3 salvage_gz.py cut.gz > out_py.txt; echo "exit=$?"
cmp out_gz.txt out_py.txt && echo identical
head -c $(stat -c %s out_py.txt) GPL-3 | cmp - out_py.txt && echo "prefix verified"
```

Observed:

```
in: 8491 out: 24455 eof: False unused: 0
exit=0
identical
prefix verified
```

The Python route and `gzip -dc` produce byte-identical output, and that output is an exact prefix of the original. `eof: False` is the proof that the stream was cut. The `exit=0` is Python's exit code, because I caught nothing fatal.

**Hand vs tool, as the lab requires.** `gzip -dc` is one command and is the faster route when you only need the data. The Python route costs a six-line script, and what it buys you is *control*: you can see `eof`, per-chunk progress, and the exact `zlib.error` text. State in your solve log which one you used and why. For this case my answer is that the tool is faster and the script is for when the tool refuses.

### Worked → Faded Practice + Misconception Repair

#### Worked example: ZIP with no tail

**Artifact.** `three.zip`, built by `zip -q -9 three.zip Apache-2.0 MPL-2.0 GPL-2`. It is 16,499 bytes. I kept the first 14,000, which removes the central directory (it began at byte 16,245) and the end record (at 16,477) and also cuts into the third member's data.

**Step 1: observe the failure, read it, choose.**

```bash
head -c 14000 three.zip > cut.zip
file cut.zip
unzip -t cut.zip
```

```
cut.zip: Zip archive data, at least v2.0 to extract, compression method=deflate
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive. ...
```

`file` still identifies it. The *start* of the file has a valid local header (`50 4B 03 04`), so a start-anchored check passes. `unzip` fails because it looks for `50 4B 05 06` near the *end*. Same file, two parsers, two verdicts. That is the start-/end-anchored distinction from earlier.

**Step 2: choose between alternatives, with reasons.**

| Option | Verdict |
| --- | --- |
| `unzip` with flags | Rejected: it needs the central directory and exits `9`. |
| `zip -FF` (the tool route) | Tried, see Step 5. |
| Scan for `50 4B 03 04` and walk | **Chosen.** Each local header repeats the name, method, sizes and CRC, so the information survives without the tail. |

**Step 3: the walk.** A local header is 30 fixed bytes, then the name, then an "extra" field, then the compressed data. The script reads the header with `struct`, computes where the data starts, decompresses it as raw DEFLATE, then **jumps by the header's own `csize` field** to the next header. It does not rescan byte by byte, because `50 4B 03 04` could occur by chance inside compressed data. Jumping by the length field follows the earlier carve rule: take boundaries from the format's own fields.

```python
# salvage_zip.py  (Python 3.12.3)
import sys, struct, zlib
b = open(sys.argv[1], 'rb').read()
pos = 0
while True:
    pos = b.find(b'PK\x03\x04', pos)          # next local file header
    if pos < 0: break
    (sig, ver, flags, method, mtime, mdate, crc, csize, usize, nlen, elen) = \
        struct.unpack('<4sHHHHHIIIHH', b[pos:pos+30])
    name = b[pos+30:pos+30+nlen].decode('latin-1')
    start = pos + 30 + nlen + elen             # where the compressed data begins
    body = b[start:start+csize]                # may be shorter than csize if cut
    d = zlib.decompressobj(wbits=-15)          # raw DEFLATE: ZIP stores no zlib frame
    out = d.decompress(body) if method == 8 else body
    print(f"{name}: hdr@{pos} method={method} flags={flags:#x} csize={csize} "
          f"got={len(body)} out={len(out)}/{usize} eof={d.eof if method==8 else 'n/a'} "
          f"crc_ok={zlib.crc32(out)==crc}", file=sys.stderr)
    open('rec_'+name, 'wb').write(out)
    pos = start + max(csize, 1)                # jump by the header's own length field
```

**Step 4: result.**

```
Apache-2.0: hdr@0    method=8 flags=0x2 csize=3950 got=3950 out=11358/11358 eof=True  crc_ok=True
MPL-2.0:    hdr@4018 method=8 flags=0x2 csize=5293 got=5293 out=16726/16726 eof=True  crc_ok=True
GPL-2:      hdr@9376 method=8 flags=0x2 csize=6806 got=4561 out=12197/18092 eof=False crc_ok=False
```

Read it as a decision table:

- Two members are complete: `eof=True` and `crc_ok=True`.
- The third was cut. The header promised 6,806 compressed bytes and only 4,561 exist (`got`). The decoder still emitted 12,197 of 18,092 bytes (67.4%). `crc_ok=False` is *expected* and is not evidence of corruption. The CRC covers the whole member, and you do not have the whole member.
- All three outputs verified against the originals: each is equal to, or an exact prefix of, `/usr/share/common-licenses/<name>`.

> [!question] Worked Example Check  
> In the Step 4 result, the third member shows `crc_ok=False` and `eof=False`, yet 12,197 bytes came out. Does `crc_ok=False` mean those bytes are corrupted? What would you check to decide?

> [!check]- Answer & Why  
> No. The bytes are an exact prefix of the original (verified against `/usr/share/common-licenses/GPL-2`). Compare `got` with `csize` (4,561 of 6,806 compressed bytes) and read `eof=False`, which together show the member is simply incomplete.
>
> **Why:** the CRC covers the whole member, so it can only match when every byte is present. A partial member fails the check by construction, which is the expected result and not a sign of damage. Corruption would show up as a `zlib.error` or output that stops matching the original, not as a CRC miss on a member known to be short.

**Step 5: the tool route and what it lost.**

```bash
printf 'y\n' | zip -FF cut.zip --out fixed.zip     # zip 3.0-13ubuntu0.2
unzip -t fixed.zip
for f in Apache-2.0 MPL-2.0 GPL-2; do printf "$f: ''; unzip -p fixed.zip $f | wc -c; done
```

```
Apache-2.0: 11358
MPL-2.0: 16726
GPL-2: 0
    testing: GPL-2        error:  invalid compressed data to inflate
```

`zip -FF` was one command and recovered the two whole members. It recovered **0 bytes** of the partial one, and its listing showed wrong dates for two entries (`2004-01-10`, `2029-07-18`, where the originals were `2026-12-04`). The hand route took roughly twenty lines but salvaged 12,197 extra bytes. State in your log which you would reach for first. My ranking is `zip -FF` first when you expect whole members only, hand walk when the *last* member is the one you need.

**Stop condition: partial output counts.** A real challenge defines success by flag format, not by CRC. Here I use a stand-in regex, because I have no real flag to test:

```
pattern                          recovered  original
Version 3, 29 June 2007              1         1
11\. Patents                         1         1
15\. Disclaimer of Warranty          0         1
```

The recovered gzip prefix matches the first two patterns and misses the third, because section 15 lies beyond the cut. If your flag sat in the first 70%, you have it. If it sat in the last 30%, no repair of the *tail* can bring it back, because those bytes are gone. Know which case you are in before spending more time.

> [!question] Faded Step  
> A friend gives you `cut2.gz`, a gzip cut at 25%. You run `python3 salvage_gz.py cut2.gz` and the output is `in: 3000 out: 0 eof: False unused: 0`, with no `zlib.error`. Output size 0, no exception. (a) Is the file useless? (b) What is the very first thing you check, and (c) what would change your answer?

> [!check]- Answer & Why  
> (a) No, not yet. **No error plus zero output** means the decoder accepted what it saw and has nothing emitted yet. I measured the same shape with a file cut to 8 bytes: `in: 8 out: 0 eof: False`. Eight bytes cover only the header and part of the stored name, so nothing could be emitted.
>
> (b) Look at the first 1 KB. Run `head -c 1024 cut2.gz | python3 salvage_gz.py /dev/stdin | head -c 300`. In my 1 KB test, 1,024 input bytes produced 2,059 output bytes, so a healthy gzip shows text almost at once.
>
> (c) If 3,000 input bytes still give 0 output, suspect a *large FNAME or FEXTRA field*, or a first block that is simply long. Then use `xxd | head` to re-read the 10-byte header and the flags. This is the "first 1 KB fails to decode" re-triage trigger: return to ch03.it03.
>
> **Why:** silent zero output and an error with zero output mean different things. Flipping the first byte `1f` to `1e` in my test produced `zlib.error: Error -3 ... incorrect header check`, zero output, and `file` degraded to `data`. An error message plus zero output points at the wrong frame. Silent zero output points at too little input.

#### Failed path (named, killed)

**Wrong hypothesis:** "`gzip: unexpected end of file` means the file is corrupt and nothing is recoverable."

**Evidence that kills it:** the same command wrote **24,455 bytes** to `out_gz.txt` *before* printing the error, and `cmp` showed those bytes are an exact prefix of the original. The exit code `1` told us the stream was incomplete. It said nothing about whether output existed.

**Misconception repaired, part 1:** *A decompression error means no output is recoverable.* False. An error marks the point where input ran out or went bad. Everything before that point may be valid.

**Misconception repaired, part 2:** *ZIP needs the central directory to extract anything.* False. The central directory is an **index**, a convenience at the end. Every member also carries its own local header, so a forward scan recovers members without it. Two of three members in my cut file came back with `crc_ok=True` and no central directory at all.

**A boundary on both repairs:** a streamed ZIP writer may set general-purpose flag bit 3 (`0x08`). In that case the local header's `csize` and `crc` are zero, and the real values sit in a data descriptor *after* the data. My `flags=0x2` shows bit 3 was not set here, so the length-field jump worked. If you see bit 3 set, you cannot jump by `csize`. Instead run `decompressobj` and let `d.unused_data` tell you where the stream ended. `[Inference]` I did not test a bit-3 archive in this session, so treat that fallback as unverified until you try it.

> [!question] Misconception Check  
> A teammate says: "`unzip` can't find the end record, so this ZIP is unrecoverable." Using the cut `three.zip` result, state what is wrong with that claim and what evidence from the lab refutes it.

> [!check]- Answer & Why  
> The claim treats the central directory as the only copy of the member list. In the lab, the forward walk recovered two members with `eof=True` and `crc_ok=True`, and 12,197 bytes of a third, with no central directory present.
>
> **Why:** the central directory is an index at the end of the file. Each member's local header repeats the name, method, sizes and CRC, so the data survives without the index. `unzip` fails because it looks for `50 4B 05 06` near the end, which makes it a limit of that parser and not of the file.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Explain in two sentences, without notes, why `gzip -dc` can print part of a file *and then* report an error, and why that same truncation does **not** destroy the first part of a ZIP member.

> [!check]- Answer & Why  
> DEFLATE is decoded strictly front to back, so output is emitted as soon as each piece is understood, and the error appears only when input ends before the end-of-stream marker, which is why partial output precedes the complaint. A ZIP member stores its own local header (name, method, sizes, CRC) in front of its data, so the early members need nothing from the tail and can be read by a forward scan.
>
> **Why:** the shared point is that the thing lost in a cut is whatever is at the *end* (a gzip trailer, a ZIP index), and both formats put only *verification or lookup* data there.

> [!question] Novel application  
> You get `mystery.bin`, 20,000 bytes. `file` says `data`. The first four bytes are `50 4B 03 04`; the last 4 KB looks like high-entropy noise with no `50 4B 05 06` anywhere. A forward scan finds local headers at offsets 0 and 6,100. Header 1 says `method=8, csize=6000, flags=0x0`. Header 2 says `method=8, csize=0, flags=0x8`. **Plan the recovery**, naming the decision at each step, one wrong alternative you reject, and a stop-and-re-triage condition.

> [!check]- Answer & Why
>
> 1. **Member 1:** `flags=0x0` and `csize=6000`, so jump or slice exactly as in the worked example and use `decompressobj(wbits=-15)`. Check the CRC to know it is whole.
> 2. **Member 2:** `csize=0` with `flags=0x8` means bit 3 is set: the sizes live in a trailing data descriptor, so you cannot slice by `csize`. Start at the end of header 2 (30 + name length + extra length bytes in), feed everything to the end of the file into `decompressobj(wbits=-15)`, and read `d.eof`. If `True`, `len(d.unused_data)` shows where the member ended. If `False`, you have a prefix, as in the cut GPL-2 member.
> 3. **Rejected alternative:** carving with `dd` at a *guessed* length. It would work only by luck, and the format gives you a better boundary.
> 4. **Success test:** your flag-format regex over the output, not CRC validity. Partial output that matches the regex is a solve.
> 5. **Stop and re-triage if** the first 1 KB of member 2's data fails to decode (`zlib.error`, or 0 bytes out). Then the header offset arithmetic is wrong or the method is not DEFLATE, so return to ch03.it03 identification. Timebox 40 minutes in total, and write the trigger in your log before starting.
>
> **Why:** each step takes its boundary from a field the format provides (`csize`, or the end-of-stream marker when bit 3 is set) and not from a guess. `[Unverified]` Step 2's bit-3 path is reasoned from the ZIP format, not run in this session.

> [!question] Hand-vs-tool log entry (required)  
> Fill in one line for each of the two repairs in this unit: tool used, hand route used, which was faster, and why. Do this before reading on.

> [!check]- Answer & Why  
> **gzip:** `gzip -dc` was faster (one command, same 24,455 bytes as my script). The hand route showed `eof=False` explicitly, which matters when the tool's message is all you would otherwise have.
>
> **ZIP:** `zip -FF` was faster for whole members, but it returned 0 bytes for the cut member and wrong dates on two entries. The hand walk was slower to write and recovered 12,197 bytes of GPL-2 that the tool lost.
>
> **Why:** the point of the ledger is to find where a tool's convenience ends. Neither tool "understood" the file better than the byte-level reading did, and the hand route is what you fall back on when the tool gives up.

### Retention Anchors

**Core primitives**

- `zlib.decompressobj(wbits=31)` for gzip frames, `wbits=-15` for ZIP's raw DEFLATE. The object keeps state, and `d.eof` says whether the end marker was seen.
- `50 4B 03 04` is a local file header (30 fixed bytes, then name, extra, data). `50 4B 05 06` is the end record. The central directory (`50 4B 01 02`) is an index of what the local headers already say.
- Success is defined by your flag-format regex, not by CRC validity.

**Causal edges**

- DEFLATE is read front to back, so a cut stream yields a prefix. (Observed: 24,455 bytes at a 70% cut, an exact prefix.)
- The gzip trailer and the ZIP central directory both sit at the end, and both only verify or index, so losing them loses checks, not data.
- `file(1)` on a truncated gzip reads random bytes as ISIZE (observed: 301112840), so never trust its size field after damage.
- A CRC mismatch on a deliberately partial member (`crc_ok=False`) is the *expected* result, not a sign of corruption.

**Boundary conditions**

- Data in the lost region is gone. A truncation tool cannot return it.
- ZIP flag bit 3 (`0x08`) zeroes the sizes in the local header, so you cannot jump by `csize`.
- Silent zero output means too little input, while an error plus zero output means a wrong frame.
- **Stop and re-triage if** the first 1 KB fails to decode. The break is early or the frame is wrong, so go back to ch03.it03.
- **Timebox:** 40 minutes. If you exceed it without partial output, record the dead hypothesis in your log and move on.

**Next:** ch05.it04 covers *damaged chunk tables*, where the break is in the middle of a structured file rather than at the end.
