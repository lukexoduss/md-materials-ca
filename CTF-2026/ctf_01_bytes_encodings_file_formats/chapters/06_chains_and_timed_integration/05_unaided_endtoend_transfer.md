## Unaided End-to-End Transfer

### Advance Organizer

**Where you are.** This is the last unit of Chapter 6 and of CTF 01. Earlier units taught each skill alone. This one checks whether you can produce them together, on blobs you haven't seen, with nothing to look up.

**Four prerequisites, one sentence each:**

- **Timed Triage Drill v2 (ch06.it04):** you ran the fixed order of `head | xxd`, `strings`, entropy, `tail` under a clock, with a stop-and-re-triage trigger written down first.
- **Checksum as Oracle (ch05.it02):** a CRC32 that stops matching points at the field you changed, and brute-forcing a small domain until it matches recovers that field.
- **Resync on Damaged Chunk Tables (ch05.it04):** when a length field is wrong, search forward for the next known tag (`IDAT`, `IEND`) instead of trusting it.
- **Tools as Verifiers (ch06.it03):** CyberChef's magic mode is a heuristic search, so its output has to be confirmed by a parser or the flag regex.

**Refresh rule for this unit.** If any of those felt shaky, re-derive it from a concrete artifact and pass a production check with nothing open. Re-reading the unit text does not count.

**Problem solved.** Drills with notes open measure recognition ("that matches my notes"). Competitions demand retrieval ("which action fits these bytes?"). This unit separates the two.

**Three new ideas:**

1. An *interleaved mixed blob set*: encoded, compressed and damaged blobs in shuffled order.
2. An *error taxonomy* for classifying every miss.
3. A *no-lookup production check* from a blank file and an empty terminal.

**Timebox:** 90 minutes in two sessions, one day apart. **Stop and re-triage if** two misses share a root cause. Then revisit that unit's *artifact*, not its text.

> **Provenance.** Offsets, sizes and zip names below come from public writeups of one retired challenge (picoCTF 2021, *Matryoshka doll*, cited inline). I did not run these commands against your copy, so anything not fixed by a format spec is marked **Expected** and you replace it with **Observed** in your log. Writeups quote different flag strings for this challenge (three different flags appear across three writeups). [Inference: flags are per-account], so the flag regex is your stop condition, never a remembered string. [Author | susie | +2](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

> [!question] Entry Prediction  
> You solved Timed Triage Drill v2 with your notes open and felt fast. Tomorrow you get blobs of the same kinds on a blank terminal. Name the *mechanism* by which a notes-open pass can overstate your ability. Then predict which of the four miss classes (wrong fingerprint, wrong layer order, wrong repair, budget) you will log most.

> [!check]- Answer & Why  
> With notes open, the page supplies the mapping from bytes to action, so you only judge whether the bytes look like what the note describes. That is recognition. A blank terminal forces retrieval, and retrieval fails exactly where a mapping was never memorised. The usual first casualties are **wrong fingerprint** (you can't recall that `28 B5 2F FD` is zstd) and **budget** (every lookup you used to skip now costs seconds). Your own log decides, so treat this prediction as a hypothesis to test.

### Concrete-to-Abstract Model

**Concrete case: `dolls.jpg`.** The file is named like a JPEG, but binwalk's scan reports the following.

- A PNG image (594 x 1104) at offset 0, a TIFF-like hit at 3226 (0xC9A), and a ZIP archive starting at 272492 (0x4286C) whose first member is `base_images/2_c.jpg`. [ctftime](https://ctftime.org/writeup/28926)
- A ZIP end-of-archive record at 651612 (0x9F15C) with a 22-byte footer. [ctftime](https://ctftime.org/writeup/28926)
- The recursive extraction tree shows four nested zips, named 4286C, 2DD3B, 1E2D6 and 136DA, with `flag.txt` inside the last. [Inference: binwalk names each zip by its start offset, so these are the carve points.] [github](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

**Representational model:** three overlapping views of one blob.

```mermaid
flowchart TD
  A["Unknown blob"] --> B["T1 head xxd and signature, 20 s"]
  B --> C{"Magic at offset 0 agrees with extension?"}
  C -->|"no: trust the bytes"| D["T2 strings and entropy, 30 s"]
  C -->|"yes"| D
  D --> E["T3 tail inspection, 20 s"]
  E --> F{"Trailing data or EOCD past the logical end?"}
  F -->|"yes"| G["T4 carve using the format's own length or EOCD, 70 s"]
  F -->|"no"| H["T4 peel the outer layer, 70 s"]
  G --> I{"Flag regex matches, 10 s"}
  H --> I
  I -->|"yes"| Z["Done: log time and layers"]
  I -->|"parser rejects"| R["T5 minimal repair then re-run parser, 30 s"]
  I -->|"new layer"| B
  R --> I
```

**Abstract invariant.** Every step is the same four moves: read bytes, match a fingerprint, apply the smallest action, check an oracle (a parser or the flag regex). T1 to T5 plus the oracle check sum to 180 seconds.

**Stop and re-triage if:**

- any step runs past twice its budget,
- one hypothesis dies twice,
- or more than 3 layers remain at 90 seconds. In that case switch from hand-peeling to the dispatch loop in Step 5.

### Worked → Faded Practice + Misconception Repair

#### Setup (record your versions)

```bash
# Base image: debian:stable. Free tools only; no licences needed.
docker run --rm -it -v "$PWD":/w -w /w debian:stable bash
apt-get update && apt-get install -y file xxd binutils unzip python3 binwalk
dpkg -s file xxd binutils unzip python3 binwalk | grep -E '^(Package|Version)'
```

**Observed:** paste your versions. None are quoted here, because I did not execute this in your container. If `binwalk` reports a 3.x version, run `binwalk --help` before using the flags below. [Unverified: its interface changed between major versions.]

#### Step 1: Signature (T1, budget 20 s)

```bash
xxd -l 16 dolls.jpg ; file dolls.jpg
```

**Expected:** the first 8 bytes are `89 50 4E 47 0D 0A 1A 0A`, the PNG magic fixed by the PNG spec.

**Wrong hypothesis H1:** "a JPEG with data hidden after `FF D9`." The evidence that kills it is the magic at offset 0: a JPEG would begin `FF D8`. The misconception it corrects is that the extension tells you the type.

#### Step 2: Tail (T3, budget 20 s)

```bash
tail -c 22 dolls.jpg | xxd
```

**Expected:** the first four bytes are `50 4B 05 06`, the ZIP end-of-central-directory signature, because the footer length is 22 and ZIP readers anchor on this record. A ZIP footer at the end of a PNG means the PNG's logical end is not the file's physical end. Entropy over the whole file can't separate the two layers, since both are mostly deflate data, so tail inspection is the discriminating step.

#### Step 3: Logical end by the format's own lengths (T4, budget 70 s shared)

Why not carve at the TIFF-like hit at 3226? It sits *inside* the PNG's first bytes, and the chunk walker below will show which chunk contains it. We also reject a blind `grep` for `IEND`, because chunk lengths are the authoritative boundary.

```python
import struct, sys
b = open(sys.argv[1], "rb").read()
assert b[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG at offset 0"
pos = 8
while pos + 12 <= len(b):
    (n,) = struct.unpack(">I", b[pos:pos+4])   # 4-byte big-endian length
    t = b[pos+4:pos+8]                          # 4-byte type
    print(pos, n, t.decode("latin1"))
    pos += 12 + n                               # length + type + data + CRC
    if t == b"IEND":
        print("logical end:", pos, "physical end:", len(b), "trailing:", len(b) - pos)
        break
```

**Expected:** `logical end` is at or very near 272492 and `trailing` is positive. **Observed:** record yours, and if the gap isn't 0, say what the gap bytes are.

#### Faded step: carve and sanity-check

> [!question] Faded Step  
> (a) Which exact `tail -c` argument carves the ZIP starting at 0-based offset 272492? (b) Using the offsets above, compute the ZIP region's byte length. Is it plausible next to the 378,954-byte compressed size reported for the member?

> [!check]- Answer & Why  
> (a) `tail -c +272493 dolls.jpg > layer1.zip`. The `+N` form is **1-based**, so you add 1 to the 0-based offset. Skipping the +1 is the classic off-by-one that leaves a `P` missing and a broken archive.  
> (b) The region runs from 272492 to the end of the footer: 651612 + 22 − 272492 = **379,142** bytes. [Inference: assumes the footer is the file's last structure.] Subtracting the compressed size gives 188 bytes of overhead. A one-member zip needs at least a 30-byte local header, a 46-byte central entry, the 19-byte name twice, and the 22-byte footer, which totals 136. 188 ≥ 136, so it's plausible. If the overhead had come out below 136, your offset would have been wrong.

#### Step 5: The peel loop (T4)

```python
import io, re, sys, zipfile
FLAG = re.compile(rb"picoCTF\{[^}\n]{1,80}\}")
data = open(sys.argv[1], "rb").read()
for depth in range(1, 12):
    if FLAG.search(data):
        print("FLAG at depth", depth, FLAG.search(data).group().decode()); break
    try:
        z = zipfile.ZipFile(io.BytesIO(data))   # finds the EOCD from the end
    except zipfile.BadZipFile:
        print("STOP depth", depth, "first 16 bytes:", data[:16].hex()); break
    names = z.namelist()
    print("depth", depth, "outer magic", data[:4].hex(), "->", names)
    data = z.read(names[0])
```

**Expected:** four peel lines, then the flag. The loop works on a PNG-prefixed file because ZIP readers locate the EOCD from the *end* and tolerate prepended bytes. That is the absolute-offsets idea from earlier.

#### Hand vs tool (required ledger)

Run `time binwalk -e -M dolls.jpg`, then log your hand total from Steps 1 to 5.

> [!question] Ledger Prompt  
> Which was faster for your first pass, which was faster once you knew the structure, and why?

> [!check]- Answer & Why  
> **Expected:** the tool wins the first pass for four nested layers, since one command replaces four carve-and-check cycles. By hand, the script wins once written. Neither run tells you *why* a boundary is where it is, and only the chunk walk and the EOCD check do. If binwalk is missing or mis-detects a layer, only your hand path still works. Record your actual times, because your numbers outrank this prediction.

#### Misconception repair

**Wrong hypothesis for the unit:** "I passed the drills, so I'm ready." The refutation is empirical.

- **Day 1:** blobs 1–3 with notes open. Log time per blob.
- **Day 2:** the *same* blobs 1–3 on a blank terminal, then new blobs 4–6.

Day 2 times and misses are the only numbers that count. A large gap between day 1 and day 2 on the *same* blobs proves the notes were doing the retrieving, because the answers are no longer new.

#### The interleaved set (fetch yourself; retired challenges only)

Candidates from picoGym's retired archive: *extensions*, *File types* (2022), *c0rrupt* (2019), *tunn3l v1s10n* (2021) and *Bases* (2019). Pick the sixth by shuffling picoGym's retired Forensics list and taking one you haven't solved. [Unverified: titles and categories are from memory, so confirm each page before starting the clock.] Copy each into `blind/` under shuffled numeric names with no extension, and keep the mapping in a file you don't open until the end.

#### Error taxonomy (classify from the log, not from memory)

| Class | Log evidence | Revisit |
| --- | --- | --- |
| **F** wrong fingerprint | decoded as X; output stayed unrecognisable | fingerprint table, via an artifact |
| **O** wrong layer order | inner decoder run on an outer header | peel-order rule |
| **R** wrong repair | patched more than one field; CRC or parser still rejects | ch05.it02 / ch05.it04 artifact |
| **B** budget | hypothesis was right; clock ran out; trigger never fired | ch06.it04 artifact |

**Solve-log row:** `blob | start | hypothesis | killing evidence | layers | status | class`

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (causal)  
> Why can `zipfile` open `dolls.jpg` even though `file` calls it a PNG, and what does that imply about choosing between "carve first" and "parse directly"?

> [!check]- Answer & Why  
> Parsers differ in where they anchor. PNG readers start at byte 0 and stop at `IEND`. ZIP readers start at the *end* and find the EOCD, then follow offsets, adjusting for prepended bytes. One blob satisfies both, which is a polyglot. So direct parsing is the faster first try, and carving is the fallback when a parser rejects the file or you must inspect the layer as its own file. Choose by whether your oracle (the parser) already accepts the blob.

> [!question] Exit Check 2 (transfer)  
> The Step 5 loop has no entry for zstd. What does it print if a layer begins `28 B5 2F FD`? Which taxonomy class is that miss, and what is the minimal fix?

> [!check]- Answer & Why  
> `zipfile.ZipFile` raises `BadZipFile`, so the loop prints `STOP depth N first 16 bytes:` followed by the hex, which starts `28b52ffd`. That line is the evidence. The class is **F**, a missing fingerprint-dispatch entry, not O or R. The minimal fix is to map that magic to a zstd decoder (CLI `zstd -d`, or a Python module if installed) and re-run. Rewriting the loop would exceed the repair's scope.

### Retention Anchors

**Core primitives.** Magic at offset 0 beats the extension. The tail reveals the physical end. Chunk lengths and the EOCD give the logical end. Peel is identify, decode, re-identify. The flag regex or the parser is the oracle.

**Causal edges.**

- Notes open → recognition, not retrieval → inflated drill results → exposed only by the blank rerun.
- A wrong or missing fingerprint produces unrecognisable output. A wrong layer order produces a decoder error on the outer header.
- A repair beyond one field leaves a CRC or parser mismatch.

**Boundary conditions.**

- Two misses in the same class mean you revisit that unit's artifact, not its text.
- Magic mode and `binwalk` are fast verifiers but never evidence of understanding.
- Hex strings are also valid base32 and base64 alphabets, so order your dispatch and keep a depth and time budget.
- Anything marked **Expected** isn't a result until you log **Observed**.

**Export to CTF 02/03/04/08:** identify by bytes, peel layers, repair minimal bytes, stop by the oracle.
