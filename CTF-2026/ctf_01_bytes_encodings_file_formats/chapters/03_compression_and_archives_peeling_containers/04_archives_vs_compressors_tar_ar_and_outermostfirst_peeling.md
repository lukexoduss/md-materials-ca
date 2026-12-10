Tool runs are mostly done; one last check on `ar`, then I'm writing the unit.

Ran 2 commands

## Archives vs Compressors: tar, ar and Outermost-First Peeling

### Advance Organizer

**Where you are.** Chapter 3 (Compression and Archives: Peeling Containers), unit 16 of 29. You can already read a gzip header and trailer (ch03.it02), and tell zlib, bz2, xz, zstd and raw DEFLATE apart by their first bytes (ch03.it03). All of those formats *shrink one stream of bytes*.

**What is missing.** A challenge file is often not one stream. It can hold several files, and several wrappers can be stacked. This unit adds two ideas:

- An **archive** *bundles* many files into one blob and shrinks nothing.
- A **compressor** *shrinks* one blob and knows nothing about files.

You need both ideas to unwind a stack like `xz( gzip( tar( tar( ... ) ) ) )`.

**Problem solved.** Given an unknown blob, name its outermost layer from bytes alone, remove exactly that layer, then re-identify what came out. Repeat until the flag-format regex matches.

**Lab record (honest labelling).** All outputs in this unit were observed in this session on **Ubuntu 24.04.5**, not Debian or Kali:

| Tool | Version observed |
| --- | --- |
| `tar` | 1.35 (package `1.35+dfsg-3ubuntu0.4`) |
| `file` | 5.45 |
| `xxd` | 2023-10-25 |
| `gzip` | 1.12 |
| `xz` | 5.4.5 |
| `ar` (binutils) | 2.42 |
| Python | 3.12.3 |

On your pinned Debian or Kali image, record `dpkg -s tar file xxd gzip xz-utils binutils` and compare. [Unverified] `file` may word its output slightly differently on other versions. The bytes at the offsets below are fixed by the formats and will not change.

**Real artifact.** picoCTF 2019 **like1000** (Forensics, 250 points, retired). The description is "This .tar file got tarred a lot." Several independent writeups agree on the structure:

- `1000.tar` contains `999.tar` and `filler.txt`.
- `999.tar` contains `998.tar` and `filler.txt`, and so on down the chain.
- The innermost archive yields `flag.png`.

I could not download the original file here, and **I have not recorded its sha256**. You must do that yourself before the lab. Archived copies and the public hosting differ, so treat any hash you find in a writeup as [Unverified] until you hash your own copy:

```bash
# Debian/Kali, coreutils from the base image
sha256sum 1000.tar | tee -a solve_log.txt
```

**What I used for observed output.** Because I could not fetch like1000, every command output below comes from a **5-level reconstruction of its structure that I built in the lab**. It is not the challenge file. The build recipe is in the worked example, so you can regenerate it.

---

> [!question] Entry Prediction  
> You run `file mystery.bin`. It prints `POSIX tar archive (GNU)`. You run `tar -xf mystery.bin`. Two files appear: `4.tar` and `filler.txt`.
>
> Predict: **(a)** is the job done? **(b)** What single byte-level action tells you what to do next, without trusting `file` again?
>
> > [!check]- Answer & Why  
> > **(a)** No. `4.tar` is a new blob of unknown type, which means you are one layer in, not at the payload.
> >
> > **(b)** Look at the first bytes of the new file, and at offset 257 if the start looks like a tar header. You identify each layer from its own bytes. `file` is a guess from a signature database, not the truth (established in ch01), so it is evidence, not a verdict.
> >
> > The *why*: "extraction finished without error" tells you only that this layer was valid. It says nothing about whether the thing you extracted is a payload or another container.

---

### Concrete-to-Abstract Model

#### Concrete: what a tar actually looks like

I built a 5-level nest and looked at the raw bytes of the outermost archive (`blob_A`, which is `5.tar` from my recipe):

```bash
# Ubuntu 24.04, tar 1.35, xxd 2023-10-25, file 5.45
$ head -c 48 blob_A | xxd
00000000: 342e 7461 7200 0000 0000 0000 0000 0000  4.tar...........
00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000020: 0000 0000 0000 0000 0000 0000 0000 0000  ................
```

Notice what you do **not** see at offset 0: no magic number. The first bytes are the *filename* (`4.tar`) padded with `00` bytes. A tar has no fixed first-bytes signature the way gzip (`1F 8B`) does. This is why the signature table needs an offset column, which you met in ch01 as "signature offset: not always 0".

The signature is further in, at offset 257:

```bash
$ xxd -s 257 -l 8 blob_A
00000101: 7573 7461 7220 2000                      ustar  .
```

Offset `257` is `0x101`, so `xxd` prints `00000101`. The six bytes `75 73 74 61 72 20` are ASCII `ustar`  (with a trailing space). Two more bytes follow, `20 00`.

#### Structural model

A tar is a sequence of **512-byte blocks**. Each file is stored as one header block followed by its data, padded up to a multiple of 512 bytes.

```mermaid
flowchart TB
  subgraph TAR["tar archive: every part is a multiple of 512 bytes"]
    direction TB
    H1["Header block 1 (512 B): name at offset 0, size field, 'ustar' at offset 257"]
    D1["Data of file 1, zero-padded to a 512 multiple"]
    H2["Header block 2 (512 B)"]
    D2["Data of file 2, padded"]
    E["End marker: zero blocks, then padding to a larger record"]
    H1 --> D1 --> H2 --> D2 --> E
  end
```

Check this against the numbers I observed. My outer blob's size is **51200** bytes, and `51200 mod 512 = 0`. Its listing shows two members:

```bash
$ tar -tvf blob_A
-rw-r--r-- root/root     40960 2026-12-04 04:37 4.tar
-rw-r--r-- root/root         7 2026-12-04 04:37 filler.txt
```

`filler.txt` is 7 bytes of data, but it still occupies a whole 512-byte data block. The inner `4.tar` is 40960 bytes, which is exactly 80 blocks. Each wrapping layer therefore *adds* bytes: a header block, padding, and an end marker.

#### Two spellings of the same signature

`tar` has more than one on-disk dialect. Same command family, different bytes at offset 257:

```bash
$ tar --format=ustar -cf posix.tar h.txt ; xxd -s 257 -l 8 posix.tar ; file posix.tar
00000101: 7573 7461 7200 3030                      ustar.00
posix.tar: POSIX tar archive

$ tar --format=gnu -cf gnu.tar h.txt ; xxd -s 257 -l 8 gnu.tar ; file gnu.tar
00000101: 7573 7461 7220 2000                      ustar  .
gnu.tar: POSIX tar archive (GNU)
```

| Dialect | Bytes at 257 | Reading |
| --- | --- | --- |
| POSIX ustar | `75 73 74 61 72 00 30 30` | `ustar`, NUL, `00` |
| GNU tar (the default of `tar -cf` here) | `75 73 74 61 72 20 20 00` | `ustar`, two spaces, NUL |

Both share the first five bytes `75 73 74 61 72`. So the recognition rule you should memorise is **"the five bytes `ustar` at offset 257"**. The bytes after them only tell you the dialect. An older tar format that predates `ustar` has no signature at 257 at all. [Inference] `file` can still recognise such a format by other header fields, but I did not test one here, so do not rely on `ustar` being present on every tar you meet.

#### The invariant

> **An archive is a container for a *list of named files*. A compressor is a transform on *one byte stream*. The two are independent layers, and each has its own signature.**

`tar.gz` is not one format. It is a tar (the archive) that was then fed through gzip (the compressor). This matches the layered encapsulation you already know from networking: a header plus a payload, where the payload may itself start with another header.

#### Proof that tar does not compress

I created 100 KiB of zero bytes, which is the most compressible input possible, then archived it, then gzipped the archive:

```bash
$ stat -c '%n %s' z.bin z.tar z.tar.gz
z.bin 102400
z.tar 112640
z.tar.gz 214
```

The tar is *bigger* than the input: 112640 versus 102400 bytes. Only the gzip step shrank it, to 214 bytes. The extra 10240 bytes are the 512-byte header, the end-of-archive zero blocks, and padding up to GNU tar's default record size. [Inference] That padding explanation fits the numbers (112640 is a multiple of 10240, which is 20 blocks of 512), but I did not read it out of the tar source.

#### A third container: `ar`

`ar` (the archiver behind static libraries and `.deb` files) is another bundler with a different signature. This one *does* sit at offset 0:

```bash
# Ubuntu 24.04, binutils 2.42
$ xxd -l 16 t.a
00000000: 213c 6172 6368 3e0a 682e 7478 742f 2020  !<arch>.h.txt/
$ file t.a
t.a: current ar archive
```

`21 3C 61 72 63 68 3E 0A` is ASCII `!<arch>` followed by a newline. This signature is **not** in the signature table in my lab script below (I wrote that table with five entries). My script reported `no signature` for this file, which is the correct behaviour for a table that lacks the entry, and a reminder that a table you wrote yourself is only as good as its rows.

---

### Worked -> Faded Practice + Misconception Repair

#### Decision: how to identify the outer layer

You need a rule that does not depend on `file`. Here are the alternatives I considered, and why I rejected each.

| Alternative | Verdict |
| --- | --- |
| Trust `file` and extract once | **Rejected.** `file` names the layer you are holding, not the layers underneath. The failed path below shows this. |
| Run CyberChef Magic on it | **Rejected as a method.** It returns a guess without teaching you which bytes triggered it. Use it only to *check* a hand result, per the rule at the end of this section. |
| Compare entropy first | **Useful but not sufficient.** It tells you "compressed or not", not which compressor. |
| **Read the signature at the right offset for each candidate, outermost first** | **Chosen.** It is the only option that names the layer *and* the next action. |

**Entropy caveat.** Entropy bands from ch02 say compressed data sits "near 8". That holds for large inputs. My small samples do not reach it:

```bash
$ python3 sniff.py blob_B ; python3 sniff.py L1 ; python3 sniff.py L2
blob_B 308 bytes entropy=7.11 -> ['xz']
L1 283 bytes entropy=6.20 -> ['gzip']
L2 51200 bytes entropy=0.17 -> ['tar']
```

A 308-byte xz blob scored 7.11, and a 283-byte gzip scored 6.20. With few bytes, a histogram of 256 counts is too sparse to approach the maximum, so a file under a few hundred bytes cannot show an entropy near 8 at all. The tar layer (0.17) is clearly *not* compressed, and that contrast is the useful signal.

#### The helper (read it, do not write it yet)

You can *read and audit* short Python. This is the script I ran. Writing the full loop is ch06.it01.

```python
# sniff.py  (Python 3.12.3)
import sys, math, collections
SIGS = [
    (0, bytes.fromhex("1f8b"),         "gzip"),
    (0, b"BZh",                        "bzip2"),
    (0, bytes.fromhex("fd377a585a00"), "xz"),
    (0, bytes.fromhex("28b52ffd"),     "zstd"),
    (257, b"ustar",                    "tar"),
]
def entropy(b):
    n = len(b)
    return -sum(c/n*math.log2(c/n) for c in collections.Counter(b).values())
data = open(sys.argv[1], "rb").read()
hits = [name for off, sig, name in SIGS if data[off:off+len(sig)] == sig]
print(sys.argv[1], len(data), "bytes", "entropy=%.2f" % entropy(data), "->", hits or ["no signature"])
```

**Audit questions** (answer them before moving on):

- Why does the `tar` row use `data[257:262]` while the others use `data[0:...]`?
- What does `data[off:off+len(sig)] == sig` compare: `int` values, `str`, or `bytes`?
- What does this script print for a plain text file?

For the last one, I ran it on `h.txt` (the text `hello`):

```bash
$ python3 sniff.py h.txt
h.txt 6 bytes entropy=2.25 -> ['no signature']
```

#### Worked example: three layers, outermost first

**Setup.** I wrapped my 5-level tar inside gzip, then inside xz. This is the "tar inside gzip inside xz" stack from the learning goal. Recipe (inner to outer):

```bash
cp blob_A inner.tar
gzip -9 -n -c inner.tar > mid.gz
xz -6 -c mid.gz > blob_B
```

`blob_B` is what a challenge would hand you. Now peel it blind.

**Step 1: identify the outermost layer.** Do not extract yet. Read the first bytes.

```bash
$ head -c 8 blob_B | xxd
00000000: fd37 7a58 5a00 0004                      .7zXZ...
```

`FD 37 7A 58 5A 00` is the xz signature you learned in ch03.it03. Check by tool, as a second opinion only:

```bash
$ file blob_B
blob_B: XZ compressed data, checksum CRC64
```

*Rationale.* The first six bytes match one known compressor signature exactly. No archive signature is at offset 0, so the outer layer is a compressor.

**Step 2: remove exactly that layer, then re-identify.**

```bash
$ xz -dc blob_B > L1
$ file L1 ; head -c 4 L1 | xxd
L1: gzip compressed data, max compression, from Unix, original size modulo 2^32 51200
00000000: 1f8b 0800                                ....
```

`1F 8B 08`: gzip magic plus CM=08 (DEFLATE). Notice the phrase `original size modulo 2^32 51200` in the `file` output. That is the **ISIZE** field from the 8-byte gzip trailer (ch03.it02), and it already tells you the next layer is **51200** bytes long. That number is a *prediction* you can check.

**Step 3: remove the next layer and re-identify.**

```bash
$ gzip -dc L1 > L2
$ file L2 ; xxd -s 257 -l 8 L2
L2: POSIX tar archive (GNU)
00000101: 7573 7461 7220 2000                      ustar  .
$ stat -c '%n %s' blob_B L1 L2
blob_B 308
L1 283
L2 51200
```

`L2` is 51200 bytes, matching ISIZE. A prediction that comes true is how you know the peel was clean.

**Step 4: the archive layer, then keep going.** The size trail was `308 → 283 → 51200`, so the tar is much larger than the wrappers around it. That is the shape you should expect, because the compressors shrank a highly repetitive tar.

```bash
$ tar -tvf L2
-rw-r--r-- root/root     40960 2026-12-04 04:37 4.tar
-rw-r--r-- root/root         7 2026-12-04 04:37 filler.txt
```

The listing names another `.tar`. The layer order was **xz, then gzip, then tar, then tar again**.

> [!check]- Why the order matters (read after you have tried a different order)  
> If you ran `gzip -dc blob_B`, gzip would reject it, because the first two bytes are `FD 37`, not `1F 8B`. Only the *outermost* layer's signature is visible. The inner signatures are inside compressed bytes, so you cannot see them until the outer layer is removed. That is why the rule is outermost first, then re-identify.

#### The failed path

**Wrong hypothesis:** *"`file` says POSIX tar archive, so one extraction finishes it."*

**Evidence that kills it.** Extract my 5-level nest one step at a time, running `file` on each output:

```bash
$ tar -xf ../blob_A && ls && file 4.tar
4.tar
filler.txt
4.tar: POSIX tar archive (GNU)
$ tar -xf 4.tar && ls && file 3.tar
3.tar
4.tar
filler.txt
3.tar: POSIX tar archive (GNU)
```

Each extraction produces another tar. Continuing with `3.tar`, `2.tar`, `1.tar` reaches the payload:

```bash
$ ls ; file flag.txt ; cat flag.txt
1.tar
2.tar
3.tar
4.tar
filler.txt
flag.txt
flag.txt: ASCII text
PAYLOAD-PLACEHOLDER
```

(The `flag.txt` here is a placeholder I wrote. The real like1000 payload is a PNG named `flag.png`, per the writeups.)

The same dead end appears in public writeups of the real challenge: after `tar -xvf 1000.tar` you get `999.tar` and `filler.txt`, and after `tar -xvf 999.tar` you get `998.tar`. One extraction never finishes it.

> [!question] Faded step: finish the stack  
> You now hold `L2` from the worked example (a tar). You extract it and get `4.tar` and `filler.txt`.
>
> **1.** Without running `file`, which two bytes-level checks do you apply to `4.tar` before you extract it?
>
> **2.** Your manual count is at 5 layers and `4.tar` is *still* a tar. What does your timebox rule say?
>
> > [!check]- Answer & Why  
> > **1.** (a) Read the first 4 to 6 bytes with `xxd`: a compressor signature at offset 0 means a compressor is wrapping it. (b) Read 5 bytes at offset 257 (`xxd -s 257 -l 8`) and compare with `ustar`. You check both because a tar has no signature at offset 0.
> >
> > **2.** Stop and re-triage. The rule for this unit is: if the layer count exceeds 5 by hand, stop and write the loop (ch06.it01). Your *stop-and-retriage trigger* was written before you started; following it here is the point of writing it down.
> >
> > *Why:* real like1000 has about 1000 layers. A manual extract-and-look loop stops being faster than a script by roughly the third layer, and each manual repeat is another chance to mistype.

#### Misconception repair

**Misconception 1: "tar compresses data."** *Refuted by measurement:* 102400 zero bytes became a 112640-byte tar. Tar added bytes and shrank nothing. Compression came only from the gzip step (214 bytes). A `.tar.gz` is two layers that happen to travel together.

**Misconception 2: "One extraction step always reveals the final payload."** *Refuted by the failed path above:* five extractions were needed for five layers. `file` describes the layer in your hand, not the stack beneath it.

#### Tool vs hand: state which was faster and why

The topic rule for this chapter is that you decode every encoding **once by hand and once by tool**, and say which was faster.

| Method | What you do | What I observed |
| --- | --- | --- |
| By hand | `head -c 8 | xxd`, read `FD 37 7A 58 5A 00`, then `xxd -s 257 -l 8` on the tar | Two short commands per layer, and you know *why* at each step |
| By tool | `file`, or a one-shot extractor | Faster per layer, but it gives a label with no reason |

Record your own timing in `solve_log.txt` and write one sentence for each layer. If the tool was faster, say what it could not tell you. A magic-mode result names a guess. It does not teach you which bytes triggered it.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: causal explanation  
> A teammate says: "I ran `tar -czf out.tar.gz notes/`, so tar compressed my notes." In two or three sentences, explain what is wrong. Include the bytes you would look at to prove it.
>
> > [!check]- Answer & Why  
> > The `-z` flag told tar to pipe its output through gzip, so two separate layers were created: tar bundled the files, and gzip shrank the bundle. Plain `tar -cf` does no compression, as the zero-byte demo showed: the tar was larger than its input.
> >
> > To prove it, look at two places in the output file: bytes `1F 8B` at offset 0 show a gzip wrapper, and after `gzip -dc` the result has `ustar` at offset 257.
> >
> > *Why this is the right test:* each layer has its own signature at its own offset, so the file contains two different signatures at two different depths.

> [!question] Exit Check 2: novel transfer  
> You receive `unknown.bin`, size 1,310,720 bytes. `xxd -l 8` shows `28 b5 2f fd` followed by four more bytes. After removing that layer, the next file shows `00 00 00 ...` at offset 0 and ASCII `ustar` at offset 257.
>
> **(a)** Name the layers in order from outermost to innermost, and say which tool or Python module handles the outer one.  
> **(b)** The tar lists one member, `payload.bin`. Is `payload.bin` the end of the chain? What do you check next?  
> **(c)** Your hand count reaches 6 layers and the file is *still* an archive. What do you do, and why?
>
> > [!check]- Answer & Why  
> > **(a)** Outermost is **zstd** (`28 B5 2F FD`). The CLI tool is `zstd -d`; from ch03.it03 you also know the signature maps to a Python module. Inside is a **tar** (`ustar` at 257). Order: zstd, then tar.
> >
> > **(b)** Not necessarily. A single member is not a guarantee of a payload; it can be another container. Apply the same rule: read its first bytes with `xxd`, and offset 257, before trusting any label. Stop only when the output matches the flag-format regex.
> >
> > **(c)** Stop peeling by hand and write the loop (ch06.it01). Your trigger was fixed in advance at 5 layers, and the like1000 pattern (about 1000 nested tars) shows why it exists.
> >
> > *Why the stop condition is a regex:* "it looks like text" is not a stop condition. A flag-format match is.

---

### Retention Anchors

**Core primitives**

- **Archive vs compressor.** An archive bundles *files*. A compressor shrinks *one stream*. The two are separate layers, and `tar.gz` contains both.
- **tar anatomy.** It is built from **512-byte blocks**. A header block holds the filename at offset 0 and the five bytes `75 73 74 61 72` (`ustar`) at **offset 257**.
- **Dialect bytes.** After `ustar`, POSIX has `00 30 30` and GNU has `20 20 00`. Anchor on the first five bytes only.
- **Peel order.** Identify the outermost layer from its bytes, remove exactly that layer, re-identify. Never skip the re-identify step.

**Causal edges**

- No signature at offset 0 *causes* the "mislabelled or unknown" feeling, so you must try offset 257 before concluding "no format".
- Inner signatures are hidden *because* the outer layer transformed the bytes. This forces outermost-first order.
- Each tar wrapper *adds* a header, padding and end blocks, so nesting tar alone grows the file.
- gzip's ISIZE field *predicts* the size of the next layer, which gives you a free check.

**Boundary conditions**

- `file` is evidence, not truth, and it names one layer only.
- The `ustar` signature may be absent on older tar formats [Inference, untested here].
- Entropy near 8 needs a large input. My 308-byte xz scored 7.11, and my 283-byte gzip scored 6.20.
- `ar` starts with `!<arch>\n` at offset 0 and is a different container, not a tar variant.
- **Timebox for a novice:** 35 minutes. **Stop and re-triage** if your hand-peel count exceeds 5 layers: stop and write the loop (ch06.it01).

**Spiral links**

- ch01.it01 (Magic Numbers and Signature Tables): tar is your first signature row with a non-zero offset.
- ch03.it02: the ISIZE trailer predicted the next layer's size.
- ch03.it03: the xz and zstd signatures were the outermost layers in the stack.

**Next:** ch04.it01, PNG Chunk Walking. You will go from "which container is this?" to "how is *this* file's inside laid out, field by field?"
