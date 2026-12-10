## Carving Partitions from a Concatenated Blob

### Advance Organizer

**Goal.** Take an offset table, which lists where each recognised piece of a firmware file starts, and cut one named piece out with `dd`. Then prove the cut is correct with `file`, using the table's numbers and nothing else.

**You already have two things (one-line refreshers).**

- *Architecture ID procedure (ch02.it04):* you can name the CPU family of a blob, so you know what the pieces will be built for.
- *Binary blob literacy (ch00.it03):* a **magic byte** sequence is a short fixed pattern a file format starts with, and byte positions are counted from 0. A hex number such as `0x149000` is the same quantity as its decimal form, `1347584`.

**Three new terms, defined now.**

- **Signature-based carving:** finding a piece by searching the whole file for that format's magic bytes, then cutting the file at the hit.
- **Offset arithmetic:** a piece's length is the next piece's start minus this piece's start, using the same units throughout.
- **Partition boundary identification:** choosing where a piece stops. Usually it stops where the next signature begins, or at end-of-file.

**Use this when** you hold a firmware file with no filesystem you can mount yet, and `binwalk` or a scan has produced a table of offsets.

**Do not use this when** the whole blob is one high-entropy region with no signature hits (see the boundary section).

**Timebox for a novice.** 25–35 minutes for this unit, and about 10 minutes per partition on a new image.

**Stop and re-triage if:**

- your scan finds only offset 0 and nothing else, or
- two attempts at the same partition both give `data` or `empty` from `file`, or
- 10 minutes pass on one partition with no verified result.

Re-triage means going back to the Chapter 0 and Chapter 2 order: `file`, then `strings`, then `binwalk -B` and the entropy view. It does not mean trying more `dd` variants.

**What this unit does not cover.** What is inside a filesystem partition is the next unit's job. Here you only cut the partition out and check its outer label. There is no physical step in this unit: the input is a file. If the file did not come from a vendor download, the chapter's acquisition unit covers how to get it.

---

### Entry Prediction

> [!question] Entry Prediction  
> A scan of a 3,710,997-byte router image reports that a filesystem partition starts at hex `0x149000`. Your first attempt is:
>
> `dd if=fw.bin of=part.bin skip=1347584`
>
> (`0x149000` is `1347584` in decimal, and the arithmetic is correct.) Before reading on, predict what `part.bin` contains. Then say what you would look at first to find out whether the cut worked.
>
> > [!check]- Answer & Why  
> > `part.bin` is most likely **empty (0 bytes)**, with no error message. By default `dd` counts `skip=` in blocks of 512 bytes, so `skip=1347584` means "skip 1,347,584 blocks", which is about 690 MB. The file is only about 3.7 MB, so `dd` starts reading past the end and copies nothing.
> >
> > You can see this directly in the lab below, which uses `skip=1024` on a 1,095-byte file and gets 0 bytes.
> >
> > The first check is `ls -l` on the output (its size), then `file` on it. A carve whose size you cannot explain from your offsets is wrong, even if `dd` printed no error.

---

### Conceptual Why + Worked Example

#### Why the procedure works

A firmware image is often built by concatenation: the build system writes the kernel piece, then the filesystem piece, then maybe a config piece, back to back in one file. Each piece begins with its own format's magic bytes. Nothing else tells you where one ends and the next begins, so the magic bytes act as the boundary markers.

```mermaid
flowchart LR
  A["Scan whole file for magic bytes"] --> B["Offset table: start of each recognised piece"]
  B --> C["Pick one piece: start = its offset"]
  C --> D["End = next piece's offset, or end-of-file"]
  D --> E["Length = end - start, same units"]
  E --> F["dd with byte-unit flags"]
  F --> G["file on output: label matches the scan?"]
  G -->|yes| H["Carve verified"]
  G -->|no| I["Re-check units and boundaries"]
===END_MERMAID_DIAGRAM===
```

#### Step 1: Pick the real artifact

The worked example uses a retired, publicly archived device page: the **Sitecom WLR-6000** page on the OpenWrt wiki ("Experiment 1 / Experiment 2"). The author took the vendor's firmware download, removed a 96-byte vendor wrapper, and saved the rest as `wlr-6000-firmware-31.bin`.

I could not download this file here, so **I have not run binwalk on it myself**. The offsets below come from the public page, and the binwalk version the author used is not stated there [Unverified]. Binwalk 2.x prints a three-column `DECIMAL / HEXADECIMAL / DESCRIPTION` table. Newer rewrites may format columns differently [Unverified], but the offsets mean the same thing.

| Decimal | Hex | What the scan called it |
| --- | --- | --- |
| 0 | `0x0` | uImage header, 64 bytes |
| 64 | `0x40` | LZMA compressed data (properties `0x5D`, dictionary 33,554,432 bytes) |
| 1,347,584 | `0x149000` | Squashfs filesystem |

File size from the page: **3,710,997 bytes**.

#### Step 2: Choose the target and say why

The target is the **LZMA piece**, which is the kernel. Reasons:

- **The trigger artifact** is the row at offset 64 whose description starts with "LZMA compressed data". It has a defined start (64) and a defined end (the next row, 1,347,584).
- **Alternative rejected:** carving the Squashfs row at `0x149000` first. This unit does not teach what is inside it, and binwalk flags that row's signature as non-standard on this image. A verification step you cannot reason about is a bad first target.
- **Why the kernel is the right first target:** it is bounded on both sides by rows in the table, so every number you need is already printed.

#### Step 3: Do the arithmetic (before touching `dd`)

$$
\text{start} = 64 \qquad \text{end} = 1{,}347{,}584 \qquad \text{length} = 1{,}347{,}584 - 64 = 1{,}347{,}520
$$

Check the result: $21{,}055 \times 64 = 1{,}347{,}520$. This is why the page's author wrote `dd bs=64 skip=1 count=21055`. Both the start (64) and the length (1,347,520) divide evenly by 64, so a block size of 64 bytes works. This is a lucky property of this image, not a general rule.

**Why do the arithmetic first?** If length comes out as a negative number or something odd, a boundary is wrong, and you find out before running anything.

#### Step 4: Cut, using byte units

On a GNU system, byte-unit flags avoid the block-size trap:

```bash
# Environment: Debian/Kali. Packages: coreutils (dd), file. Free.
# I observed these two commands' behaviour on an Ubuntu 24.04 container
# (coreutils 9.4, file 5.45). Debian/Kali ship the same tools; re-run and compare.
dd if=wlr-6000-firmware-31.bin of=kernel.lzma \
   skip=64 count=1347520 iflag=skip_bytes,count_bytes status=none
```

- `skip=64` with `skip_bytes` means skip 64 *bytes*, the uImage header.
- `count=1347520` with `count_bytes` means copy 1,347,520 *bytes*.

The page's author cut with `bs=64 skip=1 count=21055`, which gives the same bytes by block arithmetic.

**Alternative rejected:** `bs=1`. It gives the same bytes, but copies one byte at a time and is slow on multi-megabyte images. The byte-unit flags are fast and have no unit trap.

#### Step 5: Verify (with a stated, honest limit)

The expected check is `ls -l kernel.lzma`, which should show **1347520**, followed by `file kernel.lzma`. For an LZMA stream I expect `file` to print `LZMA compressed data`.

I could not run this on the real image, so the exact `file` wording for this particular file is unverified [Unverified]. What I did observe, in the lab below, is that `file` 5.45 prints `LZMA compressed data, streamed` for an LZMA-alone stream made with the same properties byte (`0x5D`). The real image has a known uncompressed size, so the exact words may differ.

The page's author verified differently: they decompressed the result with `7z` (free: package `p7zip-full`).

**Takeaway.** You verify by *size first*, then *label*. A correct size with a wrong label is a boundary or format question. A wrong size is an arithmetic or unit error.

**Tail piece (arithmetic only, no output claimed).** To cut from the Squashfs offset to end-of-file:

```bash
dd if=wlr-6000-firmware-31.bin of=tail.bin skip=1347584 iflag=skip_bytes status=none
# expected size: 3,710,997 - 1,347,584 = 2,363,413 bytes
```

One thing worth noticing: the scan row for Squashfs reports a size of 2,360,085 bytes, but the file has 2,363,413 bytes from that offset to the end. The 3,328-byte gap is a real discrepancy. Its cause (padding, trailing data, or something else) is not stated on the page [Unverified], so check it with `xxd -s` on the last bytes before deciding what belongs to the partition.

---

### Faded Example

This is a runnable practice blob. **It is not a challenge artifact.** It is a 1,095-byte lab file I built so you can reproduce every number. The header is a stub: it has the real uImage magic bytes `27 05 19 56` and 60 zero bytes, nothing else.

```bash
# Environment: Debian/Kali or any Linux. Packages: python3, coreutils, file, grep (GNU), gzip, bzip2.
# Observed on Ubuntu 24.04: coreutils 9.4, file 5.45, grep 3.11, gzip 1.12, bzip2 1.0.8.
python3 - <<'PY'
import gzip, bz2
hdr = bytes.fromhex("27051956") + bytes(60)          # 64-byte stub
a = gzip.compress(b"kernel-stub " * 300, mtime=0)     # partition A
pad = b"\xff" * (0x400 - len(hdr) - len(a))           # padding up to 0x400
b = bz2.compress(b"rootfs-stub " * 300)               # partition B
open("lab.bin","wb").write(hdr + a + pad + b)
PY
ls -l lab.bin
grep -obUaP '\x27\x05\x19\x56' lab.bin | cut -d: -f1
grep -obUaP '\x1f\x8b\x08'     lab.bin | cut -d: -f1
grep -obUaP 'BZh[1-9]\x31\x41\x59\x26\x53\x59' lab.bin | cut -d: -f1
```

Observed output:

```text
-rw-r--r-- 1 root root 1095 lab.bin
0
64
1024
```

`grep -obUaP` is the free stand-in for the signature scan. `-b` prints the byte offset of each match, and `-P` allows the `\x..` byte patterns. It does the same job as one row of binwalk's signature search. The three hits are, in order: uImage header at 0, gzip stream at 64, bzip2 stream at 1024.

**Your task.** Carve partition A (the gzip piece) and partition B (the bzip2 piece). Fill the blanks:

1. Partition A starts at ___ and ends where the next signature starts, at ___. Its length is ___ bytes.
2. Partition B starts at ___ and ends at ___. Its length is ___ bytes (file size 1,095).
3. Write both `dd` commands using `iflag=skip_bytes,count_bytes`.
4. Say what `file` should report for each, and why partition A's output will have extra bytes you did not expect.

> [!question] Faded Example: fill the blanks, then open the answer  
> Use the scan output above and the file size.
>
> > [!check]- Answer & Why
> >
> > 1. Start 64, end 1024, length $1024 - 64 = 960$.
> > 2. Start 1024, end = end-of-file = 1095, length $1095 - 1024 = 71$.
> > 3. 
> >
> >    ```bash
> >    dd if=lab.bin of=partA.bin skip=64 count=960 iflag=skip_bytes,count_bytes status=none
> >    dd if=lab.bin of=partB.bin skip=1024 iflag=skip_bytes status=none
> >    ```
> >
> >    Partition B needs no `count` because "to end-of-file" is `dd`'s default.
> > 4. Observed: `partA.bin: gzip compressed data, max compression, from Unix, ...` and `partB.bin: bzip2 compressed data, block size = 900k`.
> >
> >    Partition A is 960 bytes, but the gzip stream itself is 57 bytes (the lab script printed that length while building). The other 903 bytes are `0xFF` padding, because you cut at the *next signature*, not at the *end of the stream*.
> >
> >    In my runs, `file partA.bin` printed an unusually long second description, which I attribute to the padding bytes being read as a further gzip member [Inference]. `gzip -dc partA.bin` still decompressed correctly and printed only `gzip: partA.bin: decompression OK, trailing garbage ignored` to stderr.
> >
> >    Lesson: "next signature" is an upper bound on a partition, not an exact end.

---

### Boundary Conditions & Failure Modes

**The failed hypothesis (one wrong idea, and the evidence that kills it).**

> *Wrong hypothesis:* "The scan's hex offset is just a number, so I can paste its decimal form into `skip=`."
>
> *Evidence that kills it:* the lab. With the correct number but no byte-unit flag, `dd if=lab.bin of=wrong.bin skip=1024` produced **0 bytes**, and `file` said `wrong.bin: empty`. `dd` multiplied 1024 by its default block size of 512 and tried to start 524,288 bytes into a 1,095-byte file.
>
> *Misconception this corrects:* "`dd` skip is in bytes." It is in blocks.

**A second misconception: "`binwalk --extract` always fully and correctly unpacks everything."** The evidence from public sources:

- A published analysis of an OpenWrt 15.05-rc3 image (D-Link DIR-320 B1, sysupgrade file, on Habr) reports that binwalk found a kernel and three compressed streams after it, and that only the stream at offset `0x33E2C8` extracted successfully. The author then checked that stream separately by hand.
- The Sitecom page above shows its author carving the kernel with `dd` and decompressing it with `7z`.

The lesson: an offset table is a reliable *map*. Automatic extraction is a separate step that can fail on individual pieces, and when it does you need to know how to cut by hand. The end-to-end extraction procedure is not taught here; it comes later in this chapter.

**When carving breaks:**

| Situation | What you see | What to do |
| --- | --- | --- |
| High entropy, no signatures | Scan prints nothing or only offset 0 | Entropy alone cannot separate compression from encryption (Chapter 2). Re-triage; do not carve guesses. |
| False-positive signature | A short magic pattern (like three bytes) hits inside random data | Check the surrounding bytes with `xxd -s OFFSET -l 32`. A real header has a plausible structure. |
| Strict decompressors reject padding | `xz --format=lzma -dc` on an LZMA-alone stream followed by 100 `0xFF` bytes printed `Compressed data is corrupt`, exit code 1 (xz 5.4.5, observed) | Trim the end to the stream's own length if you know it, or use a tolerant tool. gzip printed only "trailing garbage ignored" and still decompressed. |
| Size field disagrees with your arithmetic | Sitecom: 2,360,085 reported vs 2,363,413 computed | Inspect the extra bytes; do not silently trust either number. |
| Piece start is not byte 0 of your carve | You cut a few bytes early or late | `file` says `data`. Compare the first 16 bytes with `xxd` against the magic you expect. |

---

### Exit Check (Unassisted Problem & Transfer)

**Unassisted problem.** Using only the table in the worked example, answer without reading back:

> [!question] Unassisted problem  
> (a) Write the decimal start and length for carving the uImage header alone (the first row). (b) Write the `dd` command for the tail piece starting at `0x149000`. (c) State the file size you expect from (b).
>
> > [!check]- Answer & Why  
> > (a) Start 0. The next row starts at 64, so the length is $64 - 0 = 64$ bytes, which matches the "header size: 64 bytes" in the scan description.
> >
> > (b) `dd if=wlr-6000-firmware-31.bin of=tail.bin skip=1347584 iflag=skip_bytes status=none`. The hex-to-decimal step is $\texttt{0x149000} = 1{,}347{,}584$, and `skip_bytes` stops `dd` from multiplying by 512.
> >
> > (c) $3{,}710{,}997 - 1{,}347{,}584 = 2{,}363{,}413$ bytes. If `ls -l` shows something else, your skip value was wrong, so start there.

**Transfer: a different image.** A public OpenWrt forum post shows scan output for a D-Link DIR-645 sysupgrade image (OpenWrt 22.03.0). The rows below are copied from it as facts:

| Decimal | Hex | Description (shortened) |
| --- | --- | --- |
| 0 | `0x0` | SEAMA firmware header |
| 64 | `0x40` | LZMA compressed data |
| 4096 | `0x1000` | OKLI uImage header, 64 bytes |
| 1601536 | `0x187000` | Squashfs filesystem |

> [!question] Transfer problem  
> (a) Without running anything, how long is the piece that starts at offset 64, assuming it ends where the next row begins? (b) A teammate says "just carve from `0x1000` to `0x187000`, that is the Squashfs". Is that right? (c) What is the first safe check on any carve you make from this table?
>
> > [!check]- Answer & Why  
> > (a) $4096 - 64 = 4032$ bytes. This is an upper bound, not necessarily the exact end of the LZMA stream, for the same reason partition A in the lab had padding.
> >
> > (b) No. `0x1000` is where the *uImage header* starts (the kernel piece), and `0x187000` is where Squashfs starts. A carve from the first to the second yields the kernel region, not the filesystem. The filesystem starts at `0x187000` and runs to end-of-file or to a later boundary.
> >
> > (c) Check the size of the output against your arithmetic with `ls -l`, then run `file` and compare the label with the description in the table. A size you cannot predict means the units or boundaries are wrong.

---

### Retention Anchors

**Decision triggers**

- You have an offset table → compute `length = next_start − start` in one unit **before** typing `dd`.
- A `dd` result is smaller than you predicted → suspect block size first.
- `file` says `data` or `empty` → compare the first 16 bytes with `xxd -s OFFSET -l 16`.

**Invariants**

- Offsets count from byte 0; the hex and decimal columns are the same number.
- `skip=` and `count=` in plain `dd` mean *blocks* (default 512 bytes); with `skip_bytes` and `count_bytes` they mean *bytes*.
- The next signature is an **upper bound** on a piece, not proof of its exact end.
- Verify by size first, then by label.

**Common error traps**

- Pasting a decimal offset into `skip=` with no byte flag (the failed path above).
- Treating binwalk's automatic extraction as guaranteed.
- Trusting a reported size over a boundary you can measure, or the reverse, without looking at the bytes in between.
- Using a short signature hit as proof of a real partition.
