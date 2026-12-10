## zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart

### Advance Organizer

**Where you are.** Chapter 3 is about compression and containers. Last unit you took a gzip file apart: a 10-byte header, a DEFLATE body, and an 8-byte trailer (CRC32 and ISIZE). **A frame** here means one complete compressed stream: its own start marker, payload, and (usually) an integrity check. Gzip is one frame type. This unit adds four more.

**The problem.** You get a blob. `file` says something confusing, entropy is near 8, and there is no extension. Someone on your team says "it's encrypted." You have 3 minutes to decide whether that is true.

**What you will be able to do:**

- Pick the right decoder from the first 6 bytes.
- Recognise when there are no useful first bytes, and run decoders in a fixed order instead.
- Say why entropy cannot settle "compressed or encrypted."

**Lab record (read this first).** Every output below was observed in a session on **Ubuntu 24.04.5**, Python 3.12.3, zlib 1.3 (`1:1.3.dfsg-3.1ubuntu2.3`), `gzip 1.12`, `file 5.45`, `xxd 2:9.1.0016`. The curriculum's pinned lab is Debian stable or Kali-rolling, so I could not run it there.

- `[Inference]` The byte patterns below are properties of the formats, so they should match on Debian. Digest lengths and mtime bytes may differ.
- Record your own versions with `dpkg -s zlib1g file xxd | grep -E '^(Package|Version)'` and compare.
- **Sample artifact.** `/usr/share/common-licenses/GPL-3`, a file shipped in Debian-family base systems. Check `sha256sum` and `wc -c`. I observed `3972dc97…b36986` and `35149`. If yours differs, the *lengths* in this unit change but the *patterns* do not.
- This is a reproducible sample, not a retired CTF challenge. I did not verify a specific archived challenge for this technique, and I will not invent one.

---

> [!question] Entry Prediction  
> I took the gzip file of GPL-3, removed the 10-byte header, the stored filename, and the 8-byte trailer, and saved what was left as `mystery.bin` (12,112 bytes). It has no signature.  
> **Predict two things:** (1) what will its entropy be, compared with 12,112 bytes from `os.urandom`? (2) What will `zlib.decompress(blob)` do?

> [!check]- Answer & Why  
> **(1)** I measured **7.9859** for the blob and **7.9868** for random bytes of the same length. They are indistinguishable. Compressed data has almost no redundancy left, so every byte value looks about equally likely. That is the same signature as random or encrypted data.
>
> **(2)** It **fails** with `Error -3 while decompressing data: incorrect header check`. The zlib decoder expects a 2-byte header first. This blob starts directly with DEFLATE data.
>
> The lesson: the entropy reading cannot answer the question. The decoder error tells you which layer is missing.

---

### Concrete-to-Abstract Model

**Concrete: five frames from the same 35,149-byte file.**

| Frame | First 6 bytes (observed) | Length |
| --- | --- | --- |
| zlib, level 6 | `78 9c c5 7d 5b 73` | 12,118 |
| bz2 | `42 5a 68 39 31 41` | 10,706 |
| xz | `fd 37 7a 58 5a 00` | 11,428 |
| zstd | `28 b5 2f fd 60 4d` | 12,616 |
| raw DEFLATE | `c5 7d 5b 73 1b 47` | 12,112 |

Three things to see before any theory:

- The zlib row and the raw row share the bytes `c5 7d 5b 73`. The zlib frame is the raw stream with 2 bytes in front.
- The bz2 row begins `42 5a 68` (ASCII `BZh`), then `39` (the digit `9`) as block size.
- The raw row has **no marker at all**.

**Representational: what wraps what.**

```mermaid
flowchart TB
  subgraph Z["zlib frame, RFC 1950"]
    ZH["CMF + FLG header, 2 bytes, 78 9C etc"] --> ZB["raw DEFLATE stream"] --> ZT["Adler-32 trailer, 4 bytes, big-endian"]
  end
  subgraph G["gzip frame, RFC 1952"]
    GH["10-byte header + optional fields, FNAME etc"] --> GB["raw DEFLATE stream"] --> GT["CRC32 + ISIZE, 8 bytes, little-endian"]
  end
  subgraph R["raw DEFLATE, RFC 1951"]
    RB["raw DEFLATE stream only: no header, no trailer, no check"]
  end
```

**Abstract invariant.** zlib, gzip and a ZIP entry's compressed data all carry the same inner DEFLATE stream. They differ only in the header and trailer around it. Python's `zlib` module picks which wrapper to expect from the `wbits` argument.

| `wbits` | Expects | Observed on gzip / zlib / raw input |
| --- | --- | --- |
| `15` | zlib | gzip ERR, zlib OK, raw ERR |
| `31` (16+15) | gzip | gzip OK, zlib ERR, raw ERR |
| `47` (32+15) | zlib *or* gzip, auto | gzip OK, zlib OK, raw ERR |
| `-15` | raw DEFLATE | gzip ERR, zlib ERR, raw OK |

The raw column shows the key fact: **auto-detect (`47`) does not cover raw DEFLATE.** Raw input only works with `-15`, because there is nothing to detect.

**Other three frames map one-to-one to tools:**

| Signature | Python module | CLI |
| --- | --- | --- |
| `42 5A 68` (`BZh`) | `bz2` | `bzip2 -d` |
| `FD 37 7A 58 5A 00` | `lzma` (handles xz) | `xz -d` |
| `28 B5 2F FD` | not in stdlib on Python 3.12 | `zstd -d` |

**zstd is a labelled gap.** On this Ubuntu session the `zstd` CLI was not installable (`apt` could not locate the package). I used the free PyPI equivalent, `zstandard 0.25.0`, via `pip install zstandard --break-system-packages`, and it round-tripped the sample.

- `[Unverified]` Newer Python versions (3.14) are documented to ship a stdlib zstd module. I did not test it here.

---

### Worked -> Faded Practice + Misconception Repair

#### Worked example: decode the mystery blob, and the frame around it

**Step 1. Triage with signature first.** `file mystery.bin` answered **`OpenPGP Secret Key`**. Here is why that is wrong:

- The blob's first byte is `0xc5`.
- OpenPGP packets begin with a tag byte whose high bits look like `0xc5`.
- `file` matched one byte against a database. It did not parse anything.

You already know that `file(1)` reports guesses. This is the failed path: *"there's no compression signature, and `file` says key material, so it's encrypted."*

**Step 2. Reject the "encrypted" label with a cheap test.** Read the first byte's three DEFLATE bits with shift and mask:

- `0xc5 & 1 = 1` (BFINAL: "this is the last block").
- `(0xc5 >> 1) & 3 = 2` (BTYPE `10`, dynamic Huffman).
- BTYPE can be `0`, `1` or `2`. A value of `3` is reserved and invalid.

So `0xc5` is a *valid* way for a DEFLATE stream to start. Only about 1 in 4 random first bytes fail this test (471 of 2,000 random 64-byte blobs had BTYPE 3).

**Step 3. Run decoders in order. Zlib first:**

```python
import zlib
blob = open('mystery.bin','rb').read()
zlib.decompress(blob)        # wbits=15
```

Observed: `zlib.error: Error -3 while decompressing data: incorrect header check`. **That error is evidence.** It says "there is no valid zlib header here." It does not say "random."

**Step 4. Raw DEFLATE second:**

```python
out = zlib.decompress(blob, -15)
print(len(out), out[:30])
```

Observed: `35149` bytes, starting `b' GNU GENERA'`. The 35,149 matches the original size recorded in the gzip trailer (ISIZE), which I read separately. The blob was DEFLATE all along.

**Why the order?** Zlib has a 2-byte header with a built-in self-check, so a wrong guess fails *immediately and loudly*. Raw DEFLATE has no header, so it is the fallback. It can also produce false hits on junk (see the next block).

**Timebox:** triage plus these two trials is under 3 minutes for a novice. The whole decoding arc gets 45 minutes.

**Stop and re-triage if:** all decoders (zlib, raw, bz2, xz, zstd) fail *and* entropy is flat at 7.99+ on a large blob. Treat it as truly random or keyed, and escalate out of this arc. Note the sample-size effect: my 12,112-byte blob and random bytes both read about 7.986, but a 1 MiB random sample read 7.9998. The 7.99+ threshold only applies to large blobs.

---

> [!warning] A raw-DEFLATE "success" can be a false positive  
> I fed 20,000 random 64-byte blobs to `zlib.decompress(b, -15)`. **103 "succeeded,"** and the output lengths I saw were mostly 0, with a maximum of 281 bytes. A decoder succeeding on a short blob proves little. Always check that the output is plausible (printable ratio, a known header crib, or the flag-format regex you already use as the stop condition).

---

#### Decode by hand once, by tool once

Zlib in 14 bytes. With compression level 0 the DEFLATE data is stored uncompressed, so you can decode the whole frame with a pencil. `zlib.compress(b'abc', 0)` gave:

```
78 01 | 01 03 00 fc ff | 61 62 63 | 02 4d 01 27
```

**By hand:**

1. Header `78 01`. CMF `0x78`: low nibble `8` means "deflate." High nibble `7` means "32 KiB window." Check: $(0x78 \times 256 + 0x01) \bmod 31 = 0$. The header must be a multiple of 31.
2. Block byte `01`: BFINAL = 1, BTYPE = 0 (stored).
3. `03 00` is LEN = 3 (little-endian). `fc ff` is NLEN = `0xfffc`, the bitwise inverse of `0x0003`. This is a built-in typo check.
4. `61 62 63` is `abc`.
5. Adler-32: keep two sums, $A = 1 + 97 + 98 + 99 = 295$ ($\mathtt{0x127}$) and $B$ = the running total of $A$ after each byte = $98 + 196 + 295 = 589$ ($\mathtt{0x24D}$). The trailer is $B$ then $A$, big-endian: `02 4d 01 27`. The tool agrees: `zlib.adler32(b'abc')` is `0x024d0127`.

**By tool:** `zlib.decompress(bytes.fromhex('7801010300fcff616263024d0127'))` returns `b'abc'`.

> [!tip] Log which was faster  
> Write down your time for each, in your solve log. The expected answer: the tool is faster for *decompression*. The hand pass is faster for *identification* (the 2-byte header and the BTYPE bits), and that is what lets you choose the right call. A tool's "magic" mode does not teach this. It produces a guess and hides the reasoning, which is the fluency illusion this unit is designed to avoid.
>
> I did not run CyberChef in this lab. If you use it, call a named operation (for example its zlib or raw-inflate operation), not Magic, and check the output yourself.

---

#### Faded step: strip a ZIP entry's header

A ZIP entry holds the same raw DEFLATE. `zipfile` produced a file starting `50 4b 03 04`. At fixed offsets I read: method `8` (deflate), compressed size `12112`, file name length `10`, extra length `0`. The compressed data begins at offset $30 + 10 + 0 = 40$. Here is the stub:

```python
import struct, zlib
zb = open('sample.zip','rb').read()
nl, xl = struct.unpack_from('<HH', zb, 26)
start = 30 + nl + xl
# next: which call, and with which wbits?
```

> [!question] Your move  
> Complete the last line: what do you pass to `zlib.decompress`, and what happens if you pass `wbits=15` instead?

> [!check]- Answer & Why  
> Use `zlib.decompress(zb[start:start+csize], -15)` (with `csize` read from offset 18). I observed it returns the original 35,149 bytes, and the body was byte-for-byte identical to the gzip body.
>
> With `wbits=15` you get `incorrect header check`, because a ZIP entry body has no zlib header. The data is raw DEFLATE.

---

#### Misconception repair

**"No signature means no compression."** Wrong. Raw DEFLATE has no signature by design, and the blob above was fully compressed. Absence of a marker means *the framing was removed*, not that the content is plain.

**"zlib, gzip and raw DEFLATE are interchangeable byte-for-byte."** Wrong. They share the inner stream, but each wrapper is incompatible with the other decoders' expectations, as the `wbits` table shows.

---

### Exit Check (Production & Transfer)

> [!question] Question 1: Causal  
> A teammate shows you a blob of 40,000 bytes with entropy 7.97. They say: "No magic bytes, `file` says `data`, so it's an encrypted flag. Let's start trying keys." Explain, in three decisions, what you do first and why, and what finding would justify agreeing with them.

> [!check]- Answer & Why
>
> 1. **Check the first bytes against the five signatures.** Cost: seconds, and any hit settles the question.
> 2. **Run zlib, then raw DEFLATE (`wbits=-15`).** Zlib fails fast and loudly. Raw is the fallback.
> 3. **Validate any success** on the output (printable ratio, flag regex), because a short or garbage result can be a false positive.
>
> Key-guessing starts only if every decoder fails *and* the blob is large with entropy flat at 7.99+. Entropy of 7.97 on its own is exactly what compressed data looks like (I measured 7.9859 for a compressed blob vs 7.9868 for random).

> [!question] Question 2: Transfer  
> You have a blob starting `1f 8b 08 08 …` and you want the raw DEFLATE stream without using `gzip`. FLG is `0x08`. Where does the stream start, and what is the last thing you must remove?

> [!check]- Answer & Why  
> Bit 3 of FLG (`0x08`) means FNAME is present, so after the 10-byte header comes a **zero-terminated filename**. Find the first `00` at or after offset 10 and start the stream just after it. In my sample the name was `sample.txt` and the stream started at offset 21. Remove the final **8 bytes** (CRC32 and ISIZE), then decode with `wbits=-15`.
>
> **Why:** FLG tells you which optional fields sit between the fixed header and the stream. The header, filename and trailer all belong to the gzip wrapper, not to DEFLATE.

---

### Retention Anchors

**Core primitives**

- zlib frame: 2-byte header (`78 01`, `78 5e`, `78 9c`, `78 da` observed for levels 1, 2, 6, 9) plus a 4-byte big-endian Adler-32 trailer.
- Other signatures: `BZh`, `FD 37 7A 58 5A 00`, `28 B5 2F FD`.
- Raw DEFLATE has no frame: use `wbits=-15`.

**Causal edges**

- Header-less format, so no signature, so `file` guesses from one byte (`OpenPGP Secret Key` for `0xc5`).
- A wrong decoder fails at its own header check, so the *error text* tells you which layer is missing.
- Entropy near 8 appears for compressed and for random data alike, so it cannot discriminate.

**Boundary conditions**

- `wbits=47` auto-detects zlib and gzip only, never raw.
- A short blob can "decompress" by accident (103 of 20,000 random 64-byte blobs): validate the output.
- **Stop and re-triage:** every decoder fails and a large blob is flat at 7.99+.

**Spiral links:** gzip anatomy (ch03.it02), byte histograms and entropy (ch01.it02), magic numbers and signature tables (ch01.it01).
