## The Peel Loop: Identify, Decode, Re-Identify

### Advance Organizer

**Goal.** Write, from a blank file, a loop of about 30 lines that does four things to a wrapped blob. It identifies the outermost layer, removes it, identifies the result again, and stops on rules you wrote down in advance. It logs every layer.

**Refreshers (one sentence each):**

- **Triage (ch01.it03):** `xxd` the head, run `strings`, measure entropy, check the tail, and you know what a blob is before you decode anything.
- **Hex (ch02.it01):** two characters per byte.
- **Base64 (ch02.it02):** 3 bytes become 4 six-bit characters, and `=` records the input length mod 3.
- **Base32 (ch02.it03):** 5 bits per character, alphabet `A–Z2–7`, padded to a multiple of 8.
- **Frames (ch03.it03):** gzip `1F 8B`, zlib `78 xx`, bz2 `BZh`, xz `FD 37 7A 58 5A 00`.
- **Archives (ch03.it04):** tar bundles and compressors shrink, so they are separate layers, and `ustar` sits at offset 257.

**Timebox for a novice: 60 minutes.** That is 15 to type the loop, 10 to run chains A and B, 10 for hand-vs-tool, 10 for the faded example, and 15 for the exit check. **Stop and re-triage if** depth exceeds 12, or if a layer produces no recognisable fingerprint. Write that rule down before you start.

```bash
# Base image: Ubuntu 24.04.5 LTS, the only environment I could execute in.
# This is NOT your pinned Debian-stable / Kali-rolling lab. Re-run `dpkg -s <pkg>` there and re-record versions;
# compressed lengths and hashes below can differ on other versions.
# Observed: python3 3.12.3 · coreutils 9.4-3ubuntu6.3 (base64, base32, sha256sum) · xxd 2:9.1.0016-1ubuntu7.20
#           gzip 1.12-1ubuntu3.2 · bzip2 1.0.8-5.1ubuntu0.1 · xz-utils 5.6.1+really5.4.5-1ubuntu0.4
#           tar 1.35+dfsg-3ubuntu0.4 · file-5.45 (from `file --version`)
# Everything here is free software; nothing licensed or hardware-bound is needed.
```

> [!note] Provenance  
> The retired public artifacts this unit targets are picoCTF 2019 **"like1000"** and **"Matryoshka doll"**. I could not download them in this session, because the sandbox network allowlist excludes picoCTF hosts. No output below is attributed to them.
>
> My recollection of their shape is `[Unverified]`. "like1000" is a tar nested about 1000 deep. "Matryoshka doll" is an image with an archive appended, which holds another such image.
>
> Your homework is to fetch both from the picoCTF archive or a mirror, record `sha256sum` before touching them, and run your loop.
>
> Every log below comes from a lab chain built by the commands shown. The payload is a canary string I made up, `CTF{lab_canary_not_a_real_flag}`, which exercises the stop condition. It is not a flag from any competition.

> [!question] Entry Prediction  
> A teammate says: "Chains always decode in the standard order (hex, then base64, then gunzip), and you're done when the output looks readable."
>
> You have two lab blobs. `chainA.hex` is 716 characters, all lowercase hex digits. `chainB.b32` is 208 characters and starts `D6FQQAAA…`.
>
> 1. Would a fixed-order script solve both?
> 2. Where would a loop that stops at "printable ASCII" stop on `chainA.hex`?

> [!check]- Answer & Why
>
> 1. **No.** The observed order for A is hex, zlib, base32, bz2, base64, xz, tar, gzip (8 peels). For B it is base32, gzip, base64, hex, gzip (5 peels). The builder of a chain picks the order, so no fixed order can be right in general.
> 2. **At depth 0, having decoded nothing.** I checked every layer of A: depths 0, 2 and 4 are pure printable ASCII. Text encodings are printable by design, so "readable" tells you about the encoding, not about the payload.

### Conceptual Why + Worked Example

**The loop.** Every layer you remove leaves a new unknown blob. So each pass re-runs the first two triage steps (head bytes, then signature) on the new blob. This is outermost-first peeling from ch03.it04, with the blob re-identified each time.

**Decision 1: dispatch on signature first, alphabet second.**

- Compressor frames have fixed leading bytes, so a signature match is strong evidence.
- Text encodings have no signature. Only an alphabet and a length rule identify them, so those rows come after.

**Decision 2: reject "try every decoder and keep whatever doesn't raise."** Lenient decoders accept junk. The failed path below shows this on real bytes.

**Decision 3: write the stop conditions before you start.**

1. A flag-format regex matches.
2. The blob is printable text and no fingerprint row fires.
3. The blob is unknown, high-entropy residue.

The depth guard (12) is not a fourth stop. It is a re-triage trigger.

| Row | Fingerprint | Python | CLI | Base64 tell (observed) |
| --- | --- | --- | --- | --- |
| gzip | `1F 8B` at 0 | `gzip.decompress` | `gzip -dc` | `H4sI` |
| zlib | `78 01`/`78 9C`/`78 DA` | `zlib.decompress` | (use Python) | `eJ` (`eJxz`) |
| bz2 | `BZh` | `bz2.decompress` | `bzip2 -dc` | `QlpoO` (`QlpoOTFB`) |
| xz | `FD 37 7A 58 5A 00` | `lzma.decompress` | `xz -dc` | `/Td6WFoA` |
| tar | `ustar` at 257 | `tarfile` | `tar -xf` | none (inside another layer) |
| hex | `[0-9a-f]+`, even length | `binascii.unhexlify` | `xxd -r -p` | n/a |
| base32 | `[A-Z2-7]+=*`, length % 8 = 0 | `base64.b32decode` | `base32 -d` | n/a |
| base64 | `[A-Za-z0-9+/]+={0,2}`, length % 4 = 0 | `b64decode(validate=True)` | `base64 -d` | n/a |

Rows are tried top to bottom and the first match wins. That order is a design choice, and Unit 06.02 examines what it costs. The claim here is narrow: for the lab blobs below, it gives the right answer.

Raw DEFLATE has no frame and therefore no row. That is a re-triage trigger, not something to guess at.

```mermaid
flowchart TD
  A[blob b] --> G{depth over 12?}
  G -- yes --> S0[STOP: depth guard, re-triage]
  G -- no --> B{flag regex matches?}
  B -- yes --> S1[STOP: flag-match]
  B -- no --> D{signature row, then alphabet+length row}
  D -- a row fires --> E[decode one layer and log depth, len, sha256]
  E --> A
  D -- no row --> F{all bytes printable?}
  F -- yes --> S2[STOP: printable, no fingerprint]
  F -- no --> S3[STOP: unknown residue, read entropy]
```

**Build the lab chain A.** The payload is wrapped, from the inside out, in gzip, tar, xz, base64, bz2, base32, zlib and hex.

```bash
# Base image: Ubuntu 24.04.5 (versions above)
printf 'CTF{lab_canary_not_a_real_flag}\n' > flag.txt
gzip -n -c flag.txt > flag.txt.gz
tar --format=ustar --mtime='2000-01-01 00:00Z' --owner=0 --group=0 -cf a1.tar flag.txt.gz
xz -c a1.tar > a2.xz;  base64 -w0 a2.xz > a3.b64;  bzip2 -c a3.b64 > a4.bz2;  base32 -w0 a4.bz2 > a5.b32
python3 -c "import zlib,sys;sys.stdout.buffer.write(zlib.compress(open('a5.b32','rb').read()))" > a6.zlib
xxd -p a6.zlib | tr -d '\n' > chainA.hex
sha256sum chainA.hex   # observed: b44ad6dc7cab9ae370e216f71da5a5e5db3d16594e3ac3fbbb52b43764d49171  (716 bytes)
```

**The loop.** I wrote and ran this as `peel.py`, which is 32 lines. A line or two of slack over the 30-line target is fine.

```python
import base64, binascii, bz2, gzip, hashlib, io, lzma, math, re, sys, tarfile, zlib
from collections import Counter
FLAG = re.compile(rb"CTF\{[ -~]{1,64}\}")
def H(b): return -sum(c/len(b)*math.log2(c/len(b)) for c in Counter(b).values()) if b else 0.0
def tar1(b):
    t = tarfile.open(fileobj=io.BytesIO(b)); m = t.getmembers()
    if len(m) != 1 or not m[0].isfile(): raise ValueError("tar is not a single file")
    return t.extractfile(m[0]).read()
RULES = [  # signature rows first, then alphabet+length rows; first match wins
 ("gzip", lambda b: b[:2] == b"\x1f\x8b", gzip.decompress),
 ("zlib", lambda b: b[:2] in (b"\x78\x01", b"\x78\x9c", b"\x78\xda"), zlib.decompress),
 ("bz2",  lambda b: b[:3] == b"BZh", bz2.decompress),
 ("xz",   lambda b: b[:6] == b"\xfd7zXZ\x00", lzma.decompress),
 ("tar",  lambda b: b[257:262] == b"ustar", tar1),
 ("hex",  lambda b: re.fullmatch(rb"[0-9a-f]+", b.strip()) and len(b.strip()) % 2 == 0, lambda b: binascii.unhexlify(b.strip())),
 ("b32",  lambda b: re.fullmatch(rb"[A-Z2-7]+=*", b.strip()) and len(b.strip()) % 8 == 0, lambda b: base64.b32decode(b.strip())),
 ("b64",  lambda b: re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", b.strip()) and len(b.strip()) % 4 == 0, lambda b: base64.b64decode(b.strip(), validate=True)),
]
def peel(b, limit=12):
    for depth in range(limit + 1):
        print(f"{depth:2} len={len(b):4} sha256={hashlib.sha256(b).hexdigest()[:12]}", end="  ")
        if m := FLAG.search(b): print("STOP flag-match:", m.group().decode()); return b
        for name, test, dec in RULES:
            if test(b):
                try: b = dec(b)
                except Exception as e: print(f"STOP {name} decode error: {e}"); return b
                print("->", name); break
        else:
            printable = all(32 <= c < 127 or c in (9, 10, 13) for c in b)
            print("STOP", "printable, no fingerprint" if printable else f"unknown residue H={H(b):.2f}"); return b
    print("STOP depth limit"); return b
if __name__ == "__main__": peel(open(sys.argv[1], "rb").read())
```

`H` is the Shannon entropy formula you were given, $H = -\sum_i p_i \log_2 p_i$, measured in bits per byte. It is used here, not derived.

```text
$ python3 peel.py chainA.hex        # Ubuntu 24.04.5, observed
 0 len= 716 sha256=b44ad6dc7cab  -> hex
 1 len= 358 sha256=64bb465fde38  -> zlib
 2 len= 520 sha256=0899959f8d17  -> b32
 3 len= 321 sha256=7bc79f0bcc9e  -> bz2
 4 len= 296 sha256=63cb2dc4600b  -> b64
 5 len= 220 sha256=cde25d2c79bd  -> xz
 6 len=10240 sha256=475afc3ad952  -> tar
 7 len=  52 sha256=644b172c6a35  -> gzip
 8 len=  32 sha256=ea26303193ed  STOP flag-match: CTF{lab_canary_not_a_real_flag}
```

**The decision at each layer.** Each row names the artifact that triggered it and what was rejected.

| d | Artifact seen | Row fired | Alternatives rejected, and why |
| --- | --- | --- | --- |
| 0 | 716 bytes, all `[0-9a-f]`, even length. The leading bytes are ASCII digits `37 38`. | hex | The five signature rows. `37 38` is not `1F 8B`, `78 xx`, `BZh` or `FD 37…`. |
| 1 | The leading `78` plus a CMF/FLG byte accepted by the zlib row. | zlib | gzip, because the first bytes are not `1F 8B`. |
| 2 | 520 bytes, only `A–Z` and `2–7`, 520 % 8 = 0. | b32 | hex, because there are letters beyond F. |
| 3 | Leading bytes `42 5A 68` (`BZh`). | bz2 | The text rows are never reached, because signature rows come first. |
| 4 | 296 characters including `/` and lowercase, 296 % 4 = 0. | b64 | b32, because `/` and lowercase are outside its alphabet. hex, because of letters beyond F. |
| 5 | `FD 37 7A 58 5A 00`. | xz | None needed. A 6-byte signature is decisive. |
| 6 | 10,240 bytes (20 × 512). `ustar` at offset 257. | tar | None. A tar is identified by its offset-257 signature, not by its start. |
| 7 | 52 bytes starting `1F 8B`. | gzip | None. |
| 8 | The flag regex matches. | STOP | None. Rule 1 fires. |

> [!question] Hand vs tool (do this before reading on)  
> Take the layer-4 blob's first four characters, `/Td6`, and decode them by hand. Then check with `printf '/Td6' | base64 -d | xxd -p`. Time both.
>
> Then do the same for base32 (`D6FQ`) and hex (`1f8b`). Which was faster in each case, and why? Which would you rather rely on in a 3-minute budget?
>
> A note on CyberChef: its Magic operation is free and fine for generating hypotheses. But it is the fluency illusion in tool form, because it can show you a result you cannot reproduce. Any encoding you have not decoded by hand once, you have not learned.

> [!check]- Answer & Why  
> **By hand (base64):**
>
> - `/`=63, `T`=19, `d`=29, `6`=58, so `111111 010011 011101 111010`.
> - Regroup as 8 bits: `11111101 00110111 01111010`, which is `FD 37 7A`.
> - The first 3 bytes of the xz signature.
>
> **By hand (base32):**
>
> - `D`=3, `6`=30, `F`=5, `Q`=16, so `00011 11110 00101 10000`.
> - That gives `00011111 10001011` plus 4 spare bits, which is `1F 8B`.
>
> **By hand (hex):** `1f 8b` is two bytes, one per pair.
>
> **Observed tool output:**
>
> - `printf '/Td6WFoA' | base64 -d | xxd -p` gives `fd377a585a00`.
> - `printf 'D6FQQAAA' | base32 -d | xxd -p` gives `1f8b080000`.
> - `printf 'H4sI' | base64 -d | xxd -p` gives `1f8b08`.
>
> **Which was faster:** the tool, on a first attempt. A hand decode costs 30 to 60 seconds.
>
> **Why hand still wins at speed:** once you know `H4sI` means gzip, `/Td6WFoA` means xz and `D6FQ` means gzip-in-base32, you pick the next row from the first characters. That is no tool call, and it works on a blob too large to paste. Only the hand version gives you those tells.

### Faded Example

Chain D is bz2, then hex, then xz, then base64 (outermost). It is 248 bytes with sha256 prefix `624c2c57a99e72ca`.

```bash
# Base image: Ubuntu 24.04.5 (versions above)
bzip2 -c flag.txt > d1.bz2;  xxd -p d1.bz2 | tr -d '\n' > d2.hex;  xz -c d2.hex > d3.xz;  base64 -w0 d3.xz > chainD.b64
```

Depth 0 is done for you. Fill in depths 1 to 4. The heads are what you would see with `xxd` or `head -c`.

| d | len | head | row / action |
| --- | --- | --- | --- |
| 0 | 248 | `/Td6WFoAAATm` (text, has `/`, 248 % 4 = 0) | b64, with `==` padding |
| 1 | 184 | `FD 37 7A 58 5A 00 00 04` | ? |
| 2 | 142 | `425a68393141` (text) | ? |
| 3 | 71 | `BZh91AY&SYBi` | ? |
| 4 | 32 | `CTF{lab_cana…` | ? |

> [!question] Faded Example
>
> 1. Fill the last column for depths 1 to 4.
> 2. The depth-0 blob decodes to 184 bytes. How many `=` characters end it, and why?

> [!check]- Answer & Why  
> Observed log: `0 len=248 -> b64`, `1 len=184 -> xz`, `2 len=142 -> hex`, `3 len=71 -> bz2`, `4 len=32 STOP flag-match`.
>
> - **Depth 1:** the signature `FD 37 7A 58 5A 00` means xz.
> - **Depth 2:** the xz output is 142 characters of `[0-9a-f]`, which is hex of `42 5A 68 39 31 41…`. That is `BZh91A`, so the next layer is bz2.
> - **Depth 3:** `BZh` means bz2. This is the same bz2 layer that depth 2 spelled out in hex. At depth 3 it is raw bytes, and it fires the bz2 signature row.
> - **Depth 4:** 32 bytes (31 characters plus a newline) match the flag regex, so rule 1 fires.
> - **Padding:** two `=`. The encoder consumes 3 bytes per 4 characters, and 184 = 61 × 3 + 1. A remainder of 1 byte is written as 2 characters plus `==`. (248 characters give 62 groups, 186 byte slots, and 186 − 2 = 184.)

### Boundary Conditions & Failure Modes

**The failed path: "the last step succeeded, so what's left is another layer."** The test blob is 4,096 bytes derived from SHA-256 digests, base64-encoded. Its sha256 is `1d32d3a336005fef…`, and it is 5,464 characters.

```bash
# Base image: Ubuntu 24.04.5 (python3 3.12.3)
python3 - <<'EOF'
import hashlib, base64
out = b"".join(hashlib.sha256(b"lab-seed-%d" % i).digest() for i in range(128))
open("residue.b64", "wb").write(base64.b64encode(out))
EOF
python3 peel.py residue.b64
```

```text
 0 len=5464 sha256=1d32d3a33600  -> b64
 1 len=4096 sha256=75864dd47ec9  STOP unknown residue H=7.95
```

A naive loop tried gzip, zlib, bz2, xz, hex, base32, then `base64.b64decode(b)` with default settings. It kept the first decoder that did not raise, and had no stop rule. Observed:

```text
0 5464B -> 4096B
1 4096B -> 569B
2 569B -> 50B
3 no decoder accepted 50 bytes
```

Python's default `b64decode` silently drops non-alphabet bytes, so "success" on random bytes is cheap. The loop did not run forever here. It halted by luck, once the 50-byte remainder happened to fail all seven decoders. Nothing in its design bounds it, and different bytes would go further.

The evidence that kills the "another layer" hypothesis is the entropy of 7.95 bits per byte, plus no row firing. **The misconception it corrects:** a decoder not raising is not a fingerprint.

**Flag-match can fire on a container.**

- Chain T (the same as A, but the flag is stored in the tar without gzip) stops at depth 6, on the 10,240-byte tar. The flag bytes are visible inside it.
- Chain E (xz, then hex, then gzip, then base32, sha256 `82f6edd52f64…`) stops at depth 3. xz stored the 32-byte input as a literal chunk, so `xxd` shows `CTF{lab_canary_not_a_real_flag}` at offset `0x1f` of an 88-byte blob that still starts `fd37 7a58 5a00`.

Rule 1 is a substring test, so the stop-line payload may still be wrapped. Record it as `stop=flag-match, layer=xz(88B)`. Peel once more if you need the bare bytes.

**Depth guard: a trigger, not a wall.** Build a nested-tar chain, in the shape recalled for like1000 but local:

```bash
# Base image: Ubuntu 24.04.5 (tar 1.35+dfsg-3ubuntu0.4)
gzip -n -c flag.txt > core.gz
T="tar --format=ustar --mtime=2000-01-01T00:00Z --owner=0 --group=0"
$T -cf n0.tar core.gz
for i in $(seq 1 15); do cp n$((i-1)).tar next.tar; echo "filter $i'' > filter.txt; $T -cf n$i.tar next.tar filter.txt; done
python3 peel.py n15.tar   # n15.tar: 163,840 bytes, sha256 prefix 691c06438677c3a4
```

```text
 0 len=163840 sha256=691c06438677  STOP tar decode error: tar is not a single file
```

Every level has two members, so the single-member rule stops the loop. This is the re-triage moment. What you see is the same fingerprint at every level (tar), and sizes shrinking by exactly 10,240 bytes per level. That evidence justifies a changed rule and a raised limit. I ran this modified `tar1` with `limit=20`:

```python
def tar1(b):
    t0 = tarfile.open(fileobj=io.BytesIO(b))
    for m0 in t0.getmembers():
        d0 = t0.extractfile(m0).read()
        if d0[257:262] == b"ustar" or d0[:2] == b"\x1f\x8b": return d0
    t = tarfile.open(fileobj=io.BytesIO(b)); m = t.getmembers()
    if len(m) != 1 or not m[0].isfile(): raise ValueError("tar is not a single file")
    return t.extractfile(m[0]).read()
```

Observed log: depths 0 to 15 are `-> tar` (163,840 down to 10,240 bytes). Depth 16 is `len=52 -> gzip`. Depth 17 is `len=32 STOP flag-match`.

**Other places it breaks:**

- **A signature that is not at offset 0.** The rows only test offset 0, apart from tar's 257. An archive appended behind an image, the shape I recall for Matryoshka doll `[Unverified]`, is invisible to this loop. I did not run that case. Stop and go back to tail inspection and signature-scan carving.
- **Raw DEFLATE.** It has no frame and no row, so the loop reports residue or printable. Re-triage.
- **A fingerprint with no row.** For example, a format outside the table. Same response.

### Exit Check (Unassisted Problem & Transfer)

**Part 1: from a blank file.** Close this page. Write your peel loop without looking above, then run it on this blob, which is 116 characters with sha256 `627b3e9e4ce29e885155669956d90e2dda4def3489fa73e3311a8d8182101c73`:

```text
QlpoOTFBWSZTWdBI2nAAAA4JAH7gPwAgAFRT9UZNqaaBFP9JqahtNQtCdKbsHi+fIyRRphl1Pgu8iugTwZEjFTh6FZ+eXVBEZQDE/F3JFOFCQ0EjacA=
```

Your loop should produce a log with depth, length and a sha256 prefix per layer. Timebox: 15 minutes to write the loop, then 3 minutes to produce the log.

> [!question] Exit Check, Part 1
>
> 1. What is the full layer order, and what stop fires?
> 2. Before running anything, state from the first characters what the outer layer is and which row you expect next.

> [!check]- Answer & Why  
> Observed (Ubuntu 24.04.5, `peel.py`):
>
> 
>
```text
 0 len= 116 sha256=627b3e9e4ce2  -> b64
 1 len=  86 sha256=ec5f64c6e98f  -> bz2
 2 len=  80 sha256=cf1534c071a9  -> hex
 3 len=  40 sha256=e12715deea7f  -> zlib
 4 len=  32 sha256=ea26303193ed  STOP flag-match: CTF{lab_canary_not_a_real_flag}
```
>
> - **From the head:** `QlpoO` is the base64 tell for `BZh9`, and the single `=` at the end fits base64. So the outer row is b64, and the next row is bz2.
> - **Order:** base64, bz2, hex, zlib. Rule 1 (flag regex) fires at depth 4.
> - **Hex layer:** the bz2 output is 80 characters of `[0-9a-f]`, which is a 40-byte zlib stream (`78 9c…`).
> - **Why it works:** every row was chosen from the artifact. Nothing was tried blindly.

**Part 2: transfer.** Build `n15.tar` with the commands above and run your unmodified loop on it. Then diagnose.

> [!question] Exit Check, Part 2
>
> 1. What does your loop print?
> 2. Which two things do you change, and what evidence justifies each?
> 3. Which part of the like1000 or Matryoshka doll task would still defeat your loop, and which earlier tool covers it?

> [!check]- Answer & Why
>
> 1. `STOP tar decode error: tar is not a single file` at depth 0. This is a rule mismatch, not a data problem.
> 2. **Change 1: the tar rule.** Each level has two members, a nested tar and a `filter.txt`. Choose the member that carries a known fingerprint. **Change 2: the depth limit.** Raise it deliberately, for example to 20, because every level showed the same fingerprint and the sizes shrank by exactly 10,240 bytes. The depth-12 trigger asks you to re-triage, and this evidence is the re-triage result. Write down the new limit. With both changes the observed run reaches the flag at depth 17 (see the log above).
> 3. A signature that is not at offset 0, such as an archive appended behind an image. The rows only test offset 0 (tar's 257 aside). For that you need the tail inspection and signature-scan carving from the earlier chapters, then the loop on the carved bytes.

### Retention Anchors

**Decision triggers:**

- New blob: look at the head. A signature row fires first. If none does, test the alphabet and length rows.
- Every pass logs depth, length and a sha256 prefix, so you can retrace.
- Write the stop conditions and the re-triage trigger before the first command.
- A blob that is printable text with no row firing: stop.
- Entropy near 8 and no row firing: stop.
- Depth over 12 or no fingerprint: stop and re-triage.

**Invariants:**

- Order is read from the artifact, never assumed. Chains A and B used different orders with the same code.
- A readable result is not a stop. Hex, base32 and base64 layers are all printable.
- Success is a fingerprint match, not a decoder that failed to raise an error.
- The flag test is a substring test and can fire on a container.
- You decoded each text encoding by hand once. A tool's guess is not understanding.

**Error traps:**

- Using `b64decode` without `validate=True` on residue.
- A loop with no depth guard and no entropy check.
- Trusting a hash or length from another version's run. Re-record on your pinned image.
- Using the table order as if it were proven in general. Unit 06.02 tests it.
