## Tier 1: Structure and Size Consistency

### Advance Organizer

**Where you are.** This is Chapter 1, Unit 9 of the Fixed Sweep. Tier 0 (identity, metadata, strings) told you what the file *claims* to be. Tier 1 asks whether the file's bytes *agree with its own claims*.

**Refreshers (one line each):**

- *ch00.it03:* a header is fixed-offset fields. You read a number at a known byte position, in the stated endianness.
- *ch00.it04:* Shannon entropy in bits per byte measures how evenly bytes are spread. You judge it against a baseline, not in isolation.
- *ch01.it02:* Tier 0 is `file`, `exiftool`, and `strings` with a minimum length. It is cheap and it reads only what the file volunteers.

**Problem this unit solves.** Many formats record their own length in the header. A reader trusts that number and stops. Bytes after it are never read, never rendered, and never complained about. Tier 1 finds those bytes in a couple of minutes, without guessing at tools.

**Three new terms (all defined here):**

| Term | Meaning |
| --- | --- |
| **Declared length** | The size the header says the file *should* be. |
| **Parsed region vs unparsed remainder** | Bytes `[0, declared end)` are what a reader consumes. Everything from the declared end to the actual end of the file is the remainder. |
| **Entropy-by-offset map** | The file is cut into equal blocks and each block gets its own entropy number, listed by offset. This shows *where* the file stops looking like itself. |

**Why Tier 1 runs second (information gain per second).**

| Probe | Reason to run it | Novice time* | What it can tell you |
| --- | --- | --- | --- |
| Declared vs actual size (`wc -c` + two header fields) | Format identity (Tier 0) says the format declares its length | ~2 min | Exact remainder size and start offset, or a clean zero |
| Open it in a parser | Confirms the file is well-formed | ~1 min | "Valid", and **nothing** about what follows the declared end |
| Entropy map | Gives a second, independent opinion on *where* and *what kind* | ~3 min | Foreign regions, coarsely; ambiguous alone |
| An extractor or stego tool chosen without a hypothesis | None stated | 5+ min per tool | Roulette. Rejected |

*Novice time estimates are my own planning figures, not measurements. [Inference]

> [!warning] Specimen provenance (read this before trusting any number)  
> My build environment had no network access, so I could not download an archived challenge file and still show you honest output. Instead, the specimens are **constructed by scripts printed below**. Every byte is reproducible and every output shown was **observed from a real run** in an Ubuntu 24.04.5 sandbox (`xxd 2:9.1.0016-1ubuntu7.20`, `python3-minimal 3.12.3-0ubuntu2.1`, `coreutils 9.4-3ubuntu6.3`). I did **not** run the Docker steps. This is a deviation from "retired public challenge only", and it exists because inventing output would be worse. Replay the same procedure on a retired, publicly archived challenge file once you have the recipe.

**Your reproducible lab** (base image `debian:bookworm-slim`; I have not verified package versions on Bookworm, so *you* record them):

```bash
# Host: build the three specimens + the entropy tool (scripts are printed further down)
mkdir -p evidence && python3 make_specimens.py && python3 make_bmp.py

# Pin the base image by digest and keep it in your transcript
docker pull debian:bookworm-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:bookworm-slim

# Evidence is mounted READ-ONLY; the tool script too
docker run --rm -it \
  -v "$PWD/evidence:/work/evidence:ro" \
  -v "$PWD/entmap.py:/work/entmap.py:ro" \
  -w /work debian:bookworm-slim bash

# Inside the container
apt-get update && apt-get install -y --no-install-recommends xxd python3 file binutils
dpkg-query -W xxd python3-minimal file binutils      # paste this line into your transcript
sha256sum evidence/* > /tmp/before.txt
```

Expected SHA-256 of the specimens as I generated them (if yours differ, a different zlib version may have changed the compressed bytes in specimen A; sizes and conclusions should still hold [Inference]):

```
4e8388422e86c7ee18baff5bb9ab82962da73a22c5fbaed0deb67de4706a80c6  specimen_a.wav
ff3eb3a29018a95b6190e7abeff151cdd40e6f9ceedd5ec2ae9db425f03b21f0  specimen_b.wav
d046172290cb81920c33a8f9d8a09e7d3f1dcdd5898d4aeccc0a78f0bb6125fc  specimen_c.bmp
```

---

> [!question] Entry Prediction  
> `specimen_a.wav` is **5,580 bytes**. `file` says it is a valid 16-bit mono 8000 Hz WAV. Suppose its header says "the audio data is 4,000 bytes long" and the audio starts at byte 44.
>
> **Predict:** (1) How many bytes in the file does the header *not* account for, and where do they start? (2) Would a program that reads WAV files complain about them? Commit to an answer before reading on.

> [!check]- Answer & Why  
> (1) The audio ends at $44 + 4000 = 4044$. The file runs to byte 5,580, so **1,536 bytes** start at offset 4044 that no header field accounts for. (2) No. A reader takes 4,000 bytes starting at byte 44 and stops there. Nothing in its job requires looking at what follows. "Opens fine" therefore says nothing about whether bytes follow the declared end.

### Concrete-to-Abstract Model

**Concrete: the actual run.** *Reason for each command is stated first, because no tool runs without one.*

*Reason:* Evidence integrity first. If you can't prove the file didn't change, none of your findings are citable.

```bash
cd /work && sha256sum evidence/* > /tmp/before.txt   # (done in setup)
```

*Reason:* The actual size is the one number the file cannot lie about, because the filesystem reports it.

```console
$ wc -c < evidence/specimen_a.wav
5580
```

*Reason:* Tier 0's `file` identified a WAV. WAV is a format whose header stores two lengths, so read both and see if they agree.

```console
$ xxd -l 48 evidence/specimen_a.wav
00000000: 5249 4646 c40f 0000 5741 5645 666d 7420  RIFF....WAVEfmt 
00000010: 1000 0000 0100 0100 401f 0000 803e 0000  ........@....>..
00000020: 0200 1000 6461 7461 a00f 0000 0000 e00f  ....data........
```

Reading it, field by field (multi-byte integers here are **little-endian**, so the byte order is reversed):

| Offset | Bytes | Meaning | Value |
| --- | --- | --- | --- |
| 4–7 | `c4 0f 00 00` → `0x00000fc4` | "RIFF size": file length minus the first 8 bytes | 4036, so declared end $= 4036 + 8 = 4044$ |
| 36–39 | `64 61 74 61` | ASCII `data`: the marker that the audio region follows | confirms the layout |
| 40–43 | `a0 0f 00 00` → `0x00000fa0` | audio length in bytes | 4000, so declared end $= 44 + 4000 = 4044$ |

The `+ 8` appears because the size field counts everything *after* the 4-byte `RIFF` tag and after the 4-byte size field itself.

> [!note] Why check offset 36 first  
> Offset 40 holds the audio length **only** when the header is the plain 44-byte form. If extra header records exist, everything shifts. Always read the `data` tag at 36 before trusting offset 40. This is the "decision, not just action" rule applied to a single step.

Two independent fields agree on 4044, which gives high confidence. A script confirms the arithmetic:

```console
$ python3 - <<'EOF'
import struct
d = open("evidence/specimen_a.wav","rb").read()
riff_size, = struct.unpack_from("<I", d, 4)
data_len,  = struct.unpack_from("<I", d, 40)
print("tag@36        =", d[36:40])
print("riff_size@4   =", riff_size, " -> declared end =", riff_size+8)
print("data_len@40   =", data_len, " -> declared end =", 44+data_len)
print("actual size   =", len(d))
print("unparsed tail =", len(d)-(riff_size+8))
EOF
tag@36        = b'data'
riff_size@4   = 4036  -> declared end = 4044
data_len@40   = 4000  -> declared end = 4044
actual size   = 5580
unparsed tail = 1536
```

(`<I` means "one unsigned 4-byte integer, little-endian". It's the same fixed-offset field read from ch00.it03.)

**Representational: where every byte sits.**

```text
offset:   0          44                       4044                      5580
|-- header --|------ audio ------------|----- ??? (1536 B) -----|
                       ^ parsed region ends here  ^ unparsed remainder
                         (a reader stops at this line)
```

```mermaid
flowchart LR
  A["Header<br/>offsets 0-43<br/>declares the end"] --> B["Parsed region<br/>offsets 44-4043<br/>audio samples"]
  B --> C{{"Declared end = 4044<br/>riff_size@4 + 8<br/>= 44 + data_len@40"}}
  C --> D["Unparsed remainder<br/>offsets 4044-5579<br/>1,536 bytes"]
  R["Player or parser"] -. "reads up to here and stops" .-> C
```

**Abstract: the invariant.** For any format that declares its own length:

$$
\text{remainder} = \text{actual size} - \text{declared end}
$$

- $\text{remainder} = 0$: the file is consistent with its own claim.
- $\text{remainder} > 0$: there are bytes the format does not account for. This is a **fact**, not yet a finding.
- $\text{remainder} < 0$: the file is shorter than it claims (truncated, or a placeholder length). This is also an anomaly.

An anomaly earns a hypothesis, never a conclusion. Every anomaly gets **two benign explanations** next to it, and you only drop them when an artifact kills them.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: finish specimen A

**Step 1: kill the wrong hypothesis with evidence.** The wrong hypothesis is *"it opens fine, so there is nothing appended."* *Reason:* test it with a real parser, so the failure of the hypothesis is observed, not argued.

```console
$ python3 -c "
import wave; w=wave.open('evidence/specimen_a.wav'); print('opened OK: frames=',w.getnframes(),'rate=',w.getframerate(),'sampwidth=',w.getsampwidth())"
opened OK: frames= 2000 rate= 8000 sampwidth= 2
```

The parser reports 2,000 frames (2,000 × 2 bytes = 4,000 bytes of audio) and raises no complaint, while the file holds 1,536 extra bytes. This is the Python standard-library reader, standing in for a player. Any reader that trusts the header behaves the same way. [Inference]

**Step 2: ask Tier 0's tools again, to see what they miss.** *Reason:* confirm the remainder isn't already visible to a cheap probe, so you don't need an expensive one.

```console
$ strings -n 8 evidence/specimen_a.wav | wc -l
2
$ strings -n 8 evidence/specimen_a.wav
WAVEfmt 
r"I84;K7
```

Only the header text and one stray noise string appear. No readable words come out of the remainder, which is a hint about its *kind* (compressed or non-text), though not proof.

**Step 3: the entropy map.** *Reason:* the size fields give an exact **offset**, but not whether the remainder looks like audio. A map gives a second, independent view of *where* the file stops looking like itself.

The script is short enough to audit. You are reading it, not writing it:

```python
import sys, math
from collections import Counter
path, block = sys.argv[1], int(sys.argv[2])
data = open(path, "rb").read()
def H(b):                      # Shannon entropy, bits per byte
    n = len(b)
    return -sum(c/n*math.log2(c/n) for c in Counter(b).values())
for off in range(0, len(data), block):
    chunk = data[off:off+block]
    h = H(chunk)
    print(f"{off:6d}  n={len(chunk):3d}  H={h:4.2f}  " + "#"*round(h*4))
```

Line by line:

- `Counter(b)` counts how often each byte value appears in the block.
- `c/n` is the observed share of that value.
- The expression sums $-p\log_2 p$ over those shares, i.e. $H = -\sum_i p_i \log_2 p_i$.
- The loop cuts the file into `block`-byte pieces and prints one line per piece.
- The `#` bar is only a visual aid.

```console
$ python3 entmap.py evidence/specimen_a.wav 512
     0  n=512  H=6.82  ###########################
   512  n=512  H=6.76  ###########################
  1024  n=512  H=6.77  ###########################
  1536  n=512  H=6.77  ###########################
  2048  n=512  H=6.77  ###########################
  2560  n=512  H=6.78  ###########################
  3072  n=512  H=6.74  ###########################
  3584  n=512  H=6.94  ############################
  4096  n=512  H=7.60  ##############################
  4608  n=512  H=7.60  ##############################
  5120  n=460  H=7.59  ##############################
```

**Reading it: baseline vs observed, with a stated threshold.**

- The file's own clean region (offsets 0 to 3,583) sits at about **6.77** bits/byte. That is the **baseline**. It is whatever the file's own clean region reads, not a universal number.
- **Threshold (my starting heuristic, not a law [Inference]):** flag any block that differs from the file's own baseline by more than **0.3 bits/byte**, in either direction.
- Blocks from offset 4096 read about 7.60 and are flagged.
- Block 3584 reads 6.94. It holds 460 audio bytes and only 52 remainder bytes, so it straddles the boundary and shows a mixture. The map is **coarse** (512-byte resolution). The size fields are the precise instrument for locating the edge; the map confirms the region differs.

**What kind of region is it?** Compare against what random bytes score. A calibration run over 200 seeded random blocks per size (`random.Random(7)`) gave:

| Block size | Mean entropy of random bytes |
| --- | --- |
| 256 | 7.18 |
| 512 | 7.59 |
| 1024 | 7.81 |

Small blocks can never reach 8.0, so always compare against the baseline for your block size. The remainder's ≈7.60 matches the 512-byte random baseline of 7.59, which is how compressed or encrypted data behaves. [Inference: this suggests compressed or encrypted content but cannot distinguish them.]

**Step 4: peek at the remainder's first bytes.** *Reason:* a plausibility check costs seconds and uses only magic bytes from CTF01. You are not extracting anything yet.

```console
$ xxd -s 4032 -l 32 evidence/specimen_a.wav
00000fc0: edd6 b4d1 f5d1 a8d7 1fe2 20f0 1f8b 0800  .......... .....
00000fd0: 0000 0000 0203 5558 7d76 e337 08bc 8a8f  ......UX}v.7....
```

Offset 4044 is `0xfcc`, the 7th byte pair on the first line: `1f 8b 08`. That is the **gzip magic** from CTF01. The remainder begins with a recognisable compressed-container signature.

**Step 5: integrity, then the ledger.**

```console
$ sha256sum -c /tmp/before.txt
evidence/specimen_a.wav: OK
evidence/specimen_b.wav: OK
evidence/specimen_c.bmp: OK
```

| Claim | Supporting artifact | Falsifying artifact (what would kill it) |
| --- | --- | --- |
| H1: 1,536 bytes at offset 4044 are unaccounted for by the header | `wc -c`=5580; both length fields give 4044 | Any header field pointing at a later end, e.g. a longer declared length |
| H2: the remainder is compressed data, not audio | entropy ≈ random baseline; starts `1f 8b 08` | Remainder decodes as plausible 16-bit audio samples (a low, tone-like entropy) |
| Benign A: the tool that wrote the file appended trailing metadata or padding | none yet | Remainder is large, non-zero, and compressed (padding is usually short, often zeros) |
| Benign B: a longer older file was overwritten in place and left stale bytes | none yet | Remainder does not look like leftover audio from the same recording |

**Verdict for Tier 1:** "Unaccounted-for bytes exist; they start at 4044, are 1,536 long, and begin with a gzip signature." It does **not** yet say "hidden payload". Tier 1 produces an offset and a hypothesis. Getting the bytes out is a later step.

> [!note] Decision card: why this technique, these inputs  
> **Trigger artifact:** Tier 0 identified a format that stores its own length (here WAV; BMP works the same way).  
> **Rejected alternatives:** (a) "open it in a player" because it cannot see past the declared end; (b) "`strings` over the whole file" because compressed bytes yield no words; (c) "run a stego extractor now" because no hypothesis names what it would extract.  
> **Why this wins:** it compares two numbers the file already contains, costs about two minutes, and either returns an exact offset or a clean zero.

**Timebox (novice, 15 min):** hash + size + fields 4 min · parser check 1 min · entropy map 4 min · ledger 3 min · buffer 3 min.

> **Stop and re-triage if:** the parsed region ends *exactly* at the file size **and** the entropy map is flat for the format. Log "Tier 1: consistent" and move on. Do not keep staring at a clean map.

---

#### Faded practice: specimen B

Same procedure, one step handed to you. Facts I observed:

```console
specimen_b.wav: actual=5644 declared_end(riff@4+8)=5644 declared_end(44+data@40)=5644 tail=0
B opened OK: frames= 2800
```

```console
$ python3 entmap.py evidence/specimen_b.wav 512
     0  n=512  H=6.81  ###########################
   512  n=512  H=6.76  ###########################
  1024  n=512  H=6.77  ###########################
  1536  n=512  H=6.77  ###########################
  2048  n=512  H=7.29  #############################
  2560  n=512  H=7.30  #############################
  3072  n=512  H=7.35  #############################
  3584  n=512  H=6.89  ############################
  4096  n=512  H=6.75  ###########################
  4608  n=512  H=6.77  ###########################
  5120  n=512  H=6.77  ###########################
  5632  n= 12  H=3.42  ##############
```

> [!question] Faded step  
> A teammate says: "There's a high-entropy burst in the middle, so a payload is embedded at offsets 2048 to 3583."  
> (1) What does the size check say? (2) Does the threshold flag the burst? (3) Name **two** benign explanations. (4) What would you write for specimen B's Tier 1 verdict, and why is the last block's 3.42 not an anomaly?

> [!check]- Answer & Why  
> (1) `tail=0`: declared end equals actual size, so there are **no bytes beyond what the header accounts for**. (2) Yes: 7.3 against a 6.77 baseline is a difference of about 0.55, which exceeds the 0.3 threshold, so the burst is flagged. It is a real anomaly that still needs an explanation. (3) Benign explanations: **a noise burst in the recording** (static, a breath, a mic bump); and **a section of audio that is simply noisier** than the surrounding tone, which raises byte variety without hiding anything. (4) Verdict: "No data beyond the declared end; one in-format entropy anomaly at 2048–3583 logged with two benign explanations; this tier cannot say more." The 3.42 is a 12-byte block. Too few bytes to carry a meaningful entropy estimate, so ignore it. Also note the burst's 7.3 sits *below* the random baseline (7.59), so it looks like noisy samples, not compressed or encrypted bytes. The generator put 800 random samples in the middle. A spike *inside* the parsed region is something to explain, not a payload by default. The next probe belongs to audio-specific analysis (a later tier), not more staring at this map.

---

#### Misconception repair

| Wrong hypothesis | Evidence that kills it | Why it's wrong |
| --- | --- | --- |
| **"A file that opens in a viewer has nothing appended."** | Specimen A: parser opens it with `frames=2000`, no error; file is 5,580 bytes vs declared end 4,044 (1,536 extra) | Readers stop at the declared length. They never need to look beyond it, so "opens fine" tests only the parsed region. |
| **"An entropy spike is a payload."** | Specimen B: a spike at 7.3 with `tail=0`. The burst is just noisy audio | High entropy means "different from its surroundings", not "hidden". Also, formats that compress their content (a PNG's pixel data is deflate-compressed, from CTF01) are high-entropy by design, so the baseline there is already high and the size check carries most of the weight. |
| *(the converse, for completeness)* **"No spike means no payload."** | Specimen C (below): the appended text scores only 4.4, nowhere near 7 | A payload can be *lower* entropy than its surroundings. Only the size check caught it. |

---

### Exit Check (Production & Transfer)

New artifact: `specimen_c.bmp`, a 16×16, 24-bit bitmap. A BMP stores its total file size as a 4-byte little-endian integer at **offset 2** and where pixel data starts at **offset 10** (BMP file-header layout; established format fact). Observed:

```console
$ wc -c < evidence/specimen_c.bmp
1078
$ xxd -l 16 evidence/specimen_c.bmp
00000000: 424d 3603 0000 0000 0000 3600 0000 2800  BM6.......6...(.
$ python3 entmap.py evidence/specimen_c.bmp 128
     0  n=128  H=2.92  ############
   128  n=128  H=3.11  ############
   256  n=128  H=3.02  ############
   384  n=128  H=2.80  ###########
   512  n=128  H=3.10  ############
   640  n=128  H=3.05  ############
   768  n=128  H=4.61  ##################
   896  n=128  H=4.41  ##################
  1024  n= 54  H=4.05  ################
```

> [!question] Exit Check  
> (1) Decode the size field at offset 2 and state the remainder size and start offset. (2) Would a rule of "flag anything above 7.0 bits/byte" have found it? Why or why not? (3) Using the threshold from this unit, is block 768 flagged, and why is it a mixed block? (4) Name two benign explanations for the remainder. (5) Which Tier 0 probe reads this remainder directly, when it could not in specimen A, and why the difference?

> [!check]- Answer & Why  
> (1) Bytes `36 03 00 00` at offsets 2–5 read little-endian as `0x00000336` = **822**. Actual size is 1,078, so the remainder is $1078 - 822 = 256$ bytes starting at offset **822**. (2) **No.** The remainder scores about 4.4 and nothing in the file exceeds 5, so a high-entropy rule never fires. The size check found it. This is why a spike rule is a poor *only* probe. (3) The pixel baseline is about 3.0 and block 768 reads 4.61, a difference of about 1.6, far above 0.3, so it is flagged. It spans offsets 768–895, which holds 54 pixel bytes (768–821) and 74 remainder bytes (822–895), so it is a mix of both. The size field gives the exact edge, the map only coarse support. (4) Benign explanations: a **tool appended a trailing comment or metadata block** after writing the image; **stale bytes** from a longer earlier file that was overwritten in place. Neither is excluded by this tier. (5) `strings`. The remainder is plain ASCII words (I observed it begin `amber94 olive88 red59 cyan83 red20 green`), so a minimum-length string scan reads it directly. In specimen A the remainder was compressed, so no words surfaced. Note also that `file` printed `cbSize 822` for this BMP, which is the *declared* number. Tier 1's contribution is comparing it with the *actual* size from `wc -c`.

**Generators (so you can rebuild every byte):**

```python
# make_specimens.py : python3 make_specimens.py  (run in a directory containing evidence/)
import wave, math, random, gzip, struct
RATE = 8000
def tone(n, f=440, amp=12000):
    return [int(amp*math.sin(2*math.pi*f*i/RATE)) for i in range(n)]
def write_wav(path, samples):
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(RATE)
        w.writeframes(b"".join(struct.pack("<h", s) for s in samples))
write_wav("evidence/specimen_a.wav", tone(2000))
rng = random.Random(1234)
words = ["alpha","bravo","charlie","delta","echo","foxtrot","golf","hotel","india","juliet","kilo","lima"]
text = " ".join(rng.choice(words)+str(rng.randrange(1000)) for _ in range(500)).encode()
with open("evidence/specimen_a.wav", "ab") as f:
    f.write(gzip.compress(text, mtime=0))
rng = random.Random(99)
noise = [rng.randrange(-12000, 12000) for _ in range(800)]
write_wav("evidence/specimen_b.wav", tone(1000) + noise + tone(1000))
```

```python
# make_bmp.py
import struct, random
W = H = 16
pix = bytearray()
for y in range(H):
    for x in range(W):
        pix += bytes([x*16, y*16, 128])
size = 54 + len(pix)
hdr = b"BM" + struct.pack("<IHHI", size, 0, 0, 54)
dib = struct.pack("<IiiHHIIiiII", 40, W, H, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
rng = random.Random(5)
words = ["red","green","blue","cyan","amber","olive","plum","teal"]
tail = " ".join(rng.choice(words)+str(rng.randrange(100)) for _ in range(40)).encode()[:256]
open("evidence/specimen_c.bmp","wb").write(hdr+dib+bytes(pix)+tail)
```

### Retention Anchors

**Core primitives**

- **Declared end** = value of a length field (plus the bytes it excludes, e.g. `+8` for the RIFF size) or a header offset plus a data length.
- **Remainder** = actual size − declared end. Zero is consistent; non-zero is an anomaly that needs a hypothesis.
- **Entropy map** = per-block entropy listed by offset. Judge each block against the file's *own* baseline and the random baseline for that block size (7.18 / 7.59 / 7.81 at 256 / 512 / 1024).

**Causal edges**

- Readers stop at the declared length, so a successful open tells you nothing about the remainder.
- Size fields locate the edge exactly; the entropy map confirms it coarsely and describes the *kind* of data (text ≈ 4.4, noisy samples ≈ 7.3, compressed ≈ 7.6 in these specimens).
- The check is cheap and decisive, so it runs before any tool that needs a hypothesis to aim at.

**Boundary conditions**

- Check the `data` tag at offset 36 before trusting offset 40. Extra header records shift fixed offsets.
- Streaming or placeholder lengths (such as zero or all-ones) make the declared length untrustworthy; a remainder or a negative remainder may then be benign. [Inference: this is a documented pattern for streamed WAV output; verify per sample]
- Formats whose pixel or sample data is already compressed are high-entropy by design, so the map carries little weight there. Their end tests are covered in later units.
- A payload can score *lower* than its surroundings (specimen C), so a clean map never overrides a non-zero remainder.
- Tier 1 proves "unaccounted-for", never "hidden". Keep both benign explanations in the ledger until an artifact kills them.

**Spiral links.** ch00.it03 (the header fields you read at 4, 36, 40, and 2) and ch00.it04 (the baseline-versus-observed comparison behind the 0.3-bit threshold).

**Next:** ch01.it04, reading what a clean Tier 1 result does and doesn't license, and choosing the next step from it.
