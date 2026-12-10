## Reading Null Results and Choosing the Next Branch

### Advance Organizer

**Where this fits.** Chapter 1 builds a fixed sweep: a short, ordered list of probes that you run on any media file. A *probe* is one cheap check that looks at one property of the bytes. Tier 0 asks "what is this file claiming to be?" (`file`, magic bytes, extension, metadata, `strings`). Tier 1 asks "do its own numbers add up?" (declared vs actual size, parsed region vs remainder, entropy by offset).

**The problem this unit solves.** Sometimes both tiers come back clean. Beginners then do one of two bad things: they declare "nothing here" and quit, or they panic and start running every tool they have heard of. Both are the roulette pattern from ch01.it01: a tool run with no stated reason.

**Three ideas, in order:**

1. A null result is bounded by the probes you actually ran.
2. A branch table maps each probe result to a next step, so habit does not choose for you.
3. A coverage ledger lists what you have and have not looked at, and a re-triage trigger fires when the ledger is dishonest.

**Timebox: 15 minutes** for a novice, including typing the commands. **Stop and re-triage if** your coverage ledger has no uncovered carriers listed. A ledger with nothing uncovered was not filled in honestly (see Section 4).

> [!warning] Artifact provenance (read this once)  
> This unit uses **author-built control samples**, not a retired CTF file. A lesson about null results needs *ground truth*: a file where I know a payload exists, so the miss can be proven. I cannot verify any retired challenge's answer key from here, and I will not invent one.  
> Every number below was produced by running the shown commands in the authoring sandbox (**Ubuntu 24.04.5**, `file` 5.45, GNU `strings` from binutils 2.42, `xxd` 2023-10-25, Python 3.12.3, numpy 2.5.4). That is *not* your pinned Debian/Kali image. Install the same tools there with `apt-get install file binutils xxd python3 python3-numpy`, and **record your own versions**. `exiftool` (Debian/Kali package `libimage-exiftool-perl`) was **not installed** in the sandbox, so its output is not shown.  
> **To practice on a real artifact:** pick a retired challenge that has a public writeup, run this unit's ledger *before* reading the writeup, then use the writeup as your falsifying artifact.

> [!question] Entry Prediction  
> `sample.bmp` is a 256×256 colour image. It passes Tier 0 (type, header, strings) and Tier 1 (sizes add up, entropy unremarkable) with nothing flagged. **Does it contain a hidden payload? Commit to yes, no, or "can't tell", and write one sentence of reasoning.**

> [!check]- Answer & Why  
> **Yes.** I built it with a message hidden in it. "Can't tell *from what you've run so far*" is also a defensible answer, and it is the more careful one. "No" is the trap. A clean Tier 0 and Tier 1 only shows that nothing those probes can see is wrong. The payload lives somewhere neither tier looks, and the rest of this unit shows exactly where.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a smoke alarm in one room

A smoke alarm in the hallway stays silent. That tells you there is no smoke *at the hallway alarm*. It says nothing about the garage, which has no alarm. A silent alarm is a **null result**. A null result is only as wide as the sensors you installed.

Now the real transcript. I state the **reason before each tool**, then the alternatives I rejected. This is the rule that kills roulette.

**Setup (read-only evidence, hash first):**

```bash
# env: Ubuntu 24.04.5 sandbox | sha256sum from coreutils | observed output below
sha256sum sample.bmp
# 7998aca03dd8b020c83dbdcf52812de8bd18239fc3d64b2419bd7ba4d579925c  sample.bmp
```

You re-run this at the end. If the hash changed, you altered the evidence.

**Probe 1: `file`**

- **Reason:** identity decides which later probes make sense, and it costs about one second. This is the highest information gain per second in the sweep.
- **Rejected:** trusting the extension, because an extension is just a name someone chose.

```bash
# env: Ubuntu 24.04.5 | file 5.45
file sample.bmp
# sample.bmp: PC bitmap, Windows 3.x format, 256 x 256 x 24, image size 196608, resolution 2835 x 2835 px/m, cbSize 196662, bits offset 54
cp sample.bmp holiday.jpg && file holiday.jpg
# holiday.jpg: PC bitmap, Windows 3.x format, 256 x 256 x 24, image size 196608, resolution 2835 x 2835 px/m, cbSize 196662, bits offset 54
```

`file` reads magic bytes, not the name, so the `.jpg` copy is still identified as a bitmap. For this sample the extension matches the type, so there is no mismatch.

**Probe 2: `xxd -l 64` (look at the header yourself)**

- **Reason:** `file` summarizes. I want the raw header fields to check by hand, since the Tier 1 arithmetic needs them.

```bash
# env: Ubuntu 24.04.5 | xxd 2023-10-25
xxd -l 64 sample.bmp
# 00000000: 424d 3600 0300 0000 0000 3600 0000 2800  BM6.......6...(.
# 00000010: 0000 0001 0000 0001 0000 0100 1800 0000  ................
# 00000020: 0000 0000 0300 130b 0000 130b 0000 0000  ................
# 00000030: 0000 0000 0000 0000 fe00 02fe 0002 fa04  ................
```

Reading it with fixed offsets and little-endian integers:

- `424d` is "BM", the bitmap signature.
- Offset 2: `36 00 03 00` is $0\text{x}00030036 = 196662$, the **declared file size**.
- Offsets 6–9 are `00 00 00 00`, reserved bytes, all zero.
- Offset 10: `36 00 00 00` is 54, where **pixel data starts**. The two headers occupy $14 + 40 = 54$ bytes, so there is no gap between them and the pixels.

---

### Representational: what each probe can and cannot see

Probe 3 is `strings`, and probe 4 is the Tier 1 script. Run them, then read the table that follows.

- **Reason (strings):** hidden text sometimes sits as plain characters, and one run answers it in seconds.
- **Rejected:** a metadata-only pass. For this format, Tier 0 should also cover readable text anywhere in the file.

```bash
# env: Ubuntu 24.04.5 | GNU strings (binutils 2.42)
strings -n 8 sample.bmp | wc -l        # 298
strings -n 20 sample.bmp | wc -l       # 113
strings -n 8 -e l sample.bmp | wc -l   # 0   (-e l = UTF-16LE, little-endian)
strings -n 8 sample.bmp | head -3
# Qg~Nb}Rg
# 4V~-\}9Z
# 9c}5]}5`
```

**Plausibility check:** do these look like words, or like a flag shape? `Qg~Nb}Rg` is not text. Raw pixel bytes are random-looking, and *some* byte runs will fall in the printable range by chance. A nonzero count is not a finding.

```bash
# env: Ubuntu 24.04.5 | Python 3.12.3, standard library only
# tier1.py sha256: c535c5467d8d26629e341048958d9f2feb28c83e19568aa60b4ec0ef7940b772
python3 tier1.py sample.bmp
# magic b'BM' | declared 196662 | actual 196662 | expected_from_dims 196662 | remainder 0
# pixel-region entropy: 7.9695 bits/byte
# 16KiB blocks: 7.506 7.540 7.535 7.534 7.353 7.355 7.353 7.351 7.536 7.539 7.536 7.469
```

(`tier1.py` is audit-level: read what each line does; you don't need to write it. Source at the end of this section.) The entropy it prints is Shannon entropy, $H = -\sum_i p_i \log_2 p_i$ in bits per byte, where $p_i$ is how often byte value $i$ occurs.

**The ledger of what each probe could see:**

| Probe | Property it measures | What a clean result excludes | What it cannot see |
| --- | --- | --- | --- |
| `file` + extension | magic bytes vs name | a disguised file type | anything inside the pixel values |
| `xxd` header | reserved/gap bytes | text in unused header fields | pixel contents |
| `strings` (3 encodings) | runs of printable characters | plain-text payloads | text split across bits |
| Size arithmetic | declared vs expected vs actual | bytes appended or missing | changes *inside* the declared region |
| Entropy | byte-value spread | large foreign blocks | a few hundred nudged values |

The last row explains the miss. 338 of 196,608 pixel bytes differ from the unmodified cover, about 0.17%. Each differs by exactly 1 in its lowest bit. Whole-region entropy moved from 7.9692 to 7.9695, a change of 0.0003 bits/byte, far below any threshold you could defend.

> [!note]- tier1.py (exact source, for audit-reading)
```python
# tier1.py - Tier 1 structure/size consistency for a 24-bit BMP (read-only on the file)
import sys, struct, math, collections
def H(buf):                                   # Shannon entropy, bits per byte
    c = collections.Counter(buf); n = len(buf)
    return -sum(v / n * math.log2(v / n) for v in c.values())
b = open(sys.argv[1], "rb").read()
declared, = struct.unpack_from("<I", b, 2)    # declared total size (offset 2, little-endian)
off,      = struct.unpack_from("<I", b, 10)   # where pixel data starts
w, h      = struct.unpack_from("<ii", b, 18)
bpp,      = struct.unpack_from("<H", b, 28)
expected  = off + ((w * bpp + 31) // 32 * 4) * abs(h)   # rows padded to 4 bytes
print("magic", b[:2], "| declared", declared, "| actual", len(b),
      "| expected_from_dims", expected, "| remainder", len(b) - expected)
px = b[off:expected]                          # parsed pixel region only
print("pixel-region entropy: %.4f bits/byte" % H(px))
print("16KiB blocks:", " ".join("%.3f" % H(px[i:i+16384]) for i in range(0, len(px), 16384)))
```

#### Abstract: the invariant

> **Null-result rule.** Let $P$ be the set of probes you ran. "No probe in $P$ fired" supports exactly one claim: *no carrier that $P$ can observe, at or above $P$'s sensitivity floor, is in use.* It never supports "nothing is hidden."

Two bounds follow. The set bound: carriers no probe in $P$ looks at are untouched. The sensitivity bound: a probe looking at the right place can still miss an effect smaller than it can resolve.

---

### First-Principles Mechanism & Misconceptions

#### The coverage ledger and the branch table

The **coverage ledger** is a table with one row per place bytes could hide (a *carrier*). Each row records the probe that looked there and a status. Here is `sample.bmp`'s ledger:

| Carrier | Probe | Observed | Status |
| --- | --- | --- | --- |
| Disguised type | `file`, `xxd` | BMP, name agrees | covered, clean |
| Reserved header bytes | `xxd` offsets 6–9 | `00 00 00 00` | covered, clean |
| Gap before pixel data | offset field = 54 = 14 + 40 | no gap | covered, clean |
| Bytes after pixel data | size arithmetic | remainder 0 | covered, clean |
| Readable text | `strings` ×3 encodings | junk only | covered for plain text |
| Metadata fields | `exiftool` | **not run here** | **uncovered until you run it** |
| Low bits of pixel values | none | none | **UNCOVERED** |
| What the picture shows | none (open it) | none | **UNCOVERED** |
| Pixel-value distribution | none (histogram) | none | **UNCOVERED** |

```bash
# env: Debian/Kali, package libimage-exiftool-perl | NOT RUN in the authoring sandbox
# [Unverified here] Paste your own output into the ledger row.
exiftool sample.bmp
```

The **branch table** maps what a probe returned to what you do next, so the result picks the step instead of habit:

| Probe result | Meaning | Next step |
| --- | --- | --- |
| `file` type ≠ extension | identity was misdescribed | rerun the sweep against the *real* type |
| `remainder > 0` | bytes past the declared end | view them: `xxd -s <expected> file` |
| declared > actual | file is short | record it, compare declared size to `expected_from_dims`, re-triage |
| `strings` hits, plausible | readable text | run the plausibility check (magic bytes, printable ratio, flag shape) |
| `strings` hits, junk | chance runs | no evidence; move on without chasing it |
| Entropy differs across offsets | possible foreign region | `xxd` at that offset range |
| **All clean** | **bounded null** | **fill the ledger; rank uncovered rows by information gain per second** |

```mermaid
flowchart TD
  A["Tier 0 and Tier 1 finished"] --> B{"Any probe fired?"}
  B -- "yes" --> C["Follow that row of the branch table"]
  B -- "no" --> D["Fill coverage ledger: covered vs uncovered"]
  D --> E{"Uncovered list empty?"}
  E -- "yes" --> F["Stop: ledger not honest. Re-triage"]
  E -- "no" --> G["Rank uncovered rows by info gain per second"]
  G --> H["State the reason, then run the top probe"]
  H --> I["Update ledger and hypothesis ledger"]
  C --> I
```

**Choosing among the uncovered rows.** Cost/yield, as in ch01.it01. [Inference: these cost ranks are my estimates for a novice, not measurements.]

1. **Open the picture** (about 10 seconds). It is the cheapest probe left and catches anything visible.
2. **Run `exiftool`** (seconds, if installed). Metadata carriers are cheap to read.
3. **Pixel low bits.** This is the high-capacity carrier, but it needs technique taught in a later chapter. Write it in the ledger as "next, pending technique," not as "excluded."

Do not try to extract `sample.bmp`'s payload yet. The exercise is the ledger, not the extraction.

#### Hypothesis ledger and re-triage

| Claim | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| H1: nothing is hidden | Tier 0 and Tier 1 clean | none obtainable in a real challenge | **Not excluded**, not supported |
| H2: payload in pixel low bits | high capacity; every other carrier covered or cheap | a later extraction attempt that yields nothing plausible | **Open** |

**Re-triage triggers.** Stop and rethink if (a) the ledger shows zero uncovered rows, (b) 15 minutes pass with no row moving from uncovered to covered, or (c) you are about to run a tool and cannot say which ledger row it covers.

#### Misconception refutation: Predict → Refute → Repair

**Misconception 1: a clean first pass means no steganography.**

> [!question] Predict  
> If I compare `sample.bmp` against its unmodified cover, how many bytes differ, and where?

> [!check]- Answer & Why  
> Observed: **338 differing bytes**, the first at offset 56 and the last at offset 658. The XOR value is always 1, and **zero** differences fall in the 54-byte header. So a real payload exists, confined to the first ~600 bytes of pixel data, and neither tier saw it. Both probes had a sensitivity floor above this effect size.

**Repair:** replace "clean means empty" with "clean means *these* carriers are excluded, *those* are open." In a real challenge you have no cover to compare against, so H1 stays "not excluded." Only a carrier-specific probe moves it.

**Misconception 2: the most unusual-looking result must be on the flag path.**

> [!question] Predict  
> `strings -n 8` printed 298 lines on `sample.bmp`. Is that suspicious? What does the unmodified `cover.bmp` give?

> [!check]- Answer & Why  
> `cover.bmp`, which has no payload, also gives **298** lines (and **113** at `-n 20`), identical to `sample.bmp`. The count is the same with and without the payload, so it carries no information about it. The odd-looking output was noise from random-ish pixel bytes. The *true* carrier produced no unusual output at all. Unusualness is not evidence; plausibility and reproducibility against a baseline are.

---

### Contrasting Cases

Three files, same probes. A fourth row is the anti-pattern.

|  | `sample.bmp` | `cover.bmp` | `appended.bmp` | Roulette (non-example) |
| --- | --- | --- | --- | --- |
| sha256 (first 12) | `7998aca03dd8` | `0c5f5b06c538` | `7581ec05543d` | n/a |
| `file` | BMP, 196662 | BMP, 196662 | BMP, cbSize 196662 | n/a |
| declared / actual | 196662 / 196662 | 196662 / 196662 | 196662 / **196734** | n/a |
| remainder | 0 | 0 | **72** | n/a |
| entropy | 7.9695 | 7.9692 | 7.9692 | n/a |
| Payload present? | **yes** | no | **yes** (appended text) | n/a |
| Tier 0/1 verdict | clean | clean | **fires** | n/a |

**Read across:** `sample.bmp` and `cover.bmp` are indistinguishable at this tier, yet one has a payload. `appended.bmp` is caught by the *same* size check. The check didn't change; the carrier did. Note that `file` reported nothing about the extra bytes, so only the Tier 1 arithmetic found them.

```bash
# env: Ubuntu 24.04.5 | xxd 2023-10-25  (branch: remainder > 0 -> view the tail)
xxd -s 196662 appended.bmp
# 00030036: 434f 4e54 524f 4c20 4150 5045 4e44 4544  CONTROL APPENDED
# 00030046: 2054 4558 5420 6275 696c 7420 6279 2074   TEXT built by t
# 00030056: 6865 2075 6e69 7420 6175 7468 6f72 2c20  he unit author, 
# 00030066: 6e6f 7420 6120 636f 6d70 6574 6974 696f  not a competitio
# 00030076: 6e20 666c 6167 2e0a                      n flag..
```

**Non-example (roulette).** "It's an image, so I'll run every stego tool I know." No tool has a stated reason or a ledger row, and none can say what its null result excludes. A tool's silence then means nothing. It also costs minutes and teaches nothing.

> [!question] Faded step: your turn  
> Using only the `appended.bmp` numbers above, write its ledger row for "Bytes after pixel data" (probe, observed, status) and name the branch-table row you follow.

> [!check]- Answer & Why  
> Probe: size arithmetic (`tier1.py`). Observed: declared 196662, actual 196734, remainder 72. Status: **fired, not clean**. Branch: "`remainder > 0` → view the bytes with `xxd -s 196662`." The tail then shows readable text, and the plausibility check passes, since it is printable and word-shaped. The 72-byte remainder equals the 72-character appended line plus its newline, which confirms the arithmetic.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In two sentences, state what a clean Tier 0 + Tier 1 on `sample.bmp` excludes and does *not* exclude. Use at least two numbers from the transcript.

> [!check]- Answer & Why  
> It excludes a disguised type, reserved-byte or gap text, appended bytes (remainder 0), and plain-text runs. It does not exclude changes inside the declared pixel region: 338 of 196,608 bytes, about 0.17%, moved entropy only 7.9692 → 7.9695. The null is bounded by the probes run, and none of them looks at pixel low bits.

> [!question] 2. Discrimination  
> For each, pick the branch-table row: (a) `file` says BMP but the name is `holiday.jpg`; (b) `strings -n 8` gives 298 lines of `Qg~Nb}Rg`-style output; (c) `remainder 72`.

> [!check]- Answer & Why  
> (a) Mismatch row only if the *name* disagrees with the *type*: here `holiday.jpg` is a renamed copy, so rerun the sweep against the real type (BMP) and treat the name as untrusted. (b) "`strings` hits, junk": no evidence; `cover.bmp` gives the same count. (c) "`remainder > 0`": view the tail with `xxd -s`. Each answer is chosen by the artifact, not by habit.

> [!question] 3. Novel transfer  
> You receive a WAV file recorded at 44,100 Hz. Tier 0 and Tier 1 are clean. List two uncovered carriers (use only concepts from earlier units) and rank which probe you run first, with a reason.

> [!check]- Answer & Why  
> Uncovered carriers: (1) content you can only see in a **spectrogram** (energy over time and frequency), and (2) sample low bits (a later chapter). Run the spectrogram first: it is cheap and fast, and it shows time/frequency structure the earlier probes cannot. The Nyquist ceiling is $44100/2 = 22050$ Hz, so anything drawn must fit below that. Low-bit work is costlier and needs technique you don't have yet, so it goes in the ledger as "pending."

> [!question] 4. Spiral link (ch01.it01, ch01.it03)  
> Which earlier idea decides the order of your uncovered rows, and which earlier check fired on `appended.bmp` but not `sample.bmp`?

> [!check]- Answer & Why  
> Information gain per second (cost/yield ordering, ch01.it01) ranks the uncovered rows. The declared-vs-actual / parsed-vs-remainder check (ch01.it03, Tier 1) fired on `appended.bmp` only. Same check, different input, different result. That is the point of reading nulls by what was actually measured.

---

### Retention Anchors

**Primitives**

- **Null result:** "no probe fired." Its claim is bounded by *which probes ran* and *their sensitivity floors*.
- **Branch table:** result → next step. It replaces habit.
- **Coverage ledger:** carrier | probe | observed | status. At least one row must be uncovered; if none are, re-triage.

**Causal edges**

- Payload hidden in a place no probe reads, or below a probe's resolution → clean tiers → no flag, yet the payload exists.
- A real probe, run honestly, still measures only one property of the bytes.
- Reason stated before the tool → a ledger row that tool can fill → no roulette.

**Refuted misconceptions**

- *Clean first pass = no steganography:* killed by `sample.bmp` vs `cover.bmp` (338 differing bytes, all in pixel data, XOR 1).
- *The weirdest output is the lead:* killed by 298 junk `strings` lines in the file with **and** without a payload.

**Next:** ch02 opens container anatomy, starting with PNG. There, the ledger rows for "structure" get far more specific.
