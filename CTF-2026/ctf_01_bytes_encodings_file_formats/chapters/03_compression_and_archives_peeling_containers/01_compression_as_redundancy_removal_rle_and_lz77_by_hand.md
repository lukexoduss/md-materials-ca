## Compression as Redundancy Removal: RLE and LZ77 by Hand

**Timebox: 35 min for a novice.** Suggested split: 5 min organizer and prediction, 10 min RLE, 12 min LZ77, 8 min exit check. **Stop and re-triage if** your hand decode of a toy LZ77 stream does not match the tool's output. Then redo one decode with a drawn window (see the SVG below) before you continue.

**Lab provenance.** Every command here was run in an Ubuntu 24.04.5 container with `python3 3.12.3-0ubuntu2.1` and `base-files 13ubuntu10.5`. [Unverified: I did not run on Debian stable or Kali. The code uses only the Python standard library, so it should behave the same.] If your copy of `GPL-3` differs, check `sha256sum`. Mine was `3972dc97…6986` and 35,149 bytes. Your numbers may shift slightly, but the pattern will hold. Everything is free, and nothing needs hardware or licensed tools.

---

### Advance Organizer

**Where this fits.** Chapter 3 teaches you to peel containers: identify the outer layer, remove it, and look again. Before you can peel a compressed layer, you need to know what it did to the bytes. This unit makes that concrete with the two simplest compression ideas, done by hand.

**The problem it solves.** In Chapter 1 you saw that compressed data has entropy near 8 bits per byte, the same as random data. Two questions follow:

- Why is it near 8?
- Is it therefore random?

Both answers come from one idea.

**Terms, pre-trained.**

- **Redundancy:** information the data repeats. There are two kinds here. A *run* is the same byte repeated back to back, like `aaaa`. A *repeated substring* is a chunk that appeared earlier, like `abc` showing up again later.
- **Token:** one instruction in a compressed stream. It is either "write this literal byte" or "copy from earlier".
- **Compression:** rewriting data so that the redundancy is described once instead of spelled out repeatedly.

**Method rule for this unit.** CyberChef's "Magic" mode is deliberately not used. Auto-detecting what something is does not teach you why it works, and that gap is the fluency illusion. Every decode below is done by hand first and by tool second.

> [!question] Entry Prediction  
> You run a simple compressor called **RLE** (run-length encoding) on `/usr/share/common-licenses/GPL-3`, an English text file of 35,149 bytes with entropy 4.57 bits per byte. RLE replaces each run with a (count, byte) pair of two bytes. Then you run RLE again on a zlib-compressed copy of that file. Predict both output sizes: much smaller, about the same, or larger?
>
> > [!check]- Answer & Why  
> > Both come out **larger**. Observed: RLE on the text gives 67,930 bytes (1.933×). zlib alone gives 12,112 bytes (0.345×), and RLE on that gives 24,102 bytes (1.99×).
> >
> > The cause is the cost of one run. Every run costs 2 bytes, even a run of length 1. Text almost never repeats a byte back to back, so nearly every byte becomes a 2-byte pair. The longest single-byte run in the whole file is 28. RLE only helps if the average run is longer than 2.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: shorthand you already understand

A string of 67 characters (checked with `itertools.groupby`; the string appears in the Wikipedia RLE article [Unverified: that attribution is from memory, not re-fetched]):

```
WWWWWWWWWWWWBWWWWWWWWWWWWBBBWWWWWWWWWWWWWWWWWWWWWWWWBWWWWWWWWWWWWWW
```

becomes `12W1B12W3B24W1B14W`. That is seven (count, symbol) pairs, 18 characters instead of 67. This works because the data is almost all runs.

#### Representational: the same idea in bytes

Take `b"aaabbbbbbc"`, 10 bytes. Store each run as `[count][byte]`, both one byte wide. The tool produced `036106620163` as hex.

```
offset  bytes   meaning
0       03 61   3 × 0x61 ('a')
2       06 62   6 × 0x62 ('b')
4       01 63   1 × 0x63 ('c')
```

Output: 6 bytes. The decode is mechanical: read a pair, repeat the byte `count` times, move on two bytes.

#### Abstract: the invariant

> RLE removes **one** kind of redundancy: adjacent equal bytes. It costs 2 bytes per run, so it shrinks data only when the average run length exceeds 2.

#### Worked example 1: RLE in 9 lines (complete)

Here is the full encoder and decoder. Read it before running it.

```python
# Image: Ubuntu 24.04.5 (Debian stable expected equivalent, not run) | python3 3.12.3-0ubuntu2.1 | stdlib only
def rle_enc(d):
    o, i = bytearray(), 0
    while i < len(d):
        j = i
        while j < len(d) and d[j] == d[i] and j - i < 255: j += 1
        o += bytes([j - i, d[i]]); i = j
    return bytes(o)
def rle_dec(b):
    return b"".join(bytes([b[k+1]]) * b[k] for k in range(0, len(b), 2))
```

**Why each part is there:**

- `j` scans forward while the byte equals `d[i]`. That is the run.
- `j - i < 255` is the cap. A count must fit in one byte, so a longer run is split.
- `o += bytes([j - i, d[i]])` writes the count first, then the byte.
- `i = j` jumps past the run.

**Observed:**

```
b"aaabbbbbbc"  10 -> 6   round-trip True
b"\x00"*300    300 -> 4  round-trip True   (ff 00 + 2d 00: 255 + 45, the cap splitting the run)
```

#### Faded example 1: you fill in the missing steps

> [!question] Encode `b"zzzzyy"` by hand as (count, byte) pairs in hex. Use `z` = 0x7a and `y` = 0x79. Then check it with `rle_enc`.
>
> > [!check]- Answer & Why  
> > Hand-computed: `04 7a 02 79`. Four `z` bytes become the pair `04 7a`, and two `y` bytes become the pair `02 79`. That is 6 bytes in and 4 out. The runs are long enough (4 and 2) to pay off, but note that the run of 2 only breaks even (2 bytes in, 2 out).

---

### The Real Artifact: a Retired CTF Using RLE

GoogleCTF 2018's **dogestore** (crypto, now retired, with a public ctftime writeup) contains a run-length decode step. The writeup describes an array of units, each holding a byte and a repeat count. It also notes that the decoder treats the stored count as one less than the real repeat count. For example, the bytes 0x41 0x05 0x41 0x02 decode to nine copies of 'A'. [Tags: pwntools python3 hash crypto xor +2](https://ctftime.org/writeup/10375)

The point for you is that **the format is a convention you infer from evidence**. The order is (byte, count) rather than my (count, byte), and the count is stored minus one.

#### Decision: which convention?

There are four hypotheses: 2 field orders × 2 off-by-one choices. Test the bytes `41 05 41 02` against each.

| Hypothesis | Decode | Verdict |
| --- | --- | --- |
| (count, byte), count as stored | 0x41 = 65 copies of 0x05, then 2 copies of 0x41… wait: pair 2 is count 0x41, byte 0x02 | Rejected: it produces 65 control bytes (0x05) and 65 copies of 0x02, which are unprintable |
| (count, byte), count + 1 | Same problem, 66 copies of each control byte | Rejected for the same reason |
| (byte, count), count as stored | `A`×5 + `A`×2 = 7 | Printable, but it disagrees with the writeup's stated 9 |
| **(byte, count + 1)** | `A`×6 + `A`×3 = **9** | **Accepted:** printable, and it matches the writeup |

**Recognition cue.** In `41 05 41 02`, every other byte is printable (0x41 = `A`) and the others are tiny numbers (5, 2). That alternation signals (byte, small number) pairs. You test the cheap hypotheses, at most four, and pick the one that gives sane output.

#### Hand vs tool

By hand: `A`×6, then `A`×3, giving 9. Then by tool:

```python
# Image: Ubuntu 24.04.5 (Debian stable expected equivalent, not run) | python3 3.12.3-0ubuntu2.1 | stdlib only
def dec(b):   # (byte, count-1) pairs, as the dogestore writeup describes
    out = bytearray()
    for k in range(0, len(b), 2):
        out += bytes([b[k]]) * (b[k+1] + 1)
    return bytes(out)
print(dec(bytes.fromhex("41054102")), len(dec(bytes.fromhex("41054102"))))
print(dec(bytes.fromhex("41044103")))
```

**Observed:**

```
b'AAAAAAAAA' 9
b'AAAAAAAAA'
```

The second line matters. Changing the stored counts from 5 and 2 to 4 and 3 gives a **different token stream with identical output**. The writeup exploits this: flipping the lowest bit of a pair of counts can leave the decoded length unchanged. I also confirmed that the SHA3-256 digest of nine `A` bytes, base64-encoded, is `PRZqCLkb9WfZtPBvGBAbw4knLYl482IOxMiXwUWURqw=`, the value the writeup prints. So the compressed form is not unique, even though the decoded form is. [ctftime](https://ctftime.org/writeup/10375)

> [!question] Which was faster, hand or tool, and why? Answer for this 4-byte input and for a 4,000-byte input.
>
> > [!check]- Answer & Why  
> > **4 bytes:** hand was faster. It takes about 20 seconds to read two pairs, whereas typing and running the tool takes longer. Hand decoding also settles the *convention*, which no tool can decide for you.
> >
> > **4,000 bytes:** the tool wins easily, because hand-decoding scales linearly with your patience. The right workflow is to settle the convention by hand on the first 4 to 8 bytes, then let the tool do the rest.

---

### LZ77: Copying From What You Already Wrote

#### Concrete

RLE only catches a byte repeated *immediately*. Real data repeats whole chunks later: `abcabcabc`, or a phrase appearing twice in a document. **LZ77** (Ziv and Lempel, 1977) handles this by emitting a **back-reference**: "go back `distance` bytes in the output you have already produced, and copy `length` bytes from there."

A token is one of:

- a **literal**: write this byte;
- a **(length, distance) pair**: copy.

#### Representational

(svg_diagram) The stream `a b c (length 3, distance 3)` decodes to `abcabc`.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 190" role="img" aria-label="(svg_diagram) LZ77 copy: length 3, distance 3 after literals a, b, c">   
<title>(svg_diagram) LZ77 copy: (length 3, distance 3) after literals a, b, c</title>   
<g fill="none" stroke="currentColor" stroke-width="2" font-family="monospace" font-size="20">   
<rect x="40" y="80" width="60" height="40" /><rect x="110" y="80" width="60" height="40" /><rect x="180" y="80" width="60" height="40" />   
<rect x="250" y="80" width="60" height="40" stroke-dasharray="5 4" /><rect x="320" y="80" width="60" height="40" stroke-dasharray="5 4" /><rect x="390" y="80" width="60" height="40" stroke-dasharray="5 4" />   
<path d="M280 76 C 280 10, 70 10, 70 76" marker-end="url(#ah)" />   
</g>   
<g fill="currentColor" font-family="monospace" font-size="20" text-anchor="middle">   
<text x="70" y="107">a</text><text x="140" y="107">b</text><text x="210" y="107">c</text>   
<text x="280" y="107">a</text><text x="350" y="107">b</text><text x="420" y="107">c</text>   
<text x="70" y="145" font-size="13">pos 0</text><text x="140" y="145" font-size="13">pos 1</text><text x="210" y="145" font-size="13">pos 2</text>   
<text x="280" y="145" font-size="13">pos 3</text><text x="350" y="145" font-size="13">pos 4</text><text x="420" y="145" font-size="13">pos 5</text>   
<text x="175" y="35" font-size="14">distance 3 (counted back from the write cursor)</text>   
<text x="140" y="175" font-size="13">solid = literals</text><text x="350" y="175" font-size="13">dashed = copied, length 3</text>   
</g>   
</svg>

**Reading the diagram.** The write cursor is at position 3. Distance 3 means "start at the byte 3 positions behind the cursor", which is position 0. You then copy 3 bytes in order.

**Abstract invariant.** For each of the `length` steps: `out.append(out[-distance])`. Distance 1 is the last byte written.

#### Worked example 2: the decoder (complete)

```python
# Image: Ubuntu 24.04.5 (Debian stable expected equivalent, not run) | python3 3.12.3-0ubuntu2.1 | stdlib only
def lz_dec(tokens):
    out = bytearray()
    for t in tokens:
        if isinstance(t, tuple):
            length, dist = t
            for _ in range(length):
                out.append(out[-dist])
        else:
            out += t.encode()
    return bytes(out)
```

**Why it copies one byte at a time.** The copy source can include bytes the copy itself is writing. That happens when `length > distance`. Take `a, b, (5, 2)`:

| step | output before | `out[-2]` | output after |
| --- | --- | --- | --- |
| start | `ab` |  | `ab` |
| 1 | `ab` | a | `aba` |
| 2 | `aba` | b | `abab` |
| 3 | `abab` | a | `ababa` |
| 4 | `ababa` | b | `ababab` |
| 5 | `ababab` | a | `abababa` |

Observed from the tool: `b'abababa'`. All the toy streams below are hand-built by me as teaching constructs. They are not challenge artifacts.

| Tokens | Observed output |
| --- | --- |
| `a b c (3,3)` | `b'abcabc'` |
| `a b c (6,3)` | `b'abcabcabc'` |
| `a b r a c a d (4,7)` | `b'abracadabra'` |
| `x (7,1)` | `b'xxxxxxxx'` |

The last row is an insight: **RLE is the special case of LZ77 with distance 1.** A run is just "copy the previous byte, again and again".

#### Faded example 2

> [!question] Decode `h e l l o ␠ (5, 6)` by hand, where `␠` is a space. First find which position distance 6 points to when 6 bytes have been written.
>
> > [!check]- Answer & Why  
> > With 6 bytes written, distance 6 points to position 0 (`h`). Copying 5 bytes from there gives `hello`. Result: `hello hello`. Observed: `b'hello hello'`.
> >
> > The common slip is treating "distance" as an absolute position. It is always counted backward from the end of the current output.

> [!question] Fill in the distance. `a b c d (4, ?) (4, 8)` must produce `abcdabcdabcd`.
>
> > [!check]- Answer & Why  
> > The first copy needs `abcd`, which starts 4 back, so `?` = 4. After it, the output is 8 bytes long. The second copy needs the same chunk again from position 0, which is 8 back, so it is `(4, 8)`. Observed: `b'abcdabcdabcd'`. If your hand decode disagreed with the tool on this, apply the stop condition: redraw the window.

---

### First-Principles Mechanism & Misconceptions

#### Why compressed data scores about 8

Entropy $H = -\sum_{b=0}^{255} p_b \log_2 p_b$ measures how *uneven* the 256 byte frequencies are. Text is uneven (spaces and `e` dominate), so GPL-3 scores 4.573. Compression removes repeats (LZ77) and then rewrites the remaining symbols so frequent ones take fewer bits. This second step is called entropy coding. Huffman coding is the common technique; here it is *named only*, not derived. The result is a nearly flat histogram, so the score approaches 8.

**Observed:**

```
GPL-3 raw      entropy 4.573   35,149 bytes
zlib (level 9) entropy 7.981   12,112 bytes
os.urandom     entropy 7.984   (random bytes, same size as the zlib output)
```

The random value varies in the third decimal from run to run.

#### Misconception 1: "Compression always makes data smaller"

> [!question] **Predict.** Suppose compression helps everything, so running it again can only help. Predict what RLE does to (a) the GPL-3 text, (b) the zlib output, and (c) `bytes(range(256))`. Predict also what zlib does to `bytes(range(256))` and to `b"abcabcabc"`.
>
> > [!check]- Answer & Why  
> > The belief is refuted. All of these are observed:
> >
> > - RLE on the text grew it by 1.933×.
> > - RLE on the zlib output grew it by 1.99×.
> > - `bytes(range(256))`, which has no runs and no repeats, goes from 256 bytes to 512 under RLE and to 267 under zlib.
> > - Even `b"abcabcabc"`, which does repeat, grows from 9 bytes to 13 under zlib, because fixed overhead swamps tiny inputs.
> >
> > Why: each method only pays off when the input contains the redundancy it models. When it does not, the method's per-token or fixed overhead (2 bytes per run for RLE, headers for zlib) is pure cost.

- **Repair:** compression shrinks data only when it contains the specific redundancy the method models. RLE models runs. LZ77 models repeated substrings. Remove the redundancy, and a second pass has nothing left to find.

#### Misconception 2: "Compressed data is indistinguishable from random"

> [!question] **Predict.** The zlib output and random bytes of the same length both score about 7.98, so suppose they must be the same thing. Entropy cannot separate them. What simple test could, and what would you expect it to do on each?
>
> > [!check]- Answer & Why  
> > Try to decode. Observed: `zlib.decompress(z)` round-tripped to the original text, while `zlib.decompress` on random bytes of the same length raised `zlib.error`.
> >
> > Why: entropy only measures the byte-frequency histogram, and both histograms are nearly flat. Compressed data is *deterministic and reversible*, so it carries structure that the histogram cannot see, and a decoder can.

- **Repair.** Entropy is only a screening test, "this looks compressed or encrypted". It cannot tell you which one.
- **Boundary.** That decode test only works if you guess the right tool. Later units teach the signatures that tell you which tool to try.

```mermaid
flowchart LR
  A["Raw bytes (repeats and runs)"] --> B["LZ77: replace repeats with (length, distance)"]
  B --> C["Entropy coding (Huffman, named only): frequent symbols get shorter bit codes"]
  C --> D["DEFLATE stream (the engine inside gzip and zlib)"]
  D --> E["Output: flat histogram, about 8 bits per byte"]
  A -. "RLE: the simpler cousin that handles only runs" .-> D
```

**Failed path to name.** The wrong hypothesis is "this blob has high entropy, so it is dense data I can compress further". The evidence that kills it is RLE growing the zlib output to 24,102 bytes, nearly double. High entropy means the redundancy is already gone.

**Stop and re-triage if** you have spent more than 3 minutes trying RLE conventions on a blob and none of the four combinations gives printable output. The data is probably not RLE. Move on to the signature triage from Chapter 1.

---

### Contrasting Cases

Observed sizes, in bytes, for RLE (count, byte) and zlib level 9:

| Input | Redundancy it has | RLE | zlib | Lesson |
| --- | --- | --- | --- | --- |
| `b"\x00"*300` | one long run | 4 | 13 | Both win; RLE wins by more, because it has no overhead |
| `b"aaabbbbbbc"` | short runs | 6 | 14 | RLE wins; zlib's fixed overhead loses on a tiny input |
| `b"abc"*100` | repeated substring, **no runs** | 600 | 15 | RLE doubles it; LZ77 catches the repeat |
| `b"abcabcabc"` | repeated substring, tiny | 18 | 13 | Neither shrinks it; the input is too small |
| **Non-example:** `bytes(range(256))` | none | 512 | 267 | No redundancy, so nothing shrinks |

**What to notice.** `abc*100` is the case that separates the two ideas. It has no adjacent equal bytes, but it repeats a 3-byte chunk 100 times. RLE sees 300 runs of length 1, so it doubles the data. LZ77 sees one chunk copied. Entropy's blind spot is visible here too: the histogram of `abc*100` has just three symbols, so its entropy is $\log_2 3 \approx 1.585$ bits per byte. That would suggest about 59 bytes, but zlib reaches 15, because entropy cannot see the repeated chunk.

**Decision aid when you meet an unknown blob.**

| Artifact you see | Suspect | Alternative rejected, and why |
| --- | --- | --- |
| Alternating printable byte and small-number byte (`41 05 41 02`) | Pair-based RLE | Plain text: text has no regular small-number pattern |
| Long runs of one byte in `xxd`, low entropy | RLE-style or sparse data | Encryption: encrypted data would be flat |
| Entropy about 8, no runs, no readable strings | Compressed or encrypted | RLE: RLE output keeps visible structure |

---

### Exit Check (Unassisted Production)

> [!question] **Mechanism recall.** Without looking back, write an RLE encoder and decoder in Python (aim for about 12 lines) using (count, byte) pairs with a 255 cap. Then state the break-even average run length.
>
> > [!check]- Answer & Why  
> > A working version is the 9-line `rle_enc` / `rle_dec` above. Whatever you wrote, it must (1) scan a run, (2) cap at 255, (3) emit count then byte, (4) decode by repeating each byte `count` times. **Break-even is an average run length of 2**, because each run costs 2 bytes no matter how short it is. Below that it grows, which is why the text doubled.

> [!question] **Discrimination.** For each input, say whether RLE shrinks it and whether LZ77-style copying shrinks it: (i) `b"\x00"*300`, (ii) `b"abc"*100`, (iii) `bytes(range(256))`.
>
> > [!check]- Answer & Why  
> > (i) Both shrink it: RLE to 4 bytes and zlib to 13. (ii) **Only LZ77 shrinks it:** RLE doubles it to 600, while zlib reaches 15. (iii) **Neither** shrinks it: RLE gives 512 and zlib gives 267. Case (ii) is the key: it has repeats but no runs, which is exactly what separates the two ideas.

> [!question] **Novel transfer.** Decode these two toy streams by hand: (a) `["x", (7, 1)]` and (b) a dogestore-style unit list `42 00 43 02` under the (byte, count + 1) convention. State what (a) shows about RLE.
>
> > [!check]- Answer & Why  
> > (a) Seven copies of the previous byte, so `xxxxxxxx` (8 bytes). That is exactly RLE: **a run is an LZ77 copy with distance 1.** (b) Pair 1 is `B` repeated 0 + 1 = 1 time. Pair 2 is `C` repeated 2 + 1 = 3 times. Result: `BCCC`. For the first, the tool agrees: observed `b'xxxxxxxx'`. The second is hand-computed; check it with the `dec` function.

> [!question] **Spiral link (ch01.it02).** GPL-3 scores 4.573 and its zlib output scores 7.981. What does the jump tell you about the histogram, and why can entropy not tell you whether a high-scoring blob is compressed or random?
>
> > [!check]- Answer & Why  
> > The histogram went from uneven to nearly flat, which means compression removed the repeats and spread the remaining information evenly across all 256 byte values. Random bytes also have a flat histogram (observed 7.984), so entropy alone cannot separate them. What separates them is that compressed data is **reversible**: `zlib.decompress` recovered the original, and it raised `zlib.error` on random bytes.

---

### Retention Anchors

- **Primitives:**
  - Redundancy means runs plus repeated substrings.
  - RLE is a (count, byte) pair per run, costing 2 bytes.
  - An LZ77 token is a literal or (length, distance).
  - Distance is counted back from the write cursor.
- **Causal edges:**
  - Few runs means RLE grows the data.
  - Repeats without runs means LZ77 wins and RLE loses.
  - Redundancy removed means a flat histogram, so entropy is near 8.
  - `length > distance` means a byte-by-byte copy that reads its own output.
  - RLE is LZ77 with distance 1.
  - DEFLATE is LZ77 plus entropy coding. Huffman is named only here, and gzip and zlib build on DEFLATE.
- **Decisions:**
  - Infer an unknown pair format from evidence by testing at most four hypotheses (2 orders × 2 off-by-one choices).
  - Do hand first for convention, tool second for scale.
- **Refuted:**
  - "Compression always shrinks data": RLE on zlib output grew it 1.99×.
  - "Compressed data equals random": it round-trips, and random does not.
- **Next unit:** ch03.it02, gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer.
