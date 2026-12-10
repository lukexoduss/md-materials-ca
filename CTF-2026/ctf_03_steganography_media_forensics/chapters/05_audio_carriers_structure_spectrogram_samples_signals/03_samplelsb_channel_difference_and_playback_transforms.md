## Sample-LSB, Channel Difference, and Playback Transforms

### Advance Organizer

**Goal.** Take a stereo 16-bit WAV that has already passed the structure checks (RIFF chunk walk, declared length vs file size). Run three probes in a fixed order: sample-LSB extraction, channel difference, playback transforms. Before each run, state which earlier result justifies it.

**Refreshers (one sentence each).**

- ch03.it01: your image extractor kept bit 0 of each value, packed bits MSB-first, and had two knobs, scan order and channel order.
- ch05.it01: a WAV keeps audio in the `data` chunk. In 16-bit stereo, each *frame* (one left sample plus one right sample) is 4 bytes, and each sample is 2 bytes with the low byte first (little-endian).

**Three new ideas.**

1. **Sample-domain LSB extraction.** Rebuild each 16-bit number from its two bytes, separate the channels, then take bit 0 of each number.
2. **Stereo difference.** Compute $D[n] = L[n] - R[n]$ for every frame $n$. Whatever is identical in both channels cancels to 0. *Phase inversion* means multiplying every sample by $-1$ (flipping the wave upside down). Adding $L$ to an inverted $R$ gives $L + (-R) = L - R$.
3. **Playback transforms.** *Reverse* plays frames last-to-first. *Rate change* rewrites the "samples per second" label, so the same numbers play faster or slower.

**Applies when:** the file is lossless PCM and the RIFF walk shows nothing unlisted. **Does not apply to Probe 1 when:** the carrier is lossy (MP3). A lossy codec re-rounds samples, which erases sample LSBs, for the same reason JPEG quantisation erases pixel LSBs.

**Timebox (novice): 25 min.** Probe 1: 8 min. Probe 2: 7 min. Probe 3: 5 min. Ledger entry: 5 min.

**Stop and re-triage if** no extractor candidate passes the plausibility oracle (below) **and** the channel difference is not near silence. Then go back to your cost/yield table and coverage ledger.

---

> [!question] Entry Prediction  
> You have the ch03.it01 extractor. It reads bytes in order, keeps bit 0 of each, and packs bits MSB-first. You point it, unchanged, at the `data` bytes of a stereo 16-bit WAV. Someone hid a 16-byte text in the LSB of the **left-channel samples only**.
>
> 1. Will you see the text?
> 2. What must the extractor learn about the file before it can?

> [!check]- Answer & Why
>
> 1. **No, you will see noise.** Each frame is four bytes: `L low, L high, R low, R high`. Only the first byte of each frame carries a payload bit. The other three bytes are ordinary audio, so their bit 0 is unrelated to the message. Payload bits get diluted 1-in-4 among junk bits, and the byte boundaries never line up. On my generated fixture `toy_left.wav`, the byte-stream line printed `b'*%_\x00\x08p…'` while the left-sample line printed the text.
> 2. **Sample reassembly and channel separation.** Combine two bytes into one little-endian number, and take every other number for the left channel. Image extractors never needed either step. This is the misconception we refute: *image order does not carry over unchanged to audio*.

---

### Conceptual Why + Worked Example

**Why a sample-domain probe works (concrete → representational → abstract).**

*Concrete.* Picture two microphones writing numbers into one notebook: L, R, L, R. Each number is a whole value from $-32768$ to $32767$. Changing bit 0 moves a sample by 1 step out of $2^{16} = 65{,}536$, about 0.003% of full scale. Nobody hears that, and a lossless WAV keeps it exactly.

*Representational.* The diagram shows two frames and which bytes each probe reads.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 780 200" role="img" aria-labelledby="svgt1" font-family="sans-serif" font-size="12" fill="currentColor">  
<title id="svgt1">Byte layout of two 16-bit stereo frames and which bytes each probe reads (svg_diagram)</title>  
<g stroke="currentColor" stroke-width="1">  
<rect x="10" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="86" y="20" width="72" height="40" fill-opacity="0.05" />  
<rect x="162" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="238" y="20" width="72" height="40" fill-opacity="0.05" />  
<rect x="314" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="390" y="20" width="72" height="40" fill-opacity="0.05" />  
<rect x="466" y="20" width="72" height="40" fill-opacity="0.18" /><rect x="542" y="20" width="72" height="40" fill-opacity="0.05" />  
</g>  
<g text-anchor="middle">  
<text x="46" y="45">L0 low</text><text x="122" y="45">L0 high</text><text x="198" y="45">R0 low</text><text x="274" y="45">R0 high</text>  
<text x="350" y="45">L1 low</text><text x="426" y="45">L1 high</text><text x="502" y="45">R1 low</text><text x="578" y="45">R1 high</text>  
<text x="46" y="76">byte 0</text><text x="122" y="76">1</text><text x="198" y="76">2</text><text x="274" y="76">3</text><text x="350" y="76">4</text><text x="426" y="76">5</text><text x="502" y="76">6</text><text x="578" y="76">7</text>  
<text x="160" y="108">frame 0 (4 bytes)</text><text x="464" y="108">frame 1 (4 bytes)</text>  
</g>  
<g stroke="currentColor"><line x1="10" y1="90" x2="310" y2="90" /><line x1="314" y1="90" x2="614" y2="90" /></g>  
<g>  
<circle cx="46" cy="135" r="5" /><circle cx="350" cy="135" r="5" />  
<circle cx="198" cy="155" r="5" /><circle cx="502" cy="155" r="5" />  
<circle cx="46" cy="178" r="5" /><circle cx="122" cy="178" r="5" /><circle cx="198" cy="178" r="5" /><circle cx="274" cy="178" r="5" />  
<circle cx="350" cy="178" r="5" /><circle cx="426" cy="178" r="5" /><circle cx="502" cy="178" r="5" /><circle cx="578" cy="178" r="5" />  
</g>  
<text x="632" y="139">sample unit, left only</text><text x="632" y="159">sample unit, right only</text><text x="632" y="182">byte unit (every byte)</text>  
</svg>

*Abstract.* For 16-bit PCM with $C$ channels, the low byte of sample $n$ in channel $c$ sits at byte offset

$$
\text{offset}(n, c) = n \cdot (2C) + 2c.
$$

For stereo, the left channel is offsets $0, 4, 8, \dots$ and the right channel is $2, 6, 10, \dots$. A *byte unit* probe reads bit 0 of **every** offset, including the high bytes. A *sample unit* probe reads only the low-byte offsets of the chosen channel(s).

**Why L − R finds what listening cannot.** Suppose both channels carry the same music $m$, and the payload $p$ is split with opposite signs: $L = m + p/2$ and $R = m - p/2$. Then $L - R = p$, because the music cancels. In mono playback, $L + R = 2m$, so the payload cancels instead. A payload can therefore be present while staying inaudible in both channels and in a mono mix. That refutes the second misconception: *a payload must be audible to be present*.

**Why transforms are separate probes.** Reversal reorders frames, and a rate change relabels time. Neither touches bit-level structure, so they only pay off when the content is already speech-like.

---

#### Worked example: three real cases, one decision chain

**Real artifacts used (retired, publicly archived writeups):**

| Probe | Challenge | Public record |
| --- | --- | --- |
| 1 | Defenit CTF 2020, *Baby Steganography* | <https://ctftime.org/writeup/21363> |
| 2 | EasyCTF IV, *Remember Me* | <https://ctftime.org/writeup/8835> |
| 3 | TJCTF 2019, *Othello* | <https://ctftime.org/writeup/14663> |

[Unverified] I could not confirm a stable download link or an official sha256 for any of the three challenge files. Record the sha256 of whatever copy you obtain. The outputs I show for the real challenges are what the writeups report. The outputs I show for code come from my own run on generated fixtures, labelled as such.

**Environment disclosure.** My runs used Ubuntu 24.04.5 and Python 3.12.3, standard library only (`wave`, `struct`, `hashlib`). No apt packages are needed. I did **not** re-run on Kali. For your Debian/Kali pinned image from CTF01, install `python3` from the image's apt and record `python3 --version` in your transcript. Same behaviour is expected [Inference]. Everything here is free.

```bash
# TEMPLATE (no output claimed): run it and paste your own transcript.
# Base image: your pinned Debian/Kali digest from CTF01. Evidence mounted read-only at /evidence.
sha256sum /evidence/chall.wav          # before
python3 lsb_grid.py /evidence/chall.wav
python3 diffcheck.py /evidence/chall.wav
sha256sum /evidence/chall.wav          # after: must match "before"
```

**Step 0, the plausibility oracle (stated before any extraction).** A candidate passes if it starts with a known magic signature, or if its first 8 bytes are all printable ASCII. I use 8 bytes rather than a printable *ratio*. In an earlier run, a 5-byte read of pure noise scored 80% printable, so short reads fool ratios.

**Step 1, `lsb_grid.py`.** This is the ch03 extractor adapted to audio, with the new knobs *unit* and *channel*:

```python
import wave, struct, sys
MAGIC = (b"PK\x03\x04", b"\x89PNG", b"GIF8", b"%PDF", b"\xff\xd8\xff", b"\x1f\x8b", b"OggS")
def pack_msb(bits): return bytes(sum(b << (7-i) for i, b in enumerate(bits[k:k+8])) for k in range(0, len(bits)-7, 8))
def oracle(b): return b.startswith(MAGIC) or (len(b) >= 8 and all(32 <= c < 127 for c in b[:8]))
with wave.open(sys.argv[1], "rb") as w:
    assert w.getsampwidth() == 2, "this probe is for 16-bit PCM"
    nch, raw = w.getnchannels(), w.readframes(w.getnframes())
samples = struct.unpack("<%dh" % (len(raw)//2), raw)           # 16-bit little-endian
chan = {"L": samples[0::nch], "R": samples[1::nch], "L,R alternating": samples}
bytestream = list(raw)
NBITS = 8 * 24                                                  # read 24 bytes per candidate
grid = [("sample", k, v) for k, v in chan.items()] + [("byte", "all bytes", bytestream)]
for unit, name, seq in grid:
    out = pack_msb([x & 1 for x in seq[:NBITS]])
    print("%-6s %-16s %-26r %s" % (unit, name, out[:24], "<-- PASS" if oracle(out) else ""))
```

Reading guide (you only need to follow it, not write it). `"<%dh"` means little-endian signed 16-bit numbers. `samples[0::nch]` means start at 0 and step by the channel count, which gives the left channel. `x & 1` is the AND-mask for bit 0.

**Observed output** on generated fixture `toy_left.wav` (hides a 16-byte text in left-sample LSBs; sha256 begins `b99f135b1c51521d`):

```
sample L                b'DEMO-NOT-A-FLAG!{q_F\xfb\x80d8' <-- PASS
sample R                b'\xe4$\xd2 \xbbz\x9fmV@\x07\xdc:\xae\t0{q_F\xfb\x80d8' 
sample L,R alternating  b't0$2q\xa6$\xaaM\xe75\xeca\xff6q\x19\xb60\x02\x08\xb7qx' 
byte   all bytes        b'*%_\x00\x08p\nX\x7fW\x88x] \xd8\xddp\xa7\xa8\x7f\x0f"\xa8\xf5'
```

The text appears only on the right candidate. The image-style byte stream, which is the ch03 extractor unchanged, is garbage. Everything after the 16 payload bytes is ordinary audio LSB noise. That is why the oracle reads the *start* and why real payloads need framing (length header or terminator).

---

#### Case 1 (Probe 1): a failed path that taught the grid its third knob

*Defenit 2020, Baby Steganography.* The archived writeup says the file had no extension, and a hex viewer showed the RIFF/WAVE/fmt signature. The solver found two channels and 16-bit samples, tried the LSB of each channel and of both channels together, and found nothing. A teammate then tried the LSB of every byte, which was correct. The published code packs bits MSB-first and discards filler bytes with value 0 and the character `#`. [Tags: golang steganography +2](https://ctftime.org/writeup/21363)

- **Trigger for running Probe 1:** the signature plus the 16-bit stereo layout shows lossless PCM, and the challenge text points at a bit-level carrier. (The writeup paraphrases the hint as pointing at a "sub bit".)
- **Rejected alternative:** a spectrogram. It shows frequency energy, and nothing in the task pointed at frequencies.
- **What the failure teaches:** the *unit* (sample vs byte) is a parameter. [Inference] Reading bit 0 of every byte takes the low *and* high byte of every sample. A sample-only reader therefore picks up every second payload bit, which scrambles every byte boundary. My `toy_bytes.wav` (sha256 begins `6abb649e7e856af8`) reproduces exactly this pattern:

```
sample L                b'\x05TD@\xbbz\x9fmV@\x07\xdc:\xae\t0{q_F\xfb\x80d8' 
sample R                b'\x01\x94\x89\x06\xbbz\x9fmV@\x07\xdc:\xae\t0{q_F\xfb\x80d8' 
sample L,R alternating  b'\x00#c0`a \x14\xcf\xcf?\xcc\xc3\xff<\xf33<0\x00\x00?\xf3\xf0' 
byte   all bytes        b'DEMO-NOT-A-FLAG!\xf0\xaf\xa0\xff\xa0\xff\x0f\xaa\xa0\xf5' <-- PASS
```

Here, three sample candidates fail and the byte candidate passes. Without the byte line in the grid, you would log a false null.

---

#### Case 2 (Probe 2): the signal that is "silent" until amplified

*EasyCTF IV, Remember Me.* The file was an MP3 of a song, and `file`, `exiftool` and `binwalk` showed nothing interesting. The hint was about telling left from right, so the solver subtracted one channel from the other in Audacity. The result looked like no signal at all, but amplifying it to the maximum made a voice audible, which read out the flag. [Tags: audacity steganography mp3 +2](https://ctftime.org/writeup/8835)

- **Trigger:** the hint names the channels, and the metadata probes were already null.
- **Rejected alternative:** Probe 1. The carrier is an MP3, which is lossy, so sample LSBs do not survive.
- **Why it works:** if the channels were identical except for the payload, the music cancels and only the payload remains. It is quiet, but it is not zero.
- **Free equivalent:** Audacity (free, open source). The writeup describes two routes: split the stereo track, invert one channel and mix, or use the vocal-reduction effect.

Here is the same measurement as a script. It prints peaks only, and listening or plotting the amplified residue stays with you:

```python
import wave, struct, sys
with wave.open(sys.argv[1], "rb") as w:
    raw = w.readframes(w.getnframes())
s = struct.unpack("<%dh" % (len(raw)//2), raw)
L, R = s[0::2], s[1::2]
D = [l - r for l, r in zip(L, R)]                               # L minus R
pk = lambda x: max(abs(v) for v in x)
print("peak|L|=%d peak|R|=%d peak|L-R|=%d ratio=%.4f%%" % (pk(L), pk(R), pk(D), 100*pk(D)/max(pk(L), pk(R))))
```

**Observed** on my generated fixtures:

```
toy_left.wav : peak|L|=8296 peak|R|=8296 peak|L-R|=1 ratio=0.0121%
toy_bytes.wav: peak|L|=8296 peak|R|=8296 peak|L-R|=257 ratio=3.0979%
toy_diff.wav : peak|L|=8424 peak|R|=8444 peak|L-R|=300 ratio=3.5528%
```

**Working threshold (baseline vs observed): near silence means ratio < 5%.** That value is my starting choice, not a law. Tune it, but state it before you look. All three fixtures count as near silence. The residue differs: in `toy_left.wav` it is $\pm 1$ steps, in `toy_bytes.wav` it is spikes of 1, 256 and 257 (flipped bit 0 and bit 8), and in `toy_diff.wav` it is a smooth tone. Spikes mean bit flips, and a smooth shape means a planted signal.

---

#### Case 3 (Probe 3): transforms, each justified by what you just heard

*TJCTF 2019, Othello.* The audio sounded reversed, so the solver reversed it in Audacity. The result sounded slowed down, so they applied a 3× speed change, and the audio then recited the flag. [ctftime](https://ctftime.org/writeup/14663)

- **Trigger 1:** it *sounds* like speech played backwards. Action: reverse.
- **Trigger 2:** after reversing, it sounds slowed. Action: rate/speed change. Each step is tied to the result of the one before.
- **Rejected alternatives:** the writeup does not record any. [Inference] Bit-level probes were skipped because the content was already intelligible speech.

**Do it on frames, not bytes.** Reversing raw bytes does two kinds of damage. Observed with `frames = [(1,2),(3,4),(5,6)]`:

```
byte-reversed read as (L,R): [(1536, 1280), (1024, 768), (512, 256)]
frame-reversed read as (L,R): [(5, 6), (3, 4), (1, 2)]
```

Byte reversal swaps the bytes inside each number (6 became 1536) **and** swaps left with right. Frame reversal does neither. `playback.py` (from my lab set) does both transforms safely. The reverse function keeps each frame intact. The rate function only rewrites the header:

```
toy_left.wav     rate=8000   frames=4000 pcm_sha256[:12]=926fb8d47194
toy_rev.wav      rate=8000   frames=4000 pcm_sha256[:12]=cefbdfd2594e
toy_rev_rev.wav  rate=8000   frames=4000 pcm_sha256[:12]=926fb8d47194
toy_x3.wav       rate=24000  frames=4000 pcm_sha256[:12]=926fb8d47194
```

Reversing twice restores the original hash. The rate change leaves the sample bytes identical (same hash) and only shortens the playback from 0.5 s to about 0.167 s. Audacity's Change Speed is the free GUI equivalent, and it raises pitch together with speed. `sox` has equivalents, but I did not run them.

---

#### The decision chain

```mermaid
flowchart TD
  S["Entry: stereo 16-bit PCM, structure checks done"] --> P1["Probe 1: sample-LSB grid (unit x channel)"]
  P1 --> O1{"First 8 bytes pass oracle?"}
  O1 -- "yes" --> V["Extract full payload, validate, log in ledger"]
  O1 -- "no" --> P2["Probe 2: L minus R, peak ratio"]
  P2 --> O2{"Ratio below 5 percent?"}
  O2 -- "yes" --> A["Amplify residue, listen or plot"]
  O2 -- "no" --> T["Stop and re-triage"]
  A --> O3{"Speech-like but unintelligible?"}
  O3 -- "yes" --> P3["Probe 3: reverse frames, then rate change"]
  O3 -- "structured but not speech" --> V
  O3 -- "no" --> T
  P3 --> O4{"Intelligible?"}
  O4 -- "yes" --> V
  O4 -- "no" --> T
```

| Result seen | Next step | Rejected alternative | Why |
| --- | --- | --- | --- |
| Lossless PCM and a bit-level hint | Probe 1 grid | Spectrogram | Hint names bits; LSBs survive in WAV |
| No PASS and channels near-identical | Probe 2 | Widening Probe 1 | Cheaper, and the channels are the suspect |
| Ratio < 5% | Amplify and inspect the residue | Declaring "empty" | EasyCTF residue was quiet, not absent |
| Speech-like but unintelligible | Probe 3 | More bit probes | Content is already audible |
| No PASS and loud L−R | Stop and re-triage | Trying more tools | That is roulette |

---

### Faded Example

Generated fixture `toy_diff.wav` (not a CTF artifact; sha256 begins `4a57080df0e2184b`), observed outputs:

- Probe 1 grid: **no line** ended in `<-- PASS` (all four candidates failed).
- `diffcheck.py`: `peak|L|=8424 peak|R|=8444 peak|L-R|=300 ratio=3.5528%`.

**Step 1 (done for you).** Ledger: *Claim: payload in 16-bit sample LSBs. Falsifying artifact: grid output with no PASS. Result: falsified for unit × channel × MSB-first × 1 bit.*

> [!question] Fill in the blanks  
> **Step 2.** Which probe is next, and what *earlier result* is your stated reason?  
> **Step 3.** Apply the 5% threshold. What do you do with the result?  
> **Step 4.** After amplifying, you see a smooth, regular wave rather than spikes. What does that tell you?  
> **Step 5.** Where are you on the clock and the stop rule? Is Probe 3 justified yet?

> [!check]- Answer & Why  
> **Step 2.** Probe 2, L − R. Reason: Probe 1 produced no pass, and the file is stereo with near-equal peaks (8424 vs 8444). Channels that are almost the same make a difference signal cheap to test and informative.  
> **Step 3.** 3.55% is below 5%, so the difference is near silence. That does **not** mean "nothing there". Amplify the residue and inspect it, because EasyCTF's flag was in exactly such a quiet signal.  
> **Step 4.** Spikes of 1, 256 or 257 would suggest bit flips (as in `toy_bytes.wav`). A smooth wave suggests a planted signal, here a 200 Hz tone at amplitude 300. Log it as a hit, then try to decode what the signal carries.  
> **Step 5.** The stop rule requires *both* a failed oracle and a loud difference. The difference is quiet, so you do not stop. Probe 3 is not yet justified, because a smooth tone is not speech-like content. Run it only if the residue sounds like speech.

---

### Boundary Conditions & Failure Modes

- **Wrong sample width.** My script refuses anything but 16-bit (`assert`). In 8-bit PCM, each sample is a single unsigned byte, so the `"<h"` unpacking pairs two samples into one number and gives garbage.
- **Mono files.** There is no L − R. Use Probe 1 with the single channel only.
- **Lossy carriers.** For an MP3, Probe 1 is skipped because the codec re-rounds samples. Probe 2 still works if the channels were nearly identical, as in EasyCTF.
- **Only MSB-first, 1 bit per sample.** The grid does not try LSB-first packing or 2 bits per sample. A null from the grid is bounded by what it tried.
- **Filler and framing.** The Defenit author had to discard filler bytes. A payload can be followed by noise (as mine is), so decide the end by a length header, a terminator, or the oracle failing.
- **False oracle hits.** A 5-byte read can look printable by chance. Use 8 bytes or a magic signature.
- **Reversal by bytes.** See Case 3: it swaps byte order and channels.
- **Stop and re-triage.** If after 25 minutes, or when the stop rule fires, nothing passes, write the null as bounded: *"No 16-bit sample-LSB payload in {L, R, alternating, every byte} × MSB-first; L−R loud; reversal not triggered."* Then go back to the cost/yield table.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You run Probe 1 on `toy_bytes.wav`. Its output is the four lines printed in Case 1.
>
> 1. Which line is the hit?
> 2. What would your ledger say if you had only run the three sample-unit lines?
> 3. `diffcheck.py` printed `peak|L-R|=257 ratio=3.0979%`. What does that tell you about the payload?

> [!check]- Answer & Why
>
> 1. The `byte all bytes` line, which begins with `DEMO-NOT-A-FLAG!` and is marked PASS.
> 2. A **false null**: "no payload". It would be wrong, because the payload sits in bit 0 of *every byte*, including high bytes. Sample-only readers see every second bit. This mirrors Defenit, where the per-channel attempts failed and the per-byte one worked.
> 3. The ratio is under 5%, so the channels are near-identical. A residue of 257 is $256 + 1$, which means a flipped bit 8 (in a high byte) and a flipped bit 0 (in a low byte). That fits a byte-unit embed and agrees with the grid. It is not a planted signal.

> [!question] Transfer (novel case)  
> A challenge gives a stereo **8-bit** PCM WAV with the hint "mind the bits". You run `lsb_grid.py` and it stops with an assertion error. What do you do, using the offset formula? What would you *not* do?

> [!check]- Answer & Why  
> The assertion is correct: the script assumes 16-bit samples. For 8-bit, the sample width is 1 byte, so $\text{offset}(n,c) = n \cdot C + c$ with $C=2$. A sample *is* a byte, so the sample unit and byte unit coincide. The channels alternate byte by byte (L at even offsets, R at odd). Take bit 0 of every second byte for one channel, and of all bytes for both, MSB-first. That reuses the same structure with one parameter changed. Do **not** unpack with `"<h"`, which would merge two samples into one number. Do not force the script past the assertion. State the reason for the change and apply the same oracle. I have no observed output for this case, so run it on your own file and paste the transcript.

---

### Retention Anchors

**Decision triggers**

- Lossless 16-bit PCM and a bit-level hint → Probe 1 grid (unit × channel).
- Stereo, Probe 1 null or lossy carrier, channel hint → Probe 2.
- Ratio < 5% → amplify and inspect; do not declare "empty".
- Speech-like but unintelligible → reverse frames, then rate change.
- No pass and loud difference → stop and re-triage.

**Invariants**

- Low byte first: $\text{offset}(n,c) = n \cdot 2C + 2c$.
- The grid must include **byte** as a unit, not only **sample**.
- $L - R$ cancels what is shared; $L + R$ cancels what is opposite.
- Rate changes leave the sample bytes identical; reversal operates on frames.
- A null result is bounded by the probes actually run.

**Error traps**

- Reusing the image extractor unchanged (garbage until byte order and interleave are fixed).
- Assuming a payload must be audible.
- Trusting a short printable string (5 bytes of noise scored 80%).
- Reversing bytes instead of frames.
- Running a probe with no stated reason (roulette).
