## Reading a Spectrogram

### Advance Organizer

**Goal.** Decide within **10 minutes and 6 renderings** whether a WAV file hides a picture or text in its spectrogram. Give a reason before each render.

**Two refreshers (one sentence each).**

- *Frequency Intuition (ch00.it05):* a file sampled at $f_s$ can only represent frequencies up to $f_s/2$ (the Nyquist ceiling), and a spectrogram draws time left to right, frequency bottom to top, and brightness as energy.
- *WAV/RIFF Structure (ch05.it01):* a WAV is a list of chunks, and the `data` chunk length should match the number of samples times their width.

**When to use this.** The container is a WAV, and a chunk walk shows every byte is accounted for. That leaves one question: is something *computed from the samples*?

**Three new ideas.** Each is defined where it first appears:

1. the **window size** trade-off,
2. **linear vs log frequency axes** and the band near Nyquist,
3. telling an **image-in-spectrogram** from ordinary music.

**Lab artifact (retired, public).** *24h@CTF 2022, "Cassette track A"*, writeup by fraaa on CTFtime (writeup 32286). I downloaded both files from the author's public repo and ran everything below myself.

> **Environment, stated honestly.** Observed on an **Ubuntu 24.04.5** container, not Debian/Kali. Package: `sox 14.4.2+git20190427-4build4`. Pillow 13.0.0 was already installed. In your pinned Debian/Kali image, run `dpkg -l sox` and pin whatever version it reports. I have not verified that version matches.

---

> [!question] Entry Prediction  
> You render `secret.wav` with default settings. You see a music track, one flat horizontal line near 15.5 kHz, and no letters. Which is the best next move?  
> **(A)** Conclude there is no spectrogram payload. **(B)** Re-render at a different window size. **(C)** Run `binwalk` on the file. **(D)** Run `strings` hunting for embedded image bytes.

> [!check]- Answer & Why  
> **(B).** Option (A) fails because a null result is bounded by the probes you ran, and one render is one probe. Options (C) and (D) test "bytes hidden in the file," but the chunk walk in Step 1 already accounts for every byte, so they have almost no information gain. Running them anyway is the roulette signature: a tool with no stated reason. A second render costs one command and tests a different, still-live hypothesis. (Ground truth for this file: a payload *is* present, and it is masked by the music.)

---

### Conceptual Why + Worked Example

**Concrete: a player-piano roll.** The roll is not a picture, only holes that become notes. Show the notes on a piano-roll display and the holes form shapes. A "picture in audio" works the same way. Someone converts each image row to a frequency and each pixel's brightness to loudness, then adds up the sine waves. The picture exists only when you *plot* the energy, which refutes the second misconception: **nothing in the file is stored as pixels.**

**Representational: the window.** A spectrogram works on a *window*, a short chunk of $N$ samples analysed at once. Think of a camera shutter:

- A **short** window is a fast shutter. It is sharp in time and blurry in frequency.
- A **long** window is a slow shutter. It is sharp in frequency and smears fast events in time. People call this the *narrowband* view because each frequency bin is narrow.

**Abstract: the arithmetic.**

$$
\Delta t = \frac{N}{f_s},\qquad \Delta f = \frac{f_s}{N},\qquad \Delta t \cdot \Delta f = 1
$$

You cannot sharpen both. For $f_s = 44100$ Hz:

| Window $N$ | Time smear $\Delta t$ | Bin width $\Delta f$ |
| --- | --- | --- |
| 256 | 5.8 ms | 172.3 Hz |
| 1024 | 23.2 ms | 43.1 Hz |
| 2048 | 46.4 ms | 21.5 Hz |
| 4096 | 92.9 ms | 10.8 Hz |

**Cost of each extra render.** It uses one of your six timebox slots, about 100 s of reading each ($600\text{ s}/6$). It also commits you to one side of this trade-off.

**Axis choice.**

- sox draws a **linear** axis. I observed 1 kHz ticks equally spaced up to 22 kHz.
- Sonic Visualiser and Audacity (both free) can switch to **log**.
- On a linear axis a 4–6 kHz band takes $2/22.05 \approx 9.1\%$ of the height. On a log axis from 20 Hz to 22.05 kHz it takes $\log_{10}(6/4)/\log_{10}(22050/20) \approx 5.8\%$.
- Log stretches the low end and squeezes the highs.
- Use **linear** when hunting above ~10 kHz or near Nyquist. Use log for low-frequency content.

#### Worked example, Step 1: walk the container first

**Decision.** Walk the chunks before rendering anything. It takes seconds and kills the "bytes hidden in the file" hypothesis. I rejected `binwalk`/`strings` because they have no stated reason yet.

```bash
# Base: Ubuntu 24.04.5 (observed). Package: sox 14.4.2+git20190427-4build4
curl -sSL -o secret.wav "https://raw.githubusercontent.com/francesco-scar/CTF-writeups/main/24h%40CTF/2022-02-05/Cassette_track_A/resources/secret.wav"
curl -sSL -o original.wav "https://raw.githubusercontent.com/francesco-scar/CTF-writeups/main/24h%40CTF/2022-02-05/Cassette_track_A/resources/original.wav"
sha256sum original.wav secret.wav
soxi secret.wav
```

Observed (sha256, then `soxi`):

```
d3ebacfa454e61401c2fe21a4c49872a24a063021ac1004bfa5f8532cbf3ac06  original.wav
9e71b7fedc3e7737f540699aedc4d89ffd0421fae095cc0afe244f7b5b946a33  secret.wav
Channels : 2   Sample Rate : 44100   Precision : 16-bit
Duration : 00:00:58.33 = 2572288 samples
```

```python
# audit-level: read, don't write. Walks RIFF chunks: 4-byte id, 4-byte little-endian length.
import struct
b = open('secret.wav','rb').read(); pos = 12
while pos + 8 <= len(b):
    cid = b[pos:pos+4]; ln = struct.unpack('<I', b[pos+4:pos+8])[0]
    print(f'  @{pos:#x} {cid!r} len={ln}'); pos += 8 + ln + (ln & 1)
```

Observed:

```
  @0xc b'fmt ' len=16
  @0x24 b'data' len=10289152
  @0x9d002c b'LIST' len=40
  @0x9d005c b'id3 ' len=48
```

**Reading it.** $2{,}572{,}288 \times 2\text{ ch} \times 2\text{ B} = 10{,}289{,}152$, which matches `data`. The 104 trailing bytes are tag chunks. I dumped them, and they contain the word `Scandium` four times and nothing flag-shaped.

---

#### Worked example, Step 2: render the cheapest picture first

**Decision.** Render the default view, full band, one channel. `remix 1` keeps only the first channel, so you get one panel instead of two stacked. I rejected a long-window zoom first because I do not yet know where to zoom.

```bash
sox secret.wav -n remix 1 spectrogram -o s_default.png
```

Observed image size: 944×591. I looked at the image:

- It shows music. Its energy fades out around 18.7 kHz.
- A flat line runs across all time near 15.5 kHz. A line that does not change with time is ordinary content, probably a lossy-codec ceiling from the music's source. **[Inference]**
- There are no letters.

**Ledger.**

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| H1: bytes of a picture hidden in the file | none | chunk walk: all bytes accounted for → **killed** |
| H2: picture computed from samples | not yet | needs structure with hard edges |

---

### Step 3: read the cue by number, then vary the window

**Cue by number.** I averaged the 19–22 kHz band power for each second of `secret.wav`, then printed it. The values are dB of power of raw 16-bit samples, not dBFS. This is an excerpt of the script I ran:

```python
import numpy as np, wave
x = np.frombuffer(wave.open('secret.wav').readframes(2572288),'<i2').reshape(-1,2)[:,0].astype(float)
sr, N = 44100, 2048; f = np.fft.rfftfreq(N, 1/sr); w = np.hanning(N)
for t in range(8, 38):
    seg = x[t*sr:(t+1)*sr]
    P = np.mean([abs(np.fft.rfft(seg[i*N:(i+1)*N]*w))**2 for i in range(len(seg)//N)], axis=0)
    print(t, round(10*np.log10(P[(f>=19000)&(f<22000)].mean())))
```

Observed:

| Seconds | 8–11 | 12 | 13–31 | 32 | 33–37 |
| --- | --- | --- | --- | --- | --- |
| Level (dB) | 42 | 43 | 45 | 44 | 42 |

**Reading it.** The floor steps up 3 dB for about 20 s with sharp edges, then steps back. Music does not make a clean rectangle. It is faint on the picture, and I only noticed it once I looked for it. The number is clearer than the image.

**Window sweep (observed).**

| Render | What I saw |
| --- | --- |
| 1024 (default), 0–22 kHz | music only |
| 2048, 0–22 kHz | music only, finer lines |
| 256, 2–8 kHz crop, 11–34 s | music smears into vertical blocks. In a rest near 23–24 s a faint ring-shaped glyph appears |
| 2048, 2–8 kHz crop, also tight range `-z 60 -Z -40` | dense harmonic lines, no letters |
| 4096 (`-Y 2050`), 3–7 kHz crop, 12–34 s | in rests around 20–23 s, short evenly spaced dashes. No readable text |

The 4096 row's window size is inferred from the image height, 2049 = 1 + 2¹¹. **[Inference]** sox has no frequency-range option, so I cropped rows with Pillow. Setting `-y 2049` was refused: "must be between 64 and 1200".

```
```

```mermaid
flowchart TD
  A["Chunk walk: every byte accounted for"] --> B["Render 1: default window, full band"]
  B --> C{"Hard-edged shape or rectangle?"}
  C -->|"music only"| D["Render 2-3: other windows, then band crop"]
  C -->|"faint cue"| E["Zoom: longer window on that band and time slice"]
  D --> F{"3 windows x 2 ranges: any structure?"}
  F -->|"none"| G["Stop: record bounded null, re-triage"]
  F -->|"partial, masked"| H["Ask: does the challenge supply a clean reference?"]
  E --> H
```

---

### Step 4: ledger and decision

H2 is now *supported but not confirmed*: a rectangle in time, a glyph in a rest, and dashes in rests. The stop rule did not fire, because structure exists. But the text was unreadable in every single-file render I inspected.

**The published route.** The author reports that the default resolution is too low. They rendered both files with `-X 200 -Y 2050` and subtracted the original's spectrogram image from the secret's after noting the challenge ships both files. The subtraction removes the music. [ctftime](https://ctftime.org/writeup/32286)

**Ground truth.** I checked where the payload lives by comparing against the supplied `original.wav`, which a real sweep rarely has. The text sits at roughly 4–6 kHz and about 13–33 s. My 2–8 kHz crops had the right band, and the music masked it. The writeup lists the flag as `FLAG{W3lc0m3_t0_4ud10_St3G4n0gr4pHy}`. The pixel font makes 0/O and 4/A easy to misread, so "some patience and guessing" stands.

**Cost/yield of the probes used.**

| Probe | Cost | Yield |
| --- | --- | --- |
| Chunk walk | seconds | settles "bytes in file" |
| Default render | 1 command | loud structure only |
| Window change | 1 command + ~100 s | trades time vs frequency detail |
| Band crop | 1 command + crop script | enlarges thin bands |

**Branch table.**

| Observation | Next step |
| --- | --- |
| Hard-edged shape | long-window zoom on its band |
| Faint cue only | other windows, then band crop |
| Structure, unreadable, reference supplied | subtract reference |
| Nothing after 3 windows × 2 ranges | record bounded null, re-triage |

---

### Faded Example

Two renders are still missing from the 3×2 grid: **256-sample window, full band** and **1024-sample window, 2–8 kHz crop**. Fill in the blanks.

> [!question] Faded Example
>
> 1. For the 256 full-band render, the bin width is ___ Hz and the time smear is ___ ms. What do you expect to see of the hits and of thin horizontal lines?
> 2. For the 1024 crop, what does cropping change about *what you can see* (not about the data)?
> 3. After all six, what state is the ledger in, and which branch of the table do you take for `Cassette_track_A`?

> [!check]- Answer & Why
>
> 1. $44100/256 \approx 172$ Hz bins and $256/44100 \approx 5.8$ ms. Drum hits stay sharp in time, but thin steady lines blur into wide smears. A payload built from thin tone lines would be blurred here, so this render mostly confirms the trade-off.
> 2. Cropping removes nothing from the data. It enlarges the 2–8 kHz rows so a thin band occupies more pixels. It adds reading effort, not information.
> 3. H2 is supported but unread, so the stop rule has not fired. The challenge supplies `original.wav`, so the branch is "structure, unreadable, reference supplied → subtract." Without a reference you would record a *bounded* result: structure suspected, text not recovered by six renders.

---

### Boundary Conditions & Failure Modes

- **Masking.** Loud music can bury a payload in the same band, as it did here. Quiet rests are where it shows. Pick time slices from the rests.
- **Misread ordinary content.** A flat line near 15.5 kHz or a fade near 18.7 kHz is a codec ceiling, not a payload. A line that never changes with time is not an image. Payloads have hard edges that start and stop.
- **Window mismatch.** If the strokes are shorter than $\Delta t$ they vanish, and if they sit closer than $\Delta f$ they merge. Check the arithmetic against the expected stroke size.
- **Orientation.** One writeup says its flag appeared inverted until flipped vertically and then horizontally (reported, not re-run). [github](https://0xfke.github.io/posts/AASTU-CSC-CTF-Echoes-of-Silence)
- **Default sometimes works.** An IceCTF writeup says its flag was immediately visible in a default spectrogram (reported, not re-run). Default settings are the cheapest first probe and sometimes enough, but they do not show everything. [ctftime](https://ctftime.org/writeup/3973)
- **Limits.** Six renders can miss payloads that are too short or too quiet. State the null as bounded.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A stereo WAV is sampled at 48 000 Hz. A teammate suspects a text payload at 17–21 kHz and wants a bin width of at most 25 Hz.  
> (a) What is the Nyquist ceiling, and is 21 kHz representable?  
> (b) What is the smallest power-of-two window that meets 25 Hz, and what is its time smear?  
> (c) You have a 10-minute timebox and six renders. How many seconds per render, and which two ranges would you pick?

> [!check]- Answer & Why  
> (a) Nyquist is $48000/2 = 24$ kHz, so 21 kHz is representable. (b) $N \ge 48000/25 = 1920$, so $N = 2048$, giving $\Delta f = 23.4$ Hz and $\Delta t = 2048/48000 \approx 42.7$ ms. (c) $600/6 = 100$ s each. Use the full band (0–24 kHz) and a 15–24 kHz crop, because the suspect band sits near Nyquist, where a linear axis is the right choice.

> [!question] Transfer  
> A writeup says the flag was visible immediately in a default spectrogram. Does that overturn the misconception that default settings show everything? What does it change about your sweep?

> [!check]- Answer & Why  
> No. The misconception claims defaults show *everything*, and `Cassette_track_A` is a counterexample that needs only one case. The IceCTF report fits the plan: the default render is the cheapest first probe, and when it works you stop early. Record the result in the ledger either way.

---

### Retention Anchors

**Decision triggers**

- Clean RIFF walk + audio → try a spectrogram, with a stated reason.
- Music only → change one parameter (window or range) and say why.
- Hard-edged rectangle or glyph → zoom with a longer window on that slice.
- Structure but unreadable → ask whether a clean reference exists.

**Invariants**

- $\Delta t \cdot \Delta f = 1$: sharper in one means blurrier in the other.
- The picture is computed from samples, not stored as pixels.
- A null result covers only the probes you ran.

**Error traps**

- Reading a flat 15.5 kHz line as a payload.
- Running `binwalk` after a clean chunk walk (roulette).
- Eyeballing a 3 dB step instead of measuring it.
- Concluding "nothing" after one render.

Next unit: ch05.it03 moves from the picture to the sample numbers themselves.
