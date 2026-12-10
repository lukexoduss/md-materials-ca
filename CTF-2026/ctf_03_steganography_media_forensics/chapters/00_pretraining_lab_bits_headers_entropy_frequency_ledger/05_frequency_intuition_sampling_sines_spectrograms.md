## Frequency Intuition: Sampling, Sines, Spectrograms

### Advance Organizer

**Where this sits.** You already know that audio is a list of amplitude numbers taken at regular moments (CTF01 and Chapter 0). This unit adds the *frequency lens*: a way to ask "how much of each pitch is in this slice of sound?" The waveform can't answer that, because it adds all the pitches into one wiggly line.

**What problem it solves.** In a media-forensics sweep, an audio file needs a reason-backed step that exposes structure the waveform hides. The spectrogram is that step. By the end you will be able to say *why* it is in the sweep, *what* its axes mean, and *what range* it can possibly cover.

**The audio sweep so far, with the reason for each step:**

| Order | Step | Reason it runs now |
| --- | --- | --- |
| 1 | Confirm it is a WAV by its magic bytes (`RIFF....WAVE`) | Cheap, and every later step assumes the format. |
| 2 | Read the sample rate from the header | It sets the top of the frequency axis (this unit). |
| 3 | Render a spectrogram at two window sizes | The waveform can't separate pitches; listening can't read shapes. |

The general ordering rule for any file type is not taught here. The next unit formalizes how you write these reasons down.

**Timebox: 30 minutes** (10 predict and read, 10 run the scripts, 10 exit check). **Stop and re-check axis units if** your predicted line positions are off by more than a factor of 2 from the confirmed ones. Hz versus kHz, bin index versus Hz, and axis maximum versus sample rate are the usual culprits.

---

> [!question] Entry Prediction  
> A script builds 2 seconds of audio at **8000 samples per second** by adding two sine waves. A sine wave is a smooth up-and-down wiggle. Its *frequency*, in hertz (Hz), is wiggles per second. One wave wiggles 1000 times per second, the other 3000 times per second.
>
> You will view the result as a **spectrogram**: time runs left to right, frequency runs bottom to top. On paper, commit to: **(a)** where each line sits on the vertical axis, in Hz; **(b)** the highest frequency that vertical axis can possibly show; **(c)** whether the lines are horizontal, vertical, or diagonal. If you can't guess (b), write "unknown".

> [!check]- Answer & Why  
> **(a)** 1000 Hz and 3000 Hz. A spectrogram's vertical position *is* frequency, so each steady tone sits at its own height.  
> **(b)** 4000 Hz, which is half the sample rate. You will see why below.  
> **(c)** Horizontal. A tone that doesn't change pitch stays at the same height for as long as it plays.  
> If (a) or (c) were wrong by more than 2×, you probably read the vertical axis as time or as a bin number. Re-read the axis labels before going on.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: filming a pendulum

Film a swinging pendulum with a camera that takes 8 frames per second. Each frame is one *sample*. If the pendulum swings 1 time per second, the film shows it swinging 1 time per second. Now speed it up to 7 swings per second. The film *looks like* a slow swing in the opposite direction. The camera does not have enough frames per swing to tell the two apart. The same thing happens to sound.

#### Representational: the same 8 samples, two different pitches

Here are the sample values (rounded) of a sine at 1 Hz and at 7 Hz, both sampled 8 times per second. This is plain arithmetic, not tool output.

| sample $n$ | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 Hz | 0 | 0.71 | 1 | 0.71 | 0 | −0.71 | −1 | −0.71 |
| 7 Hz | 0 | −0.71 | −1 | −0.71 | 0 | 0.71 | 1 | 0.71 |

The 7 Hz row is the 1 Hz row with every sign flipped. The same magnitudes in the same places mean a magnitude-only frequency view cannot tell them apart.

#### Abstract: three rules

1. **A signal is a sum of sines.** Any sound is $x[n]=\sum_k A_k \sin(2\pi f_k n / sr)$, where $A_k$ is how strong tone $k$ is, $f_k$ its frequency, and $sr$ the sample rate. An **FFT** (fast Fourier transform) is a routine that takes a block of samples and reports each $A_k$.
2. **Nyquist ceiling.** Frequencies from 0 up to $sr/2$ can be represented. Anything higher *folds back*: $f_{\text{apparent}} = |f - sr\cdot\mathrm{round}(f/sr)|$.
3. **Spectrogram.** Slice the samples into short windows of $N$ samples. FFT each slice to get one column. Put columns side by side: x is the slice's time, y is frequency, brightness is energy (how large that frequency's reported strength is).

#### Worked example (every step, with the reason)

*Question: a pure 5000 Hz tone is stored at $sr = 8000$. Where does it show up?*

1. Ceiling: $sr/2 = 4000$ Hz. Since $5000 > 4000$, the file cannot hold 5000 Hz as 5000 Hz.
2. Nearest multiple of the sample rate: $5000/8000 = 0.625$ rounds to 1, so subtract 8000.
3. Apparent frequency: $|5000 - 8000| = 3000$ Hz.
4. Confirm against the observed run below: `true 5000 Hz sampled at 8000 -> appears at 3000.0 Hz`. ✔

> [!question] Faded example  
> Same method, steps 2–4 left to you: a pure **6500 Hz** tone stored at $sr = 8000$. Where does it show up?

> [!check]- Answer & Why  
> $6500 > 4000$, so it folds. $6500/8000 = 0.8125$ rounds to 1, so $|6500 - 8000| = 1500$ Hz. (Derived by the rule, not run.) The key move is subtracting from the *nearest* multiple of $sr$, not just "subtract 4000".

---

### First-Principles Mechanism & Misconceptions

#### The causal chain

```mermaid
flowchart LR
  A["WAV file: header (sample rate) + sample values"] --> B["Take N samples (one window)"]
  B --> C["FFT: how much of each frequency is in this window"]
  C --> D["One column: rows = frequency bins, brightness = strength"]
  D --> E["Slide window forward and repeat"]
  E --> B
  D --> F["Columns side by side = the spectrogram"]
  G["YOUR choices: N, overlap, axis range, brightness scale"] --> B
  G --> F
```

**Why the ceiling is $sr/2$.** To tell a wiggle's rate, you need at least 2 samples per wiggle, one near each swing direction. A wiggle faster than that has many candidate rates that produce identical samples (the 1 Hz and 7 Hz table). The file stores only the samples, so the extra rates are lost.

**Why the axis has a limit you can read off the header.** In a standard 44-byte WAV header, the sample rate sits at offset 24 (0x18), as a little-endian 32-bit integer. Here is the real header of the file this unit generates (hexdump from my run):

```
00000010: 1000 0000 0100 0100 401f 0000 803e 0000
```

Bytes 0x18–0x1B are `40 1f 00 00`. Little-endian reads that as `0x00001f40` = **8000** ✔. The next field, `80 3e 00 00` = `0x3e80` = 16000, is bytes per second (8000 × 2 bytes per sample). So the sample rate is a fixed-offset field you can read in a hexdump, and it tells you the ceiling before you open any viewer.

**The 30 kHz question.** At $sr = 44100$ the ceiling is 22050 Hz. A "30 kHz" tone synthesized directly into the samples has $30000 > 22050$, so it folds: $|30000 - 44100| = 14100$ Hz. The observed run below confirms it.

#### Observed: folding and window size (real output)

Environment for all outputs: Ubuntu 24.04.5 sandbox, Python 3.12.3, NumPy 2.5.4, SciPy 1.18.1, Matplotlib 3.11.2 (see the Docker note below for the Debian equivalent).

```
true  3000 Hz sampled at 8000 -> appears at  3000.0 Hz
true  3900 Hz sampled at 8000 -> appears at  3900.0 Hz
true  4100 Hz sampled at 8000 -> appears at  3900.0 Hz
true  5000 Hz sampled at 8000 -> appears at  3000.0 Hz
true  7000 Hz sampled at 8000 -> appears at  1000.0 Hz
true 30000 Hz sampled at 44100 -> appears at 14100.0 Hz
window N=  256 (  32.0 ms)  bin width= 31.250 Hz  lines seen=1  at [1000.0]
window N= 1024 ( 128.0 ms)  bin width=  7.812 Hz  lines seen=2  at [1000.0, 1023.4]
window N= 4096 ( 512.0 ms)  bin width=  1.953 Hz  lines seen=2  at [1000.0, 1019.5]
```

The window rows used two tones 20 Hz apart (1000 Hz and 1020 Hz). **Bin width** (the frequency gap between neighboring rows) is $\Delta f = sr/N$. Window duration is $N/sr$.

---

#### Misconception 1: "A spectrogram is an image stored in the file"

> [!question] Predict  
> You render the *same* WAV twice, once with $N=256$ and once with $N=4096$. Are the two PNGs pixel-identical? Does the WAV change?

> [!check]- Answer & Why  
> The PNGs differ; the WAV does not. See the refutation below. The picture is computed from the samples using your settings, so changing the settings changes the picture.

**Refute (observed).** I rendered `twotone.wav` at both sizes with the script in the next section. Output: `identical pixels: False`, and `cmp twotone.wav twotone.wav` plus the unchanged `sha256` (`d4504d50…ed64c` in my environment) show rendering never touched the file. In the table above, the *same* samples gave 1 visible line at $N=256$ and 2 lines at $N=1024$. Different windows, different picture, same bytes.

**Repair.** The file stores samples only. A "hidden picture in the spectrogram" exists because someone *computed samples* whose spectrogram, at suitable settings, draws that picture. Aphex Twin's "Windowlicker" (1999) is widely cited as an example of this idea [Unverified: I did not render it here]. The forensic consequence is that a picture can be invisible at default settings, so you vary the window and the axis range before concluding anything.

#### Misconception 2: "A higher sampling rate means louder or clearer audio"

> [!question] Predict  
> You re-save a file at a higher sample rate. What did the number actually change: how loud it is, how detailed it sounds, or something else?

> [!check]- Answer & Why  
> It changes the *ceiling* ($sr/2$) and how many samples are taken per second. Loudness lives in the sample *values*, such as the `0.5 *` in the script, not in $sr$. A rate above what the content needs just adds empty headroom. In the 44100 run, content above 22050 Hz still cannot exist; a higher $sr$ would raise that ceiling and nothing else.

---

### Contrasting Cases

#### Run it yourself (provided code; you edit numbers, not write code)

**Base image:** `debian:bookworm-slim`. **Packages:** `python3-numpy python3-scipy python3-matplotlib`. Pin the image by digest and record versions in your transcript. I have not verified Debian's exact package versions, so capture them yourself.

```bash
docker run --rm -it -v "$PWD/lab:/lab" debian:bookworm-slim bash
# inside the container:
apt-get update && apt-get install -y --no-install-recommends \
    python3-numpy python3-scipy python3-matplotlib
dpkg-query -W python3-numpy python3-scipy python3-matplotlib   # paste into transcript
cd /lab && python3 twotone.py
```

`twotone.wav` is *generated*, so it lives in the writable `/lab`. For a real downloaded challenge file, mount it read-only (`-v "$PWD/evidence:/evidence:ro"`) and run `sha256sum` before and after, as in your lab setup.

**`twotone.py`** (observed output below it, from my sandbox):

```python
import numpy as np, wave
SR, DUR = 8000, 2.0
t = np.arange(int(SR * DUR)) / SR                 # seconds, one entry per sample
x = 0.5*np.sin(2*np.pi*1000*t) + 0.5*np.sin(2*np.pi*3000*t)   # two tones added
pcm = np.int16(x * 20000)                          # to 16-bit integers
with wave.open("twotone.wav", "wb") as w:
    w.setnchannels(1); w.setsampwidth(2); w.setframerate(SR)
    w.writeframes(pcm.tobytes())
spec  = np.abs(np.fft.rfft(x))                     # strength per frequency bin
freqs = np.fft.rfftfreq(len(x), d=1/SR)            # bin centres in Hz
print("sample rate      :", SR, "Hz")
print("highest freq bin :", freqs[-1], "Hz   (= SR/2, the Nyquist ceiling)")
print("two strongest bins:", np.sort(freqs[np.argsort(spec)[-2:]]), "Hz")
```

```
sample rate      : 8000 Hz
highest freq bin : 4000.0 Hz   (= SR/2, the Nyquist ceiling)
two strongest bins: [1000. 3000.] Hz
```

My `twotone.wav` was 32044 bytes with sha256 `d4504d501f7f9d0141c3c8a3f2250e5f3e8de0f89335bb1ccc77c184577ed64c`. Your hash may differ across NumPy builds (floating-point sine details), so record your own. The printed frequencies are deterministic.

**`render.py`** (free equivalent of a viewer GUI; run as `python3 render.py twotone.wav 256 spec_256.png`):

```python
import sys, wave, numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
path, nfft, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
with wave.open(path, "rb") as w:
    sr = w.getframerate()
    x  = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(float)
fig, ax = plt.subplots(figsize=(6, 3))
ax.specgram(x, NFFT=nfft, Fs=sr, noverlap=nfft//2)
ax.set_xlabel("time (s)"); ax.set_ylabel("frequency (Hz)")
ax.set_ylim(0, sr/2)            # whole range, up to the Nyquist ceiling
fig.savefig(out, dpi=100); print("wrote", out, "sr =", sr, "Hz, y-axis 0 ..", sr/2)
```

Observed: `wrote spec_256.png sr = 8000 Hz, y-axis 0 .. 4000.0`. Sonic Visualiser and Audacity (both free) draw the same kind of picture interactively. Set their maximum frequency to $sr/2$ and vary the window size, as with `ax.set_ylim` and `NFFT` above.

#### Case B: the time axis (observed)

A 1000 Hz tone for the whole 2 s; a 3000 Hz tone that switches on at $t = 1.0$ s. Using `scipy.signal.spectrogram` with 1024-sample windows and 50% overlap:

```
S shape (freq rows, time columns): (513, 30)
freq axis: 0 .. 4000 Hz in steps of 7.812 Hz
time axis: 0.064 .. 1.920 s in steps of 0.064 s
 time(s)  brightness@1000Hz  brightness@3000Hz
  0.064               0.2               0.0
  0.640               0.2               0.0
  1.024               0.2               0.1
  1.216               0.2               0.2
  1.792               0.2               0.2
```

(Brightness is in SciPy's own scale; compare ratios only.) The 3000 Hz line begins mid-way: 0.0 before 1 s, 0.1 in the window straddling the switch-on at 1.024 s, 0.2 afterwards. That half-bright column is a window that contains half silence and half tone.

#### Side by side

|  | **Case A:** two steady tones (this unit's file) | **Case B:** tone starts at 1 s | **Case C:** text drawn in the spectrogram (public CTFs) | **Non-example:** message in sample low bits |
| --- | --- | --- | --- | --- |
| What you see | 2 horizontal lines at 1000 and 3000 Hz | One full-length line, one starting at 1 s | A readable shape across frequency and time | No distinct lines [Inference] |
| Carrier | Chosen frequencies | Chosen frequencies and times | Frequencies and times arranged as a picture | Bit 0 of each sample (it02's bit plane) |
| Right lens | Spectrogram | Spectrogram | Spectrogram, plus window and range changes | Bit-plane extraction |
| Why | Energy is concentrated at those pitches | Same | The creator computed the samples to draw it | Flipping bit 0 changes each sample by at most 1 level out of 65536: tiny energy spread across all frequencies, not at chosen pitches [Inference, not measured] |

**Real, retired challenges for Case C** (I did not download the audio files; these points come from the public write-ups):

- DEADFACE CTF 2021, "VOicE" (Steganography). The write-up opens the WAV in Sonic Visualiser, adds a spectrogram for all channels, zooms in, and reads the flag off the picture. [ctftime](https://ctftime.org/writeup/31025)
- GCTF 2023, "Frequency". Listening gave only an odd "alien" sound and the waveform gave nothing useful; the spectrogram view showed the hidden text. [gitbook](https://encient.gitbook.io/ctf-writeups-and-notes/ctf-writeup/gctf-2023/frequency)
- BackdoorCTF 2023, "Sonic Hide and Seek" (the failed-path lesson). The spectrogram revealed only the first part of the flag, a striped pattern pointed to SSTV for the second part, and the author needed a different tool, DeepSound, for the third. One probe did not finish the job, so the spectrogram is one step in a sweep, not the whole sweep. [ctftime](https://ctftime.org/writeup/38368)

> [!question] Discrimination  
> A WAV sounds like harsh static. Its header reports 44100 Hz. In a spectrogram with the axis set to its default top, you see nothing. Name one *reason-backed* change to make before concluding there is nothing there.

> [!check]- Answer & Why  
> Raise the axis top to $sr/2 = 22050$ Hz and vary the window size. A tone-based payload can sit anywhere up to the ceiling, and a viewer's default range or window may hide it. The ceiling comes from the header (Step 2 of the sweep), and the window sizes follow from the misconception above: the picture is computed, so the settings are yours.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In your own words: why can a 44.1 kHz WAV not hold 30 kHz content, and where would a 30 kHz tone appear if someone wrote it directly into the samples?

> [!check]- Answer & Why  
> The ceiling is $sr/2 = 22050$ Hz, because you need at least 2 samples per wiggle to tell a wiggle's rate. A 30 kHz tone folds to $|30000 - 44100| = 14100$ Hz, confirmed in the observed run. The file stores only samples, so the 30 kHz identity is not recoverable.

> [!question] Discrimination  
> A header's bytes at offset 24 are `22 56 00 00`. Which of a 9 kHz, 12 kHz, and 15 kHz tone can this file hold as itself, and what happens to the others?

> [!check]- Answer & Why  
> Little-endian `0x00005622` = 22050 Hz, so the ceiling is 11025 Hz. 9 kHz fits. 12 kHz folds to $|12000 - 22050| = 10050$ Hz and 15 kHz folds to $|15000 - 22050| = 7050$ Hz (derived by the rule, not run). The trap is forgetting that bytes are read right-to-left for the number: `22 56` is `0x5622`, not `0x2256`.

> [!question] Novel transfer  
> Two tones at 2000 Hz and 2030 Hz, $sr = 16000$. You choose $N$ from 128, 512, 2048, or 8192. Which let you see two separate lines, and what do you lose with the largest?

> [!check]- Answer & Why  
> Bin widths are $16000/N$: 125, 31.25, 7.8, and 1.95 Hz. From the observed table, a 7.8 Hz bin separated tones 20 Hz apart while a 31 Hz bin did not. So 2048 and 8192 separate 30 Hz spacing; 512 is borderline at best (derived from that table, not run). With $N = 8192$ each column covers $8192/16000 = 0.512$ s, which smears quick on/off events in time. That is the cost of fine frequency resolution.

> [!question] Spiral link: bit planes (ch00.it02)  
> An audio file's 16-bit samples hide a message in their lowest bit, as with the bit planes you produced in it02 (`(x >> k) & 1` with $k=0$). Would a spectrogram show it? What lens would you use instead, and what packing question from it02 still applies?

> [!check]- Answer & Why  
> Probably not [Inference]. Changing bit 0 shifts each sample by at most 1 level out of 65536, so any energy is tiny and spread out, not concentrated at chosen frequencies. Use the time-domain lens: take `x & 1` per sample, then pack the bits into bytes. The it02 question of MSB-first versus LSB-first packing still decides whether the bytes come out readable. The carrier determines the lens, and that is the decision this unit contributes to the sweep.

---

### Retention Anchors

**Primitives**

- Sine wave: smooth wiggle; frequency in Hz = wiggles per second. A signal is a sum of sines; an FFT reports how much of each.
- Sample rate $sr$ sits in the header (offset 24, little-endian); ceiling = $sr/2$.
- Spectrogram: columns of FFTs of short windows; x = time, y = frequency, brightness = energy.
- Bin width = $sr/N$; window duration = $N/sr$.

**Causal edges**

- Need ≥ 2 samples per wiggle → ceiling $sr/2$ → anything higher folds to $|f - sr\cdot\mathrm{round}(f/sr)|$ (30 kHz at 44.1 kHz → 14.1 kHz).
- The spectrogram is computed from the samples with your settings → changing $N$ changes the picture, never the file.
- Larger $N$ → finer frequency resolution, coarser time resolution.
- The carrier decides the lens: chosen tones and shapes → spectrogram; low bits → bit planes.

**Refuted misconceptions**

- "A spectrogram is an image stored in the file." Killed by `identical pixels: False` with an unchanged WAV hash.
- "A higher sampling rate means louder or clearer audio." It raises the ceiling and the sample count; loudness is in the sample values.

**Stop and re-triage if:** your predicted line positions are off by more than 2× from the confirmed ones. Recheck axis units first.
