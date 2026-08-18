## Audio Spectrogram and Waveform Steganography

### Overview

Audio steganography hides data either visually within a spectrogram (a frequency-vs-time representation of the audio, where an image, text, or shape is drawn directly into the frequency content) or numerically within the raw waveform samples (LSB encoding of PCM sample values, echo hiding, phase coding, or amplitude modulation). Spectrogram-based hiding is by far the most common in CTF because it produces a visually striking "aha" moment when the solver finally looks at the right representation, while waveform-domain hiding tests the same LSB-extraction instincts as image steganography, applied to audio samples instead of pixels.

**Key Points**
- Spectrogram stego requires viewing the frequency domain — nothing will be audible or visible in a normal waveform view or by simply listening
- Format matters: WAV (uncompressed PCM) preserves exact sample values for LSB techniques; MP3's lossy compression destroys naive LSB payloads the same way JPEG does for images
- Spectrogram images are typically hidden in a specific frequency band and time range — checking the full frequency range (not just the audible "interesting" portion) matters
- Sample rate and bit depth determine both frequency resolution ceiling and how much data an LSB scheme can carry

### File Identification Before Audio Stego Analysis

**Key Points**
- Confirm true format via magic bytes — a `.wav` extension on a file that's actually MP3-encoded (or vice versa) changes which techniques are viable
- Check sample rate, bit depth, and channel count — these affect both spectrogram resolution and LSB capacity calculations
- Duration and file size should be sanity-checked against expected values for the stated format/sample rate — a mismatch suggests appended or embedded data

**Tool-and-Command Cheatsheet**
```bash
file audio.wav
exiftool audio.wav
ffprobe -v quiet -print_format json -show_format -show_streams audio.wav
soxi audio.wav                       # SoX — quick sample rate/depth/channel summary
```

### Decision Tree

```mermaid
flowchart TD
    A[Audio file, metadata checked] --> B{Format is lossless WAV/FLAC?}
    B -->|No, MP3/lossy| C[Naive LSB unlikely to survive - prioritize spectrogram check]
    B -->|Yes| D{Generate full-range spectrogram first}
    C --> D
    D --> E{Visible image/text/shape in spectrogram?}
    E -->|Yes| F[Note frequency band and time range, re-render at higher resolution if needed]
    E -->|No, looks like normal audio spectrum| G{Format is lossless?}
    G -->|Yes| H[Attempt waveform LSB extraction]
    G -->|No| I[Check for appended data past audio stream end]
    F --> J[Screenshot/crop spectrogram, read visually or OCR if text]
    H --> K{LSB extraction yields structured data?}
    K -->|Yes| L[Decode payload - check own magic bytes]
    K -->|No| M[Try alternate channels: left-only, right-only, mid-side]
    M --> N{Any channel yields signal?}
    N -->|Yes| L
    N -->|No| O[Check for DTMF tones, Morse code patterns, or ultrasonic/subsonic content]
    I --> P{Extra data found after audio stream?}
    P -->|Yes| Q[Extract as separate file, re-run file identification]
    P -->|No| O
    O --> R{Pattern identified?}
    R -->|Yes| S[Decode using pattern-specific method]
    R -->|No| T[Escalate: check phase spectrogram, not just magnitude]
```

### Ordered Investigative Questions

1. **What does a full-bandwidth spectrogram show, from 0 Hz to Nyquist frequency?** — always render the complete frequency range first; hidden content is very often placed in the upper frequency bands (15-20 kHz) that are inaudible or easy to overlook if only a default/truncated view is used.
2. **Is the payload visual (an image/text drawn into the spectrogram) or is it encoded numerically in the raw samples?** — these require entirely different extraction approaches, so this determination should happen before deep-diving either path.
3. **What window size and FFT parameters produce the clearest rendering?** — a spectrogram hidden with fine detail may appear blurry or invisible at default settings; adjusting window size, overlap, and color scale can reveal content that a first pass misses.
4. **Is the format lossless?** — this gates whether waveform-domain LSB is even a viable hypothesis worth testing.
5. **Are there multiple channels (stereo), and do they carry different or complementary content?** — data is sometimes split across left/right channels, or hidden only in one channel while the other carries "cover" audio.
6. **Is there content outside typical human hearing range (below ~20 Hz or above ~20 kHz)?** — deliberately placed ultrasonic or subsonic signals are inaudible on playback but visible on a spectrogram, and are a common hiding location precisely because casual listening reveals nothing.
7. **Does the waveform contain patterns suggestive of encoded signaling** (DTMF tones, Morse code as amplitude bursts, binary-like on/off patterns)? — these decode through entirely different tools than LSB extraction.
8. **Is the file size/duration consistent with its stated sample rate and bit depth?** — inconsistency suggests appended data after the legitimate audio stream, a separate carving problem rather than a stego one.

### Tool-and-Command Cheatsheet

**Spectrogram generation and viewing**
```bash
# Sonic Visualiser (GUI) — best for interactive exploration, adjustable FFT/window/color
sonic-visualiser audio.wav

# Audacity (GUI) — Analyze > Spectrogram view, adjust window size in Track Settings
audacity audio.wav

# SoX — quick command-line spectrogram to PNG, full range
sox audio.wav -n spectrogram -o spectrogram.png

# SoX with custom parameters for higher resolution
sox audio.wav -n spectrogram -x 3000 -y 1025 -z 120 -o spectrogram_hires.png

# Python (matplotlib) — programmatic, adjustable
python3 -c "
import matplotlib.pyplot as plt
from scipy.io import wavfile
sr, data = wavfile.read('audio.wav')
if data.ndim > 1:
    data = data[:, 0]  # left channel only
plt.specgram(data, Fs=sr, NFFT=1024, noverlap=512, cmap='inferno')
plt.savefig('spectrogram_custom.png', dpi=200)
"
```

**Waveform LSB extraction**
```python
import wave
import numpy as np

with wave.open("audio.wav", "rb") as w:
    frames = w.readframes(w.getnframes())
    samples = np.frombuffer(frames, dtype=np.int16)

lsb = samples & 1
bits = "".join(str(b) for b in lsb)
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
message = "".join(chr(int(b, 2)) for b in chars if len(b) == 8)
print(message[:200])  # inspect for readable text or magic bytes
```

**Channel isolation**
```bash
ffmpeg -i audio.wav -map_channel 0.0.0 left.wav
ffmpeg -i audio.wav -map_channel 0.0.1 right.wav
sox audio.wav left.wav remix 1
sox audio.wav right.wav remix 2
```

**DTMF / tone / Morse detection**
```bash
multimon-ng -a DTMF -t wav audio.wav      # DTMF tone decoding
python3 -c "
# crude Morse-from-amplitude-envelope approach: inspect amplitude envelope peaks/gaps
from scipy.io import wavfile
import numpy as np
sr, data = wavfile.read('audio.wav')
envelope = np.abs(data)
print('Peak/silence pattern sample:', envelope[:2000:100])
"
```

**Appended-data / carving check**
```bash
binwalk audio.wav
xxd audio.wav | tail -20
```

### Example

**Example**
A WAV file plays as ordinary white-noise-like audio with nothing audible of interest.

```bash
sox audio.wav -n spectrogram -x 3000 -y 1025 -o spectrogram.png
```

Viewing `spectrogram.png` reveals readable text rendered directly into the frequency content between roughly 2 kHz and 8 kHz, spanning the first 6 seconds of the file — text that was inaudible during normal playback because it was mixed at low relative amplitude and masked by the noise floor, but stands out clearly once frequency content is plotted against time.

**Output**
```
Spectrogram reveals: flag{h1dd3n_1n_th3_fr3qu3ncy_d0m41n}
```

**[Inference]** The "white noise" cover audio in this pattern is typically generated specifically to have enough broadband energy to mask the embedded signal from a naive listen, while remaining low enough in the target frequency band that the embedded content still stands out visually once rendered — this is a deliberate authoring choice, not an accident of the encoding process.

### Spectrogram Hiding Reference

The diagram below (svg_diagram) illustrates conceptually how visual content gets embedded into a spectrogram's frequency-time plane versus a normal audio signal's spectrogram appearance.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 300">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Normal vs Stego Spectrogram (svg_diagram)</text>

  <g transform="translate(10,40)">
    <text x="0" y="0" font-family="monospace" font-size="12" fill="#333">Normal speech/music spectrogram</text>
    <rect x="0" y="10" width="320" height="110" fill="#0a0a1a" stroke="#444" />
    <text x="5" y="25" font-family="monospace" font-size="9" fill="#888">20kHz</text>
    <text x="5" y="115" font-family="monospace" font-size="9" fill="#888">0Hz</text>
    <path d="M20,90 Q40,70 60,85 T100,80 T140,95 T180,75 T220,90 T260,80 T300,88" stroke="#e07a3f" stroke-width="2" fill="none" opacity="0.8" />
    <path d="M20,60 Q40,50 60,55 T100,45 T140,58 T180,48 T220,55 T260,50 T300,52" stroke="#d9524f" stroke-width="1.5" fill="none" opacity="0.6" />
    <path d="M20,30 Q60,25 100,32 T180,28 T260,30 T300,29" stroke="#c94141" stroke-width="1" fill="none" opacity="0.4" />
    <text x="0" y="140" font-family="monospace" font-size="10" fill="#333">Energy concentrated in natural harmonic bands, smooth/organic contours</text>
  </g>

  <g transform="translate(370,40)">
    <text x="0" y="0" font-family="monospace" font-size="12" fill="#333">Stego spectrogram (payload embedded)</text>
    <rect x="0" y="10" width="320" height="110" fill="#0a0a1a" stroke="#444" />
    <text x="5" y="25" font-family="monospace" font-size="9" fill="#888">20kHz</text>
    <text x="5" y="115" font-family="monospace" font-size="9" fill="#888">0Hz</text>
    <path d="M20,90 Q40,70 60,85 T100,80 T140,95 T180,75 T220,90 T260,80 T300,88" stroke="#e07a3f" stroke-width="2" fill="none" opacity="0.5" />
    
    <rect x="40" y="35" width="8" height="20" fill="#5fd0e0" />
    <rect x="52" y="35" width="8" height="20" fill="#5fd0e0" />
    <rect x="64" y="45" width="8" height="10" fill="#5fd0e0" />
    <rect x="80" y="35" width="8" height="20" fill="#5fd0e0" />
    <rect x="92" y="35" width="20" height="6" fill="#5fd0e0" />
    <rect x="92" y="49" width="20" height="6" fill="#5fd0e0" />
    <rect x="120" y="35" width="8" height="20" fill="#5fd0e0" />
    <rect x="132" y="42" width="16" height="6" fill="#5fd0e0" />
    <rect x="160" y="35" width="8" height="20" fill="#5fd0e0" />
    <rect x="172" y="35" width="8" height="20" fill="#5fd0e0" />
    <text x="0" y="140" font-family="monospace" font-size="10" fill="#333">Sharp, geometric, non-organic block/text shapes injected into a specific band</text>
  </g>
</svg>

### Red Herrings and Misdiagnosis Traps

- **Listening only, never rendering a spectrogram** — the single most common failure mode; the entire category exists specifically because the payload is inaudible or masked, so audible inspection alone will find nothing.
- **Rendering a spectrogram at default/low resolution and missing fine detail** — insufficiently large FFT window size or low y-axis resolution can blur out text or fine image detail; if a first spectrogram pass shows "nothing," re-render at higher resolution before concluding the technique isn't in play.
- **Only checking the audible frequency range (roughly 20 Hz–20 kHz visually truncated to a "comfortable" default)** — many tools default to a viewing range that clips right where hidden content sits; explicitly verify the full range up to Nyquist frequency is being rendered.
- **Assuming MP3 files can't carry any hidden signal** — while sample-level LSB won't survive MP3 encoding, spectrogram-domain visual hiding often *does* survive lossy compression reasonably well if the embedded pattern has enough energy to persist through quantization; don't rule out spectrogram checks on lossy formats.
- **Treating background hiss/noise as "just noise" without checking** — noise floors are a common deliberate cover for both LSB and spectrogram-domain hiding; unusually structured or unusually loud noise for a given recording context is itself a signal worth investigating.

### Getting Unstuck Checklist

- Spectrogram at default settings shows nothing unusual → increase FFT window size/resolution and re-render; also explicitly extend the y-axis to full Nyquist range rather than trusting a truncated default view.
- Spectrogram is clean but file behaves suspiciously (unexpected size, metadata anomalies) → pivot to waveform LSB extraction, appended-data carving, or channel-isolation checks.
- LSB extraction on full interleaved samples yields garbage → separate channels first (left/right or mid/side) and retry LSB per-channel; also try LSB on every Nth sample rather than every sample, in case of a stride-based encoding.
- Suspect the payload is compressed or encrypted after extraction → check the extracted byte stream's own magic bytes before assuming the extraction method itself failed.
- No visual/audible/statistical anomaly found anywhere → check for ultrasonic (>20kHz) or subsonic (<20Hz) content specifically, since these ranges are easy to skip in casual analysis but simple to render explicitly.
- All standard approaches exhausted → re-examine challenge framing and filename for hints about a non-standard technique (DTMF, Morse, phase coding) that requires a fundamentally different tool than spectrogram/LSB analysis.

### Related Topics

- **Steganography — Image LSB and Bit Plane Analysis** (shared conceptual foundation for waveform-domain LSB)
- **Steganography — Polyglot Files** (when the audio file itself dual-parses as another format)
- **Forensics — File Carving and Signature Recovery** (appended data after the audio stream)
- **Cryptography — Encoding Chains** (when extracted payload requires further decoding beyond raw extraction)
- **Forensics — Metadata Extraction and Analysis** (cross-reference for tool-signature or authoring clues before deep spectrogram work)