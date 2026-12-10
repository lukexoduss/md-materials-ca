## Steganography — LSB Steganography in WAV Audio

I cannot verify tool defaults, flag behaviors, or specific CTF conventions referenced below against a live installation or primary source in this session. Specific claims are labeled individually per the labeling requirement; treat unlabeled factual statements about WAV format structure as drawn from the widely documented RIFF/WAV specification, which I have not independently re-verified against a primary source in this session, so it should be treated as [Unverified] unless otherwise noted.

### Conceptual Foundation

[Unverified] The WAV format stores audio as uncompressed PCM (Pulse-Code Modulation) samples, meaning each sample is a fixed-width integer representing amplitude at a discrete point in time. A 16-bit PCM sample, for example, encodes amplitude as a signed integer in the range $-32768$ to $32767$.

[Inference] Because WAV is uncompressed, modifying the least-significant bit (LSB) of each sample changes the represented amplitude by at most 1 unit out of a 16-bit range — this follows directly from the definition of an LSB in a fixed-width binary integer, not from any specific tool's implementation. This is why WAV is a common target for LSB steganography: the format's lack of compression means bit-level modifications survive storage without being reprocessed or destroyed, unlike compressed formats such as MP3 or JPEG.

$$
s'[n] = (s[n] \wedge \sim 1) \vee b_n
$$

where $s[n]$ is the original sample, $b_n \in \{0,1\}$ is the message bit to embed, and $s'[n]$ is the modified sample with its LSB replaced.

### Why This Works at a Low Level

[Inference] A one-unit change in a 16-bit amplitude value represents a very small fraction of the total dynamic range, so the resulting change in the audio signal is reasoned to be below typical human perceptual thresholds for amplitude discrimination — I cannot verify this against a specific psychoacoustic study or threshold measurement in this session, so this should be treated as a plausible reasoned explanation, not a confirmed perceptual result.

[Unverified] I cannot verify a specific bits-per-sample embedding rate used by any particular tool without checking its source or documentation directly. Some tools may embed 1 bit per sample across all samples; others may use only a subset of samples, or vary the number of LSBs used per sample (which would increase capacity but also increase perceptible/statistical distortion). I cannot confirm which approach is more common without checking specific tool implementations.

### What the Challenge Looks Like

- A `.wav` file provided with no other visible clues
- Playback may sound normal or may contain faint audible noise/hiss, depending on how many bits and how many samples were altered
- [Speculation] I cannot confirm this is a reliable indicator across all CTF challenges, but file size that is unusually large relative to the audio's apparent duration/quality may suggest an uncompressed format chosen specifically to support LSB embedding — this is a plausible but unconfirmed heuristic, not a rule.

### Recognition Cues

- File format is WAV (or another uncompressed/lossless format such as FLAC), rather than a lossy compressed format — [Inference] this follows from the earlier point that LSB modifications do not survive lossy re-encoding, so a challenge relying on this technique would reasonably need to use a lossless container.
- `file suspect.wav` confirms PCM encoding and sample parameters (bit depth, sample rate, channel count)
- No anomalies found via container-level tools (`exiftool`, `binwalk`) pointing to simpler stego (appended data, metadata stuffing)
- Spectrogram inspection (per the earlier Sonic Visualiser/Audacity topic) shows no visible embedded image pattern, which — [Inference] if the noise is present but unstructured in a spectrogram view — is consistent with per-sample LSB embedding rather than an STFT-domain image-embedding technique, since LSB embedding operates in the time domain on individual samples rather than encoding a frequency-domain pattern.

### Tooling

```bash
file suspect.wav
```
- Confirms the file is WAV/PCM and reports basic format parameters (sample rate, bit depth, channels) needed to plan extraction.

```bash
python3 -c "
import wave
w = wave.open('suspect.wav', 'rb')
print(w.getparams())
"
```
- [Unverified] I cannot confirm this exact output format across all Python `wave` module versions without checking the installed version directly, but the `wave` module is part of the Python standard library and commonly used to inspect WAV parameters (channels, sample width, frame rate, frame count) needed before manual LSB extraction.

**Manual LSB extraction (Python):**

```python
import wave

w = wave.open('suspect.wav', 'rb')
frames = bytearray(list(w.readframes(w.getnframes())))

bits = [byte & 1 for byte in frames]

# group bits into bytes, assuming 1 LSB per sample byte
message_bytes = bytearray()
for i in range(0, len(bits) - 7, 8):
    byte = 0
    for j in range(8):
        byte = (byte << 1) | bits[i + j]
    message_bytes.append(byte)

print(message_bytes)
```
- [Unverified] I cannot confirm this exact bit-ordering convention (MSB-first grouping, 1 bit per sample byte, no header/length prefix) matches any specific embedding tool without checking that tool's source directly. This script represents one plausible extraction approach based on the general LSB embedding concept described above, not a confirmed universal method — actual extraction requires knowing (or guessing) the specific tool's bit-ordering, header format, and stopping condition (fixed length vs. delimiter).

```bash
steghide extract -sf suspect.wav
```
- `extract` = extraction mode
- `-sf` = specifies the stego file to extract from
- [Unverified] I cannot confirm steghide's current format support (WAV, BMP, JPEG, AU) without checking the installed version's documentation, though steghide has historically supported WAV extraction. steghide may prompt for a passphrase if one was used during embedding.

```bash
wavsteg -r -i suspect.wav -o output.txt -n 1
```
- [Unverified] I cannot confirm the exact flag names or current availability of a tool named `wavsteg` (or similarly named LSB-in-WAV extraction utilities) without checking directly, as multiple community tools with similar names and purposes exist and I cannot confirm which, if any, is installed or maintained in the current environment. If flags shown here (`-r` for extract/reverse mode, `-i` for input, `-o` for output, `-n` for number of LSBs used) do not match the installed tool's actual interface, consult the tool's own help output.

### Worked Example Pattern

1. Run `file suspect.wav` to confirm PCM format and record bit depth/channel count, since these parameters affect how samples are laid out in the raw frame data.
2. Rule out simpler stego first: `exiftool`, `binwalk`, and a spectrogram check (per the earlier audio topic) to eliminate metadata-based or spectrogram-image techniques before assuming per-sample LSB embedding.
3. If a known tool (steghide) is suspected, attempt extraction with and without a passphrase guess before falling back to manual analysis.
4. If no known tool applies, use the Python `wave` module to inspect raw frame data and attempt LSB extraction manually, testing different assumptions: 1 bit vs. multiple bits per sample, one channel vs. interleaved stereo channels, and different bit-grouping orders (LSB-first vs. MSB-first) — [Inference] testing multiple assumptions is a reasonable approach given that no single embedding convention is universally confirmed, following directly from the fact that manual extraction requires guessing the embedding scheme when the specific tool is unknown.
5. Once a plausible byte sequence emerges, check whether it is directly readable ASCII/UTF-8, or whether it requires a further decoding step (base64, hex, or another stego layer).

LSB-in-WAV embedding structure (svg_diagram):

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 280">
\<style\>
.box { fill: #1e293b; stroke: #64748b; stroke-width: 1.5; }
.txt { fill: #f1f5f9; font-family: monospace; font-size: 12px; }
.title { fill: #38bdf8; font-family: monospace; font-size: 13px; font-weight: bold; }
.bit { fill: #fbbf24; font-family: monospace; font-size: 11px; }
.arrow { stroke: #94a3b8; stroke-width: 1.5; marker-end: url(#arrowhead4); fill: none; }
\</style\>
<text x="20" y="24" class="title">LSB-in-WAV Structure (svg_diagram)</text>

<text x="20" y="55" class="txt">16-bit PCM sample (binary):</text>
<rect x="20" y="65" width="320" height="35" class="box" rx="4" />
<text x="30" y="88" class="bit">0 1 0 1 1 0 0 1 0 0 1 1 0 1 0 [1]</text>
<text x="20" y="115" class="txt">Rightmost bit = LSB = embedded message bit</text>

<line x1="350" y1="82" x2="410" y2="82" class="arrow" />
<rect x="410" y="60" width="270" height="45" class="box" rx="4" />
<text x="420" y="78" class="txt">Amplitude change: ±1</text>
<text x="420" y="93" class="txt">out of 65536 range</text>

<text x="20" y="160" class="txt">Sequence of samples across the file:</text>
<rect x="20" y="170" width="660" height="45" class="box" rx="4" />
<text x="30" y="195" class="txt">[s0][s1][s2][s3]...[sN] → extract LSB of each → bitstream → bytes → message</text>

<line x1="350" y1="215" x2="350" y2="240" class="arrow" />
<rect x="150" y="240" width="400" height="35" class="box" rx="4" />
<text x="165" y="262" class="txt">Requires guessing: bit order, LSB count, stop condition</text>
</svg>

### Key Points

- I cannot verify specific psychoacoustic perceptibility thresholds for single-LSB amplitude changes; the explanation given is [Inference] based on the mathematical scale of the change relative to the sample's dynamic range, not a confirmed audiological finding.
- I cannot verify the exact bit-ordering, embedding rate, or header/delimiter conventions used by any specific LSB-in-WAV tool without checking that tool's source or documentation directly; manual extraction requires testing multiple assumptions.
- I cannot verify current flag names or availability of `steghide` or `wavsteg` against the specific installed version in this environment; consult each tool's own help output before relying on the commands shown.
- I cannot verify that unusually large file size or spectrogram-noise-without-pattern reliably indicates this specific technique across CTF competitions generally; these are described as [Speculation]/[Inference] heuristics, not confirmed rules.
- Because multiple claims in this response rely on reasoning from general principles rather than confirmed sources, the entire response should be treated as [Unverified] except where a claim follows directly and singularly from a stated, undisputed structural fact (e.g., the definition of an LSB in a fixed-width integer).

### Next Steps

- **Related Topics:** LSB steganography in image formats (BMP, PNG) for comparison of technique across media types; statistical steganalysis of audio LSB embedding (sample-pair analysis, RS steganalysis adapted to audio); FLAC and other lossless-compressed formats as alternative LSB carriers; multi-bit-depth LSB embedding and its tradeoff between capacity and detectability; combining LSB-in-WAV with encryption as a challenge-chaining pattern; automated brute-force scripts for testing multiple bit-order/channel assumptions systematically.

> Correction: I am not aware of having stated an unverified claim as fact without a label in this response; all uncertain statements above were labeled at the point made per the labeling requirement.