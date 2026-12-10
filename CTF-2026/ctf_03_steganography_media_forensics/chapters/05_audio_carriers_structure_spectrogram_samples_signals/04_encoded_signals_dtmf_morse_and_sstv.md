## Encoded Signals: DTMF, Morse, and SSTV

### Advance Organizer

**Position.** Chapter 5 (audio carriers), unit 4 of 8. You can already read a spectrogram (ch05.it02: time on x, frequency on y, brightness as energy). This unit adds three *encodings*: signals a person deliberately generated so a machine can read them.

**Problem solved.** The roulette habit is to run `multimon-ng`, then a web decoder, then Audacity, and hope something prints. Here you recognise the encoding from its spectrogram shape first, then run one decoder with a stated reason.

**Concepts introduced (3):**

- **DTMF dual-tone pairs:** each keypad symbol is two sine waves played at once, one from a low "row" group and one from a high "column" group.
- **On-off keying (OOK) and Morse timing:** one tone is switched on and off; the *durations* carry the data.
- **SSTV line-scan structure:** an image sent as sound, one scan line at a time, with brightness encoded as pitch.

**Timebox for a novice: 20 minutes** for the whole procedure. **Stop and re-triage if** the spectrogram matches none of the three signatures below.

**Refresher (ch05.it02).** A spectrogram plots energy by time and frequency, so a steady tone is a horizontal line. A sampled recording can only represent frequencies up to half its sample rate (the Nyquist ceiling).

> [!question] Entry Prediction  
> A WAV is 30 s long, mono, 44.1 kHz. You see short bursts of beeps. In the spectrogram, each burst shows **two** horizontal lines at the same time, one near 0.7–0.9 kHz and one near 1.2–1.7 kHz. Before reading on, predict (a) whether this is noise and (b) how many distinct burst "shapes" you would need to carry 16 different symbols.
>
> > [!check]- Answer & Why  
> > (a) Not noise. Noise fills a *band* of frequencies with no stable lines. Two narrow, stable lines per burst means two deliberately generated sine waves. (b) With one line from a group of 4 low frequencies and one from a group of 4 high frequencies, there are $4 \times 4 = 16$ combinations. That is exactly one hex digit ($2^4 = 16$) per burst. This is the structure we verify below.

### Concrete-to-Abstract Model

**Concrete case.** I ran this on a real retired challenge: **BSidesSF 2022 CTF, "dual-type-multi-format"** (forensics). The public writeup is ctftime.org/writeup/34408 and the file is `hello.webp` from github.com/danieltaylor/ctf-writeups (`bsidessf-22/dual-type-multi-format/`).

**Environment (observed).** Ubuntu 24.04.5 container, `multimon-ng 1.3.0+dfsg-1` and `sox 14.4.2+git20190427-4build4` via `apt-get install -y multimon-ng sox`. On a pinned Debian or Kali image, use the same package names and pin the version printed by `apt-cache policy multimon-ng`. [Unverified] that Debian or Kali ship the same versions. Mount the evidence read-only and `sha256sum` it before and after, as in ch00.

```bash
curl -sSL -o hello.webp https://github.com/danieltaylor/ctf-writeups/raw/main/bsidessf-22/dual-type-multi-format/hello.webp
sha256sum hello.webp
# observed: 005c0e9309f6803823eecfdf1af9a481e81ad69fbf00d0c62b40f6a78f9618a0  hello.webp
file hello.webp
# observed: RIFF (little-endian) data, Web/P image, VP8 encoding, 680x540, ...
```

**Getting to the audio (revision, not new).** The WebP header says its `VP8`  chunk has length `ee3b 0000`, which is little-endian `0x3bee`. The chunk data starts at offset `0x14`, and `0x14 + 0x3bee = 0x3c02`. `xxd -s 0x3bf0 -l 64 hello.webp` shows `RIFF....WAVEfmt` starting exactly at `0x3c02`. The embedded WAV declares `0x00286014 = 2,646,036` bytes. Then $2{,}646{,}036 + 8 + 15{,}362 = 2{,}661{,}406$, the whole file size.

```bash
dd if=hello.webp of=carved.wav bs=1 skip=$((0x3c02)) status=none
file carved.wav
# observed: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 44100 Hz
soxi carved.wav | grep -E "Sample Rate|Duration"
# observed: Sample Rate : 44100 / Duration : 00:00:30.00 = 1323000 samples
```

**Three signatures (the decision).** Pick the row that matches *before* you choose a decoder.

|  | DTMF | Morse (OOK) | SSTV |
| --- | --- | --- | --- |
| Spectrogram | Two lines at once per burst, from two fixed groups | One line, switched on and off | Continuous wavering band 1.5–2.3 kHz, repeating 1.2 kHz dips |
| Timing | Equal-length bursts, equal gaps | Two burst lengths, ratio 1:3 | Long: minutes, not seconds |
| Carries | One of 16 symbols per burst | Letters from burst length and gap length | One image line per repeat |

```mermaid
flowchart TD
  A[Spectrogram of suspect audio] --> B{Lines per burst?}
  B -- two at once --> C{Matches 697-941 Hz plus 1209-1633 Hz?}
  C -- yes --> D[DTMF: multimon-ng -a DTMF]
  C -- no --> X[Re-triage]
  B -- one, on/off --> E{Two burst lengths, ratio about 1:3?}
  E -- yes --> F[OOK Morse: multimon-ng -a MORSE_CW]
  E -- no --> X
  B -- continuous band, minutes long --> G{1200 Hz pulse repeats each line?}
  G -- yes --> H[SSTV: file-based decoder]
  G -- no --> X
```

**Invariant:** the *shape* of the spectrogram picks the decoder. The decoder never picks the interpretation of the signal.

### Worked → Faded Practice + Misconception Repair

**Step 1: look first. Reason:** the sweep order is by information gain per second. One spectrogram image separates all three signatures in about 5 s, which is cheaper than any decoder run.

```bash
sox carved.wav -n trim 0 6 spectrogram -x 900 -y 513 -z 80 -o spec_dtmf.png
```

*Observed:* eight bursts in 6 s, each with exactly two bright lines, all below about 2 kHz. Burst length measured at 0.57 s with 0.18 s gaps (segmenting by energy in Python).

**Step 2: name the pairs. Reason:** the standard keypad grid turns each pair into one symbol, so you can verify the decoder instead of trusting it.

|  | 1209 Hz | 1336 Hz | 1477 Hz | 1633 Hz |
| --- | --- | --- | --- | --- |
| **697 Hz** | 1 | 2 | 3 | A |
| **770 Hz** | 4 | 5 | 6 | B |
| **852 Hz** | 7 | 8 | 9 | C |
| **941 Hz** | `*` | 0 | `#` | D |

I measured the first four bursts with an FFT: 770+1209 → `4`, 697+1477 → `3`, 770+1336 → `5`, 770+1209 → `4`.

**Step 3: decode. Reason:** the pairs match the grid, so DTMF is the hypothesis that fits.

```bash
multimon-ng -t wav -a DTMF carved.wav 2>/dev/null | grep '^DTMF:' | sed 's/DTMF: //' | tr -d '\n'
# observed (40 symbols): 4354467B6469616C5#665#666#725#666C61677D
```

An independent Goertzel decoder I wrote agreed on the first 39 symbols. My segmenter did not close the 40th burst, which runs to the end of the file.

**Step 4: payload plausibility.** The symbols include `B`, `C`, `D`, which are 1633 Hz column symbols, and `#`. Every keypad symbol is one 4-bit value, so read pairs as hex bytes. `43 54 46 7B` is `CTF{`, a flag shape. Replacing `#` with `F` gives:

```bash
echo 4354467B6469616C5F665F666F725F666C61677D | xxd -r -p
# observed: CTF{dial_f_for_flag}
```

The `#`→`F` choice is the challenge's own convention, taken from the writeup: it says `F` sits where `#` sits on the keypad in the image. Its support here is that `5F` is `_` and the result is printable. This file contains no `*`, so `*`→`E` is not exercised. [Inference] by symmetry only.

**Failed path.** The writeup's author tried the keypad as a *cipher* (a cipher-identifier site ranked Nihilist first) because the phone image said "The Matrix". That hypothesis was killed by the hex plausibility oracle: every symbol is a valid hex digit, the length is even, and the first four bytes decode to `CTF{`. Their browser DTMF decoder also *dropped the 1633 Hz tones*. The same writeup gives `435446764696165#665#666#725#66661677` as that decoder's output, with `B`, `C`, `D` missing. The writeup says they found the gap by marking missing tones on a spectrogram. A decoder's alphabet is a probe limit, so a partial decode is not a verdict.

> [!question] Faded step  
> Positions 17–24 of the multimon-ng output are `5#665#66`. Apply the `#`→`F` mapping and decode these four bytes. Then say what would have gone wrong if you had *deleted* `#` instead.
>
> > [!check]- Answer & Why  
> > `5F 66 5F 66` → `_ f _ f`. Deleting `#` leaves `5665 66`: the string length becomes odd, and `56` is `V`, so the bytes drift and stop forming `CTF{...}`. The plausibility oracle (flag shape, even length, printable bytes) rejects the deletion and accepts `F`.

**Morse (introduced, not worked on a retired artifact).** Standard timing: dot = 1 unit, dash = 3, gap inside a letter = 1, gap between letters = 3, gap between words = 7. $t_{unit} = 1.2/\text{wpm}$ seconds, so 20 wpm gives 0.06 s.

I generated my own 20 wpm "CTF" tone file at 700 Hz. It is **synthetic, not a challenge**, and exists only to verify command syntax.

```bash
multimon-ng -t wav -a MORSE_CW morse_ctf.wav
# observed final line: CTF
```

Its spectrogram showed a single line with bursts of two lengths (short ≈ 0.06 s, long ≈ 0.18 s).

**SSTV (introduced, not worked on a retired artifact).** Each image line begins with a 1200 Hz sync pulse, then brightness maps to pitch (1500 Hz black to 2300 Hz white). Before the lines there is a header: a ~1900 Hz leader, then low-rate bits at 1100 or 1300 Hz.

I verified file-based decoding with a **synthetic** Martin M1 file generated by `pysstv 0.5.10` (320×256), decoded with PyPI `sstv 0.2.0`:

```python
import sstv
imgs = sstv.decode_from_wav("sstv_test.wav")
# observed: 1 image, size (320, 256), mode Mode.MARTIN_1, complete True
```

The WAV was 10,160,698 bytes at 44.1 kHz, 16-bit mono, about 115 s. That is the "minutes long" signature. **Environment-limited:** QSSTV is a GUI that needs a sound card or loopback for live receive [Inference], so use the file-based decoder above. The `sstv` package put no CLI on `PATH` in my run.

> [!question] Misconception repair  
> Someone says: "I hear beeps and a hum, so it's noise. I'll run a decoder anyway and see." Name the wrong hypothesis, the artifact that kills it, and the better first move.
>
> > [!check]- Answer & Why  
> > Wrong hypothesis: "beeps and hum are noise." The spectrogram above kills it: two stable lines per burst, at keypad group frequencies. The better first move is to look at the spectrogram and match a signature, then pick one decoder with a stated reason. Running a decoder first fits the signal to the tool. That is the roulette signature this chapter exists to remove.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> (1) In two or three sentences, explain *causally* why DTMF can carry 16 symbols but a single-tone Morse signal cannot do so by pitch alone. (2) New audio is 3 min long. The spectrogram shows a continuous band wandering between about 1.5 and 2.3 kHz, with a sharp dip to 1.2 kHz about every 0.45 s. Which signature is it, what decoder class do you use, and what does the timebox tell you if the dips are absent?
>
> > [!check]- Answer & Why  
> > (1) DTMF uses *two* simultaneous frequencies chosen from groups of four each, so the number of distinguishable symbols is the product, $4 \times 4 = 16$. A single Morse tone has one frequency, so information must go into timing (dot/dash, gap length), not pitch. (2) This is SSTV: long duration, brightness-as-pitch band, and a repeating 1200 Hz sync dip that is the line period. Use a file-based SSTV decoder, because live-audio tools need a loopback in a container. If the dips are absent, you do not have the line-scan structure. The pattern matches none of the three signatures, so stop and re-triage (back to metadata and spectrogram features) rather than forcing the signal into a decoder. If three minutes pass without a signature match, stop and re-triage anyway.

### Retention Anchors

- **Core primitives.** DTMF symbol = one row frequency + one column frequency (697/770/852/941 Hz and 1209/1336/1477/1633 Hz). Morse = on/off durations at 1:3 ratio. SSTV = 1200 Hz sync per line, brightness = 1500–2300 Hz.
- **Causal edges.** Spectrogram shape → signature → one decoder. Decoded output → plausibility check (hex pairs, printable ratio, flag shape) → accept or kill the hypothesis. Partial output → check the decoder's alphabet before blaming the signal.
- **Boundary conditions.** Some decoders drop the 1633 Hz column, so a missing `A`–`D` is a probe limit. Mapping `#`→`F` was this challenge's convention, so state your mapping and check it with the oracle. Environment-limited tools need a file-based substitute.
- **Provenance limits.** The DTMF worked example uses a real retired challenge. The Morse and SSTV audio were generated here to verify syntax only. A worked example on a retired Morse or SSTV challenge should be a follow-up unit. [Unverified] on Debian or Kali package versions.
- **Timebox.** 20 minutes overall. Re-triage if no signature matches.
