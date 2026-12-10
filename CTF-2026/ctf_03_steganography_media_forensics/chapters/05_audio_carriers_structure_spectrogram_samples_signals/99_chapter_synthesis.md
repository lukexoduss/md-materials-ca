## Chapter 5 Synthesis: Audio Carriers: Structure, Spectrogram, Samples, Signals

*Scope: novice calibration, about 25 minutes. Every offset and decode below is computed by hand from the stated layout. No command is run and no tool output is shown. Scenarios P1, P3, P4 and the transfer challenge are constructed for practice. The DTMF burst pairs in P2 are chosen to exercise the frequency table, not taken from a retired artifact.*

### Cross-Unit Mental Model Map

```mermaid
graph TD
    A["Audio file arrives"] --> B["Walk RIFF chunks by len, honor pad byte"]
    B -->|"metadata before data moves sample start"| C["Locate fmt fields and data chunk"]
    B -->|"riff_len plus 8 is smaller than file size"| D["Bytes outside container: carve and test"]
    C --> E["Spectrogram with a stated reason"]
    C --> F["Sample probes with a bit-level hint"]
    E -->|"music only"| G["Change one parameter: window or range"]
    G -->|"delta t times delta f equals 1"| E
    E -->|"two simultaneous tones per burst"| H["DTMF decoder"]
    E -->|"one tone keyed on and off at 1 to 3"| I["Morse decoder"]
    E -->|"1200 Hz sync plus 1500 to 2300 Hz sweep"| J["SSTV decoder"]
    F -->|"lossless 16-bit PCM"| K["Probe 1: grid of unit by channel, byte included"]
    K -->|"null, or lossy carrier, with channel hint"| L["Probe 2: L minus R"]
    L -->|"speech-like but unintelligible"| M["Reverse frames, then rate change"]
    H --> N["Plausibility check on decoded output"]
    I --> N
    J --> N
    K --> N
    M --> N
    D --> N
    N -->|"fails or too short"| O["Kill hypothesis, log probe, re-triage"]
    N -->|"passes"| P["Accept finding, record mapping and probes run"]
    O -->|"timebox spent"| Q["Report null bounded by probes actually run"]
```

### Side-by-Side Discrimination Table

| Contrast | Reach for the first when | Reach for the second when | Failure mode if confused |
| --- | --- | --- | --- |
| **Chunk walk** vs **carve / `binwalk`-style scan** | Always first on a WAV. Walk by `len`, add the pad byte for odd lengths. | The walk itself shows a concrete trigger, such as `riff_len + 8` < file size. | Scanning after a clean walk with no trigger is roulette. Skipping the walk means trusting the 44-byte assumption. |
| **Spectrogram** vs **Sample probes** | You have audio, a clean walk and a stated reason. The picture is computed from samples, never stored. | You have a bit-level or channel hint on lossless 16-bit PCM. | Reading a flat 15.5 kHz line as a payload. Running sample probes with no hint. |
| **Wide window (sharp in time)** vs **Long window (sharp in frequency)** | You need to see when a short event starts or stops. | You need to separate close frequencies, such as a glyph edge or the 697 and 770 Hz rows. | One render and "nothing found". Changing window and range at once, so you can't tell which helped. |
| **Probe 1 (sample/byte LSB grid)** vs **Probe 2 (L − R)** | Lossless 16-bit PCM plus a bit-level hint. | Stereo with a channel hint, a null Probe 1, or a lossy carrier. | Reusing the image extractor unchanged. Forgetting **byte** as a grid unit. Trusting a short printable string. |
| **Reverse frames** vs **Reverse bytes** vs **Rate change** | Speech-like but unintelligible: reverse **frames** first (one sample per channel moves together). | Still unintelligible after reversal: change the playback rate. The sample bytes stay identical. | Reversing bytes swaps the low and high byte inside each sample and corrupts the data. |
| **DTMF** vs **Morse** vs **SSTV** | DTMF: each symbol is one row tone plus one column tone, simultaneous. | Morse: a single tone keyed on/off, durations 1:3. SSTV: a 1200 Hz sync per line, with brightness 1500–2300 Hz between. | Sending a one-tone signal to a DTMF decoder. Blaming the signal when the decoder's alphabet is the limit (some drop the 1633 Hz column, so `A`–`D` vanish). |
| **Duration check** vs **Layout check** | Duration, $\text{data\_len}/\text{byte\_rate}$, only sanity-checks the `fmt` fields. | Layout is confirmed only by walking chunk lengths and comparing the logical end ($8+\text{riff\_len}$) with the file size. | A near-match on duration is insensitive and cannot confirm layout. |

### Interleaved Practice Set

> [!question] **Problem 1: Offsets under a metadata chunk**  
> A stereo, 16-bit PCM WAV has chunks in this order: `fmt`  (len 16), `LIST` (len 27), `data`. A hint says the payload sits in the least significant bit of the **right** channel.  
> (a) At what file offset do the samples start?  
> (b) What does a tool that assumes a 44-byte header read instead?  
> (c) At what file offset is the byte whose bit 0 carries the right-channel LSB of sample $n=3$?  
> (d) A teammate's walk reports a garbage chunk id and a huge length right after the `LIST` chunk. What most likely happened?

> [!check]- Answer & Why
>
> - **(a)** The RIFF header takes 12 bytes. The `fmt`  chunk takes $8+16=24$, so `LIST` starts at 36. Its body is 27 bytes, which is odd, so there is 1 pad byte. The next chunk starts at $36+8+27+1=72$, and the samples start at $72+8=80$.
> - **(b)** The 44-byte assumption starts reading 36 bytes too early, inside the `LIST` metadata and the `data` header. Those bytes are treated as samples, so any extractor output is garbage. A metadata chunk before `data` moves the sample start, which breaks the 44-byte assumption.
> - **(c)** With $C=2$, the offset within `data` is $n\cdot 2C+2c = 3\cdot 4+2\cdot 1=14$. The file offset is $80+14=94$. The low byte comes first, so byte 94 is the low byte, and its bit 0 is the LSB.
> - **(d)** The walk skipped the pad byte after the odd-length `LIST` body. It read the next id at offset 71 instead of 72, so it landed off the chunk boundary.

> [!question] **Problem 2: A spectrogram that is almost readable**  
> A file with a clean RIFF walk is rendered as a spectrogram. You see short bursts, each with two simultaneous horizontal lines: (770 Hz, 1336 Hz), (697 Hz, 1209 Hz), (941 Hz, 1477 Hz). A thin line at 15.5 kHz runs through the whole file. In your first render (10 ms window) the lines in each burst look about 100 Hz thick, and the 697 and 770 Hz rows merge in other bursts.  
> (a) Which decoder family do you reach for, and why?  
> (b) What do the three bursts decode to, and should you accept a mapping from them?  
> (c) What do you do with the 15.5 kHz line?  
> (d) What single change fixes the merging, and what limits how far you can push it?

> [!check]- Answer & Why
>
> - **(a)** DTMF. Each burst has exactly one row frequency and one column frequency, simultaneously. The spectrogram shape gives the signature, which selects one decoder.
> - **(b)** 770 Hz + 1336 Hz = `5`, 697 Hz + 1209 Hz = `1`, and 941 Hz + 1477 Hz = `#`. That gives `5 1 #`. Three symbols are far too few for the plausibility check (hex pairs, printable ratio, flag shape). Any `#`→`F`-style mapping is a convention you must state and check against the oracle, not a fact. Do not accept it yet.
> - **(c)** Log it and measure it, but do not treat it as a payload. A flat line is the named error trap, and a constant line carries no symbols to decode.
> - **(d)** Lengthen the window, and say why. Since $\Delta t\cdot\Delta f=1$, a 10 ms window blurs about 100 Hz, which is more than the 73 Hz gap between 697 and 770. A window around 20–30 ms blurs about 33–50 Hz. The limit is burst length: once the window exceeds the burst, you lose when each symbol starts and stops. Change the window only, not the range at the same time, so you can attribute the result.

> [!question] **Problem 3: Probes, playback and the word "empty"**  
> A lossless stereo 16-bit file arrives with a hint that "the two channels disagree." Probe 1 (grid of unit × channel, including byte) is null. Probe 2 (L − R) gives a difference signal at about 2% of the peak. After amplifying it, it sounds speech-like but is unintelligible. Four teammates propose: (i) reverse the **bytes** of the difference signal, (ii) re-run Probe 1 on the other channel, (iii) reverse the **frames**, then try a rate change, (iv) declare the file clean. Rank them and justify.

> [!check]- Answer & Why
>
> - **Best order: (iii).** A ratio under 5% means amplify and inspect, not "empty", and you already did that. Speech-like but unintelligible means reverse frames, then change the rate. A rate change leaves the sample bytes identical, so it only changes playback.
> - **(i) is wrong.** Reversing bytes swaps the low and high byte inside each sample, which is the named error trap. Reversal operates on frames.
> - **(ii) is roulette.** Probe 1's grid already covered both channels. Repeating it adds no new information, and no new reason supports it.
> - **(iv) is premature.** "Clean" would only mean "none found by these probes." If no transform produces anything intelligible, stop and re-triage against the difference signal's loudness. A loud difference with no pass is a trigger to go back, not to conclude.

> [!question] **Problem 4: The duration that "confirms" everything**  
> A 44.1 kHz stereo 16-bit WAV has a clean-looking walk, but `riff_len + 8` = 1,000,000 while the file is 1,000,412 bytes. A colleague says: "Duration from `data_len / byte_rate` matches the expected length, so the layout is fine and there's nothing more to find."  
> (a) What does the size mismatch mean?  
> (b) Evaluate the colleague's claim with numbers.  
> (c) What is your next probe, and why is it not roulette?  
> (d) If the next probe identifies nothing, what do you log?

> [!check]- Answer & Why
>
> - **(a)** 412 bytes sit outside the container's logical end ($8+\text{riff\_len}$), starting at offset 1,000,000. That is a finding about the file, not noise.
> - **(b)** $\text{byte\_rate}=44100\cdot2\cdot2=176{,}400$ bytes/s, so 412 bytes is about 2.3 ms. A duration check cannot see a shift that small. A near-match on duration is insensitive and never confirms layout. The mismatch is visible only by comparing the logical end with the file size.
> - **(c)** Carve the trailing 412 bytes and test them. That means inspecting the opening bytes for a recognizable signature and then testing the hypothesis that fits. It is justified by a concrete trigger from the walk. Scanning with no trigger after a *clean* walk would be roulette. Here the walk did not come out clean.
> - **(d)** Log the offset and length of the trailing region, the probes run on it, and "no identification by these probes." A null result is bounded by the probes actually run, so it does not prove the region is empty.

### Novel Transfer Challenge

> [!question] **A constructed file you have not seen before**  
> *Provenance: this audio and layout are constructed here to check reasoning only. They are not a retired challenge.*  
> A mono, 16-bit, 8,000 Hz WAV has chunks in this order: `fmt`  (len **18**), `LIST` (len **21**), `data`. A clean RIFF walk accounts for the whole file, with no trailing bytes. You have no bit-level or channel hint. A first spectrogram shows a single steady tone around 700 Hz, switched on and off. On-times are 60 ms or 180 ms, and gaps are 60 ms or 180 ms. The opening sequence is: on 60, gap 60, on 180, gap 60, on 60, gap 60, on 60, **gap 180**, on 180, gap 60, on 180, gap 60, on 180.  
> (a) At what file offset do the samples start, and what is the offset of sample $n$?  
> (b) You first suspect DTMF. What kills that hypothesis, and which family fits instead?  
> (c) Decode the opening sequence. Should you accept it as a finding?  
> (d) Should you run a sample-LSB probe? State what you log, your stop condition and your timebox.

> [!check]- Answer & Why
>
> - **(a)** RIFF header is 12 bytes. The `fmt`  chunk takes $8+18=26$, so `LIST` starts at 38. Its 21-byte body is odd, so add 1 pad byte: $38+8+21+1=68$ is the `data` header, and the samples start at $68+8=76$. The `fmt`  length of 18 matters here: assuming 16 would put the expected `LIST` header at 36 and read garbage. For mono 16-bit ($C=1$, $c=0$), sample $n$ is at $76+2n$. The byte rate is $8000\cdot1\cdot2=16{,}000$, so duration is $\text{data\_len}/16{,}000$.
> - **(b)** Each burst contains **one** tone, not a row tone plus a column tone, so the DTMF signature fails. A single tone keyed on and off with 60 ms vs 180 ms on-times (a 1:3 ratio) is a Morse signature. There is also no 1200 Hz sync pulse and no sweep between 1500 and 2300 Hz, so SSTV does not fit either. To resolve 60 ms elements, a window of roughly 10–20 ms is enough, since $\Delta t\cdot\Delta f=1$ and the tone is a single line.
> - **(c)** Take 60 ms as a dit and 180 ms as a dah. The 60 ms gaps separate elements within a letter, and the 180 ms gap (3 units) separates letters. The sequence is `.-..` then `---`, which reads `L` and `O`. Two letters are far too short to accept. Like five bytes of noise that scored 80% printable, a short readable result proves nothing. State your mapping, keep decoding the rest, and apply the plausibility check to the longer output before accepting anything.
> - **(d)** No. Nothing in the scenario gives a bit-level hint, so Probe 1 would be a probe with no stated reason, which is roulette. Log: the sample offset (76), the signature that matched (Morse), the DTMF hypothesis killed and why, and the partial decode with its limits. Stop and re-triage if the full decode fails the plausibility check or no signature matches. Timebox the whole task at 20 minutes. If it runs out, report a null bounded by the probes actually run.
