## Writing the Fixed Sweep Table

### Advance Organizer

You now own about thirty separate **probes** (a probe is one small test whose output you read, such as `file` or a spectrogram). What you don't yet have is an *order*. This unit turns those probes into one written **sweep table**: a single page that says which probe runs next, why, and when to stop. The failure it prevents is **tool roulette**, running whatever tool comes to mind with no stated reason.

One-sentence refreshers of what the table builds on:

- **ch01.it01:** probes are ranked by what they would tell you per second, and a tool run with no stated reason is roulette.
- **ch01.it04:** a probe that finds nothing only rules out what it tested, so a null result is bounded by the probes you ran.
- **ch02.it04:** extra bytes are cut out by explicit byte offsets with `dd` and proven real by a full re-parse, not by a signature hit.
- **ch03.it04:** bits hidden in pixels or samples are tried over a small fixed grid of settings, and each result is judged by a plausibility check.
- **ch04.it03:** passphrase-gated payloads get empty and context-derived passphrases first, then a wordlist under a timebox.
- **ch05.it02:** a spectrogram plots time (x), frequency (y), and energy as brightness.
- **ch06.it02:** a PDF can hide earlier revisions, invisible text, and attachments.

**Three new ideas (the whole budget):**

1. **The five sweep-table columns:** *trigger* (the artifact that makes the row fire), *reason* (the hypothesis it tests), *rejected alternatives*, *timebox*, and *stop condition*.
2. **Ordering by gain per second** across media types.
3. **Reason stated before each tool runs.**

**Timebox:** 40 minutes to write your own table. **Stop and re-triage** (re-sort your plan instead of pushing on) if any row has no reason or no stop condition.

**Environment:** every row runs in your pinned Debian/Kali image from chapter 1. Record each tool's `--version` in your transcript. The published transcripts quoted below don't state theirs, so this unit doesn't claim one.

---

### Entry Prediction

> [!question] Commit before you read on  
> Two hand-written plans for two unknown files:
>
> - `message.wav`: (1) open a spectrogram, (2) run MP3Stego, (3) run `strings`.
> - `report.pdf`: the same three steps in the same order.
>
> Write down (a) what is wrong with both plans, and (b) what you would run first for each file.

> [!check]- Answer & Why  
> Neither plan states a reason, so both are ordered by guess. MP3Stego is built for MP3 files, and nothing in a `.wav` meets that trigger. A spectrogram needs audio samples, and a PDF contains none, so that step cannot yield anything. Both files should start with the *same* cheap steps: hash the file, read its real type, read metadata, run `strings`. The plans should only diverge after those steps. The expensive spectrogram belongs in the WAV plan only, after the cheap rows have run.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1 — Concrete: two real files, two very different sweeps

Both are retired picoCTF 2019 challenges, archived in picoGym with public writeups.

**Case A: `extensions` (`flag.txt`).** A published writeup runs `file` on it and gets back a PNG image, not text, after which renaming it and opening it as an image shows the flag. A second writeup's hexdump shows the PNG signature bytes at the very start of the file. The sweep ended at the second row, because a plausible flag appeared on screen. [github](https://brootware.github.io/posts/extensions)[github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/extensions)

**Case B: `Glory of the Garden` (`garden.jpg`).** One solver's `exiftool` run on this 2.3 MB photo showed no flag or lead in the metadata. `strings` did surface the flag, because the text had been appended as raw text after the image data. The sweep ended at the third row. [ithome](https://ithelp.ithome.com.tw/articles/10390533)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Glory-of-the-Garden)

Neither sweep ended because the probes ran out. Each ended because a **stop condition** (a pre-agreed "enough" signal) was met. Keep that in mind for the second misconception below.

#### Step 2 — Representational: the table, the cost, the order

**Universal rows.** Run these on every file, in this order.

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **U0** `sha256sum`, read-only mount | any new file | Every later claim must point at provably unchanged bytes | Skipping because "I'm only reading": a failed carve or repair is where files get damaged | 2 min | Stop: hash recorded. Re-triage if hash after ≠ before: halt and re-mount |
| **U1** `file` + first 16 bytes in hex | always | Names the type from content, not label, and picks the block below | Trusting the extension; opening in a viewer (viewers silently tolerate damage and trailing bytes) | 3 min | Stop: type named from magic bytes, any mismatch logged. Re-triage if `file` prints only "data": look for a signature at later offsets |
| **U2** `exiftool` | type has metadata carriers (EXIF, ID3, XMP, document properties) | Cheapest *labelled* text carrier; field names say where to look | `strings` first: no field names, nothing decoded | 3 min | Stop: every non-default field read; odd values decoded once and plausibility-checked. Re-triage if implausible: log as a clue or passphrase candidate, move on |
| **U3** `strings -n 8` and `strings -n 8 -e l` (UTF-16LE) | always | Finds appended plain text, flag-shaped text, passphrase candidates | `grep` for one flag format only: assumes format and encoding, discards the clue harvest | 3 min | Stop: head, tail, and flag-shape grep read. Re-triage if pages of junk: that is compressed data, go to U4 |
| **U4** declared length vs file size; logical-end marker; unparsed remainder | always | Shows where extra bytes live and gives a carve target | Whole-file signature scan: hits inside compressed data are false positives | 5 min | Stop: remainder is 0 (record null) or carved with `dd` and re-parsed. Re-triage if bytes are unexplained: entropy-by-offset map (provided script), cap 10 min |

Logical-end markers for U4: PNG `IEND`, JPEG `FFD9`, ZIP End-of-Central-Directory, PDF `%%EOF`, WAV RIFF size. Note that an EXIF thumbnail inside a JPEG has its own `FFD9`, so the first one you see may not close the main image.

**Image block.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **I1** chunk/marker list (`pngcheck -v`, free, for PNG) | PNG or JPEG | `tEXt/zTXt/iTXt`, `APPn`/`COM`, thumbnail, CRC failures: cheap carriers and damage evidence | Pixel extraction first: a damaged structure makes extractors fail silently | 8 min | Stop: every chunk or segment accounted for. Re-triage if CRC fails: at most 2 repair-then-verify cycles |
| **I2** `zsteg` (free Ruby gem) | PNG or BMP (pixels stored exactly) | Tries many channel, bit-order, and scan-order combinations in seconds: a whole grid at once | Writing my own extractor first: slower; only worth it when zsteg's grid lacks my parameters | 5 min | Stop: a line passes plausibility (magic bytes, printable ratio, flag shape) or all lines read. Re-triage if every hit is a "file:" guess on noise |
| **I3** per-channel LSB bit-plane images (Stegsolve, free, or a Pillow script) | I2 null or ambiguous | A structured plane vs a noisy plane; a noisy *prefix* signals sequential embedding | Chi-square first: says "changed", extracts nothing | 10 min | Stop: parameters derived and handed to a bounded grid, or all planes structured (record null) |
| **I4** palette order; alpha under transparent pixels | indexed PNG/GIF; RGBA with transparent areas | Carriers that no display shows | Pixel-LSB on index values: they are palette indices, not intensities | 8 min | Stop: palette and alpha inspected |

**Audio block.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **A1** RIFF chunk walk; `data` length vs file size | WAV | Trailing or unlisted chunks, `LIST` text | Spectrogram first: costs several times more and says nothing about structure | 8 min | Stop: every byte in a listed chunk. Re-triage if `data` length ≠ file size: carve and re-parse |
| **A2** listen once, then spectrogram at two window sizes (free: Sonic Visualizer, Audacity, or `sox … spectrogram`) | audio with no payload yet | One probe covers image-in-spectrogram, SSTV, DTMF, Morse | Sample-domain LSB first (no hypothesis yet); a stego tool by name when its file type isn't present | 12 min | Stop: pattern named, or both windows show only ordinary content. Re-triage if energy sits near Nyquist: log axis and check rate |
| **A3** L−R difference; reverse; speed change (`sox`, free) | stereo, or speech-like content | Cheap transforms expose phase tricks and reversed speech | Skipping to LSB: transforms cost seconds | 6 min | Stop: each transform listened to and viewed |
| **A4** sample-domain LSB, 16-bit little-endian, interleaved, bounded grid | A1 says PCM, A2 null | Last audio probe, because it needs parameters | Unbounded parameter tries | 10 min | Stop: grid size stated up front (e.g. 2 channels × 2 bit counts × 2 bit orders = 8 runs); plausibility check each |

**Document block.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **D1** extracted text vs rendered view (`pdftotext`, free) | PDF; OOXML | Text under black boxes, white-on-white, or off-page | `strings`: PDF streams are usually compressed (FlateDecode), so it sees little | 5 min | Stop: extracted text compared with visible text |
| **D2** count `%%EOF`; truncate at earlier ones; list embedded files and JavaScript **statically** | PDF | Incremental updates keep earlier revisions | Opening in a desktop viewer: it may run script or auto-open attachments | 8 min | Stop: each revision parsed. Never execute anything |
| **D3** `unzip -l`; hidden runs, comments, tracked changes, orphaned media | OOXML (.docx etc.) | OOXML is a ZIP of XML parts | Opening in Word: it renders only what is visible | 8 min | Stop: every part accounted for |
| **D4** `cat -A`, hexdump, Python `ord` | text that looks blank or odd | Reveal trailing space/tab bits, zero-width and homoglyph characters *before* decoding | Decoding by guess | 5 min | Stop: invisible characters listed |

**Gate and close.**

| Row · probe | Trigger | Reason (written first) | Rejected instead | Timebox | Stop · Re-triage if |
| --- | --- | --- | --- | --- | --- |
| **G1** `steghide` (free) with empty and context passphrases, then `stegseek` (free) wordlist | a passphrase-taking carrier (JPEG/BMP/WAV) and cheaper rows null, or U2/U3 produced a candidate | A gated payload is invisible to every row above | Wordlist first: five context strings cost seconds | 10 min wordlist cap | Stop: extracted file's header valid. At timebox: do not extend; write N1 |
| **N1** bounded null statement | all rows run or budget spent | A null is only as wide as the probes run | Writing "nothing found" | 3 min | Stop: sentence lists rows, parameters, and the hash |

[Unverified here: `stegseek` is documented for JPEG; check its README in your pinned image.]

Worst case for a novice, with every row run, is about one hour (16 min universal, up to 36 min for the block, 10 min gate, 3 min close) [Inference].

**Cost and yield: the same probes on two media.** Costs are novice estimates including reading the output [Inference], not measurements. Yield is ordinal: how likely the probe is to change your next move.

| Probe | Cost (s) | Yield on a PDF | Yield on a WAV |
| --- | --- | --- | --- |
| `file` + magic bytes | ~30 | High (catches mismatch, polyglots) | High |
| `exiftool` | ~20 | Medium | Medium |
| `strings -n 8` | ~30 | Low–Medium | Low–Medium |
| extracted vs visible text | ~30 | High | None |
| spectrogram, two windows | ~180 | **None (no samples)** | High |

```mermaid
flowchart TD
  U0["U0 hash, read-only mount"] --> U1["U1 real type from magic bytes"]
  U1 --> U2["U2 metadata"]
  U2 --> U3["U3 strings"]
  U3 --> U4["U4 declared length vs remainder"]
  U4 --> T{"Which block does the type from U1 satisfy?"}
  T -->|"PNG JPEG BMP GIF"| I["I1 to I4"]
  T -->|"WAV"| A["A1 to A4"]
  T -->|"PDF OOXML text"| D["D1 to D4"]
  I --> G["G1 passphrase gate, 10 min cap"]
  A --> G
  D --> G
  G --> N["N1 bounded null statement"]
  X["any row prints a candidate"] --> P{"plausibility: magic bytes, printable ratio, flag shape"}
  P -->|pass| S["STOP: record artifact and hash"]
  P -->|fail| L["log false positive, resume next row"]
```

#### Step 3 — Abstract: three rules

1. **A row exists only with all five columns filled.** One blank means it is not yet a row.
2. **Order rows by gain per second.** Write $g_i = y_i / c_i$, where $y_i$ is your estimate of how likely probe $i$ is to change your next move and $c_i$ is its cost in seconds. Within the rows that apply to this file, run the highest $g$ first.
3. **The reason line is written before the tool runs.** If you cannot write it, the tool does not run.

```text
# R<row> reason: I see <artifact>. That suggests <hypothesis>. <probe> tests it.
#   if <result A> -> <next row>; if <result B> -> <next row>. Timebox <n> min. Stop when <condition>.
```

---

#### Worked Example — writing three rows from three real files

**Row U1 on `extensions`.**

1. **Trigger:** the artifact is a challenge file with a `.txt` extension. The extension is only a label someone typed, and the content is unread.
2. **Reason line (before running):** "Testing 'label matches content'. If not text, the real type picks the block."
3. **Run it.** The output line below is as published in a public writeup, not re-run by this manual. Re-run it in your pinned image and record your own.

```text
# base image: your pinned Debian/Kali image (tool version not stated by the source)
# R-U1 reason: extension says .txt; reading the type tests label vs content. Timebox 3 min. Stop when type named.
$ file flag.txt
flag.txt: PNG image data, 1697 x 608, 8-bit/color RGB, non-interlaced
```

4. **Cross-check with the hexdump.** The other writeup's header bytes after `IHDR` are `0000 06a1` then `0000 0260`. PNG stores these as 4-byte big-endian integers (most significant byte first). Width is $6 \times 256 + 161 = 1697$ and height is $2 \times 256 + 96 = 608$. This matches `file`, so two independent readings agree and you can trust U1's answer.
5. **Rejected:** `cat` or `strings` on a "text" file prints garbage and never names the type. Renaming to `.png` and opening works only after you have already guessed the type, and it skips recording the mismatch.
6. **Stop:** the type is named. Then a viewed image showing flag-shaped text meets the plausibility check, and the whole sweep ends here.

**Row U3 then U4 on `garden.jpg`.**

1. **Trigger:** U2 returned nothing useful, so the next-cheapest explanation for a 2.3 MB photo is extra bytes the image reader never shows.
2. **Causal why:** a JPEG ends logically at `FFD9`, and viewers stop reading there. Anything appended is invisible to the viewer but still printable to `strings`.
3. **Order:** U3 costs about 30 s and U4 about 2 min [Inference], so U3 runs first. Here U3 hit, and it passed the flag-shape check.
4. **If U3 had missed:** U4 would find the main image's `FFD9`, measure the bytes after it (skipping the thumbnail's `FFD9`), carve them with `dd`, and re-parse.

**Row A2 on `m00nwalk`** (a WAV, per the writeups). The challenge asks to decode a message from the moon, and its hint asks how moon-landing pictures were sent back to Earth. Writeups identify slow-scan television (SSTV) as the technique, decoded with the free QSSTV program. [ctftime](https://ctftime.org/writeup/22354)

1. **Reason line:** "Hint plus audio suggests an image sent as sound. SSTV has a line-scan structure visible in a spectrogram. If seen, use an SSTV decoder; if not, go to A3."
2. **Why it outranks sample-LSB:** one spectrogram tests several hypotheses (SSTV, DTMF, Morse, image-in-spectrogram). Sample-LSB tests one, and needs parameters first [Inference].
3. **The failed path.** One published solver first suspected MP3Stego and found nothing. That is the roulette signature. MP3Stego's trigger is an MP3 file, and the writeups describe the file as `message.wav`. No honest reason line could have been written, so under rule 3 the tool never runs. [github](https://bernie6401.github.io/PicoCTF-m00nwalk)
4. **Honesty note:** this manual has not seen the file, so it makes no claim about what rows U1–U4 or A1 return on it, only about the order and the reasons.

---

#### Faded Example 1 — fill in a document row

Same format as above, with blanks. The case is `Redaction gone wrong` (a PDF).

> [!question] Complete row D1  
> **Artifact:** a PDF with black boxes over some text. A published writeup reports that selecting all text and pasting it into a plain editor exposes the covered text, and another uses `pdftotext` to do the same from the command line.  
> [github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/redaction-gone-wrong)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Redaction-gone-wrong)  
> Fill in: **Reason** (one sentence), **Rejected instead** (give two), **Stop condition**. Hint: the writeup's extracted text also contains a line saying it is not the flag.

> [!check]- Answer & Why  
> **Reason:** a black box is drawn *over* text, so the text can still exist underneath. Extracted text and rendered pixels are different things, and comparing them tests "covered text exists".
>
> **Rejected instead:**
>
> - `strings`, because PDF content streams are usually compressed and it sees little [Inference].
> - Screenshot and OCR, because OCR reads only what is visible, which is exactly the part that is covered.
> - A spectrogram, because a PDF has no samples to plot.
>
> **Stop:** extracted text compared with visible text, and a string that passes the flag-shape check is recorded. The decoy line in the extracted text is why the plausibility check is part of the stop condition and not just "I found text".

#### Faded Example 2 — judge a grid result

The case is `St3g0` (picoCTF 2022), a PNG. The published `zsteg` output has several lines. One reads, with the flag elided here:

```text
# as published in public writeups (not re-run here); flag elided by this manual
b1,rgb,lsb,xy .. text: "picoCTF{…}$t3g0"
```

Most other lines are short repeating or random-looking strings. One line labels some of the image data as a "gfxboot compiled html help file". The challenge hint says the message ends with the sequence `$t3g0`. [github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/st3g0)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/St3g0)

> [!question] Apply row I2's stop condition  
> (a) Which line passes the plausibility check, and which kind of line is a false positive? (b) What does `$t3g0` tell you about **payload framing**? (c) Read the label `b1,rgb,lsb,xy` as an extractor parameter set.

> [!check]- Answer & Why  
> (a) The `picoCTF{…}` line passes the flag-shape check. The "gfxboot compiled html help file" line is a signature guess on noise-like data. A signature hit is not validation; only a full re-parse is. Writeups of other challenges likewise describe such `file:` guesses on noise as false positives.  
> [github](https://sarmatae685.github.io/PicoCTF-write-ups/Forensics/MSB)  
> (b) `$t3g0` is a **terminator**: it marks where the payload stops, one of the framing options (length header, terminator, fixed size).
>
> (c) Reading by zsteg's naming: 1 bit per channel, channels R then G then B, least-significant bit first, scan left-to-right then top-to-bottom [Inference: confirm in `zsteg --help` in your image]. That is the extractor parameter set you would hand to your own grid.

---

### First-Principles Mechanism & Misconceptions

**Why gain per second.** Your time is finite and probes differ in cost by a factor of 10 or more. The next second should go where the output is most likely to change your next move. That is the cost/yield idea from ch01.it01, with two columns added.

**Why the reason comes first.** A stated hypothesis can be *falsified* by the output. Without one, any output "kind of looks interesting", and you drift. It also feeds your hypothesis ledger (claim, supporting artifact, falsifying artifact).

**Why every row has a stop condition.** It bounds both the time and the null result. N1 can then say exactly what was ruled out.

**Boundary conditions.**

- Your $y$ values are estimates and may be wrong. Write them in the reason line and update them.
- A strong clue legitimately raises a row, as the moon hint did for A2. That is a *stated reason*, not roulette.
- The re-triage trigger means: when a stop condition fires without success, recompute $g$ for the remaining rows and re-sort. It does not mean "try anything".

**G1 in action (spiral to ch04.it03).** In `m00nwalk2`, the passphrase came from decoding the clue files, then `steghide extract` was run on the WAV. A context-derived passphrase was cheaper and better than any wordlist. [github](https://github.com/HHousen/PicoCTF-2019/blob/master/Forensics/m00nwalk2/README.md)

#### Misconception 1: "One universal order works for every media type"

> [!question] Predict  
> You trust your image sweep (U rows, then pixel extraction) and apply it unchanged to a PDF and a WAV. Predict what happens on each, and say which numbers in the cost/yield table kill the idea.

> [!check]- Answer & Why  
> **Refute:** on the PDF, the pixel and spectrogram rows have yield *None*, because there is no raster and no samples. Their cost (minutes) is pure waste, and `strings` yields little because of compressed streams. On the WAV, text-extraction rows yield *None*. Real archived cases confirm the split: `m00nwalk` fell to a signal-domain probe, and `Redaction gone wrong` fell to text extraction. Swapping the two orders burns your first 15 minutes at zero information.
>
> **Repair:** share the cheap universal prefix (U0–U4), then use the block whose trigger the type from U1 satisfies, ordered by $g$ within that block.

#### Misconception 2: "A longer sweep is a better sweep"

> [!question] Predict  
> You add ten more probes to the end of the table "just in case". Predict three costs.

> [!check]- Answer & Why  
> **Refute:** (1) Each probe adds minutes while later rows have shrinking $y$. (2) Each adds candidate hits that need validating, as in the `St3g0` output where one tool run already produced a noise line posing as a file type. (3) Case A and Case B both *ended early* on a met stop condition, so a long table adds nothing there.
>
> **Repair:** a better sweep is one where every row earns its place by $g$, carries a stop condition, and ends in a bounded N1. Shorter is fine if bounded.

---

### Contrasting Cases

One more real case first. In `Secret of the Polyglot`, `file` reports a PNG for a file named as a PDF, and the PNG shows only half the flag while the PDF text holds the rest. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Secret-of-the-Polyglot)

| Case | Triggering artifact | Rows that fired | What met the stop condition | Lesson |
| --- | --- | --- | --- | --- |
| `extensions` (image) | `.txt` label, PNG magic bytes | U0, U1 | flag-shaped text in viewed image | A mismatch found at U1 can end the sweep in minutes |
| `Glory of the Garden` (image) | JPEG; metadata null | U2 (null), U3 | flag-shaped appended text | A null row still earns its place: it eliminated a carrier |
| `m00nwalk` (audio) | WAV; hint names a signal-in-sound technique | A2 (after cheap rows) | decoded image with flag-shaped text | Expensive but high-yield rows go *after* cheap ones |
| `Redaction gone wrong` (document) | black boxes over text | D1 | flag shape among decoy text | The plausibility check chooses between candidate strings |
| `Secret of the Polyglot` (document) | `.pdf` that `file` calls PNG | U1, then both readings | **not** met on first hit: half a flag, no closing brace | Stop conditions are plausibility checks, not "found something" |
| **Non-example:** MP3Stego tried on `m00nwalk` | none: no MP3 present | none | nothing | Roulette: no trigger and no reason line, so the row cannot exist |

**Side-by-side takeaway:** the five real cases ran *different* rows, but each had a trigger, a reason, and a stop. The non-example had a tool name and nothing else.

---

### Exit Check (Unassisted Production)

> [!question] Q1 — Mechanism recall  
> Name the five columns of a sweep-table row, and say what failure each prevents.

> [!check]- Answer & Why  
> **Trigger:** running a row that doesn't apply (spectrogram on a PDF). **Reason:** roulette, and output that can't falsify anything. **Rejected alternatives:** never having compared the row's cost and yield with a cheaper option. **Timebox:** one row eating the whole budget. **Stop condition:** an unbounded row and an unbounded null result. A row missing any of them triggers the stop-and-re-triage rule.

> [!question] Q2 — Discrimination  
> Which reason line is roulette? (A) "`file` says JPEG but the file is 3 MB; comparing size with the last `FFD9` tests for appended data." (B) "It's in my cheat sheet." (C) "The hint names a moon transmission; a spectrogram tests for line-scan structure." Then say what's wrong with this stop condition: "stop when I run out of ideas."

> [!check]- Answer & Why  
> **B** is roulette: it names no artifact, no hypothesis, and no next step. A and C each name an artifact, a hypothesis, and a test. "Run out of ideas" is not a stop condition, because it is neither measurable nor pre-agreed. It should name a plausibility result or a time.

> [!question] Q3 — Novel transfer (hypothetical file)  
> You are handed `party.gif`, whose origin you don't know. Write rows 1–4 of your sweep for it: probe, trigger, one rejected alternative, timebox, stop condition. Use only rows from this unit, and say which block applies.

> [!check]- Answer & Why  
> **U0** hash (2 min; stop on hash recorded). **U1** `file` + hex (3 min; stop on type named; rejected: trusting extension). **U2** `exiftool` (3 min; rejected: `strings` first). **U3** `strings` (3 min; stop on tail and flag-shape grep read). Then **I4** palette order and any alpha, because GIF is indexed (rejected: pixel-LSB on indices, which are palette positions). I1 and I2 do not apply, because GIF is not PNG or JPEG and not BMP. If all are null, G1 is not triggered (GIF is not a steghide carrier), so write N1. Awarded for: all five columns, the shared prefix first, and a rejected alternative with a reason.

> [!question] Q4 — Unassisted production  
> **Close this page.** In 40 minutes, write your full sweep table for one media type (image, audio, or document) from memory. Defend each row against one rejected alternative. Stop and re-triage if any row has no reason or stop condition.

> [!check]- Answer & Why  
> **Rubric.** (1) Every row has all five columns. (2) The shared U0–U4 prefix comes first. (3) Within the block, rows are ordered by $g$ with a stated cost/yield. (4) At least one stop condition is a plausibility check. (5) G1 is timeboxed. (6) N1 exists. (7) Each row's rejected alternative has a reason. If you missed any, re-read the matching block above and rewrite that row.

> [!question] Q5 — Spiral link (ch01.it04 and ch04.it03)  
> You ran U0–U4, I1–I3, and G1 (empty and context passphrases, then a 10-minute wordlist), with nothing plausible. Write the one sentence you can honestly report.

> [!check]- Answer & Why  
> "On the file with sha256 `<hash>`: U0–U4, I1–I3, and G1 (empty and context passphrases, then wordlist `<name>` for 10 minutes) produced no plausible payload." That bounds the null by the probes run. It does **not** claim there is no payload. Passphrases outside your list, other carrier families, and rows you didn't run remain open.

---

### Retention Anchors

**Lean primitives**

- Sweep-table row = trigger · reason · rejected alternative · timebox · stop condition.
- $g = y/c$: the next second goes to the highest-gain applicable row.
- Reason line written *before* the tool runs; no reason, no run.
- Fixed shape: universal prefix U0–U4, then a type-matched block, then G1, then N1.

**Causal edges**

- Cheap rows first → the type (U1) decides which expensive rows are applicable at all.
- Stop condition + plausibility check → the sweep ends early on a real payload and doesn't end on a false positive.
- Bounded rows → a bounded null statement (N1).

**Refuted misconceptions**

- ~~One universal order fits every media type~~: a spectrogram has no input on a PDF.
- ~~A longer sweep is a better sweep~~: more rows add cost and false leads; real sweeps ended early on a met stop condition.

**Next:** ch07.it02 makes the choice of block from the container formal and handles payloads that are themselves files to sweep.
