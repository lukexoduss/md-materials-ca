## Progress versus Activity

### Advance Organizer

**Where you are.** Chapter 5 is about abandon discipline. In ch05.it01 you learned that time already spent is gone and should not vote on whether you continue (the sunk-cost fallacy), and that every challenge gets a **timebox** (a time limit, about 1.5 to 2 times your estimate) written down before you start. In ch02.it04 you learned to classify a challenge when its cues disagree and to carry a primary and a secondary label.

**The problem this unit solves.** A timebox tells you when to look up. It does not tell you what to look for. At minute 30 of a 20-minute timebox, you have been busy the whole time and feel like you have done a lot. You need a test that separates minutes that moved you forward from minutes that only felt like work.

**Three ideas, all new here:**

- **Progress** is a *new fact about the artifact* that shrinks your list of hypotheses or hands you a concrete next probe. (An *artifact* is the file or service the challenge gave you. A *hypothesis* is a guess about where the flag is hiding.)
- **Killing a hypothesis** means one observation proves a guess wrong, so you stop spending time on it.
- **Rabbit-hole signatures** are three behaviors that mean you are working without progressing: tool-hopping, re-running the same step, and widening scope.

**Environment for every command below.** Observed on Ubuntu 24.04.5 (a Debian-family system). `file` 5.45, `xxd` 9.1.0016, `strings` from binutils 2.42, `unzip` 6.00, `gzip` 1.12, `base64` from coreutils 9.4, Python 3.12.3 with Pillow 13.0.0, `steghide` 0.5.1-15, `binwalk` 2.3.4. All of these are free and need no hardware. On Debian or Kali the package names are the same, but I did not run them there, so exact version numbers may differ **[Unverified on Kali]**.

> [!question] Entry Prediction  
> A challenge file is a PNG that is **1 pixel by 1 pixel**, and the file on disk is **370 bytes**. You run a script that reads the pixel's low-order bits looking for a hidden message, and it prints `0000`. Is that run a wasted 5 minutes, or did you learn something? Commit to an answer and a one-sentence reason before opening the check.

> [!check]- Answer & Why  
> You learned something, and it was the most valuable result of the whole attempt. A 1-pixel RGBA image has 4 color values (red, green, blue, alpha), so it has room for only 4 hidden bits, and they are all zero. The guess "the message lives in the pixels" now has a measured upper limit of 4 bits and an observed value of nothing. A result that rules out a whole branch is progress, even though it found no flag. The cost only appears if you keep hunting in that branch afterward.

---

### Concrete-to-Abstract Model

**Concrete case.** The artifact is `deep_layers`, a forensics challenge from **TJCTF 2025**. It is archived in the public repository `sajjadium/ctf-archives` at `ctfs/TJCTF/2025/forensic/deep_layers/chall.png`. The statement says only: *"Not everything ends where it seems to..."* The archive does not keep the point value or solve count, so I use a **placeholder of 100 points** later and treat it as an estimate **[Unverified: real value unknown]**. SHA-256 of the file as I fetched it: `8928df80…57ad`.

Below is a constructed 45-minute attempt log of a novice. I built the *timeline* to show common behavior. Every *output* in the "Observed" column is real, copied from the commands in the next section.

| # | Minutes | Action | Observed | Verdict |
| --- | --- | --- | --- | --- |
| 1 | 0–2 | `file chall.png` | `PNG image data, 1 x 1, 8-bit/color RGBA, non-interlaced` | **Progress**: the image holds one pixel |
| 2 | 2–10 | Python script prints the pixel and its low bits | `[(0, 0, 0, 0)]` and `LSBs: 0000` | **Progress**: kills "message is in the pixels" |
| 3 | 10–18 | Same script, other bit orders and bit positions | all zeros again | **Activity**: re-running the same step |
| 4 | 18–25 | `steghide info chall.png -p ""` | `the file format of the file "chall.png" is not supported.` | **Activity**: tool-hopping |
| 5 | 25–35 | Reading forum posts on "1x1 PNG steganography" | nothing about *this* file | **Activity**: widening scope |
| 6 | 35–40 | `binwalk chall.png` | a Zip archive at offset 119, marked encrypted | **Progress** |
| 7 | 40–45 | `unzip -l chall.png` | `119 extra bytes…`, lists `secret.gz`, 55 bytes | **Progress** |

*(LSB means "least significant bit," the lowest-value bit of a color number. Flipping it changes a color too little for the eye to see, which is why people hide data there.)*

**The test used in the Verdict column.** Entry 4 does produce a fact, but it is a fact about the *tool* (steghide refuses PNG files), not about the artifact. So the test is:

> After this entry, can I write one sentence that is **true about the artifact**, **points at output I can show**, and **removes a hypothesis or names a concrete next probe**? If not, it was activity.

Time check: activity rows 3, 4, 5 cost $8 + 7 + 10 = 25$ minutes, which is $25 / 45 \approx 56\%$ of the session.

**Structural picture.** The diagram shows which observation killed which hypothesis, and where the real path opened.

```mermaid
flowchart TD
  A["Artifact: chall.png, 370 bytes"] --> H1["H1: message hidden in pixel low bits"]
  A --> H2["H2: more data sits outside the image"]
  H1 -->|"obs: 1 pixel = 4 bits, all 0000"| K1["H1 KILLED (one observation)"]
  K1 -.->|"keeps running anyway"| R["Rabbit hole: re-run, other tools, forum search"]
  H2 -->|"obs: image ends at byte 119, file is 370"| P["251 bytes unaccounted for (68%)"]
  P --> Z["Zip archive starts at offset 119"]
  Z --> L["Encrypted: needs a password"]
  L --> Q["Password chunk is visible near the top of the file"]
```

**Invariant (the rule underneath the example).**

> A minute is progress only if it changes the list of hypotheses. A negative result that deletes a hypothesis counts. A positive-looking output that deletes nothing does not.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: the cheap observation that kills H1 and opens H2

**The failed path, named.** The wrong hypothesis is **H1: "the flag is in the pixels."** The cue that tempted you was real: the statement says "hidden," and the file is an image. The evidence that kills it is the pixel itself.

**Step 1. Read the pixel and count its capacity.** *Why this step:* a hypothesis about hidden bits predicts a minimum amount of room. Check the room before you pick tools.

```bash
# Ubuntu 24.04.5 · Python 3.12.3 · Pillow 13.0.0 (Pillow prints a deprecation warning; ignore it)
python3 - <<'EOF'
from PIL import Image
im = Image.open("chall.png")
print(im.size, im.mode, list(im.getdata()))
bits = "".join(str(v & 1) for px in im.getdata() for v in px)
print("LSBs:", bits, "-> bits available:", len(bits))
EOF
```

Observed output:

```
(1, 1) RGBA [(0, 0, 0, 0)]
LSBs: 0000 -> bits available: 4
```

All four values are zero. Any bit position you choose from an all-zero pixel is also zero, so entry 3 in the log could have been predicted without running it. That is what "re-running the same step" means: you already know the output.

**Step 2. Compare the file size to the image's own end.** *Why this step:* one pixel cannot explain 370 bytes. A PNG file ends with a chunk named `IEND`, so anything after it is not part of the image.

```bash
# Python 3.12.3
python3 - <<'EOF'
d = open("chall.png","rb").read()
print("total bytes", len(d))
print("IEND chunk type at offset", d.find(b"IEND"), "-> file would end at", d.find(b"IEND")+8)
print("PK local header at offset", d.find(b"PK\x03\x04"))
EOF
```

Observed output:

```
total bytes 370
IEND chunk type at offset 111 -> file would end at 119
PK local header at offset 119
```

The image ends at byte 119, and the file is 370 bytes, so $370 - 119 = 251$ bytes are unaccounted for, about $251/370 \approx 68\%$ of the file. Those 251 bytes are 2,008 bits, against 4 bits of pixel room. `PK` is the signature that starts a zip archive. The file is a **polyglot**: valid as a PNG and valid as a zip.

**Step 3. List the archive without extracting it** (the "list before extracting" habit from earlier chapters).

```bash
# unzip 6.00 (Debian build)
unzip -l chall.png
```

Observed output:

```
warning [chall.png]:  119 extra bytes at beginning or within zipfile
  (attempting to process anyway)
  Length      Date    Time    Name
---------  ---------- -----   ----
       55  2025-06-05 22:18   secret.gz
```

The warning is expected. A zip reader finds its table from the *end* of the file, so the 119 PNG bytes in front do not stop it.

**Step 4. Try extracting, and read the refusal.** *Why this step:* the result tells you the next probe.

```bash
unzip -o chall.png
```

Observed output: `skipping: secret.gz unable to get password`. The archive is encrypted. `binwalk 2.3.4` reports the same thing in one table:

```
0     0x0    PNG image, 1 x 1, 8-bit/color RGBA, non-interlaced
90    0x5A   Zlib compressed data, default compression
119   0x77   Zip archive data, encrypted at least v1.0 to extract, compressed size: 67, uncompressed size: 55, name: secret.gz
348   0x15C  End of Zip archive, footer length: 22
```

**Alternatives rejected, and why.** Image-stego tools (`steghide`, bit-plane viewers) were rejected because their cue is *pixel data with real capacity*, and this pixel has 4 bits. Brute-forcing the zip password was rejected because it takes unbounded time while the file may already contain the password. That is a "free-information signal" from earlier chapters, so read the file first.

**Step 5. Look where a password would be.** The very first `xxd chall.png | head` shows a text chunk labeled `Password`:

```
00000020: 8900 0000 2569 5458 7450 6173 7377 6f72  ....%iTXtPassword
00000030: 6400 0000 0000 6344 4273 6557 6473 4d48  d.....cDBseWdsMHRwM3NzdzByZA==
```

`iTXt` is a PNG chunk type that stores text. The text looks like Base64 (letters and digits ending in `==`), an encoding that turns bytes into printable characters. Decode it, use it as the password, then unpack the inner gzip file:

```bash
# base64 (GNU coreutils) 9.4 · gzip 1.12
PW=$(strings -n 6 chall.png | sed -n 2p | tr -d ' ')
echo -n "$PW" | base64 -d
unzip -o -P "$(echo -n ''$PW" | base64 -d)" chall.png
zcat secret.gz
```

Observed output: the decoded password is `p0lygl0t_p3ssw0rd` (it reads as "polyglot password"); `unzip` extracts `secret.gz`; `file` reports `gzip compressed data, was "secret"`; `zcat` prints `tjctf{p0lygl0t_r3bb1t_h0l3}`. This is a retired challenge, so the flag is safe to show.

**Scored decision (this procedure's required ending).** Category: forensics, primary; container is the secondary label. Estimates are mine: $p = 0.75$ (cheap probes, source of every step visible), placeholder points $= 100$, so

$$
EV = p \times points = 0.75 \times 100 = 75
$$

With $T_{est} = 10$ minutes, the rate is $EV / T_{est} = 75 / 10 = 7.5$ per minute. Novice timebox: $k \times T_{est} = 2 \times 10 = 20$ minutes, with checkpoints at minutes 10 and 20. **Decision: GO. Next checkpoint at minute 10.**

**Stop and re-triage if:** two consecutive 10-minute checkpoints contain no new fact. Apply that rule to the log above. The checkpoints at minute 20 and minute 30 both fall in the no-new-fact stretch (entries 3 to 5), so the rule would have stopped the session at **minute 30**, five minutes before `binwalk` found the zip. The rule costs a pause. The rabbit hole cost 25 minutes.

#### Faded step

> [!question] Faded Step  
> Same log, different moment. You are at minute 12 on a different 1-pixel PNG, and your last two actions were a bit-plane script (all zeros) and a second run with a different channel order (all zeros). Your timebox is 20 minutes. (a) Which entry was progress and which was activity? (b) Name the single cheapest probe you would run next, and the fact you expect it to give you.

> [!check]- Answer & Why  
> (a) The first script was progress: it produced the fact "4 bits, all zero," which kills the pixel hypothesis. The second run was activity (re-running the same step), because the first result already predicted all zeros. (b) Compare the file size to where the image ends, with the Step 2 script, or run `binwalk`. You expect either "file ends at the image's end" (the data really is in the pixels, so the hypothesis was too hasty) or "N unaccounted bytes" (a second format is hiding). Either answer is a new fact, so either one counts as progress.

#### Misconception repair

**Misconception 1: "Trying many tools in a row is progress."** Tool count measures effort. Entries 3, 4 and 5 tried three different things and added zero facts about the file. What made entries 6 and 7 progress was not that they were different tools. It was that each output narrowed the search: `binwalk` and `unzip -l` revealed a second format. The fix is to name the hypothesis *before* you pick the tool, so the tool is chosen by a cue.

**Misconception 2: "A negative result is wasted time."** Entry 2 is the opposite case. It returned nothing, and it was the most informative entry in the log, because it deleted a hypothesis with one observation. Wasted time is what came *after* it: three more entries aimed at the dead branch.

**One boundary to keep.** A negative result kills only the hypothesis *as you tested it*. In another retired challenge, TJCTF 2025 `hidden_message` (a 100 × 100 PNG, file `suspicious.png`, SHA-256 `506f8147…93fb`, 809 bytes), the same LSB idea is correct: the image has 30,000 low bits of room, and the file ends exactly at `IEND`. Reading the low bit of all three color channels, pixel by pixel, printed a flag-format string (`tjctf{steganography_is_fun}`). Reading only one channel printed noise. So "LSB found nothing" is only a kill if your test matched how the data could be stored. When the capacity is real, check channel order before you kill.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In two or three sentences, explain why a negative result can count as progress, and give the one-sentence test that tells progress from activity. Use the `deep_layers` pixel as your example.

> [!check]- Answer & Why  
> A hypothesis list shrinks when an observation rules something out, and a smaller list means fewer places left to spend minutes. The pixel run printed `0000` from a 4-bit capacity, which ruled out the whole "message in the pixels" branch. The test: after the entry, can I write a sentence that is true about the *artifact*, that points at real output, and that removes a hypothesis or names a concrete next probe? "Steghide doesn't open PNGs" is true about the tool, so it fails the test.

> [!question] Exit Check 2: Transfer (novel application)  
> Here is a log for `hidden_message` (retired, TJCTF 2025). Mark each entry progress or activity, name the one observation that settles which hypothesis is alive, and write a go-or-stop decision with a time estimate to the next checkpoint. Timebox: 20 minutes, checkpoints every 10.
>
| Minutes | Action | Observed |
| --- | --- | --- |
| 0–1 | `file suspicious.png` | `PNG image data, 100 x 100, 8-bit/color RGB, non-interlaced` |
| 1–4 | size vs `IEND` check | file is 809 bytes; `IEND` at 801, so the image ends at 809 |
| 4–9 | read low bit of red channel only | unreadable bytes |
| 9–14 | read low bit of green channel only | unreadable bytes |
| 14–20 | read low bits of all three channels, in pixel order | starts with `tjctf{` |

> [!check]- Answer & Why  
> **Marks.** Entry 1: progress (pixel count and format known). Entry 2: progress, and the key one: it kills "extra data outside the image" because the file ends exactly where the image ends ($809 - 809 = 0$ trailing bytes), leaving pixels as the only place for data. Entries 3 and 4: **single-channel negatives are progress only the first time** (they show red alone does not carry the message). Running green is a legitimate test of a *different* hypothesis (green alone), but it is the start of tool-hopping if you do not first ask whether the capacity (30,000 bits across 3 channels) suggests all three carry data. Entry 5: progress, and the decisive one. **Decision at minute 20: GO**, but you are already at the end of the timebox with a flag-format string, so finish: next checkpoint 5 minutes out, only to read the full string. The lesson: the capacity number (30,000 bits) should have pointed you to the combined read at minute 4, saving about 10 minutes. A prior with real capacity beats a prior with none.

---

### Retention Anchors

**Core primitives**

- **Progress** = a new fact about the *artifact* (not the tool, not your effort) that narrows hypotheses or names a concrete next probe.
- **Kill** = one discriminating observation that removes a hypothesis (example: 4 bits, all zero).
- **Rabbit-hole signatures:** tool-hopping (a tool chosen by habit, not by a cue), re-running the same step (the output was predictable), widening scope (reading about the topic instead of the file).

**Causal edges**

- A hypothesis predicts a *capacity* or a *shape*; an observation either matches or kills it.
- Cheap probes (`file`, `xxd | head`, size vs end of image) kill wrong hypotheses faster than specialized tools do.
- A pre-committed rule ("two consecutive checkpoints with no new fact means stop and re-triage") fires when feeling busy would otherwise hide a stall. In the log above it fires at minute 30, not minute 45.

**Boundary conditions**

- A negative kills only the hypothesis *as tested*. Check that your test matched how the data could be stored (all three channels, correct order) before you declare a kill.
- The number $p$, the 100-point value, and $T_{est} = 10$ minutes are my estimates, not published data. Replace them with your own scoreboard values.
- Stopping means re-triage (reclassify, rebucket, reorder), not quitting the challenge forever. The full set of choices after a stop comes in the next unit, ch05.it03.

**Next:** ch05.it03, *Kill, Park, or Hand Off*, covers what to do with a challenge after the stop rule fires.