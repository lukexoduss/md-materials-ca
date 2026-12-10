## Branch Dispatch and Nested Carriers

### Advance Organizer

**Goal.** Take any media file, pick the right branch (image, audio, or document) from what the file *is*, then treat each payload you pull out as a new input to the same sweep. A depth cap and a hash ledger stop the loop. Every tool run needs a reason stated first.

**Refreshers.**

- *ch07.it01:* a fixed sweep table gives each probe a trigger, a reason, rejected alternatives, a timebox, and a stop condition.
- *CTF01:* zip, gzip, and tar wrap files and can be unwrapped one layer at a time.

**Three new ideas.**

1. **Branch selection** by container type and a lossy/lossless flag.
2. **Payload-as-carrier recursion** with a depth cap.
3. **Loop detection** by hashing every extracted artifact.

**Terms, pre-trained.**

- *Carrier:* a file that hides something.
- *Payload:* the hidden thing, which may itself be a carrier.
- *Depth:* how many layers deep you are. The original file is depth 0.
- *Hash:* a fixed-size fingerprint of a file's bytes. Identical bytes give an identical hash, and any changed byte gives a different one.
- *Ledger:* your running list of hashes already seen.

**Timebox: 30 minutes. Stop and re-triage at the depth cap or on any repeated hash.** Re-triage means you stop running tools and write down three things: the last file's hash and type, the probes already run, and the hypotheses still alive. Then you choose the next probe by information gain per second.

**Environment contract.** Two environments appear below, and I keep them separate on purpose.

| Block | Base image | Packages | Status |
| --- | --- | --- | --- |
| Loop and ledger demos (Cox archives) | `ubuntu:24.04`, a Debian-family image. I could run only this one. | gzip 1.12, UnZip 6.00 (Debian build), file 5.45, GNU tar 1.35, coreutils `sha256sum` | **Run by me.** Output is observed. |
| `dolls.jpg` transcript | Kali (the cited run used kali-linux-2021.01) | binwalk v2.2.1 | **Transcribed from public writeups, not re-run by me.** |

Your pinned Debian/Kali tag may print slightly different text. Record yours, because any difference is data.

> [!question] Entry Prediction  
> You carve a ZIP out of `dolls.jpg` and unzip it. It yields exactly one new file, an image. Predict three things:  
> (a) your very next action,  
> (b) how many more times you repeat it,  
> (c) what could make the repetition never end.

> [!check]- Answer & Why  
> **(a)** Treat the new image as a brand-new input. Hash it, identify it by magic bytes, and dispatch it to a branch. It is not a result. It is the same problem one layer down.  
> **(b)** You can't know in advance. In the real challenge below it was three more times, for four peels in total. A cap is how you bound a number you can't predict.  
> **(c)** A file whose extraction yields *itself*. Every step "succeeds" and produces a file, so a rule like "stop when nothing extracts" never fires. You will see this run live in the Conceptual Why section.

### Conceptual Why

**Concrete.** A Matryoshka doll is a set of dolls, each inside the next. Opening one gives you another doll, not the prize. A file can be built the same way.

**Representational.** The diagram shows the whole procedure. It has two exits that are *not* success: the loop exit and the cap exit.

```mermaid
flowchart TD
  A["New input file at depth d"] --> B{"sha256 already in ledger?"}
  B -- yes --> S1["STOP: loop. Re-triage"]
  B -- no --> C["Add hash to ledger"]
  C --> D{"d at the cap?"}
  D -- yes --> S2["STOP: cap. Re-triage"]
  D -- no --> E{"Dispatch on magic bytes and lossy flag"}
  E --> F["Image branch"]
  E --> G["Audio branch"]
  E --> H["Document branch"]
  E --> I["Plain container: unzip, gunzip, tar"]
  F --> J{"Payload carved and validated?"}
  G --> J
  H --> J
  I --> J
  J -- "has file magic bytes" --> K["New input at depth d+1"]
  K --> A
  J -- "text, flag-shaped" --> Z["Plausibility check, then submit"]
  J -- "nothing validated" --> S3["Null result: report probes run"]
```

**Abstract: three rules, each with its reason.**

1. **Dispatch on what the bytes say, never on the extension.** Reading magic bytes takes about 2 seconds. It rules out most of the roughly 25 probes you have learned, so it has the best gain per second of any step.
2. **Every payload goes back through the same front door.** The ledger check and the cap sit *before* dispatch, so they apply to every layer equally.
3. **Hash every artifact, and cap the depth.** The hash catches *repeats*. The cap catches chains that keep changing. You need both, because they stop different failures.

### The Dispatch Table (new idea 1)

The lossy flag matters because a lossy encoder rounds values to save space. A bit you planted in pixel or sample values *before* encoding is not expected to survive that rounding. The same reasoning applies to JPEG quantisation.

| Magic bytes (not the extension) | Lossy? | Branch | Probes it unlocks | Probes it demotes |
| --- | --- | --- | --- | --- |
| PNG `89 50 4E 47`, BMP, GIF | lossless | Image-lossless | chunk walk to IEND, text chunks, pixel LSB planes, palette order, alpha | coefficient histograms (no DCT here) |
| JPEG `FF D8 FF` | lossy | Image-lossy | marker walk to EOI, APPn/COM, EXIF thumbnail, coefficient tools, passphrase attack | pixel LSB planes (rounded away) |
| WAV `RIFF…WAVE` (PCM) | lossless | Audio-lossless | RIFF chunk walk, data length vs file size, sample LSB, spectrogram | none |
| MP3, OGG, AAC | lossy | Audio-lossy | ID3 and metadata, spectrogram, trailing bytes | sample LSB |
| PDF `%PDF-` | n/a | Document | `%%EOF` revisions, streams, embedded files, invisible text | all pixel and sample probes |
| ZIP containing `[Content_Types].xml` | n/a | Document (OOXML) | parts, hidden runs, comments, orphaned media | none |
| Other ZIP, gzip, tar | n/a | Plain container | peel with `unzip`, `gunzip`, `tar`, then re-enter | none |
| Anything else | ? | Unknown | entropy-by-offset map, `strings` with UTF-16LE, then re-triage | none |

### Worked Example: `dolls.jpg`, picoCTF 2021 "Matryoshka doll"

**Provenance.** This is a 30-point forensics challenge from picoCTF 2021. Its competition is over, and many writeups are archived. The file is hosted outside the domains my sandbox can reach, so I could not download it. Every offset and hash below is transcribed from a public writeup, and each is marked as such. [ctftime](https://ctftime.org/writeup/28926)

Three writeups print three *different* flag strings. [Inference] That suggests per-player copies of the challenge. For that reason this unit prints no flag, and your hashes may differ from the ones below. The method transfers even if the bytes don't.

**Step 1. Fingerprint and dispatch.**  
*Reason (stated before running):* it takes about 2 seconds, it decides the branch, and the filename is not evidence.

```bash
# Image: kali (cited run: kali-linux-2021.01). Pin your own tag.
sha256sum dolls.jpg   # ledger row, depth 0
file dolls.jpg
```

*Observed (transcribed):* `file` reports the content as a PNG of 594 by 1104 pixels with 8-bit RGBA colour, even though the name says `.jpg`. [ithome](https://ithelp.ithome.com.tw/articles/10416086)

*Decision:* this is a type-versus-extension mismatch, so use the **Image-lossless** branch.  
*Rejected:* the JPEG branch. Its coefficient probes are sound for real JPEGs, but this file isn't one. Running a pixel-LSB grid first was also rejected: the grid is expensive for a novice, and cheaper structural probes come before it.

**Step 2. Scan for foreign regions.**  
*Reason:* a signature scanner reports every candidate file's offset in one pass. That is far cheaper per second than testing the pixels.

```bash
# binwalk v2.2.1 (version as shown in the cited transcript)
binwalk -e -M dolls.jpg   # -e carve known types, -M recurse into carved files
```

*Observed (transcribed):* A ZIP archive starts at offset 272492 (0x4286C) and contains `base_images/2_c.jpg`. Another transcript names the first carved file `4286C.zip`, which matches that offset, and reports the end-of-archive marker at 651612 (0x9F15C) with a 22-byte footer. [ithome](https://ithelp.ithome.com.tw/articles/10416086)[github](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

*Rejected:* the entropy-by-offset map. It is valid, but slower for this goal, so it is the backup if the scan finds nothing.  
*Alternative flag spellings:* binwalk reports a depth limit in its help text. One transcript shows the recursion depth defaults to 8. Newer binwalk major versions may spell flags differently [Unverified]. Run `binwalk --help` on your tag. [tistory](https://j4sper.tistory.com/49)

**Step 3. Validate the candidate by re-parse.**  
*Reason:* a signature hit can be a false positive inside compressed data. A hit is a hypothesis, and parsing the whole archive is the test. This is the spiral link to ch02.it04.

A footer length of 22 means no archive comment, so the archive should end at $651612 + 22 = 651634$. The carve length is $651634 - 272492 = 379142$ bytes. That is my arithmetic from the transcribed offsets.

```bash
dd if=dolls.jpg of=layer1.zip bs=1 skip=272492 count=379142 status=none
sha256sum layer1.zip
unzip -t layer1.zip     # accept ONLY if it exits 0 with no errors reported
```

I did not run this block on the real file, so there is no observed output to show. The acceptance rule is the exit code of `unzip -t`. If it fails, the hypothesis "this is a ZIP" is dead, and you go back to the backup probe.

**Step 4. Peel, and meet the failed path.**

> **Wrong hypothesis H2: "the first payload is the flag."**  
> **Killed by:** the unzipped file is `2_c.jpg`, another image. The extraction tree in one transcript shows each level holding a zip plus the next image, down to a final level holding `flag.txt`. The first payload was a doll, not the prize. [github](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16)

**Step 5. Re-enter the sweep at depth 1, then 2, then 3.** For each layer: hash it, add it to the ledger, run `file`, dispatch, and scan.

| Depth | File | MD5 prefix as binwalk printed it | Ledger verdict |
| --- | --- | --- | --- |
| 0 | `dolls.jpg` | 4e20dca6… | new |
| 1 | `2_c.jpg` | 4d6e68a7… | new |
| 2 | `3_c.jpg` | 03116a4e… | new |
| 3 | `4_c.jpg` | 4e139c3a… | new |
| 4 | `flag.txt` | not scanned (not a carrier) | new, but not a container [Author | susie | +3](https://gist.github.com/05t3/d81076eb7f74bb8cce7a72039b0d9a16) |

The hash column is MD5, and binwalk prints it for you. MD5 is fine for spotting an *accidental* repeat. For evidence records, keep using sha256, as in earlier units. For `2_c.jpg` and the rest, the transcripts do not show `file` output. You must run `file` on each layer rather than assume it is a JPEG because of its name.

**Step 6. Stop.** At depth 4 the file is plain text, not a carrier. Run the plausibility check: printable-byte ratio, then flag shape (`picoCTF{…}`). Submit the value from *your* copy.

**Why the cap is 6.** The doll needed four peels, so the cap is four plus two spare. The number is a budget I chose. It is not a fact about CTFs.

| Phase | Minutes |
| --- | --- |
| Dispatch plus scan | 5 |
| Layer 1 by hand (carve and validate) | 5 |
| Layers 2–4 at 5 each | 15 |
| Final check | 2 |
| **Total** | **27 of 30** |

That leaves 3 minutes of margin, which is why a novice does the *first* layer by hand and automates the rest.

### Loop Detection Is Real (new ideas 2 and 3)

**Wrong hypothesis H3: "recursion needs no limit if each step makes progress."** Here is the artifact that kills it. Russ Cox published his "Zip Files All The Way Down" post in March 2010. In it, each zip contains another zip named `r/r.zip`. The files `r.gz`, `r.tar.gz`, and `r.zip` are in the public repo `github.com/rsc/quine` under `qzip/`. I cloned it and ran the loop below. [jakechampion](https://hn.jakechampion.name/reader/https://research.swtch.com/zip)[swtch](https://research.swtch.com/zip)

The script is for *reading*, as you can follow the logic without writing it. It is the bookkeeping skeleton. The image, audio, and document branches plug in at the `*)` line.

```bash
#!/usr/bin/env bash
# Image: ubuntu:24.04 | gzip 1.12, UnZip 6.00, file 5.45, tar 1.35
CAP=6
: > ledger.txt
cur=$1
for depth in $(seq 0 ''$CAP"); do
  h=$(sha256sum ''$cur" | cut -d' ' -f1)
  if grep -q "^$h" ledger.txt; then
    echo "depth=$depth REPEAT ${h:0:12}  -> STOP, re-triage"; exit 3
  fi
  echo "$h  $cur" >> ledger.txt
  echo "depth=$depth ${h:0:12} $(file -b ''$cur" | cut -c1-30)"
  case "$(file -b --mime-type ''$cur")" in
    application/zip)  rm -rf "L$depth''; mkdir ''L$depth"; unzip -q -o "$cur'' -d ''L$depth"
                      cur=$(find ''L$depth" -type f | head -1) ;;
    application/gzip) gunzip < "$cur'' > ''L$depth.out"; cur="L$depth.out" ;;
    *) echo "depth=$depth not a peelable container -> branch table"; exit 0 ;;
  esac
done
echo "DEPTH CAP $CAP reached -> STOP, re-triage"; exit 4
```

**Observed on `r.zip`** (sha256 `d152d368…`), with the ledger check on:

```
depth=0 d152d368ca2d Zip archive data, at least v2.
depth=1 REPEAT d152d368ca2d  -> STOP, re-triage        (exit 3)
```

**Observed on the same file with the ledger check deleted.** It prints seven identical lines for depths 0 through 6, then `DEPTH CAP 6 reached`, and exits 4. Every `unzip` succeeded and produced a file. That is not progress. It is the same bytes seven times.

The two guards stop different failures. The ledger stops the loop at depth 1, which is cheap. The cap is the backstop for a chain whose bytes keep changing, because a changing chain never repeats a hash.

### Faded Example: a loop with period 2

Real artifact: `r.tar.gz` (346 bytes, sha256 `2edc54ca…`). It is gzip wrapped around tar, so the repeat does not appear one layer down. Run the same ledger idea. I have filled in some lines, and you fill in the rest.

```
depth=0 2edc54ca6852 gzip compressed data, from FAT
depth=1 fb025ad6a120 ______
depth=2 ______
```

Questions:

- **(1)** What does depth 1's `file` say, and which branch or command peels it?
- **(2)** What file does that peel produce, and how do you know it is a loop before the ledger fires?
- **(3)** What is the depth 2 line? Explain why a check that only compares a layer to its *immediate parent* would miss it.

> [!question] Faded Example: fill in the blanks above, then open the answer.

> [!check]- Answer & Why  
> **(1)** `tar archive`. `gunzip` produced it from the gzip layer. The branch is **Plain container**, peeled with `tar -xf`.  
> **(2)** `tar tvf` lists one member, `r/r.tar.gz`, of **346 bytes**. That is the same size as the file you started with. Its sha256 is `2edc54ca…`, identical to depth 0 (both observed).  
> **(3)** `depth=2 REPEAT 2edc54ca6852 -> STOP, re-triage` (exit 3).  
> *Why the ledger and not a parent check:* the chain goes A → B → A. Depth 2 differs from its parent (depth 1) but equals its *grandparent*. Comparing only to the parent would see "different" and continue forever. The ledger compares against *every* earlier hash, so it catches loops of any period.

### Boundary Conditions & Failure Modes

| Failure | What happens | Defence |
| --- | --- | --- |
| Layers change bytes each cycle (a timestamp or counter differs) | The hash never repeats | The **cap** is the only stop. It is a budget, not a proof. |
| Signature hit that isn't a real layer | You "peel" a false positive inside compressed data | Validate by full re-parse (`unzip -t`) before counting it as depth+1. |
| A DOCX treated as a plain ZIP | `unzip` works, so you lose the document-branch probes | List members first. If `[Content_Types].xml` is present, dispatch to Document. |
| Polyglot (valid in two formats) | Two branches both validate | Run both under the timebox, each as its own ledger lineage. |
| Pixel-LSB grid on a JPEG | Noise, because the rounding removed the carrier | The dispatch table demotes it before you spend time. |
| Hostile archive that expands enormously | Fills disk | List compressed and uncompressed sizes (`unzip -l`) before extracting. Extract only into a size-limited scratch volume. |
| Extracted executable or script | Tempting to run | Inspect statically, never execute. The evidence mount stays read-only. |

**Null result.** If every branch runs clean, you report a *bounded* null: "no payload found by these probes, in this order, in this time." You do not report "nothing is hidden."

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem  
> Without running anything, predict what `./sweep_loop.sh r.gz` prints and what exit code it returns. Also state how many rows are in `ledger.txt` afterward. Then say in one sentence why this is a loop and not a deeper layer. Run it to check yourself.

> [!check]- Answer & Why  
> **Observed:**
>
> 
>
```
depth=0 937106999b56 gzip compressed data, was "rec
depth=1 REPEAT 937106999b56  -> STOP, re-triage        (exit 3)
```
>
> The ledger has **1 row**, because the repeat fires before a second row is written.  
> `gunzip` returned bytes whose sha256 equals the input's, and `cmp` agreed (exit 0). Cox's post shows the same check, with `cmp` printing nothing. A layer you can only reach by producing yourself is not deeper. [swtch](https://research.swtch.com/zip)

> [!question] Transfer  
> At depth 2 you extract `layer.bin`. `file` says RIFF WAVE audio, PCM. The ledger holds three distinct hashes, the cap is 6, and 12 minutes are used. Name the branch. Give the first two probes and the *reason* for each. Name one probe you reject for now and why. State the stop condition.

> [!check]- Answer & Why  
> **Branch:** Audio-lossless (RIFF WAVE, PCM).  
> **Probe 1:** RIFF chunk walk, plus data-chunk length against file size. *Reason:* it takes seconds, and trailing or unlisted bytes are exactly where a whole *file* would sit. A file with known magic bytes becomes a new input at depth 3.  
> **Probe 2:** spectrogram. *Reason:* it is one render, and it can show image-in-spectrogram, SSTV lines, or tone patterns without a parameter grid.  
> **Rejected for now:** the sample-LSB extraction grid. It needs many parameter guesses (channels, bit order, scan order), so it has the lowest gain per second, and it comes after the cheap structural probes come back empty.  
> **Stop condition:** a 5-minute share for this layer. If nothing validates, report a bounded null for this branch and re-triage with about 13 minutes left, rather than letting one layer eat the whole timebox.

### Retention Anchors

| Decision triggers | Invariants | Error traps |
| --- | --- | --- |
| New file appears → hash, ledger check, *then* dispatch | Every artifact is hashed before any tool touches it | "First payload = flag" |
| `file` disagrees with the extension → trust `file` | The ledger check and cap sit in front of dispatch | Comparing only to the parent hash |
| Signature hit → validate by re-parse before counting a layer | A reason is stated *before* each tool runs | Treating a successful `unzip` as proof of progress |
| Cap reached or hash repeated → stop and re-triage | Cap = budget; ledger = loop proof | Raising the cap with no stated reason |
| Final file is text → plausibility check, then submit | Retired material only | Copying another writeup's flag. Use your own copy's value. |

Next unit: ch07.it03.
