## Timed Triage Drill, Version 2

### Advance Organizer

**Goal.** Given an unknown blob, state its true type and structure in 3 minutes using only byte-level inspection. If the blob is layered or damaged, unwind it and repair it enough to get at the payload.

**You already have these tools** (one-sentence refreshers):

- **Triage order (ch01.it03):** `xxd` the head, `strings`, entropy, then the tail.
- **Carving (ch04.it04):** scan the whole blob for signatures, then cut with `dd` using the format's own length fields.
- **Streaming recovery (ch05.it03):** a damaged stream still yields its prefix, and a CRC that no longer matches pinpoints the changed field.
- **Ambiguity and order (ch06.it02):** a fingerprint can fit more than one encoding, so peel one layer, re-identify, and backtrack under a budget.

**New in this unit** (three things):

1. One integrated decision tree.
2. Per-step time budgets that sum to 180 seconds.
3. A re-triage trigger log: what you saw, which hypothesis died.

**When it applies.** Use it whenever you meet an unlabelled or untrusted blob in a jeopardy-style (CTF) challenge and the clock is running.

> **Lab record (read once, then trust it).**
>
> - **Observed on:** Ubuntu 24.04.5 authoring sandbox, shell `dash` unless noted.
> - **Your lab image** is Debian stable or Kali-rolling. Expect the same output shapes, and record your own versions with `dpkg -s <pkg>` [Unverified: byte-identical output across the two images].
> - **Versions observed:** `xxd 2:9.1.0016-1ubuntu7.20`, `file 1:5.45-3build1`, `binutils 2.42-4ubuntu2.10` (provides `strings`), `gzip 1.12-1ubuntu3.2`, `coreutils 9.4-3ubuntu6.3` (provides `base64`, `dd`), Python 3.12.3.
> - **Artifacts.** The sandbox has no network, so I could not pull from a retired-challenge archive. The worked and faded examples use two real, publicly distributed sample files from the `git` package (`1:2.43.0-1ubuntu7.4`): `/usr/share/gitweb/static/git-favicon.png` and `git-logo.png`. I damaged and wrapped them myself to build the chains, and I say so each time. Your five-drill ladder (see Retention Anchors) uses blobs from your course's retired-challenge set.
> - **Licensed or hardware tools:** none needed. Everything below is free.

#### The integrated decision tree

Each branch is chosen by an artifact you can see, not by a guess.

```mermaid
flowchart TD
  A["Blob arrives. Start clock."] --> B["S1 Signature: xxd head + file"]
  B -->|"magic matches a container or compressor"| P["S6 Peel: remove outer layer, re-run S1"]
  B -->|"no magic, all printable"| C["S2 Alphabet + length fingerprint"]
  B -->|"no magic, not printable"| D["S3 Entropy"]
  C -->|"hex or base32 or base64 rule fits"| P
  C -->|"no rule fits"| D
  D -->|"near 8, flat"| X["Unknown residue: log it, stop"]
  D -->|"spiky or lower"| E["S4 Tail: trailing bytes after the logical end?"]
  E -->|"yes: more signatures inside"| F["S5 Carve with dd using length fields"]
  E -->|"no"| G["S7 Parse and repair"]
  F --> P
  P -->|"known magic again"| P
  P -->|"parser rejects or CRC bad"| G
  G -->|"parser accepts"| H["S8 State type + structure, log"]
  A -.->|"2 steps over budget in a row, or a hypothesis dies"| R["Re-triage: write the log line, go back to S1"]
```

### Entry Prediction

> [!question] Entry Prediction  
> You are handed a 175-byte file named `blob`. Every byte is printable and the entropy tool reports **5.49 bits/byte**. A teammate reasons: "Unreadable text with mid-high entropy means a keyed cipher, so I'll brute-force single-byte XOR and keep the key whose output scores the highest printable ratio." Predict what the 256-key search will show, and say whether that evidence can confirm or kill the teammate's hypothesis.

> [!check]- Answer & Why  
> **Observed:** key `0x00` (no change at all) scored **1.00** printable, and key `0x07` also scored **1.00**. The best key tied with "do nothing".  
> **Why:** the scoring test asks whether the output is printable, but the input already is. XOR with a small key moves printable bytes to other printable bytes, so the score cannot discriminate.  
> **Lesson:** a scoring function only works if the *input* fails it. Printable-ratio scoring on text-armoured data is meaningless. The right first move was the alphabet fingerprint, which you will see below.

### Conceptual Why + Worked Example

#### Why the procedure is shaped this way

- **Cheap, high-information checks come first.** The first 8 bytes and the tail identify most formats. Entropy bands (English text about 4–5 bits/byte, compressed or encrypted near 8) separate "text-armoured" from "packed".
- **Each layer hides the next layer's signature.** Peel one layer, re-identify, repeat. Never guess two layers ahead.
- **Parsers are checksum-gated, so a damaged file tells you where it is damaged.** Repair means the *fewest* bytes that make the parser accept the file.
- **Time budgets exist because the failure mode is sunk cost.** When a step's budget is spent, you record what you saw and move on. You do not dig deeper.

#### Per-step budgets (sum = 180 s)

| Step | Action | Budget |
| --- | --- | --- |
| S1 | `xxd | head`, `file` | 25 s |
| S2 | `strings`, alphabet + length fingerprint | 20 s |
| S3 | Entropy | 15 s |
| S4 | Tail | 15 s |
| S5 | Signature scan / carve | 15 s |
| S6 | Peel loop (about 20 s per layer) | 40 s |
| S7 | Parse and repair | 40 s |
| S8 | State type and structure, write log | 10 s |

**Novice timebox:** 10 minutes on a first drill, shrinking to 3 minutes by drill five. **Stop and re-triage if two steps in a row exceed their budget.**

#### Worked example: one blob, three layers, one damaged field

**Setup (my construction, from the real `git-favicon.png`).** I changed one IHDR field and wrapped the file as gzip, then Base64:

```sh
# dash, Ubuntu 24.04.5 sandbox; python3 3.12.3, gzip 1.12, coreutils 9.4
# Source file: 115 bytes, observed `file` output: PNG image data, 16 x 16, 2-bit colormap, non-interlaced
# Tamper: the IHDR height 16 becomes 25 (low byte only), then gzip -n -9, then base64
gzip -n -9 -c mangled.png > m.gz && base64 m.gz > blob.txt
```

Observed `ls -l`: `blob.txt` is 175 bytes across 3 lines. You never see the setup in a real drill, only the blob. Now run the drill, with the reason beside each step.

**S1: Signature.**

```sh
xxd blob.txt | head -3
```

Observed first line: `48 34 73 49 41 41 41 41 41 41 41 43 41 2b 73 4d H4sIAAAAAAACA+sM`.

- **Reasoning:** no magic number. Every byte is in the printable range 0x20–0x7e. The alphabet looks like Base64, so go to S2.
- **Alternatives rejected:** `file` on this text was not needed. A "text" verdict says nothing about *which* text.

**S2: Alphabet + length fingerprint.**

```sh
tr -d '\n' < blob.txt | grep -Eq '^[A-Za-z0-9+/]+=*$' && echo "base64 alphabet OK"
tr -d '\n' < blob.txt | wc -c
```

Observed: `base64 alphabet OK`, and `172` characters.

- 172 is a multiple of 4, and the trailing `=` (the last observed line ends `...HMAAAA=`) encodes a remainder of input length mod 3.
- **Hex rejected:** `grep -Eq '^[0-9a-fA-F]+$'` printed `not hex`. The string contains `H`, `s`, `+`.
- **Base32 rejected:** it has lowercase letters, and base32 uses A–Z and 2–7.

**S3: Entropy** (using the given formula, `ent.py`, which prints distinct byte values and bits per byte).

Observed: `175 bytes, 59 distinct values, 5.49 bits/byte`.

- A 64-character alphabet caps entropy at 6 bits/byte. 5.49 on 175 samples is consistent with Base64 text, not with packed data near 8.
- **Cipher hypothesis killed here** (see the Entry Prediction).

**S4: Tail.**

```sh
tail -c 16 blob.txt | xxd
```

Observed: `4145 4165 6264 7361 484d 4141 4141 3d0a AEAebdsaHMAAAA=.`.

- Only the `=` pad and a newline follow the data. No appended bytes. Carve not needed.

**S5: Signature scan** (done on the decoded layers below). Observed on the final PNG: `PNG [0]`, `ZIP []`, `gzip []`, `JPEG []`. One signature, at offset 0, so nothing is embedded.

**S6: Peel, hand then tool.**

*By hand (first 4 Base64 characters `H4sI`):*

| char | index | 6 bits |
| --- | --- | --- |
| H | 7 | 000111 |
| 4 | 56 | 111000 |
| s | 44 | 101100 |
| I | 8 | 001000 |

Concatenated: `000111 111000 101100 001000`. Regroup in 8s: `00011111 10001011 00001000` = `1F 8B 08`.

*By tool:*

```sh
base64 -d blob.txt > l1.bin; xxd l1.bin | head -2; file l1.bin
```

Observed bytes `1f8b 0800 0000 0000 0203`. `file` reports: `gzip compressed data, max compression, from Unix, original size modulo 2^32 115`. The hand result matches the tool.

The gzip header reads field by field: `1F 8B` magic, CM=`08` (deflate), FLG=`00` (no FNAME), MTIME=`00000000`, XFL=`02`, OS=`03`. The last 8 bytes are `79 b7 6c 68 | 73 00 00 00`: CRC32 then ISIZE, which is `0x73` = 115 bytes (little-endian).

```sh
gzip -dc l1.bin > l2.bin; file l2.bin
```

Observed: `PNG image data, 16 x 25, 2-bit colormap, non-interlaced`. The 115 bytes match ISIZE.

**S7: Parse and repair.** `file` only *reports a guess*. Run the chunk walker (`walk.py`, which checks CRC32 over type + data):

```
off=   8 len=  13 type=IHDR crc=BAD
   w,h = (16, 25)
off=  33 len=   9 type=PLTE crc=OK
off=  54 len=  37 type=IDAT crc=OK
off= 103 len=   0 type=IEND crc=OK
```

- IHDR's CRC fails while all later chunks pass, so the damage is inside the 13 IHDR bytes (a **checksum-gated field**).
- **Brute force over a small domain:** try heights 1–65,535 (65,536 candidates, cheap), recomputing `zlib.crc32(b'IHDR' + ihdr)` each time. Observed: `crc hits: [16]`.
- **Independent check:** inflate the IDAT stream. Observed: 80 bytes. Colour type 3 with bit depth 2 and width 16 is 4 data bytes per row plus 1 filter byte, so 5 bytes per row, and 80 ÷ 5 = **16 rows**.
- **Minimal patch** (note the safe byte-writer: `xxd -r -p`):

```sh
cp l2.bin fixed.png
printf '00000010' | xxd -r -p | dd of=fixed.png bs=1 seek=20 conv=notrunc
file fixed.png; python3 walk.py fixed.png
cmp -l l2.bin fixed.png
```

Observed: `4 bytes copied`; `PNG image data, 16 x 16, 2-bit colormap, non-interlaced`; all four chunks `crc=OK`; `walk ended at 115 of 115`; and `cmp -l` lists exactly **one** differing byte (offset 24, 1-based). `sha256sum` of `fixed.png` starts `1804b48a915671fb`, the same prefix as the original package file.

**S8: Statement.** "Base64 text → gzip → PNG, 16×16, colour type 3 (palette), IHDR height field damaged and repaired by CRC search, cross-checked by inflated IDAT size. No trailing data."

**Re-triage trigger log (this run):**

| Step | What I saw | Hypothesis that died | New hypothesis |
| --- | --- | --- | --- |
| S2/S3 | printable, 59 distinct values, 5.49 bits/byte, Base64 alphabet | "keyed cipher, XOR it" | Base64 text, peel it |
| S7 | `file` says PNG 16×25, but IHDR `crc=BAD` and IDAT inflates to 16 rows | "`file` verdict is trustworthy" | Height field changed, search by CRC |

The wrong first path here is the XOR hypothesis, killed by two numbers rather than by feel.

**Hand-vs-tool ledger (so far).**

| Encoding | By hand | By tool | Which was faster, and why |
| --- | --- | --- | --- |
| Base64 | `H4sI` → `1F 8B 08` | `base64 -d` | Hand is fine for 4 characters and shows *why* the fingerprint holds. For 172 characters the tool wins easily because the regrouping is mechanical. |
| gzip frame | header fields and ISIZE read off | `gzip -dc` | Hand reads the frame in seconds. Decoding the Huffman body by hand is out of scope for a 3-minute budget, so the tool does it. |
| CRC32 | not realistic | `zlib.crc32` | Tool only. |

> **Magic mode is not understanding.** CyberChef's Magic operation is a heuristic search over operations. It tells you *what it found*, not *why*, and a learner who only clicks it cannot name the trigger at a branch. I did not run it here. If you use it, do it only after you have decoded each layer by hand once, and write down which was faster.

### Faded Example

**Setup (my construction, from the real `git-logo.png`, 206 bytes, `file`: `PNG image data, 72 x 27, 8-bit colormap, non-interlaced`):**

```sh
# bash 5 on Ubuntu 24.04.5; gzip 1.12, xxd 2:9.1.0016
S2=/usr/share/gitweb/static/git-logo.png
gzip -n -9 -c $S2 > f.gz                                   # observed: 225 bytes
head -c $(( $(stat -c %s f.gz) - 8 )) f.gz > f_trunc.gz     # cut the 8-byte trailer
xxd -p f_trunc.gz | tr -d '\n' > faded.txt; echo >> faded.txt
```

Observed: `faded.txt` is 435 bytes. It starts `1f8b0800000000000203eb0cf073e7e592e2626060e0f5f4`.

**Step 1 (done for you): fingerprint.** Only `[0-9a-f]`, even length (434 characters), so hex. The observed ambiguity check is useful: `base64 -d faded.txt` exits with `rc=1` *and still* writes 325 bytes that `file` labels `data` at 6.40 bits/byte. Hex is also a valid Base64 alphabet, so a decoder that produces output is **not** evidence that it was the right decoder.

**Step 2 (done for you): peel.** `xxd -r -p faded.txt > f1.bin`, then `file f1.bin` reports: `gzip compressed data, max compression, from Unix, original size modulo 2^32 631081`.

> [!question] Faded steps: you fill in 3–5  
> **Step 3.** `gzip -dc f1.bin > f2.bin` prints `gzip: f1.bin: unexpected end of file` with `rc=1`. Is the output file empty? What does the "original size 631081" in the `file` line tell you, and should you trust it?
>
> **Step 4.** Name a second way, other than `gzip -dc`, to get the prefix, and say what the final check (stop condition) is.
>
> **Step 5.** Write your S8 statement and one re-triage log row.

> [!check]- Answer & Why  
> **Step 3.** `f2.bin` is **not** empty: observed 206 bytes, and `file` says `PNG image data, 72 x 27, 8-bit colormap`. The truncation removed only the 8-byte trailer, so the data survived. **Missing gzip trailer does not mean missing data.** The 631081 is meaningless: `file` reads the last 4 bytes of the file as ISIZE, but those bytes are now deflate data (`29 a1 09 00` little-endian = 0x0009a129 = 631081). The real trailer of the untruncated file ends `ce 00 00 00`, i.e. 206.  
> **Step 4.** Streaming decompress: `zlib.decompressobj(-15)` on `f1.bin[10:]` (skip the 10-byte header, raw DEFLATE needs `wbits=-15`). Observed: `206 bytes recovered; eof = True`. Stop condition: parser accepts. The chunk walker showed IHDR `crc=OK`, PLTE `crc=OK`, IDAT `crc=OK`, IEND `crc=OK`, `walk ended at 206 of 206`, and `sha256sum` of `f2.bin` matched the packaged `git-logo.png` (prefix `803d4dfe05979847`).  
> **Step 5.** "Hex text → gzip with the 8-byte trailer missing → PNG 72×27, palette image, intact." Log row: S2 saw printable hex-alphabet text but `base64 -d` also produced output → "Base64" hypothesis died when its output lacked any signature; new hypothesis hex.  
> **Why this works:** each answer ties an observed artifact (non-empty output, a trailer that no longer matches, a parser that accepts every chunk) to the branch it triggers, so you can reuse the reasoning on a blob you have not seen.

### Boundary Conditions & Failure Modes

- **Entropy on tiny samples is unreliable.** The 175-byte blob scored 5.49 with only 59 distinct byte values; that is a sample-size effect as much as a property of the format. Below a few hundred bytes, trust the alphabet and signature checks over the entropy number.
- **`file(1)` reads fixed positions.** On the truncated gzip it read a trailer that was not there and printed a garbage size. Treat its output as a hypothesis to verify, never as the result.
- **Wrong decoder, plausible output.** `base64 -d` on hex text returned `rc=1` yet still wrote bytes. Always check the *signature* of the output, not whether a tool printed something.
- **Shell trap when patching bytes.** In `dash`, `printf '\x00\x00\x00\x10' | dd ...` printed **16 bytes copied**, because `dash` writes the characters literally. `bash` gave 4 bytes. Observed with `wc -c`: `dash` 16, `bash` 4, `xxd -r -p` 4. Use `xxd -r -p` or a Python `bytearray`.
- **Small-domain brute force only.** Searching heights 1–65,535 is 65,536 CRC checks. If *two* IHDR fields were wrong you would face about $2^{32}$ candidates (one 32-bit field) or worse, so you need independent evidence, such as the inflated IDAT size, to pin one field first.
- **Budget traps.** If S1 and S2 both run over budget, that is your re-triage trigger. Writing it down and restarting at S1 is the plan working, not the plan failing.
- **Unknown high-entropy residue** is a valid stop condition. Log it and move on.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Rebuild the worked-example blob yourself on your lab image (use the Setup commands, writing `mangled.png` with a Python `bytearray` that sets the IHDR height field to 25). Then, **with a visible clock**, run S1–S8 on `blob.txt` without looking at this unit. Write: (a) the trigger artifact at each branch, (b) one alternative you rejected and why, (c) your re-triage log, and (d) a completed hand-vs-tool ledger row for the **hex** layer of the faded example, stating which was faster.

> [!check]- Answer & Why  
> **(a)** S1: no magic, printable. S2: Base64 alphabet + length 172 (multiple of 4) + `=`. S3: 5.49 bits/byte, capped below 6. S4: only `=` and newline after the data. S6: `1F 8B` after Base64 decode, then PNG signature. S7: IHDR `crc=BAD`, IDAT inflates to 16 rows.  
> **(b)** Any of: XOR brute force (printable-ratio scoring cannot discriminate); hex (the string contains `H`, `s`, `+`); trusting `file`'s "16 x 25" (CRC fails).  
> **(c)** Two rows as in the worked example's log.  
> **(d)** Hex by hand: `1f` → `0001 1111`, `8b` → `1000 1011`, so `1F 8B`, fast for two bytes and it names the gzip signature. For 217 bytes the tool (`xxd -r -p`) wins because the conversion is purely mechanical. Hand wins only when it is the *fingerprint* you want.  
> **Why this is the check:** it forces the trigger-to-branch mapping from memory, not from a recipe.

> [!question] Transfer  
> A different blob: its `strings` output is empty, `xxd | head` shows `50 4B 03 04`, the tail shows `50 4B 05 06` near the end, and there are two extra `1F 8B` signatures in the middle of the file. Which branch of the tree do you take first, what would you carve with, and which wrong first hypothesis would cost you the most time?

> [!check]- Answer & Why  
> **Branch:** S1 gives a ZIP at offset 0 (local file header `50 4B 03 04`) with the end-of-central-directory record (`50 4B 05 06`) near the end, so the outer layer is a ZIP. Peel it, then re-identify. The two interior `1F 8B` hits are either gzip members inside it or coincidental bytes.  
> **Carve:** only after S4/S5, using the format's own length fields (ZIP header sizes, gzip trailer), not by guessing boundaries with `dd`.  
> **Costliest wrong hypothesis:** "the interior `1F 8B` means the whole file is gzip". A signature is a leading-bytes claim, and a hit in the middle of a file proves nothing alone. The clock-and-log rule says: give it its S5 budget, then move on.  
> **Why:** the outer container's signature at offset 0 and its end record near the tail fix the structure. Interior hits are evidence about contents, not about the outer type.

### Retention Anchors

**Decision triggers.**

| You see | Branch |
| --- | --- |
| Magic at offset 0 | S6: peel, re-run S1 |
| All printable, no magic | S2: alphabet + length rule |
| `[0-9a-f]` only, even length | hex |
| `A–Z a–z 0–9 + /`, length multiple of 4, `=` pad | Base64 |
| `A–Z 2–7`, multiple of 8, `=` pad | Base32 |
| Entropy near 8, flat | Unknown residue: log and stop |
| Bytes after the logical end | S5: carve by length fields |
| Parser rejects or CRC bad | S7: minimal edit, validate by parser |
| Two steps in a row over budget, or a hypothesis dies | Re-triage: log, restart at S1 |

**Invariants.**

- The type lives in the bytes, not the name or the `file` verdict.
- Peel one layer at a time and re-identify after each.
- A CRC that fails points at the changed field.
- Minimal edit: change the fewest bytes (here, exactly one).

**Common error traps.**

- *"Speed comes from memorising recipes."* Refuted: the clock is beaten by the table above, which maps an artifact to a branch, and by cutting off sunk cost.
- *"Re-triage means I failed."* Refuted: it is the planned response to a dead hypothesis, and the log row is the product.
- Trusting a tool that printed output on the wrong guess.
- Scoring printable ratio on text-armoured data.
- Digging past a step's budget.

> [!question] Retrieval prompt  
> A blob is 434 characters of only `[0-9a-f]`. `base64 -d` exits non-zero but still writes bytes. Which branch of the table applies, and what is your evidence?

> [!check]- Answer & Why  
> **Branch:** hex, then S6: peel and re-run S1.  
> **Evidence:** the alphabet is `[0-9a-f]` and the length is even.  
> **Why:** hex digits are also valid Base64 characters, so a decoder that writes output is not evidence it was the right one. Confirm by decoding with `xxd -r -p` and checking that the result starts with a real signature such as `1F 8B`.

**Five-drill ladder.** Run five unseen blobs from your retired-challenge set, each with a visible clock and a trigger log. Novice target: 10 minutes on drill one, 3 minutes by drill five. Each drill ends with either a type-and-structure statement or a logged re-triage.

**Next:** ch06.it05, the unaided end-to-end transfer.
