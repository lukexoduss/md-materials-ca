## Reading bytes: hex, ASCII, magic numbers, base64

### Advance Organizer

**Where you are.** Unit 2 of the pretraining chapter. Unit 1 gave you the pinned capture lab and the roles of `capinfos`, `tcpdump` and `tshark`, and the rule that evidence is hashed and then treated as read-only. This unit is the reading skill underneath all of that: looking at raw bytes and knowing what you are looking at.

**The problem it solves.** Later in this course you will pull a payload out of a stream and be handed a blob. Within seconds you need to say "text", "a file of type X", or "an encoded string", without trying every decoder you know. Guessing wastes the clock, and decoders often print garbage without complaining, which looks like a result.

**What this unit introduces (three ideas):**

1. Byte, character and hex digit are three different things.
2. Printable ASCII and file magic bytes (the fixed first bytes that identify a file type).
3. Base64 and hex as transport encodings: ways to write arbitrary bytes using only safe characters.

**Environment record.** Everything below was observed in my build container, which was **Ubuntu 24.04.5 LTS**. Your pinned lab is Debian/Kali, and I did not run these commands there. That makes the output on your lab `[Unverified]`. The tool behaviour should match, but re-run each command and record any difference.

| Tool | Package and version observed |
| --- | --- |
| `xxd` | `xxd` 2:9.1.0016-1ubuntu7.20 (`xxd -v` reports 2023-10-25) |
| `base64`, `base32`, `wc`, `sha256sum` | `coreutils` 9.4-3ubuntu6.3 |
| `file` | `file` 1:5.45-3build1 |
| `zip` | `zip` 3.0-13ubuntu0.2 |

**Artifact provenance (read this before trusting any hash).**

- **base64 string.** `bDNhcm5fdGgzX3IwcDM1` comes from the picoGym "Bases" challenge (General Skills, picoCTF 2019). I did not fetch the original challenge page. One public writeup quotes the challenge prompt as asking what this string means and says it has something to do with bases. A second writeup quotes the same string and reports that decoding it as base64 gives the answer. Two writeups agree, and I confirmed the decode myself below. The string is not from a forensics file, so the target's "forensics file" wording is only partly met. [github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/general-skills/bases)[gitbook](https://codingmace.gitbook.io/masterward/ctf/2019/picoctf/general)
- **PNG and ZIP.** My network allow-list blocks picoGym downloads, so I could not obtain a retired forensics file. The PNG and ZIP below are small samples I generated in the lab, and they are **not** picoGym files. They exercise the same signatures. When you have a retired picoGym forensics attachment, record its source URL and `sha256sum` in your lab notebook and repeat the dumps on it.

### Entry Prediction

> [!question] Entry Prediction  
> You are handed a file containing exactly this, with no other clue:  
> `bDNhcm5fdGgzX3IwcDM1`  
> Before running any decoder, name **two properties you can check by eye** and say what each would tell you.
>
> > [!check]- Answer & Why  
> > **1. Which characters appear.** Only letters, digits, `+` or `/`, and possibly trailing `=`. That is the base64 alphabet, a fingerprint, because no decoder is needed to see it.  
> > **2. Length.** Properly padded base64 has a length divisible by 4. This string has 20 characters and $20 \bmod 4 = 0$.
> >
> > Both checks cost seconds and rule hypotheses in or out. Trying decoders one after another costs minutes and can give false positives (you will see one below).

### Concrete-to-Abstract Model

**Concrete: a file you can read.** Create a text file and dump it:

```bash
# Base: Ubuntu 24.04.5 (observed). Debian/Kali: [Unverified]. Pkg: xxd 2:9.1.0016-1ubuntu7.20
printf 'hello zip\n' > note.txt
xxd note.txt
```

Observed output:

```
00000000: 6865 6c6c 6f20 7a69 700a                 hello zip.
```

Read the three columns left to right:

- `00000000:` is the offset, the position of the first byte on this line.
- `6865 6c6c ...` is the bytes in hex, shown in groups of two bytes.
- `hello zip.` is the same bytes drawn as characters. Bytes that are not printable are drawn as `.`. The final `.` here is really the newline byte `0a`, which `printf` added.

**Representational: the same byte, three ways.**

```bash
printf 'P' | xxd -b      # observed:  00000000: 01010000   P
printf 'P' | wc -c       # observed:  1
printf 'P' | xxd -p | wc -c   # observed: 3
```

| View | Value | Size |
| --- | --- | --- |
| Character | `P` | what a human sees |
| Byte (binary) | `01010000` | 8 bits, one byte |
| Hex | `50` | 2 hex digits |

The `3` from the last command is the two hex digits plus the newline that `xxd -p` appends. **One byte is two hex digits, because each hex digit encodes 4 bits ($2 \times 4 = 8$).**

**Abstract: the invariant.**

> A file is a sequence of bytes, each a number from 0 to 255. Nothing in a byte says what it means. Meaning comes from a reading convention: **text** (ASCII maps values 0x20 to 0x7e to printable characters), **file format** (a known header at the start), or **encoding** (bytes rewritten into safe characters so they survive a text channel).

**Printable ASCII, the recognition rule.** Spot-check with `printf 'A' | xxd`, which gives `41`. Likewise `a` is `61`, `0` is `30`, and `=` is `3d` (all observed). Text sits in a narrow band, so a dump whose right column is mostly readable is text.

**Magic bytes.** Dump the first bytes of the lab samples.

```bash
xxd sample.png        # observed (first 16 bytes): 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
xxd -l 4 -p sample.zip   # observed: 504b0304
file sample.png sample.zip
```

Observed `file` output:

```
sample.png: PNG image data, 1 x 1, 8-bit/color RGB, non-interlaced
sample.zip: Zip archive data, at least v1.0 to extract, compression method=store
```

- A PNG starts `89 50 4e 47 0d 0a 1a 0a`. The `50 4e 47` spells `PNG`, and the leading `89` is deliberately non-printable.
- A ZIP starts `50 4b 03 04`. The `50 4b` spells `PK`.
- The PNG specification defines its signature. I did not re-fetch the spec this session, but `file` agreed with my reading of the bytes.

**Recognition by structure.**

```mermaid
flowchart TD
  A["xxd dump of unknown blob"] --> B{"Right column mostly readable text?"}
  B -->|yes| T["Plain text: read it"]
  B -->|no| C{"First bytes match a known magic number?"}
  C -->|"89 50 4e 47..."| P["PNG: treat as image"]
  C -->|"50 4b 03 04"| Z["ZIP: treat as archive"]
  C -->|no| D{"Only A-Z a-z 0-9 + / and = ?
Length multiple of 4?"}
  D -->|yes| E["Probably base64: decode once, check for printable output"]
  D -->|no| F["Not a plain encoding yet: re-triage"]
  E --> G{"Printable or known magic after decode?"}
  G -->|yes| H["Done: record result"]
  G -->|"no after 3 decoders"| F
```

**Two shapes of base64 you can recognise without decoding** (both observed by encoding the sample files):

- Base64 of a PNG header begins `iVBORw0KGgo`.
- Base64 of a ZIP header begins `UEsDB`.

### Worked -> Faded Practice + Misconception Repair

**Worked example.** The string is `bDNhcm5fdGgzX3IwcDM1` (picoGym "Bases", source above). Timebox for a novice: **10 minutes** for this example.

*Step 1: Save it and record the evidence.*

```bash
printf 'bDNhcm5fdGgzX3IwcDM1' > bases.txt
sha256sum bases.txt
```

Observed:

```
efc16b97d149f5d52437e99e56b7986b44af3ee489b70553f8ba09fd94e662d3  bases.txt
```

*Why:* the lab rule is hash first. This hash is for my 20-byte file with **no** trailing newline. Add a newline and your hash will differ.

*Step 2: Look before you decode.*

```bash
xxd bases.txt
wc -c bases.txt
```

Observed:

```
00000000: 6244 4e68 636d 3566 6447 677a 5833 4977  bDNhcm5fdGgzX3Iw
00000010: 6344 4d31                                cDM1
20 bases.txt
```

*Why:* every byte is in the printable band, and the 20 characters are all letters and digits. The count of 20 divides by 4, so the string fits base64 with no padding.

*Step 3: Test the base64 hypothesis against its two rules in a script-free check.* My own run gave `True` for the alphabet test and `0` for `length % 4`, matching your eyes. Do not take that as proof, because plenty of non-base64 strings also pass.

*Step 4: Decode once.*

```bash
base64 -d bases.txt
base64 -d bases.txt | xxd
```

Observed:

```
l3arn_th3_r0p35
00000000: 6c33 6172 6e5f 7468 335f 7230 7033 35    l3arn_th3_r0p35
```

*Why this counts as success:* the output is fully printable and readable, so the data was plain text hidden behind a transport encoding. Note that 20 characters became 15 bytes. Base64 turns every 3 bytes into 4 characters.

**Show the failed path (wrong hypothesis: "it is hex").** Try the alternatives I rejected:

```bash
base32 -d bases.txt; echo "rc=$?"
xxd -r -p bases.txt | xxd; echo "rc=$?"
```

Observed:

```
base32: invalid input
rc=1
00000000: bd                                       .
rc=0
```

- `base32 -d` fails loudly, which is the helpful kind of failure.
- `xxd -r -p` returned success (`rc=0`) and printed **one unreadable byte, `bd`**, from a 20-character input. `[Inference]` it appears to have read only the first two characters, `bD`, as hex digits and stopped. I did not confirm that from the `xxd` source.
- That is a false positive: the tool reports success but the output is not meaningful. **Exit code 0 does not mean the data was understood.** Judge a decode by whether the output is printable text or a known magic number.

**Faded practice.** I produced these three strings by encoding the lab samples' first bytes. Classify each *without running a decoder*:

> [!question] Faded Step  
> a) `504b0304`  
> b) `UEsDBAoAAAA=`  
> c) `hello zip`
>
> For each, say whether it is text, hex, or base64, and what the underlying data probably is.
>
> > [!check]- Answer & Why  
> > **a)** Hex. Every character is `0-9` or `a-f` and the length is even. `50 4b 03 04` is the ZIP magic number, so it is a ZIP header written as hex.  
> > **b)** Base64. It uses the base64 alphabet, has 12 characters ($12 \bmod 4 = 0$) and one `=` pad. The opening `UEsDB` is the signature of a base64'd ZIP header (observed when I encoded the first 8 bytes of `sample.zip`).  
> > **c)** Plain text, the content of `note.txt`. Its dump shows only printable hex values `68 65 6c 6c 6f 20 7a 69 70`.
> >
> > The point is that each answer rests on **alphabet and length**, not on trying decoders.

**Misconception repair.**

> [!question] Misconception 1: "base64 is encryption"  
> You decoded `bDNhcm5fdGgzX3IwcDM1` with `base64 -d` and no key. What does that tell you about the claim that base64 protects data?
>
> > [!check]- Answer & Why  
> > It protects nothing. The decode needed no secret, only the published alphabet. Base64 is a **transport encoding**: it lets arbitrary bytes travel through channels that only accept text. Encryption needs a key that an attacker lacks. If a decode needs no key, it was an encoding.

> [!question] Misconception 2: "one hex digit is one byte"  
> From the `P` example, how many hex digits make a byte, and why?
>
> > [!check]- Answer & Why  
> > Two. `P` is `50`, which is `01010000`. A hex digit covers 16 values, which is 4 bits, so one digit is **half a byte** and two digits make one byte of 8 bits.

**Stop and re-triage if:** you have tried **3** decoders and none produced printable output or a known magic number. The data is then probably not a plain encoding (it may be encrypted, compressed, or a format you have not identified), and you should go back to the dump and look at the structure again.

**Timebox** for a novice on this unit's flow: about **30 minutes** to run all the commands and answer the checks.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: causal explanation  
> Explain in 3 to 4 sentences why checking the alphabet and length of an unknown string is a better first move than running `base64 -d`, `base32 -d` and `xxd -r -p` in turn. Use the `xxd -r -p` result from this unit as evidence.
>
> > [!check]- Answer & Why  
> > The alphabet and length checks cost seconds and rule hypotheses in or out before you commit to any decoder. Decoders do not reliably tell you when they are wrong: `xxd -r -p` returned exit code 0 and one meaningless byte (`bd`) from a 20-character input, so running it as a test would have looked like a success. Recognition first means you run one decoder with a reason, and you judge its output by whether it is printable or matches a magic number. Blind spraying burns time and produces false positives.

> [!question] Exit Check 2: novel application  
> Two files each hold exactly 20 base64 characters (plus a newline at most). `bases.txt` holds `bDNhcm5fdGgzX3IwcDM1`. A second file `sample.b64` holds `aGVsbG8sIGJhc2U2NAo=`. Without decoding, say which one has more decoded bytes and by how many, and state your rule.
>
> > [!check]- Answer & Why  
> > `bases.txt` decodes to more. Base64 maps 3 bytes to 4 characters, so 20 characters carry up to 15 bytes. Padding records missing bytes in the final group: no `=` means a full group, one `=` means that group held 2 bytes, and two `=` means 1 byte. `bases.txt` has no `=`, so it decodes to 15 bytes (observed: `l3arn_th3_r0p35` is 15 bytes). `sample.b64` has one `=`, so it decodes to 14 bytes (it was made from `hello, base64` plus a newline). The difference is 1 byte, and the rule is: **decoded length $= 3 \times$ (groups) minus the number of `=` pads**.

**Timed drill (do this from memory, no notes):** within 3 minutes, dump an unknown 3-line file with `xxd`, say whether it is text, a PNG, a ZIP, or likely base64, and state which of those three tells you the answer. If you cannot, re-read the diagram above. This is the habit that makes triage fast later.

**Rebuild the lab samples (runnable).** The PNG round-trips exactly. I verified that this base64 text decodes to a file with the same hash I recorded (`b1ff9c8e...`).

```bash
# Base: Ubuntu 24.04.5 (observed); coreutils 9.4-3ubuntu6.3
printf '%s' 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC' | base64 -d > sample.png
sha256sum sample.png
# observed: b1ff9c8ea3a780bad09b346c423d2d0e46815926879b18e841d928376a946640  sample.png
```

The sample ZIP will not match my hash: `zip` stores the file's modification time, so rebuild it with `printf 'hello zip\n' > note.txt; zip -q -X sample.zip note.txt` and record **your** hash. My copy was 124 bytes and my PNG was 69 bytes (both observed with `stat`).

### Retention Anchors

**Core primitives**

- A byte is 8 bits, a number from 0 to 255. A hex digit is 4 bits, so two hex digits make one byte.
- A character is a human symbol. ASCII maps byte values `0x20` to `0x7e` to printable characters, and `xxd` draws everything else as `.`.
- Magic bytes identify file types: PNG is `89 50 4e 47 0d 0a 1a 0a`, ZIP is `50 4b 03 04`.
- Base64 writes bytes using `A-Z a-z 0-9 + /` and `=` padding, 3 bytes to 4 characters. Hex writes each byte as 2 digits.

**Causal edges**

- Because meaning is not stored in a byte, you infer it from reading conventions: text, header, or encoding.
- Because base64 needs no key, it is transport, not secrecy.
- Because decoders can "succeed" on wrong input, you judge a decode by its output, not its exit code.
- Because recognition costs seconds and spraying costs minutes, check alphabet and length first.

**Boundary conditions**

- Hex strings are made only of characters that are also in the base64 alphabet, so alphabet alone cannot separate them. Length and context decide.
- Padding can be absent when the byte count is a multiple of 3 (as in `bases.txt`), so a missing `=` does not rule out base64.
- Re-triage after 3 failed decoders, or if the output is neither printable nor a known magic number.
- Hashes in this unit belong to my copies. Your pinned Debian/Kali output is `[Unverified]` until you re-run it.
