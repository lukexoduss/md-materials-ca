## Offline-Artifact Family: Reversing, Forensics, and Stego Cues

### Advance Organizer

**Position:** Chapter 2, Unit 9 of 28. This unit covers challenges that hand you files and no live service. On a jeopardy scoreboard (a grid of independent challenges, each worth points), you must label them before you can score them.

- **ch00.it04 refresher:** in the first 90 seconds you identify a file with `file`, magic bytes (the signature at its start), `strings`, and archive listings, before extracting anything.
- **ch02.it01 refresher:** a URL with HTTP-visible state cues web, and a remote host and port plus an ELF binary (a Linux compiled program) cues pwn.

| New cue | What you see | Question it poses |
| --- | --- | --- |
| Reversing | Binary or script, no remote service | What input does it accept, or what input produced this output? |
| Forensics | pcap, disk, memory or image, often with "find" or "recover" | What is recorded in here? |
| Container/stego | A file hidden inside another file | What else is in these bytes? |

A **pcap** is a recording of network traffic. A **disk image** is a copy of a drive's contents, and a **memory dump** is a copy of a machine's RAM. **Steganography** ("stego") means hiding data inside ordinary-looking content, such as an image's pixel values.

#### Lab record

**Base image deviation:** all output below was observed on **Ubuntu 24.04.5** (Debian-derived), **not Debian or Kali**, because those images and mirrors were unreachable. Behaviour on Debian/Kali is [Unverified].

**Provenance:** the files are third-party GitHub copies of retired challenges. They were not compared against the official picoCTF servers.

- vault-door-1: picoCTF 2019, 100 points [github](https://johantannh.github.io/picoctf2019-writeup/reversing)
- reverse_cipher: picoCTF 2019, reversing, 300 points [pwn](https://future.pwn.college/dojo/ctf-archive/module/picoctf2019)
- Glory of the Garden and shark on wire 1: picoCTF 2019, 50 and 150 points [github](https://johantannh.github.io/picoctf2019-writeup/forensics)
- Matryoshka doll: 30 points, from picoCTF 2021, not 2019 [ctftime](https://ctftime.org/writeup/28926)[github](https://djm89uk.github.io/picogym_f.html)

Base: Ubuntu 24.04.5 · `git` 2.43.0 · `coreutils` 9.4-3ubuntu6.3 · `file` 1:5.45-3build1 · `binutils` 2.42-4ubuntu2.10 · `unzip` 6.0-28ubuntu4.1 · `xxd` 2:9.1.0016-1ubuntu7.20 · `tshark` 4.2.2-1.1build3 · `binwalk` 2.3.4+dfsg1-5 · Python 3.13.18

```bash
sudo apt-get install -y git file binutils unzip xxd tshark binwalk
mkdir lab && cd lab          # new, empty directory
git clone -q --filter=blob:none --no-checkout https://github.com/HHousen/PicoCTF-2019 h
git clone -q --filter=blob:none --no-checkout https://github.com/Kasimir123/CTFWriteUps k
git clone -q --filter=blob:none --no-checkout https://github.com/kevinjycui/picoCTF-2019-writeup v
mkdir art
git -C v show "HEAD:Reverse Engineering/vault-door-1/VaultDoor1.java" > art/VaultDoor1.java
git -C h show "HEAD:Reverse Engineering/reverse_cipher/rev"       > art/rev
git -C h show "HEAD:Reverse Engineering/reverse_cipher/rev_this"  > art/rev_this
git -C h show "HEAD:Forensics/shark on wire 1/capture.pcap"       > art/capture.pcap
git -C h show "HEAD:Forensics/Glory of the Garden/garden.jpg"     > art/garden.jpg
git -C k show "HEAD:2021-03-picoCTF/matryoshka-doll/Original-Files/dolls.jpg" > art/dolls.jpg
git -C h show "HEAD:Forensics/extensions/flag.txt"                > art/flag.txt
git -C h show "HEAD:Forensics/What Lies Within/buildings.png"     > art/buildings.png
cd art && sha256sum *
```

Observed (the install line was not part of the captured output):

```text
274d2abae52a0b42b60e3b12fb48277caccfa0735925bfc41927239f12eb5cbd  VaultDoor1.java
9f5f284e29a89d2ccf112795490ea635acc9fd1e1f6999324142e4e93a77655a  buildings.png
c1e9b47357cb03d48ecfae87a52b321bfe15f985d527d910558875384a195fca  capture.pcap
9e259dfe25b1749775feaedd392f251e200738d07e9b215f766d4a976bddd906  dolls.jpg
8784a61cd4edcd41f6e732c1aebb060a27e73e267ada812fe0ee72a408e96b55  flag.txt
04a0baf6e6f63fa081fe053e1badcf9a64f5372bfdc7ff09107ed91978518338  garden.jpg
cf982324ae4d466a1c46afcd4a9f3adcae762027b3520937129b798849e9f81a  rev
cb3904de43f351c79d0bce0b0d3b2968bf68ec5f56d32bd5c25c5356de6cc375  rev_this
```

None of the probes in this unit executes a challenge file. Run the rest from inside `art/`.

> [!question] Entry Prediction  
> You get `VaultDoor1.java`, `rev` plus `rev_this`, `capture.pcap`, `garden.jpg` and `dolls.jpg`. No statement gives a host and port. Before reading on, write down:
>
> 1. Which files pose a reversing problem?
> 2. Which image, if either, has another **file** inside it?
> 3. What evidence would change your answer to 2?

> [!check]- Answer & Why
>
> 1. `VaultDoor1.java`, and `rev` with `rev_this`. Both contain program logic you must understand.
> 2. Only `dolls.jpg`. `garden.jpg` has extra **text** after the picture, not an embedded file.
> 3. A listing or signature scan of the bytes. The picture on screen and the `.jpg` extension tell you neither.

### Intuition to Formalism (Concreteness Fading)

#### The scored decision (used for every procedure)

- **label:** the category
- **p(label):** chance the label is right
- **timebox:** 2 minutes per challenge for labelling
- **p(solve):** chance your team finishes it
- **EV** = p(solve) × points
- **rate** = EV ÷ estimated solve minutes

Both probabilities use the grid 0.05, 0.1, 0.25, 0.5, 0.75. All p values and minutes below are illustrative estimates for a novice [Inference], not measurements. The points come from two different years, so treat the set as a drill board.

#### Worked Example 1: vault-door-1 (reversing)

**Trigger:** a source file is attached, and the statement is about a vault guarded by "complicated arrays". It gives no host or port.

Base: Ubuntu 24.04.5 · `file` 5.45 · `grep` 3.11

```bash
file VaultDoor1.java
grep -nE 'next\(\)|boolean checkPassword|length\(\)|Access' VaultDoor1.java
grep -c 'charAt' VaultDoor1.java
```

```text
VaultDoor1.java: C++ source, ASCII text
8:	String userInput = scanner.next();
11:	    System.out.println("Access granted.");
13:	    System.out.println("Access denied!");
22:    public boolean checkPassword(String password) {
23:        return password.length() == 32 &&
32
```

`grep` also matched line 9, omitted here: `String input = userInput.substring("picoCTF{".length(),userInput.length()-1);`

| Decision step | Why |
| --- | --- |
| Ignore "C++ source" | The file is Java. `file` guesses text languages from content patterns, so confirm by reading. |
| Look for where input enters | Line 8 reads it, and line 9 strips the `picoCTF{...}` wrapper. |
| Look for the accept/reject test | `checkPassword` decides between "granted" and "denied". |
| Count the constraints | A length of 32 and 32 matching lines for `charAt` (read one character at a given position). The password is spelled out, out of order. |
| Reject web and pwn | No URL, no host and port. |

**Scored decision:** reversing · p(label) 0.75 · labelled within 2:00 · p(solve) 0.75 × 100 = **EV 75** · 10 min · **rate 7.5/min**

**Stop and re-triage if** you cannot point to both the input and the accept test within 2 minutes.

#### Worked Example 2: shark on wire 1 (forensics)

**Trigger:** a `.pcap` and the words "Recover the flag." The traffic already happened, so there is nothing to connect to.

Base: Ubuntu 24.04.5 · `file` 5.45 · `tshark` 4.2.2

```bash
file capture.pcap
tshark -r capture.pcap -q -z io,phs   # count frames by protocol
```

Observed, trimmed to the main rows (run as root, which printed a warning; use a normal user):

```text
capture.pcap:    pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 262144)
eth                                      frames:2317 bytes:202359
  ip                                     frames:1230 bytes:113479
    udp                                  frames:1140 bytes:107983
      data                               frames:749 bytes:60996
    tcp                                  frames:22 bytes:1408
  arp                                    frames:738 bytes:44226
```

**Why this probe:** it summarises 2317 frames (captured messages) on one screen. Scrolling packet by packet was rejected because it costs minutes and does not help the label. UDP is a simple way of sending messages without setting up a connection. Many UDP frames show only as `data`, meaning `tshark` named no higher protocol. That is a place to start solving, not something to solve during triage.

**Scored decision:** forensics · p(label) 0.75 · 2:00 · p(solve) 0.5 × 150 = **EV 75** · 15 min · **rate 5.0/min**

**Stop and re-triage if** the file does not parse as a capture. Re-check it with `file` and `xxd | head`.

#### Worked Example 3: Matryoshka doll (container), including the failed path

**Trigger:** one image, and a statement about dolls nested inside each other, ending "What's the final one?"

**Wrong hypothesis:** "It is an image puzzle, so the secret is hidden in the pixels. Open stego tools."

Base: Ubuntu 24.04.5 · `file` 5.45 · `xxd` 9.1 · `unzip` 6.00

```bash
file dolls.jpg
xxd dolls.jpg | head -n 2
unzip -l dolls.jpg
```

```text
dolls.jpg:       PNG image data, 594 x 1104, 8-bit/color RGBA, non-interlaced
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0252 0000 0450 0806 0000 0026 c7bf  ...R...P.....&..
Archive:  dolls.jpg
warning [dolls.jpg]:  272492 extra bytes at beginning or within zipfile
  (attempting to process anyway)
  Length      Date    Time    Name
---------  ---------- -----   ----
   383940  2021-03-16 08:23   base_images/2_c.jpg
---------                     -------
   383940                     1 file
```

**Evidence that kills the hypothesis:** the listing names a file, `base_images/2_c.jpg`, stored inside the "image". The payload is an appended ZIP archive (appended means added after the end). No pixel analysis is needed to find it.

`unzip` exits with status **1** here (warning, still processed). A script that chains commands with `&&` would stop at this point.

A second opinion comes from `binwalk`, which scans for known signatures at every offset (byte position).

Base: Ubuntu 24.04.5 · `binwalk` 2.3.4

```bash
binwalk dolls.jpg
```

```text
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             PNG image, 594 x 1104, 8-bit/color RGBA, non-interlaced
[20 TIFF and Zlib rows omitted; a Python SyntaxWarning also omitted]
272492        0x4286C         Zip archive data, at least v2.0 to extract, compressed size: 378954, uncompressed size: 383940, name: base_images/2_c.jpg
651612        0x9F15C         End of Zip archive, footer length: 22
```

Confirm the nesting with one layer only, extracted into a new directory.

Base: Ubuntu 24.04.5 · `unzip` 6.00 · `file` 5.45

```bash
mkdir ../layer && cd ../layer
unzip -q ../art/dolls.jpg -d layer1
file layer1/base_images/2_c.jpg
unzip -l layer1/base_images/2_c.jpg
cd ../art
```

Observed (the extraction warning and the table rules are omitted; the run used the full path to `dolls.jpg`):

```text
layer1/base_images/2_c.jpg: PNG image data, 526 x 1106, 8-bit/color RGBA, non-interlaced
warning [layer1/base_images/2_c.jpg]:  187707 extra bytes at beginning or within zipfile
   201447  2021-03-16 08:23   base_images/3_c.jpg
```

The same shape repeats. Triage ends here.

**Scored decision:** container · p(label) 0.75 · 2:00 · p(solve) 0.75 × 30 = **EV 22.5** · 5 min · **rate 4.5/min**

**Stop and re-triage if** a layer lists no further file and shows no readable flag.

#### Representational: from file shape to label

```mermaid
flowchart TD
    A["Statement plus attachments"] --> B{"Remote host and port, or URL?"}
    B -- yes --> R["Remote-service family (ch02.it01)"]
    B -- no --> C["Run file on every attachment"]
    C --> D{"What shape is it?"}
    D -- "script, source, ELF" --> E["Find the input and the check or output"]
    E --> REV["Reversing"]
    D -- "pcap, disk, memory" --> FOR["Forensics"]
    D -- "image or archive" --> F{"Listing or scan shows an inner file?"}
    F -- yes --> CON["Container"]
    F -- no --> G{"Statement asks to find or recover?"}
    G -- yes --> FOR2["Forensics, pixel stego unproven"]
    D -- "none of these" --> X["Unlabelled: stop at 2:00, move on"]
    G -- no --> X
```

#### Faded Example: reverse_cipher

The statement says a binary and a text file were recovered, and ends "Can you reverse the flag." No host or port is given.

Base: Ubuntu 24.04.5 · `file` 5.45 · `binutils` 2.42 · `coreutils` 9.4

```bash
file rev rev_this
strings -n 4 rev | grep -nE 'flag|rev_this|fopen|fread|fputc|socket|listen|gets|system'
nm -D rev        # functions the program borrows from system libraries
wc -c rev_this
```

```text
rev:             ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=523d51973c11197605c76f84d4afb0fe9e59338c, not stripped
rev_this:        ASCII text, with no line terminators
4:fopen
6:fputc
8:fread
17:flag.txt
18:rev_this
19:No flag found, please make sure this is run on the server
40:fread@@GLIBC_2.2.5
43:fputc@@GLIBC_2.2.5
52:fopen@@GLIBC_2.2.5
                 w _ITM_deregisterTMCloneTable
                 w _ITM_registerTMCloneTable
                 w __cxa_finalize@GLIBC_2.2.5
                 w __gmon_start__
                 U __libc_start_main@GLIBC_2.2.5
                 U exit@GLIBC_2.2.5
                 U fclose@GLIBC_2.2.5
                 U fopen@GLIBC_2.2.5
                 U fputc@GLIBC_2.2.5
                 U fread@GLIBC_2.2.5
                 U puts@GLIBC_2.2.5
24 rev_this
```

> [!question] Complete the decision
>
> 1. Category, and the input/output relationship you suspect?
> 2. The statement says "recovered". Why not forensics?
> 3. The strings mention a "server". Why not pwn?
> 4. With p(solve) 0.25, 300 points and 30 minutes, what are EV and rate?

> [!check]- Answer & Why
>
> 1. **Reversing.** The names and imports suggest it reads `flag.txt`, transforms it, and writes `rev_this` [Inference]. You hold the output and want the input.
> 2. "Recovered" is backstory about how the files were obtained. The task verb is "reverse", and the artifact is a program plus its output.
> 3. The string is an error message inside the program. The statement gives no host and port, so there is no service to attack.
> 4. EV = 0.25 × 300 = **75**. Rate = 75 ÷ 30 = **2.5/min**. Label: reversing, p(label) 0.75, timebox 2:00.
>
> **Stop and re-triage if** a host and port appear in the statement.

#### Abstract invariant

> **Label by what you must do to the artifact.** Understand its logic → reversing. Search a record for something → forensics. Separate one file from another → container.
>
> Order of evidence: (1) is there a live service, (2) what the bytes are, (3) what the verb asks. Extensions and thumbnails are claims to be checked.

### First-Principles Mechanism & Misconceptions

#### Why one file can be two things

A PNG closes with a final block named `IEND`, and image viewers stop there. A ZIP keeps its index near the **end** of the file, and ZIP tools locate it by searching from the end. Bytes in front are tolerated, so both readers succeed on the same file.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 200" role="img" aria-label="Byte layout of dolls.jpg and garden.jpg (svg_diagram)"><title>Byte layout of dolls.jpg and garden.jpg (svg_diagram)</title><g font-family="sans-serif" font-size="13" fill="currentColor"><text x="20" y="20">dolls.jpg: 651634 bytes (svg_diagram)</text><rect x="20" y="30" width="259" height="38" fill="none" stroke="currentColor" stroke-width="1.5" /><rect x="279" y="30" width="361" height="38" fill="currentColor" fill-opacity="0.15" stroke="currentColor" stroke-width="1.5" /><text x="90" y="54">PNG picture</text><text x="400" y="54">appended ZIP archive</text><text x="20" y="86">0</text><text x="279" y="86" text-anchor="middle">272492</text><text x="640" y="86" text-anchor="end">651634</text><text x="20" y="125">garden.jpg: 2295192 bytes (not to scale)</text><rect x="20" y="135" width="540" height="38" fill="none" stroke="currentColor" stroke-width="1.5" /><rect x="560" y="135" width="80" height="38" fill="currentColor" fill-opacity="0.15" stroke="currentColor" stroke-width="1.5" /><text x="250" y="159">JPEG picture</text><text x="600" y="159" text-anchor="middle">text</text><text x="20" y="191">0</text><text x="560" y="191" text-anchor="middle">2295134</text><text x="640" y="191" text-anchor="end">+58</text></g></svg>

You can verify both boundaries. Save this as `offsets.py` **outside** `art/`.

Base: Ubuntu 24.04.5 · Python 3.13.18, standard library only

```python
import sys, pathlib
art = pathlib.Path(sys.argv[1])
d = (art / "dolls.jpg").read_bytes()
g = (art / "garden.jpg").read_bytes()
print("dolls : size", len(d), "| PNG ends", d.find(b"IEND") + 8, "| first ZIP header", d.find(b"PK\x03\x04"))
end = g.rfind(b"\xff\xd9") + 2   # FF D9 marks the end of a JPEG
print("garden: size", len(g), "| JPEG ends", end, "| trailing bytes", len(g) - end)
```

Run `python3 -I ../offsets.py .` from `art/`. `-I` stops Python from loading code planted in the current directory.

```text
dolls : size 651634 | PNG ends 272492 | first ZIP header 272492
garden: size 2295192 | JPEG ends 2295134 | trailing bytes 58
```

The PNG ends on exactly the byte where the ZIP starts, which matches the 272492 "extra bytes" that `unzip` reported.

#### Misconception 1: "Any binary is a pwn challenge"

- **Predict:** `rev` is an ELF, so a learner holding this belief files it under pwn.
- **Refute:** pwn needs a target running somewhere else that holds the flag. This challenge gives a program and an output file, with no host and port.
- **Repair:** ELF tells you the **format**. The statement and the delivery mode tell you the **task**.

**Boundary:** the absence of `socket` or `listen` in `nm -D` does **not** prove there is no remote service. Pwn programs often just read the keyboard stream while a separate wrapper handles the network. Use the statement to decide delivery mode.

#### Misconception 2: "Any image hides a steganographic payload"

- **Predict:** both images need pixel-level stego tools.
- **Refute:** `dolls.jpg` holds an appended archive. `garden.jpg` holds appended plain text (shown below). Neither needs pixel analysis.
- **Repair:** run cheap checks on the file structure first: `file`, `strings`, `unzip -l`, `binwalk`. Consider pixel stego only after these fail.

**Boundary:** a failed listing rules out a readable ZIP. It does not rule out other hidden formats or pixel-level hiding.

### Contrasting Cases

#### Same extension family, different shape: Glory of the Garden

The statement reads "This garden contains more than it seems." It has no "find" verb.

Base: Ubuntu 24.04.5 · `file` 5.45 · `binutils` 2.42 · `unzip` 6.00

```bash
file garden.jpg
strings -n 8 garden.jpg | tail -n 3 | sed -E 's/picoCTF\{[^}]*\}/picoCTF{REDACTED}/'
unzip -l garden.jpg
```

Observed (flag redacted by the command; `unzip` message trimmed):

```text
garden.jpg:      JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 2999x2249, components 3
wae:uc(>YwG
s\]|."Ue
Here is a flag "picoCTF{REDACTED}"
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive.
```

**Scored decision:** forensics · p(label) 0.75 · 2:00 · p(solve) 0.75 × 50 = **EV 37.5** · 3 min · **rate 12.5/min**

**Stop and re-triage if** `strings` and the listing both show nothing within 2 minutes. Mark pixel stego as unproven and move on.

**Noise warning:** `binwalk garden.jpg` reports 160 "Zlib compressed data" rows (zlib is a compression method) and no archive. A script that tried to decompress from each of those offsets got **0 complete streams**. A long `binwalk` table is not evidence of hidden files.

> [!note]- The false-positive check (save as zl.py outside art/)
> Base: Ubuntu 24.04.5 · Python 3.13.18 · `binwalk` 2.3.4. Run `python3 -I ../zl.py garden.jpg`.
>
```python
import sys, zlib, subprocess, pathlib
p = pathlib.Path(sys.argv[1]); g = p.read_bytes()
out = subprocess.run(["/usr/bin/binwalk", str(p)], capture_output=True, text=True).stdout
hits = [int(l.split()[0]) for l in out.splitlines() if "Zlib" in l]
ok = 0
for o in hits:
    z = zlib.decompressobj()
    try:
        z.decompress(g[o:]); ok += z.eof
    except zlib.error:
        pass
print(len(hits), "zlib hits;", ok, "decompress to a complete stream")
```
>
> Observed: `160 zlib hits; 0 decompress to a complete stream`

#### Side by side

| Challenge | Deciding evidence | Label | Not this, because |
| --- | --- | --- | --- |
| vault-door-1 | Source with input and accept test | Reversing | No service |
| reverse_cipher | ELF plus its output file | Reversing | ELF alone does not mean pwn |
| shark on wire 1 | pcap, "Recover" | Forensics | Nothing live to attack |
| Glory of the Garden | Text after the picture | Forensics | No inner file |
| Matryoshka doll | ZIP listing inside a PNG | Container | Pixels are not needed |
| **Non-example:** buffer overflow 0 (picoCTF 2022) | 100-point pwn challenge with files and an `nc saturn.picoctf.net` connection | Pwn | A remote service puts it outside this family [kinsta](https://note-zse0r.kinsta.page/note/picoctf-2022/buffer-overflow) |

The non-example is classified from its published description only. No command was run on it. (`nc` is a tool that opens a raw network connection.)

### Exit Check (Unassisted Production)

Work without scrolling up. Give yourself 2 minutes per question.

> [!question] 1. Mechanism recall  
> Why can `dolls.jpg` display as a picture **and** list as a ZIP archive?

> [!check]- Answer & Why  
> The image viewer reads from the start and stops at the PNG's `IEND` block. The ZIP tool finds its index near the end of the file and tolerates the bytes in front. Renaming the file changes neither fact.

> [!question] 2. Discrimination  
> `rev` and buffer overflow 0 both involve compiled programs. Name the single fact that separates their categories, and one probe that **cannot** supply it.

> [!check]- Answer & Why  
> The fact is delivery mode: buffer overflow 0 gives a remote connection and `rev` does not. `nm -D` or `file` cannot supply it, because they describe the program, not where the challenge is hosted.

> [!question] 3. Novel transfer: extensions (picoCTF 2019)  
> The statement begins "This is a really weird text file". You run this on Ubuntu 24.04.5 with `file` 5.45:
>
> 
>
```bash
file flag.txt
```
>
> 
>
```text
flag.txt:      PNG image data, 1697 x 608, 8-bit/color RGB, non-interlaced
```
>
> Give label, p(label), timebox, next action and stop condition.

> [!check]- Answer & Why  
> **Forensics**, p(label) 0.75, within 2:00. The bytes say PNG, so the `.txt` name is wrong. Next: open a copy as an image. Stop and re-triage if the picture shows nothing useful, then check for appended data. It is not a container on this evidence, because a misnamed file is still only one file.

> [!question] 4. Novel transfer: What Lies Within (picoCTF 2019)  
> The statement says something is in the building and asks you to retrieve the flag. Observed on Ubuntu 24.04.5 with `file` 5.45 and `unzip` 6.00:
>
> 
>
```bash
file buildings.png
unzip -l buildings.png
```
>
> 
>
```text
buildings.png: PNG image data, 657 x 438, 8-bit/color RGBA, non-interlaced
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive.
```
>
> (`unzip` output trimmed; exit status 9.) What is your label, and what may you **not** conclude?

> [!check]- Answer & Why  
> **Forensics**, p(label) 0.75, within 2:00. You may not conclude that nothing is hidden. A [public writeup in the mirror](https://github.com/HHousen/PicoCTF-2019) reports data in the least significant bit (the lowest-value bit) of the pixel values, extracted with a tool called `zsteg`. That tool was not run here. So pixel stego is real, but it is something you reach after the cheap structural checks.

> [!question] 5. Spiral link (ch00.it04 + ch02.it01)  
> A teammate says: "It's an ELF, I'm starting the exploit." Which two checks do you ask for first, and in what order?

> [!check]- Answer & Why  
> First read the statement for a host and port or URL (ch02.it01), which takes seconds and sets the delivery mode. Then run `file` on every attachment and list any archive before extracting (ch00.it04). With no service, ask what input the program accepts and treat it as reversing.

### Retention Anchors

**Primitives**

- Reversing: program logic, no service; find the input.
- Forensics: a record or image; find what is in it.
- Container: a file inside a file; list it.

**Causal edges**

- Host and port present → leave this family.
- `file` output overrides the extension, but check its guess for source languages.
- ZIP index at the end → an image with an appended archive still opens as an image.
- Many signature hits → test them before believing them.
- No verb and no shape match after 2:00 → write "unlabelled", p(label) 0.25 or lower, move on.

**Refuted**

- "Any binary is pwn." Format is not task.
- "Any image hides stego." Check structure first.

**Reusable card**

```text
challenge | label | p(label) | label time (<=2:00) | p(solve) | points | EV | est. min | rate | stop if
```