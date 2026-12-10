# CTF 05 — Network Traffic Analysis

## Syllabus

### Pretraining: Lab, Bytes, Python, and Triage Rules
- Pinned capture lab and tool roles
- Reading bytes: hex, ASCII, magic numbers, base64
- Producing Python that handles bytes
- CTF mechanics: flag format, triage, timeboxing

### Capture Anatomy and the Five-Minute Triage
- What a pcap/pcapng file records
- One frame as nested header bytes
- Three-table triage: protocol hierarchy, conversations, endpoints
- Timed drill: triage one-liner from memory

### Filters Are the Speed: Display Filters, BPF, and Field Extraction
- Display filter grammar
- BPF capture filters are a different language
- Field extraction and stack-counting pipelines
- Timed drill: write the filter and extractor from memory

### Streams: Identity, Reassembly, and Finding the Interesting One
- TCP stream identity and handshake flags
- Reassembly and following a stream
- Ranking streams: UDP flows, asymmetry, first bytes
- Timed drill: find the stream, follow it, decode it

### Cleartext Protocols: Objects, Files, and Credentials
- HTTP in captures and object export
- Carving and verifying files from streams
- FTP, Telnet, and mail credentials
- Timed drill: export, carve, verify

### Encrypted Traffic: Decrypt with Keys, Reason from Metadata
- What a TLS handshake exposes on the wire
- Decrypting with a key log or an RSA private key
- Metadata-only analysis when no key exists
- Timed drill: decrypt and extract

### Hidden Channels and Layered Encodings
- Header-field covert channels (ports, TTL, IP ID)
- ICMP payload channels
- DNS tunnelling and exfiltration
- Peeling encodings by recognition
- Timed drill: spot the channel and decode it

### Scripting the Extraction So It Is Repeatable
- tshark as a stable shell pipeline
- Scapy parsing with layer guards
- Reassembling a stream in code
- Repeatable extractor structure: inputs, outputs, assertions
- Timed drill: rebuild an extractor from a blank file

### Capstone: Cold Captures Under the Clock
- Signature-to-technique decision table
- Cold drill A: stream-based extraction
- Cold drill B: encrypted or covert channel
- Post-mortem: failed paths and the filter sheet rebuilt from memory

---

# Pretraining: Lab, Bytes, Python, and Triage Rules

## Pinned capture lab and tool roles

## Pinned capture lab and tool roles

### Advance Organizer

**Goal of this unit:** build one reproducible analysis lab from a blank container, and say which tool answers which question about a capture file.

**Why it comes first:** the chapter goal is to look at an unfamiliar capture and say within 5 minutes what the traffic is and where the interesting stream is. That is only possible if the lab behaves the same every time. Otherwise you are debugging your tools instead of the traffic. Later chapters end with you writing display filters and extraction scripts from memory, against a timer, so the lab has to be solid before that starts.

**Prerequisite refresher (container basics):** a container image is a frozen filesystem you start fresh each time, and when something fails, the container's logs and error text are the first evidence you read.

**New in this unit (three things):**

1. A pinned Debian lab.
2. The roles of `capinfos`, `tcpdump` and `tshark`.
3. Hash-then-analyse: the original capture is evidence, so you fingerprint it and never write to it.

**Timebox for a novice:** 20 minutes.

**Stop and re-triage if:** `apt-get` cannot install `tshark` after 2 attempts. Check the container's network settings before anything else (see Boundary Conditions).

> [!warning] Record-slots  
> The author's sandbox could not reach Debian mirrors or the Wireshark wiki, so no version number, fingerprint, or tool output has been pasted from memory. Every `RECORD:` slot below is yours to fill from your own run. Each slot has a pass condition, so you can tell whether the run is healthy.

---

> [!question] Entry Prediction  
> You are inside a finished lab and run the command below. It prints **nothing** and returns you to the prompt. Which is the most likely explanation, and what is your next command?
>
> 
>
```
tshark -r /evidence/http.cap -Y "frame.number == 0"
```
>
> (a) The capture file is empty. (b) tshark is broken. (c) The command is fine, and the filter matches no packets.
>
> > [!check]- Answer & Why  
> > **(c).** The filter asks for frame number 0, and packet numbering starts at 1, so no packet can match. A valid filter that matches nothing prints nothing and is not an error.
> >
> > Silence is not evidence about the file. The next command is `capinfos`, which reports what is in the file without applying any filter. If it shows a non-zero packet count, hypothesis (a) is dead, and the filter or the file path is what is wrong.

---

### Conceptual Why + Worked Example

#### Why these choices

| Decision | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Base image | `debian:12`, with the digest recorded | Kali rolling | Kali rolling keeps moving, so your versions drift and your outputs stop matching your notes. Kali is the labelled alternative if you need its extra tools later. |
| Analysis tool | Terminal `tshark` | GUI Wireshark | A command can be re-run, piped to a file, and turned into a script. GUI Wireshark is the free-equivalent fallback and is fine for exploring, but it cannot be scripted. |
| Quick reader | `tcpdump` | `tshark` alone | `tcpdump` is installed on almost every Linux box you will meet. You should be able to peek at a file with it. |
| Programmatic reader | `python3-scapy` | none | Scapy is a Python library that reads packets from a file. It is installed now and used in later units. |

#### The three tools and the question each answers

```mermaid
flowchart TD
    A[Unknown capture file] --> B{What question?}
    B -->|Is this a real capture? How many packets?| C[capinfos<br/>file summary, no packet decoding]
    B -->|Quick look, any box| D[tcpdump -nn -r<br/>one line per packet]
    B -->|Decode, filter, extract, script| E[tshark -r with -Y display filter]
    E --> F[Output redirected to /work<br/>never back into /evidence]
```

#### Worked example: build the lab, fingerprint the evidence, run all three tools

The artifact is `http.cap` from the Wireshark wiki's SampleCaptures page. The wiki lists it as a minimal single request/response HTTP exchange. It is small and archived, so it suits a lab check. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

**Step 1: Dockerfile (on your host).** Base image `debian:12`, packages `tshark`, `tcpdump`, `python3-scapy`, `python3`. Installing `tshark` also provides `capinfos`; Step 4 proves this rather than asking you to trust it.

```bash
mkdir -p ~/ctf05/evidence ~/ctf05/work && cd ~/ctf05
cat > Dockerfile <<'EOF'
FROM debian:12
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      tshark tcpdump python3-scapy python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
EOF
docker build -t ctf05-lab .
docker image inspect --format '{{index .RepoDigests 0}}' debian:12
```

*Why:* `DEBIAN_FRONTEND=noninteractive` stops the install from waiting on a question nobody can answer during a build. The last command records the exact base image, so the lab can be rebuilt identically later.

- RECORD: the `debian:12` digest.
- Pass: a `sha256:` value.

**Step 2: fetch the evidence and fingerprint it (on your host).**

```bash
curl -fSL -o evidence/http.cap \
  "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/http.cap"
cd evidence && sha256sum http.cap | tee http.cap.sha256 && chmod a-w http.cap && cd ..
```

*Why:* `-f` makes curl fail on an error page instead of saving the error page under the name `http.cap`. `sha256sum` turns the whole file into a 64-character fingerprint. Change one part of the file and the fingerprint changes completely. `chmod a-w` is the first lock on the file.

- RECORD: the fingerprint.
- [Unverified] That download URL is the wiki's usual attachment path. If it fails, open the SampleCaptures page in a browser and use the `http.cap` link there.

**Step 3: start the lab with the evidence mounted read-only.**

```bash
docker run --rm -it \
  -v "$PWD/evidence:/evidence:ro'' -v ''$PWD/work:/work" ctf05-lab bash
```

*Why:* `:ro` is the second, stronger lock, because the container cannot write there even as root. `/work` is the only writable place. Every derived file goes there.

**Step 4: pin the versions (inside the container).**

```bash
dpkg -S "$(command -v capinfos)"
apt-cache policy tshark | head -3
tshark --version | head -1
tcpdump --version 2>&1 | head -1
python3 --version
python3 -c "import scapy; print(scapy.__version__)"
```

- RECORD: the `Installed:` line of `apt-cache policy`, the first line of `tshark --version`, and the other three lines.
- Pass: `dpkg -S` names the package that ships `capinfos`, `tshark` reports 4.0.x, and `python3` reports 3.11.x. If the lab reports different versions, your notes must say so.

**Step 5: verify, then ask each tool its own question.**

```bash
cd /evidence && sha256sum -c http.cap.sha256 && cd /work
capinfos /evidence/http.cap
tcpdump -nn -r /evidence/http.cap | head
tshark -r /evidence/http.cap -Y http.request | tee /work/requests.txt
```

*Why, line by line:*

- `sha256sum -c` re-checks the fingerprint. It must pass before you trust anything that follows.
- `capinfos` answers "is this a real capture, and how big?". For now read only the file-type line and the packet count.
- `tcpdump -nn` prints one line per packet. `-nn` stops it translating numbers into names. It would otherwise attempt DNS lookups, which are slow and noisy inside a container.
- `tshark -Y http.request` applies a display filter (the `-Y` flag) so that only HTTP request packets print. This is "filters, not scrolling". `tee` also saves the result in `/work`, which makes it repeatable.
- RECORD: the `Number of packets` value, and the lines `tshark` printed.
- Pass: a non-zero packet count, and at least one HTTP request line.

**Step 6: kill the wrong hypothesis.** Re-run the Entry Prediction command, then ask `capinfos` directly:

```bash
tshark -r /evidence/http.cap -Y "frame.number == 0"; echo "exit=$?"
capinfos -c /evidence/http.cap
```

- RECORD: the exit status and the packet count.
- Pass: no output from `tshark`, and a non-zero count from `capinfos`.

The packet count is the evidence that kills "tshark printed nothing, so the capture is empty". An empty-looking result means the filter or the path is wrong, so check those next.

**Step 7: prove the original is immutable.**

```bash
echo x >> /evidence/http.cap
```

- RECORD: the error text.
- Pass: the command fails and the message mentions a read-only filesystem. A fingerprint check after any accident is how you would learn the file was damaged, which is why Step 5 starts with it.

---

### Faded Example

Repeat the procedure for a second sample from the same wiki, `http_gzip.cap`. The wiki describes it as an HTTP exchange whose response is compressed. Fill the four blanks. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

```bash
# host
curl -fSL -o evidence/http_gzip.cap "<URL, same attachment folder as Step 2>"
cd evidence && sha256sum http_gzip.cap > http_gzip.cap.sha256 && ____(1)____ http_gzip.cap && cd ..
# container (evidence mounted ____(2)____)
cd /evidence && ____(3)____ http_gzip.cap.sha256 && cd /work
capinfos ____(4)____ /evidence/http_gzip.cap      # show only the packet count
tshark -r /evidence/http_gzip.cap -Y http.request > /work/gzip_requests.txt
```

> [!question] Fill blanks (1)–(4), and say why the last line writes to `/work` and not `/evidence`.
>
> > [!check]- Answer & Why
> >
> > 1. `chmod a-w`: remove write permission once the fingerprint is recorded.
> > 2. read-only (`:ro`): the container-level lock, which holds even for root.
> > 3. `sha256sum -c`: re-check the stored fingerprint before analysing.
> > 4. `-c`: `capinfos`'s packet-count option.
> >
> > The output goes to `/work` because `/evidence` is evidence. Derived files are new files. Writing them next to the original risks overwriting it and muddies which file is which. An *in-place edit* is never allowed, and the next section shows how it breaks you.

---

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | First move |
| --- | --- | --- |
| `apt-get update` or `install` fails | Container has no network, no DNS, or sits behind a proxy | Retry once. After the second failure, stop installing and check the container's network settings (see below). |
| `capinfos` says the file is not a capture | You saved an error page, or the file is damaged | `file` the download, re-fetch with `curl -fSL`, and re-hash. Never trust a file by its extension. |
| `sha256sum -c` says `FAILED` | The file changed since you fingerprinted it | Stop. Discard the file, re-download, re-hash. Any result from a changed file is untrustworthy. |
| `tshark` prints nothing | Valid filter with no matches, or wrong path | Run `capinfos -c` first; a non-zero count means the filter or path is wrong. |
| Versions differ from your notes | Different base image, or a rolling distro | Record the new versions. Do not copy the old numbers. |

**Network check for the re-triage rule:** from inside the container, try `getent hosts deb.debian.org`. If that name does not resolve, the problem is DNS or network access, not `tshark`. Fix it at the Docker or host level.

**When the procedure itself breaks:** it assumes you can install packages and reach the artifact. On a locked-down machine with no network, bring the capture file in by hand, fingerprint it on arrival, and use whatever tools are installed. The roles stay the same even if the tool names change.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] **Unassisted problem.** From a blank directory, write from memory:  
> (a) the `Dockerfile` for the lab, and the command that starts it with the evidence read-only;  
> (b) the two commands that fingerprint the capture and later verify it;  
> (c) which of `capinfos`, `tcpdump -nn -r` and `tshark -Y` you would use for each of these questions: *How many packets are in this file? Show me only the HTTP requests. What can I glance at on a machine where nothing else is installed?*
>
> > [!check]- Answer & Why  
> > (a) `FROM debian:12`; `apt-get install -y --no-install-recommends tshark tcpdump python3-scapy python3 ca-certificates` with `DEBIAN_FRONTEND=noninteractive`; run with `-v "$PWD/evidence:/evidence:ro"` and a writable `/work`.  
> > (b) `sha256sum http.cap > http.cap.sha256`, then `sha256sum -c http.cap.sha256`.  
> > (c) `capinfos -c`; `tshark -r <file> -Y http.request`; `tcpdump -nn -r <file>`.
> >
> > Each tool is chosen by the question it answers, not by habit.

> [!question] **Transfer.** A teammate hands you `suspect.pcap` in a Kali VM whose `tshark` is 4.2.x, not 4.0.x. She says "just open it and look around." What do you do first, and why is the version difference not a reason to refuse?
>
> > [!check]- Answer & Why  
> > Copy it into a read-only evidence location, fingerprint it, and record the versions you actually have. Then run `capinfos` before any filter. The procedure does not depend on a specific `tshark` version. It depends on knowing what you are running and on not altering the original. Different versions are expected, and noting them keeps your results explainable. Kali rolling is the labelled alternative base for exactly this reason.
> >
> > The wrong-hypothesis check also carries over: if `tshark` prints nothing, run `capinfos` before concluding anything.

---

### Retention Anchors

**Decision triggers**

- New capture file: fingerprint, lock, `capinfos`, and only then analyse.
- Need decoding, filtering or extraction: `tshark -Y` into `/work`.
- No tooling on the machine: `tcpdump -nn -r`.
- `apt-get` fails twice: stop and check the container network.

**Invariants**

- The original is evidence: hashed, read-only, never edited in place.
- Versions are recorded from the running lab, never from memory.
- Output goes to `/work`.

**Error traps**

- "`tshark` printed nothing, so the file is empty": check `capinfos -c`, which shows a non-zero count.
- Editing the capture "just a little" while analysing: the fingerprint no longer matches, and everything after is suspect.
- Trusting a file's extension: `capinfos` is the arbiter of what the file really is.

## Reading bytes: hex, ASCII, magic numbers, base64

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

## Producing Python that handles bytes

## Producing Python that handles bytes

### Advance Organizer

**Goal:** Write, with a blank editor, a script of about 10 lines that reads a binary file, slices out a header, and decodes a field. You will do this on the PNG header you inspected by eye in ch00.it02.

**Refresher (ch00.it02):** a file is a run of bytes, each shown as two hex digits. Some files start with magic bytes, such as `89 50 4e 47` for PNG, and base64 is a way to write bytes using only printable characters.

**Prerequisite check:** you can open a terminal in the capture lab, run `sha256sum` on evidence before touching it, and run `file` on a sample.

**This procedure applies when** you hold a blob of bytes (a file, a stream you saved, or a base64 string pulled from a log) and need one field out of it, and you may need to do it again on the next sample.

**New tools (budget: four):**

| Tool | What it does |
| --- | --- |
| Indexing and slicing a `bytes` object | `b[16]` gives one byte as a number; `b[16:24]` gives a smaller `bytes` object |
| `bytes.fromhex("89 50")` | Hex text in, bytes out |
| `base64.b64decode(text)` | Base64 text in, bytes out |
| `struct.unpack(fmt, buf)` | Turns raw bytes into numbers, using a format string that says how to read them |

Binary file I/O means opening with mode `'rb'`, which stands for read, binary.

**Timebox (novice, blank editor):** 40 minutes.

**Stop and re-triage if:** you hit the same `TypeError` (bytes mixed with str) three times. Stop patching and redraw the type model: which variables are `bytes`, which are `str`, and which are `int`.

**Environment for every output below:**

- I ran the commands on **Ubuntu 24.04.5 LTS, Python 3.12.3, `file` 5.45**. I did not run them on your pinned Debian/Kali image.
- The bytes behaviour shown is core Python 3 and should be the same on your lab image. Compare your output with mine and treat any difference as a finding.
- **Sample:** `back_large.png`, a PNG shipped inside the matplotlib package data (`pip install matplotlib`, which is free). Any PNG works, but your dimensions will differ.
- **SHA-256:** `f40ea151241eb3385838d13866e1f792f388b4cd097c356eead91fae89826ec4`

> [!question] Entry Prediction  
> Before running anything, commit to answers on paper:
>
> 1. For `b'A'[0]`, what type does Python return: a one-byte string, or something else?
> 2. If you run `open('sample.png').read()` on a PNG, with no `'rb'`, does it work, return garbage, or fail?
>
> What would each answer mean for how you read a header?

> [!check]- Answer & Why
>
> 1. It returns an **`int`** (`<class 'int'>`, value `65`). A `bytes` object is a sequence of numbers from 0 to 255, so indexing gives one number. Slicing `b'A'[0:1]` gives a `bytes` object of length 1, which is a different thing. This kills the wrong hypothesis "indexing a bytes object returns a one-byte string".
> 2. It **fails** with `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x89 in position 0: invalid start byte`. Text mode asks Python to turn bytes into characters, and the first byte of every PNG, `0x89`, is not valid UTF-8. The failure is loud here, but some other binary files decode cleanly and come out silently wrong, so you cannot rely on it.
>
> **Consequence:** header parsing means keeping everything as `bytes` until you deliberately convert one field into a number.

### Conceptual Why + Worked Example

#### Why bytes and not str

A `str` holds *characters*. Turning bytes into characters (decoding) assumes the bytes spell text in some encoding. A PNG is mostly not text, so decoding early either crashes or damages the data.

Here is the smallest demonstration, observed on the environment above:

```text
>>> b'\xff'.decode()
UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte
```

**The decision:** keep data as `bytes` from the moment you read it. Convert to a number or text only for the one field you need, and only after you have sliced it out.

**Alternatives rejected:**

| Alternative | Why rejected |
| --- | --- |
| `open(path)` in text mode | Crashes on `0x89`, or silently alters data |
| `.decode('latin-1')` to "make it stop crashing" | It maps every byte to *some* character, so the crash disappears, but you are now comparing strings against binary fields and wrongly expecting text semantics |
| Eyeballing `xxd` output | Fine for one file, not repeatable on the next sample |
| Trusting `file` alone | `file` reports dimensions only. A script can pull any field |

#### The structure you are slicing

```mermaid
flowchart LR
  A["sample.png on disk"] -->|"open(path, 'rb')"| B["bytes object"]
  A -.->|"open(path) text mode"| X["UnicodeDecodeError on 0x89"]
  B -->|"data[:8]"| C["signature"]
  B -->|"data[12:16]"| D["chunk type"]
  B -->|"data[16:24]"| E["8 raw bytes"]
  E -->|"struct.unpack('>II', ...)"| F["width, height as ints"]
  F -->|"compare"| G["file output: 48 x 48"]
```

The PNG layout for this unit, by byte offset (from the PNG specification, W3C/ISO 15948; offsets confirmed against the hexdump below):

| Offset | Length | Content | Observed |
| --- | --- | --- | --- |
| 0–7 | 8 | Signature | `89 50 4e 47 0d 0a 1a 0a` |
| 8–11 | 4 | Chunk data length | `00 00 00 0d` (13) |
| 12–15 | 4 | Chunk type | `49 48 44 52` (`IHDR`) |
| 16–19 | 4 | Width | `00 00 00 30` |
| 20–23 | 4 | Height | `00 00 00 30` |

#### Worked example, step by step

**Step 1: hash the evidence, then get the ground truth from a tool.** You already hash before you analyse. `file` gives the answer you will check your script against.

```text
$ sha256sum sample.png
f40ea151241eb3385838d13866e1f792f388b4cd097c356eead91fae89826ec4  sample.png
$ file sample.png
sample.png: PNG image data, 48 x 48, 8-bit/color RGBA, non-interlaced
```

*Why first:* once your script prints numbers, you need something independent to compare them with.

**Step 2: look at the raw bytes.**

```text
$ xxd sample.png | head -3
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0030 0000 0030 0806 0000 0057 02f9  ...0...0.....W..
00000020: 8700 0000 0473 4249 5408 0808 087c 0864  .....sBIT....|.d
```

The left column is the offset in hex, so `00000010` is byte 16. The width and height are the two groups `0000 0030` starting there. `0x30` is 48 in decimal, which already matches `file`.

*Why this triggers the technique:* you can see the field's position, so you know which slice to take.

**Step 3: read in binary mode, then slice.**

```text
>>> f = open('sample.png', 'rb'); data = f.read(); f.close()
>>> type(data), len(data)
(<class 'bytes'>, 620)
>>> data[:8]
b'\x89PNG\r\n\x1a\n'
>>> data[16:24]
b'\x00\x00\x000\x00\x00\x000'
```

Python prints printable bytes as characters. The byte `0x30` is the ASCII digit `'0'`, which is why the slice reads `\x000`: that is `\x00` followed by the character `'0'`. It is still bytes, not a string.

**Step 4: decode the field with `struct.unpack`.** The format string `'>II'` has two parts. `>` means "big-endian": the most significant byte comes first, the way you write numbers. Each `I` means "one unsigned 4-byte integer". So `'>II'` reads two 4-byte numbers.

```text
>>> import struct
>>> struct.unpack('>II', data[16:24])
(48, 48)
```

*Why it works:* 8 bytes in, two 4-byte numbers out. The result is a tuple of `int`s, and `48 == 48` agrees with `file`.

**Step 5: freeze it as a repeatable script (7 lines).**

```python
# ihdr.py
import struct, sys
with open(sys.argv[1], 'rb') as f:
    data = f.read()
sig, ihdr = data[:8], data[12:16]
assert sig == b'\x89PNG\r\n\x1a\n' and ihdr == b'IHDR'
w, h = struct.unpack('>II', data[16:24])
print(w, h)
```

```text
$ python3 ihdr.py sample.png
48 48
```

The `assert` line is the decision made executable. If the file is not a PNG, the script stops instead of printing nonsense.

### Faded Example

**Situation:** a log line contains the first 24 bytes of an image, base64-encoded. You were told it is a PNG. Fill the three gaps. (This string was generated from the sample file with `base64.b64encode(data[:24])`.)

```python
import base64, struct

blob = 'iVBORw0KGgoAAAANSUhEUgAAADAAAAAw'
raw = base64.______(blob)          # GAP 1: turn text into bytes
assert raw[____] == b'\x89PNG\r\n\x1a\n'   # GAP 2: slice for the signature
w, h = struct.______('>II', raw[16:24])    # GAP 3: bytes into ints
print(w, h)
```

> [!question] Fill the gaps, then predict the printed output  
> What goes in each gap, and what does the script print?

> [!check]- Answer & Why
>
> 1. `b64decode`: base64 is a transport encoding, and decoding it yields `bytes`.
> 2. `:8`: the signature is bytes 0 through 7, and comparing a `bytes` slice with a `bytes` literal is valid.
> 3. `unpack`.
>
> Output: `48 48`. I ran this with the gaps filled and `raw` decoded to exactly the 24 header bytes `b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x000\x00\x00\x000'`.
>
> **Why this still works:** the blob is only 24 bytes, but the width and height live at offsets 16–23, so a 24-byte prefix is enough. Knowing where the field sits tells you how much data you need.

### Boundary Conditions & Failure Modes

Every row below was run on the environment above.

| What you do | What happens | Lesson |
| --- | --- | --- |
| `struct.unpack('>II', b'\x00\x00\x00')` | `struct.error: unpack requires a buffer of 8 bytes` | The buffer must be exactly the size the format needs. Check your slice bounds |
| `struct.unpack('<II', data[16:24])` (wrong byte order) | `(805306368, 805306368)` with no error | A wrong byte order gives plausible-looking numbers. Always compare with an independent oracle |
| `data[620]` on a 620-byte file | `IndexError: index out of range` | Indexing past the end fails loudly |
| `data[615:630]` on the same file | Returns 5 bytes, no error | Slicing past the end fails *silently*. Check `len()` |
| `base64.b64decode('iVBORw0KGgo')` | `binascii.Error: Incorrect padding` | Log-extracted base64 often loses its trailing `=`. Restore it |
| `bytes.fromhex('0x89')` | `ValueError: non-hexadecimal number found in fromhex() arg at position 1` | `fromhex` wants bare hex digits, no `0x` prefix. Spaces between bytes are accepted |
| `b'abc' + 'def'` | `TypeError: can't concat str to bytes` | This is the error to count toward your three-strikes rule |
| `b'IHDR' == 'IHDR'` | `False`, silently. Run with `python3 -b` and it adds `BytesWarning: Comparison between bytes and string` | A bytes-versus-str comparison never matches, and there is no crash to warn you |

> **Text mode on other platforms** [Inference for your lab]**:** the PNG signature deliberately contains `\r\n` so that text-mode newline translation, which some platforms apply, corrupts it and the damage is detectable. On Linux text mode does not translate newlines, but it still decodes, as the `UnicodeDecodeError` showed.

**Stop and re-triage if:** the same bytes-versus-str `TypeError` appears for the third time. Print `type(x)` for every variable on the failing line and rebuild the type map before changing code again.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timebox: 40 minutes, blank editor, no notes)
>
> 1. Hash `sample.png` (or your own PNG) and run `file` on it.
> 2. Write a script of about 10 lines that takes the filename as an argument, opens it in binary mode, checks the signature and `IHDR` with an assert, and prints the width and height.
> 3. Compare your output with `file`'s.
>
> Stop and re-triage if the same `TypeError` appears 3 times.

> [!check]- Answer & Why  
> Your script should look like `ihdr.py` above. It is correct if it satisfies all of these:
>
> - It opens the file with `'rb'`.
> - Nothing is `.decode()`d before `struct.unpack`.
> - It slices `data[16:24]` and unpacks with `'>II'`.
> - The printed numbers equal `file`'s numbers (`48 48` for my sample).
> - Its assert fails on a non-PNG file.
>
> If your numbers are enormous, such as `805306368`, you used `<` instead of `>`. If you crashed on the first line, you forgot the `'b'` in the mode.

> [!question] Transfer problem  
> From the hexdump in Step 2, the bytes at offsets 24 and 25 are `08 06`. According to the PNG specification, these are the bit depth and the colour type (colour type 6 means truecolour with alpha, which is what `file` reports as RGBA). Write two lines that read them from `data` and print them as integers. Then say why `data[24] == 8` is `True` but `data[24] == b'\x08'` is `False`.

> [!check]- Answer & Why
>
> 
>
```python
depth, ctype = data[24], data[25]
print(depth, ctype)
```
>
> It prints `8 6`, matching `file`'s "8-bit/color RGBA". You need no `struct`, because single-byte indexing already returns `int`.
>
> `data[24] == 8` is `True` because indexing gives an `int`. `data[24] == b'\x08'` compares an `int` with a `bytes` object, which never matches. This is the same fact as `type(b'A'[0])` giving `int` in the Entry Prediction. Use a slice, `data[24:25] == b'\x08'`, when you want a bytes comparison.

### Retention Anchors

**Decision triggers**

- A blob of non-text data, or a file whose first byte is above `0x7f`: read with `'rb'`, never text mode.
- A field at a known offset: slice with `data[a:b]`, then `struct.unpack` for numbers.
- Base64 or hex text from a log: `b64decode` or `bytes.fromhex` first, then treat the result as any other bytes.
- Always get an oracle (`file`, `xxd`, a known value) before you trust your own script's numbers.

**Invariants**

- `bytes[i]` is an `int`; `bytes[i:j]` is `bytes`.
- Decoding to text destroys non-text data. Decode last, if at all.
- `struct.unpack` needs a buffer of exactly the size the format describes.
- Your script reads the evidence and never writes to it.

**Error traps**

- `b'IHDR' == 'IHDR'` is silently `False`.
- A wrong byte order gives believable numbers.
- Slicing past the end gives a shorter result without any error.
- Same `TypeError` three times means stop patching and rebuild the type model.

**Timed memory drill (end of chapter, no notes):** write the 7-line `ihdr.py` from memory in under 10 minutes once the 40-minute exercise has gone smoothly.

## CTF mechanics: flag format, triage, timeboxing

## CTF mechanics: flag format, triage, timeboxing

### Advance Organizer

**Where you are.** This is Chapter 0, Unit 4. The earlier units gave you a pinned capture lab (`capinfos`, `tcpdump` and `tshark` each have a defined job), the habit of hashing a capture before touching it, and the byte tools (hex, Base64, `bytes.fromhex`, `base64.b64decode`, `struct.unpack`). Chapter 1 starts the real five-minute capture triage.

**The problem this unit solves.** Before the technique comes the clock. Most lost CTF time isn't spent on hard challenges. It goes to a plausible-looking lead that never produces a new fact, and to submitting strings that merely look like flags. This unit adds three small tools:

1. **Flag format validation.** Screen a candidate against the format before you submit it.
2. **Triage, then timebox.** Read first, rank, then give each challenge a fixed clock.
3. **A written stop-and-re-triage trigger.** Write down in advance the evidence that makes you abandon a hypothesis.

> [!question] Entry Prediction  
> Two retired picoGym pages, as reproduced in public archives (confirm against the live pages and save your own copy):
>
> - **Wireshark doo dooo do doo...** (picoCTF 2021, Forensics, 50 points): "Can you find the flag? shark1.pcapng."
> - **shark on wire 1** (picoCTF 2019, Forensics, 150 points): "We found this packet capture. Recover the flag." Hint: "Try using a tool like Wireshark."
>
> You have 60 minutes and haven't opened either file. Which do you start, and what would you write down before opening it?
>
> > [!check]- Answer & Why  
> > Start with the 50-point page, and write a hypothesis plus a kill condition *before* opening anything. Points are the authors' own difficulty estimate. [Inference] They are a rough proxy for expected time to flag, not a measurement. The pages also differ in shape. The first says "find" and names its file. The second says "recover", which suggests the flag needs reassembling rather than spotting (also [Inference]). Both signals point the same way, so the cheap page goes first. Opening the 150-point file first would be sinking time into whatever looks interesting. That is the failure this unit exists to prevent.

---

### Concrete-to-Abstract Model

**Concrete: the evidence you can read before opening any file.**

| Field on the page | Doo dooo (2021) | shark on wire 1 (2019) | What it tells you |
| --- | --- | --- | --- |
| Points | 50 | 150 | Author's difficulty estimate |
| Verb | "find" | "recover" | Spotting vs. reconstructing [Inference] |
| Hints | none listed | one listed | Fewer hints can mean the author expected little help to be needed |
| Attachment | a saved capture (`.pcapng`) | a saved capture (`.pcap`) | Both extensions are saved captures. Treat them the same for now. |

**Representational: the loop you run on every challenge.**

```mermaid
flowchart TD
  A[Read archived page: points, verb, hints, attachment] --> B[Write one-line hypothesis plus kill condition]
  B --> C[Set timebox: 30 min, trigger at 15 min]
  C --> D[Work: gather evidence]
  D --> E{Clock at 50 percent and no new evidence?}
  E -- yes --> F[Stop. Re-triage: new hypothesis or next challenge]
  F --> B
  E -- no --> G{Candidate string found?}
  G -- no --> D
  G -- yes --> H[Validate shape with flagcheck.py]
  H -- fail --> D
  H -- pass --> I[Submit. The platform is the only real judge]
```

**Abstract invariant.** Every minute is spent against a written hypothesis that has a written way to die. The clock's 50% mark forces the question "what is new?" A format check gates submission, but only the platform confirms a flag.

**Timeboxes for a novice.** Triage is 15 minutes across the whole set. Each challenge then gets 30 minutes in drills. The trigger fires at 15 minutes, half the box.

*"New evidence"* means a new artifact: a string you hadn't seen, a decoded layer, a file extracted, or an observation that kills the hypothesis. Re-reading the same output isn't evidence.

---

### Worked -> Faded Practice + Misconception Repair

**Worked example: hypothesis, crib, validate.** Take *Wireshark doo dooo do doo...*

**Step 1: Fix the evidence.** Hash the capture, then make it read-only. This is hash-then-analyse from earlier units. The file below is a synthetic stand-in, **not** `shark1.pcapng` and not a real flag. It holds junk bytes around a ROT13-encoded format-test string, so the mechanics are visible without spoiling any challenge.

**Step 2: Write the hypothesis and its kill condition** (on paper, before searching):

> *H1: the flag is in the capture's data as plain `picoCTF{...}` text. Abandon H1 if no hit at all by minute 15, or on the first hit that is an encoded prefix.*

**Step 3: Search for the format itself.** You know the flag starts with `picoCTF{`, so search for that prefix in its likely encodings. This is called a *crib*: known plaintext used as a search key. Here are the four prefix forms, each observed in the authoring sandbox:

| Form | Prefix |
| --- | --- |
| Plain | `picoCTF{` |
| ROT13 (each letter shifted 13 places) | `cvpbPGS{` |
| Hex | `7069636f4354467b` |
| Base64, only when the text starts at byte 0 of the encoded data | `cGljb0NU` |

Base64 of the same prefix changes when it starts at a different offset. The three offsets I computed (`cGljb0NURns=`, `QXBpY29DVEZ7`, `QUJwaWNvQ1RGew==`) share no common start. So a missed Base64 crib proves little.

```bash
# Base: Ubuntu 24.04.5 authoring sandbox (pinned Debian/Kali: re-run and diff)
# Packages: coreutils 9.4 (sha256sum, chmod, ls, tr), grep 3.11, Python 3.12.3
sha256sum standin.bin && chmod 444 standin.bin && ls -l standin.bin | cut -d' ' -f1
# observed:
# 58260b89cb5af419d3c06fa58b999f027a431fabe5978a81ac786606b20888e3  standin.bin
# -r--r--r--

grep -a -c 'picoCTF{' standin.bin
# observed: 0        <- H1 (plain text) is dead

grep -a -o -E 'picoCTF\{[^}]*\}|cvpbPGS\{[^}]*\}|7069636f4354467b|cGljb0NU' standin.bin
# observed: cvpbPGS{SBEZNG_GRFG}   <- the ROT13 crib hit
```

**Step 4: Decide.** The plain count of 0 killed H1. The ROT13 hit gives new evidence, so the clock resets to H2: *"the flag is ROT13-encoded."* Alternatives rejected: scrolling raw bytes by eye (slow, no stop rule), and trying decoders at random (no evidence selects one).

**Limit.** In a real capture, a string split across two packets has header bytes between the halves, so a raw-byte search can miss it. If the cribs all miss by minute 15, the trigger says to change approach, not to search harder.

**Step 5: Validate before submitting.** Save this as `flagcheck.py`:

```python
#!/usr/bin/env python3
import re, sys
PATTERN = re.compile(rb"picoCTF\{[^\s{}]+\}")   # screening rule, not the scoreboard's rule
for n, line in enumerate(sys.stdin.buffer.read().split(b"\n"), 1):
    if not line:
        continue
    if PATTERN.fullmatch(line):
        verdict = "PASS"
    elif PATTERN.search(line):
        verdict = "FAIL (flag-shaped text inside a longer line: strip the extra bytes)"
    else:
        verdict = "FAIL (no picoCTF{...} shape)"
    print(f"{n}: {verdict}: {line!r}")
```

```bash
# Base/packages as above (Python 3.12.3, coreutils 9.4, grep 3.11)
grep -a -o -E 'cvpbPGS\{[^}]*\}' standin.bin | tr 'A-Za-z' 'N-ZA-Mn-za-m' | python3 flagcheck.py
# observed: 1: PASS: b'picoCTF{FORMAT_TEST}'
```

**Stop and re-triage if:** no crib hit and no other new artifact at 15 minutes of a 30-minute box.

---

> [!question] Faded step  
> Now *shark on wire 1* ("recover the flag", 150 points, one hint to use Wireshark). Fill in the blanks:
>
> *H1: ______. Timebox: ___ min, trigger at ___ min. Abandon H1 if: ______.*
>
> > [!check]- Answer & Why  
> > A model answer: *H1: the flag is carried in the capture's content and needs reassembling ("recover"), not just spotting [Inference]. Timebox: 30 min, trigger at 15 min. Abandon H1 if none of the four prefix cribs hits by minute 15 and no other new artifact has appeared.* A sentence that merely restates the title ("find the flag in the pcap") is not a hypothesis, because no observation could kill it. The kill condition has to name an observation and a time. Otherwise the trigger is just a mood.

**Misconception 1: "More time on one challenge always converges."** Convergence needs new evidence. A wrong hypothesis produces re-reads, not artifacts. Keep this log in your drills. A blank template is shown here because the real log is your own data:

| Clock | Elapsed | Action | New artifact? (name it) |
| --- | --- | --- | --- |
|  |  |  |  |

If the last column is empty for 20 straight minutes, the log has killed the "keep going" hypothesis. The 50% trigger exists so you notice this at minute 15 instead of minute 60.

**Misconception 2: "A string that looks like a flag is a flag."** Test it with strings that are *obviously* just format tests, not flags from any challenge:

```bash
# Base/packages as above
printf 'picoCTF{FORMAT_TEST}\npicoctf{FORMAT_TEST}\npicoCTF{}\nflag{FORMAT_TEST}\npicoCTF{FORMAT_TEST}\r\npicoCTF{FORMAT_TEST} \npicoCTF{FORMAT TEST}\n' | python3 flagcheck.py
# observed:
# 1: PASS: b'picoCTF{FORMAT_TEST}'
# 2: FAIL (no picoCTF{...} shape): b'picoctf{FORMAT_TEST}'
# 3: FAIL (no picoCTF{...} shape): b'picoCTF{}'
# 4: FAIL (no picoCTF{...} shape): b'flag{FORMAT_TEST}'
# 5: FAIL (flag-shaped text inside a longer line: strip the extra bytes): b'picoCTF{FORMAT_TEST}\r'
# 6: FAIL (flag-shaped text inside a longer line: strip the extra bytes): b'picoCTF{FORMAT_TEST} '
# 7: FAIL (no picoCTF{...} shape): b'picoCTF{FORMAT TEST}'
```

Lines 5 and 6 look identical on screen to line 1 but carry a hidden carriage return or a trailing space. That is a common copy-paste failure, and only a byte-level check shows it. Passing is **necessary, not sufficient**. A decoy can have perfect shape, and only the platform confirms. If a CTF publishes a checksum rule, add it to this validator. The picoCTF archives I read describe no checksum.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a) Explain.** Why does the trigger fire at 50% of the timebox, and what must you write down *before* starting for it to work?
>
> **(b) Transfer.** You have three archived pages: *Wireshark doo dooo do doo...* (50 points), *shark on wire 1* (150 points), and *Eavesdrop* (picoCTF 2022, Forensics, 300 points, "Download this packet capture and find the flag."). Give the order, one hypothesis line for the first, and its kill condition. Your timebox is 30 minutes.
>
> **(c) Timed drill (2 minutes, no notes).** Write the regex that screens `picoCTF{...}` flags and say what it cannot prove.
>
> > [!check]- Answer & Why  
> > **(a)** At 50% you still have half the box to act on a new plan, so the check is cheap. At 90% it is only a post-mortem. It works only if the hypothesis and the kill condition are written *before* work starts. Otherwise "no new evidence" gets reinterpreted as "almost there".
> >
> > **(b)** Order: 50 points, then 150, then 300, ranked by expected time to flag from points, verb and hints. [Inference] Points are only a proxy, so a page whose first look disproves the ranking is re-ranked at the 15-minute trigger. Example for the first: *H1: the flag is in the capture's data as plain or ROT13 text. Timebox 30 min, trigger at 15. Abandon if none of the four prefix cribs hits and no other new artifact has appeared by minute 15.*
> >
> > **(c)** `rb"picoCTF\{[^\s{}]+\}"` with `fullmatch`. It proves only that the string has the right shape. It cannot prove the flag is correct, because a decoy with the same shape passes. The platform is the only judge.

---

### Retention Anchors

**Core primitives**

- Flag format as both a *search key* (encoded prefix cribs) and a *submission gate* (`fullmatch` on bytes).
- Triage then timebox: 15 minutes ranking pages, 30 minutes per challenge, trigger at 15.
- A written hypothesis with a kill condition naming an observation and a time.

**Causal edges**

- Wrong hypothesis → no new artifacts → the log stays empty → the 50% trigger forces a change.
- Known prefix → cribs in several encodings → fast confirm or kill of "plain text" without scrolling.
- Hidden `\r` or trailing space → looks like a flag → fails the byte-level check.

**Boundary conditions**

- Base64 cribs only match at one offset. A miss is weak evidence.
- Raw-byte search can miss strings split across packets.
- Points and verbs are proxies [Inference]. Re-rank when evidence disagrees.
- A passing format check never replaces platform confirmation.

**Next:** ch01.it01 opens the capture file itself.

## Chapter 0 Synthesis: Pretraining: Lab, Bytes, Python, and Truth-Checking Rules

Correction to my heading: the title should read exactly as given. Here is the sheet with the correct heading.

## Chapter 0 Synthesis: Pretraining: Lab, Bytes, Python, and Triage Rules

### Cross-Unit Mental Model Map

```mermaid
graph TD
  A["Pinned lab: versions recorded from the running lab"] --> B["Original capture is evidence: hash it, read-only"]
  B --> C["capinfos decides what the file really is"]
  C --> D["tshark -Y or tcpdump -nn -r, output goes to /work"]
  D --> E["Raw bytes and text fields to read"]
  E --> F["Bytes: hex, ASCII, magic numbers, base64"]
  F --> G["Python: rb, slice, struct.unpack, decode last"]
  G --> H["Oracle: file, xxd, or a known value"]
  H --> I["Judge a decode by its output, not its exit code"]
  J["Triage: rank pages in 15 min, 30 min per challenge"] --> K["Written hypothesis with a kill condition"]
  K --> L["Flag format: crib search and fullmatch gate"]
  L --> F
  I -->|"3 failed decoders or unrecognised output"| K
  M["No new artifacts at the 15 min trigger"] --> K
  I --> N["Candidate flag passes fullmatch on bytes"]
  N --> O["Platform confirmation is the only real proof"]
```

Read the map in three passes. The lab spine (A to D) keeps evidence trustworthy. The bytes spine (E to I) turns that evidence into meaning. The triage loop (J to O) decides when to keep going and when to change approach.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | What goes wrong if you mix them up |
| --- | --- | --- | --- |
| `capinfos` vs `tshark` printing nothing | **`capinfos`**: you need to know what the file is and how many packets it holds (`capinfos -c`). | **`tshark -Y`**: you need to filter, decode or extract fields into `/work`. | "`tshark` printed nothing, so the file is empty." Your filter matched nothing, but the file holds packets. |
| `tshark` vs `tcpdump -nn -r` | **`tshark`**: it is installed and you need decoding, filtering or extraction. | **`tcpdump -nn -r`**: no tooling is on the machine and you only need a quick read. | You waste time on `apt-get`. If it fails twice, stop and check the container network. |
| File extension vs file identity | **`capinfos` / `file`**: they are the arbiter of what the file really is. | **Extension**: a hint only. | You trust a name and analyse the wrong kind of file. |
| Byte vs character | **Byte**: a number from 0 to 255, two hex digits. | **Character**: a human symbol. ASCII covers `0x20` to `0x7e`. | You expect every byte to be readable. `xxd` shows non-printable bytes as `.`. |
| Hex vs base64 | **Hex**: 2 digits per byte, alphabet `0-9a-f`. | **Base64**: 4 characters per 3 bytes, `=` padding, no key. | Hex characters also fit the base64 alphabet, so alphabet alone cannot separate them. Length and context decide. |
| Base64 as transport vs secrecy | **Transport**: it moves bytes through text-only channels. | **Secrecy**: needs a key, which base64 never has. | You call something "encrypted" when it is only encoded. |
| Python `bytes` vs `str` | **`bytes`**: `'rb'`, slicing, `struct.unpack`. `bytes[i]` is an `int`. | **`str`**: text, only after you decode last. | `b'IHDR' == 'IHDR'` is silently `False`. Text mode on binary data raises errors or destroys it. |
| Decode "succeeded" vs decode was right | **Output check**: printable text or a known magic number. | **Exit code**: only says the decoder ran. | Decoders can succeed on wrong input. You act on garbage. |
| Flag format as search key vs submission gate | **Search key**: encoded prefix cribs (plain, hex, base64) to confirm or kill "plain text". | **Submission gate**: `fullmatch` on bytes before you submit. | A crib miss is weak evidence, because base64 matches at only one offset and strings can split across packets. A passing gate still needs platform confirmation. |
| Hypothesis vs kill condition | **Hypothesis**: what you think is happening. | **Kill condition**: a named observation and a time that proves you wrong. | With no kill condition you stay on a wrong idea until the 30 minutes are gone. |

### Interleaved Practice Set

> [!question] Problem 1: The silent file  
> A teammate gives you `evidence.pdf`, saying it's "the capture." You run `tshark -r evidence.pdf` and get no output. You are tempted to conclude it's empty, and you want to open it in a hex editor and tidy up a damaged header "just a little." What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Fingerprint and lock first.** Hash the original and make it read-only. The original is evidence and is never edited in place.
> 2. **Run `capinfos`.** It shows what the file really is, and `capinfos -c` shows the packet count. The `.pdf` extension proves nothing, and empty `tshark` output proves nothing either.
> 3. **Do not edit the header.** Once you change a byte, the fingerprint no longer matches and everything after is suspect. Work on a copy in `/work` if you need to experiment.
>
> This blends the lab unit (fingerprint, `capinfos`, evidence invariant) with the error traps "empty output means empty file" and "trust the extension."

> [!question] Problem 2: The script that "works"  
> You want the image width from a PNG. Your script uses `open(path).read()` and crashes on the first byte. You switch to `'rb'`, slice `data[16:20]`, and print `struct.unpack('<I', ...)`. It prints a large, plausible-looking number, and `file` says the image is much smaller. List what went wrong and how you fix it.

> [!check]- Answer & Why
>
> - **Text mode on binary data.** The first PNG byte, `0x89`, is above `0x7f`, so use `'rb'`. Decoding to text destroys non-text data, so decode last, if at all.
> - **Wrong byte order.** `<I` is little-endian. PNG's `IHDR` fields are big-endian, so use `'>I'`. A wrong byte order gives believable numbers, which is why it is dangerous.
> - **The oracle caught it.** `file` (or `xxd`, or a known value) is what you check your own numbers against. Trust the oracle over your script until they agree.
> - **Also check the slice.** `struct.unpack` needs exactly 4 bytes for `'>I'`, and slicing past the end gives a shorter result with no error.
>
> This links the Python unit with the bytes unit (magic numbers, `xxd`) and the "get an oracle first" trigger.

> [!question] Problem 3: The crib that missed  
> The challenge flag format for this drill is `CTF{...}`. You search the capture for the plain text `CTF{`, the hex `4354467b`, and the base64 `Q1RGew==`. None match, and you have spent 15 of your 30 minutes with nothing new in your log. Your hypothesis was "the flag is sitting in plain text." What do you conclude and do?

> [!check]- Answer & Why
>
> - **The misses are not proof.** Base64 cribs match only at one offset, so a miss is weak evidence. Raw-byte search can also miss strings split across packets.
> - **But the trigger has fired.** At 15 of 30 minutes with no new artifacts, your hypothesis has met its kill condition. Write that down and change hypothesis, for example "the data is encoded or split across packets, so extract with `tshark -Y` into `/work` and inspect the bytes."
> - **Before submitting anything later**, run `fullmatch` on bytes, because a hidden `\r` or trailing space can look like a flag but fail the check. Then confirm on the platform.
>
> This blends flag-format cribs and the timebox from the CTF unit with the base64 boundary condition from the bytes unit and the extraction step from the lab unit.

> [!question] Problem 4: Two things that don't match  
> Your `apt-get install` for a tool fails, then fails again. Separately, the SHA-256 you compute for the capture does not match the hash printed in the unit notes. A classmate says both mean the lab is broken. How do you sort out what each actually tells you?

> [!check]- Answer & Why
>
> - **`apt-get` failing twice** is a trigger: stop retrying and check the container network. Meanwhile, if `tcpdump` is present, `tcpdump -nn -r` gives you a read-only first look, and anything you save goes to `/work`.
> - **The hash mismatch** is not automatically alarming. The unit's hashes belong to the author's copies, so your pinned Debian/Kali output is `[Unverified]` until you re-run it. Record your own fingerprint from your own lab. That becomes your baseline.
> - **The real alarm** is your own fingerprint changing between two of your own runs. That means the file was altered.
> - **Versions** come from the running lab, never from memory.
>
> This ties the lab invariants to the boundary condition in the bytes unit about hashes belonging to the author's copies.

### Novel Transfer Challenge

> [!question] The text file that "isn't a capture"  
> A teammate hands you `dump.pcapng` and also pastes a line they extracted with `tshark -Y` from it, saying "it's encrypted, I give up." The line is 40 characters long, has no `=` at the end, and begins `UEsDBBQA`. The platform's flag format is `CTF{...}`. You have 30 minutes for the challenge and have used 5. Describe, step by step, what you would do and what you would not do. Hint: base64 turns 3 bytes into 4 characters, and ZIP files begin `50 4b 03 04`.

> [!check]- Answer & Why
>
> 1. **Protect the evidence.** Hash `dump.pcapng`, make it read-only, and run `capinfos` to confirm it really is a capture with a non-zero packet count. Keep all your output in `/work`.
> 2. **Classify the string by alphabet and length.** The characters fit base64, and 40 is a multiple of 4. Because 40 characters is a multiple of 4 and holds a whole number of 3-byte groups' worth of text (30 bytes), `=` padding can be absent, so no `=` does not rule out base64.
> 3. **Decode the first 8 characters by hand or with Python.** `UEsDBBQA` decodes to `50 4b 03 04 14 00`. That begins with the ZIP magic bytes. So this is not encrypted, it is a base64-encoded ZIP file. Base64 is transport, not secrecy.
> 4. **Decode the whole string with `b64decode` into `bytes`, and write it to `/work` in binary mode.** Do not decode to text. Check it with `xxd` and `file` as oracles. Judge the result by its output (a recognised ZIP signature), not by the decoder's exit code.
> 5. **Then open the archive in `/work`**, never in the original's location, and look for a string matching `CTF{...}`. Test it with `fullmatch` on bytes, then confirm it on the platform.
> 6. **Timebox.** Write your hypothesis ("this blob is a base64 ZIP containing the flag") with a kill condition, for example "if the decoded bytes are not a valid ZIP, or I have no new artifacts by minute 15, I re-triage." Also re-triage after 3 failed decoders, or if the output is neither printable text nor a known magic number.
>
> What you would not do: call it encrypted, edit the capture, or try to decode it to text first. A wrong guess here costs seconds if you check the alphabet, length and magic bytes first, and minutes if you spray decoders at it. The 5 minutes used so far leaves plenty of room to follow this order.
>
> This blends all four units: evidence handling and `/work` (lab), magic numbers and base64 (bytes), `rb` and an oracle (Python), and hypothesis, kill condition, `fullmatch` and timebox (CTF mechanics).


# Capture Anatomy and the Five-Minute Triage

## What a pcap/pcapng file records

## What a pcap/pcapng file records

### Advance Organizer

**Where this fits.** Chapter 1 is the five-minute triage. Before you ask what the traffic is, you ask whether the file can answer that question at all. A capture can be cut short, can use a link layer your tools misread, or can carry timestamps that disagree with the story you are building.

**Problem solved.** A *capture file* is a list of packets that some program saved. Two things can silently invalidate everything you conclude later: bytes that were never saved, and a wrong reading of what the saved bytes mean. This unit teaches you to check both in about 2 seconds with `capinfos` (the tool from ch00.it01 that summarizes a capture file without showing packets).

**Concepts introduced (4 budgeted terms):**

- *pcap vs pcapng*: the two container formats.
- *Link-layer type*: what kind of network the saved bytes came from.
- *Per-packet timestamp*: when each packet was seen.
- *Captured length vs original length*: how much of each packet was kept.

**Timebox for a novice: 10 minutes** (reading `capinfos`: 2 minutes; the script at the end: 6 minutes).

> [!question] Entry Prediction  
> A capture is a list of packets. Besides each packet's raw bytes, what other facts must the file store *per packet* so that you can later tell **when** it happened and **whether part of it is missing**? Write down 2 or 3 fields before continuing.
>
> > [!check]- Answer & Why  
> > Each packet needs a timestamp (seconds plus a sub-second part). It also needs two sizes: how many bytes were saved, and how many bytes the packet had on the wire. Without both sizes, a reader cannot distinguish "this packet was short" from "this packet was cut". The unit makes those fields visible and tests whether you can read them.

### Intuition to Formalism (Concreteness Fading)

#### Lab setup (what was actually run)

- **Base image observed:** Ubuntu 24.04.5 LTS container. The course lab is pinned Debian/Kali. The package name is the same there, but the wording of some `capinfos` lines may differ slightly, so re-run in your lab and trust it over this page.
- **Package:** `wireshark-common` **4.2.2-1.1build3**, which provides `capinfos` and `editcap`. `editcap` is a small tool that copies a capture while changing it. Here it only builds a teaching copy.
- **Failed first try:** `apt-get install` said `Unable to locate package` until `apt-get update` was run first.
- **Python:** 3.12.3, standard library only. No hardware and no licensed tool is needed; everything is free.
- **Artifacts:** public sample captures from Wireshark's own repository.
  - The Wireshark wiki *SampleCaptures* page could not be reached from the authoring sandbox (network blocked). I used Wireshark's published test captures instead and **did not verify they are the same files** as the wiki's `http.cap`. Pin by hash.
  - The GitHub commit lookup was rate-limited, so the files below are pinned by SHA-256, not by commit.

```bash
# Debian/Kali: apt-get update && apt-get install -y wireshark-common
B=https://raw.githubusercontent.com/wireshark/wireshark/master/test/captures
for f in http.pcap dhcp.pcapng dns-mdns.pcap; do curl -sS -L -o $f $B/$f; done
sha256sum http.pcap dhcp.pcapng dns-mdns.pcap
chmod a-w http.pcap dhcp.pcapng dns-mdns.pcap      # read-only evidence
```

Observed: HTTP 200 for all three (247, 1508 and 72858 bytes), and

```text
69e489a26a59208a1dd56fbea4c606b1e59e8ac32d3d4789ca6cc81e71bad3f2  http.pcap
e47f667c226a3f74ae033e488243399d1e31819c23b5ebe05d4b8377155a1666  dhcp.pcapng
4627bc7d6b0ae25c5d2f97ad317f1b53a7b050dd13d4c1d8e4a7b2b47f508f32  dns-mdns.pcap
```

This is hash-then-analyse from ch00.it01. If your hash differs, stop: you have a different file.

#### Worked Example 1: `dns-mdns.pcap` (concrete)

```bash
capinfos dns-mdns.pcap     # capinfos 4.2.2, Ubuntu 24.04.5
```

Observed output (verbatim):

```text
File name:           dns-mdns.pcap
File type:           Wireshark/tcpdump/... - pcap
File encapsulation:  Ethernet
File timestamp precision:  microseconds (6)
Packet size limit:   file hdr: 1600 bytes
Number of packets:   587
File size:           72 kB
Data size:           63 kB
Capture duration:    79.815294 seconds
First packet time:   2023-01-12 19:33:00.411844
Last packet time:    2023-01-12 19:34:20.227138
Data byte rate:      794 bytes/s
Data bit rate:       6358 bits/s
Average packet size: 108.08 bytes
Average packet rate: 7 packets/s
SHA256:              4627bc7d6b0ae25c5d2f97ad317f1b53a7b050dd13d4c1d8e4a7b2b47f508f32
SHA1:                238c339f931629b704233ffde03f9f780a8808d9
Strict time order:   False
Number of interfaces in file: 1
Interface #0 info:
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 1600
                     Time precision = microseconds (6)
                     Time ticks per second = 1000000
                     Number of stat entries = 0
                     Number of packets = 587
```

Read it in this order, with the reason for each step:

1. **File type: pcap.** This is the older, simpler container. It matters for what the file *can* carry (see the table below).
2. **Encapsulation: Ethernet.** This is the *link-layer type*: the kind of network the bytes came from. It tells a reader how to interpret the first bytes of every packet. A wrong or unsupported value makes every later reading garbage.
3. **Packet size limit: 1600 bytes.** This is the *snaplen* (snapshot length), the most bytes per packet the capture program agreed to keep. It is a ceiling, not proof of damage. The average packet is 108 bytes, far below it, so truncation is unlikely.
4. **Duration and first/last times.** 79.8 seconds, so any "this happened over hours" theory is already dead.
5. **Strict time order: False.** The file's order and the clock's order disagree somewhere. [Inference] Compute spans from sorted timestamps, not by assuming the last record is the latest.

To *prove* no truncation instead of inferring it, run the script from the final section. It reports `packets=587 truncated=0`.

#### Representational view: the file as a sequence

```mermaid
flowchart LR
  G["Global header, 24 bytes, once: magic, version, snaplen, link type"] --> H1
  H1["Record header 1, 16 bytes: ts_sec, ts_usec, caplen, origlen"] --> B1["Packet bytes 1: caplen bytes stored"]
  B1 --> H2["Record header 2, 16 bytes"]
  H2 --> B2["Packet bytes 2"]
  B1 -.-> X["origlen minus caplen bytes: discarded, never stored"]
```

#### Abstract invariant

$$
\text{caplen} \le \text{origlen} \quad\text{for every packet}
$$

- *Captured length* (`caplen`) is the number of bytes stored.
- *Original length* (`origlen`) is the number of bytes the packet had on the wire.
- If `caplen < origlen`, the packet was cut and its tail is gone for good.

#### Faded Example 2: you do the reading

`dhcp_s100.pcap` is a deliberate teaching copy, not an original artifact. It was made with `editcap -F pcap -s 100 dhcp.pcapng dhcp_s100.pcap`, which writes a classic pcap and cuts each packet at 100 bytes. Observed (matching lines only; the other lines of the output were omitted):

```text
File type:           Wireshark/tcpdump/... - pcap
Packet size limit:   file hdr: 262144 bytes
Packet size limit:   inferred: 100 bytes
Number of packets:   4
Data size:           1312 bytes
Average packet size: 328.00 bytes
                     Capture length = 262144
```

> [!question]  
> Is this file truncated? Which single line proves it, and which line is misleading?
>
> > [!check]- Answer & Why  
> > Yes. The proof is `Packet size limit: inferred: 100 bytes` sitting next to `Average packet size: 328.00`. An average of 328 cannot coexist with a 100-byte ceiling unless the size numbers are the *original* lengths. The misleading line is `file hdr: 262144 bytes`. The header only claims a default cap; the real evidence is in the per-packet records (the script below shows `caplen=100 origlen=314`). `Data size: 1312` is the sum of the original lengths (314 + 342 + 314 + 342), so it also looks healthy on a cut file.

### First-Principles Mechanism & Misconceptions

#### Why the format works this way

A capture program is told "keep at most *snaplen* bytes per packet". It then writes, for each packet: a timestamp, the bytes it kept, and the true size. It records the true size because the cut happens silently. The only honest signal of the cut is `caplen < origlen`. [Inference] The header snaplen is a claim by whoever wrote the file, and as the faded example shows, converters can leave it at a default. The per-packet record is the evidence.

The timestamp is stored as seconds since 1970-01-01 UTC plus microseconds. In `dhcp_conv.pcap`, a classic-pcap copy of `dhcp.pcapng` made with `editcap -F pcap`, the first record read `ts=1102274184.317453`. `capinfos` printed `2004-12-05 19:16:24.317453`; I checked the arithmetic and the match is exact.

#### pcap vs pcapng

| Question | pcap | pcapng |
| --- | --- | --- |
| First 4 bytes (observed) | `d4c3b2a1` (`http.pcap`, `dns-mdns.pcap`) | `0a0d0d0a` (`dhcp.pcapng`) |
| Link-layer type | One value in the file header, so one per file | One per *interface*; capinfos prints an `Interface #n` block for each |
| Packet comments | Not carried | Carried (observed below) |
| Multiple capture interfaces | No | Yes (format fact; every sample here had exactly 1) |
| Reader | Script below works | Script below refuses; use `capinfos` |

Format fact, not demonstrated here: `d4c3b2a1` is the stored form of the number `0xa1b2c3d4`, the classic pcap magic in little-endian byte order.

#### Misconception 1: "Every packet in the file is a full on-the-wire packet."

> [!question]  
> Predict: you run `capinfos` on a file and it prints `Packet size limit: inferred: 100 bytes` and `Average packet size: 328.00 bytes`. Do you start extracting payloads?
>
> > [!check]- Answer & Why  
> > No. **Refuted** by the faded example: the evidence is the contradiction between a 100-byte ceiling and a 328-byte average, then confirmed by `caplen=100 origlen=314`. **Repair:** truncation is a property of each record, so read `caplen` vs `origlen`. One consequence of the format: `origlen` survives the cut. Sizes of packets can still be analysed even when their contents cannot, so keep metadata-only theories alive.

#### Misconception 2: "pcap and pcapng are interchangeable without loss."

> [!question]  
> Predict: you add a packet comment to `dhcp.pcapng` and also try to write it as pcap. What happens, and is there an error?
>
> > [!check]- Answer & Why  
> > The comment is lost silently. Observed: `editcap -a 1:"suspicious DHCP offer" dhcp.pcapng dhcp_c.pcapng` gave `Packet 1 Comment: suspicious DHCP offer` in `capinfos`. Running `editcap -a 1:"x" -F pcap ...` printed no message at all, and `capinfos` on the pcap output showed no comment line. **Repair:** converting to pcap can drop information without warning. Keep the original pcapng and hash it.

#### Misconception 3: "pcapng is a renamed pcap."

> [!question]  
> Predict: the container shows `0a0d0d0a` as its first bytes. Which of the two formats is it, and can a script written for the other format read it?
>
> > [!check]- Answer & Why  
> > It is pcapng, and the pcap script refuses it (observed: `not a little-endian microsecond pcap (magic=0a0d0d0a); use capinfos instead`). pcapng is built from typed blocks, with interfaces described separately, so it has no single 24-byte global header to unpack.

#### Decision record

|  | Choice |
| --- | --- |
| **Trigger artifact** | A file you have never seen |
| **Chosen** | `capinfos` first, about 2 seconds, since it reads the file's own summary |
| **Rejected** | Scrolling packets in a viewer, or `tcpdump -r` / `tshark -r`: they show contents that may be cut short without telling you |
| **Why** | Truncation or a wrong link layer invalidates every later conclusion |
| **Stop and re-triage if** | `caplen < origlen` on most packets. Payloads are incomplete, so the ch03 reassembly will fail. Log that in writing, then switch to size-and-timing theories or look for a second, full capture |

### Contrasting Cases

| File | Container | Header limit | Truncated? | Notes |
| --- | --- | --- | --- | --- |
| `dns-mdns.pcap` | pcap | 1600 | No (0 of 587) | A small limit is not damage; the packets are small |
| `http.pcap` | pcap | 65535 | No (0 of 1) | Single packet; rate lines read 0 and carry no information |
| `dhcp.pcapng` | pcapng | not set | No (not examined by script) | Header limit absent; the interface block says 65535 |
| `dhcp_s100.pcap` (**non-example**) | pcap | **262144** | **Yes (4 of 4)** | Large header limit, cut records |

The lesson: the header limit alone predicts nothing. A *small* limit (1600) sat on an intact file and a *huge* limit (262144) sat on a cut one. Only the per-packet comparison decides.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> From memory: what two per-packet size fields exist, what is the invariant between them, and what does it mean when it is a strict inequality? What is stored once per file in a classic pcap?
>
> > [!check]- Answer & Why  
> > `caplen` and `origlen`, with `caplen ≤ origlen`. Strictly less means bytes were discarded at capture time and cannot be recovered. A 24-byte global header (magic, version, snaplen, link type) is stored once per file.

> [!question] Discrimination  
> File A: `Packet size limit: file hdr: 1600 bytes`, `Average packet size: 108.08 bytes`. File B: `file hdr: 262144 bytes`, then `inferred: 100 bytes`, `Average packet size: 328.00 bytes`. Which is truncated, and can `capinfos` alone *prove* the other is intact?
>
> > [!check]- Answer & Why  
> > B is truncated, because an average larger than the inferred ceiling is impossible without cutting. For A, `capinfos` only makes truncation unlikely. The average being 108 does not exclude a few packets at 1600, so prove it with the script (`truncated=0`).

> [!question] Novel transfer  
> Real excerpt from `http.pcap`: `File type: ... - pcap`, `File encapsulation: Ethernet`, `Packet size limit: file hdr: 65535 bytes`, `Number of packets: 1`, `Data size: 207 bytes`, `Capture duration: 0.000000 seconds`, `First packet time: 2002-12-31 13:55:31.300000`. State: truncated? link layer? time span? Can you say anything about traffic rate?
>
> > [!check]- Answer & Why  
> > Not truncated (one 207-byte packet under a 65535 limit; the script printed `caplen=207 origlen=207`). Link layer is Ethernet. The span is 0 seconds and the date is 2002. No rate claim is possible from one packet, so the zero rates tell you nothing.

> [!question] Spiral link (ch00.it01) and timed production  
> (a) Why is `editcap` safe to use on evidence, given hash-then-analyse? (b) **Timed, 6 minutes, from memory:** write a script that prints `caplen`, `origlen` per record of a little-endian microsecond pcap, plus a truncated count, and refuses other magics.
>
> > [!check]- Answer & Why  
> > (a) It writes a *new* file and the original stays hashed and read-only, so the evidence is never changed. (b) This is the version that was run, with observed output below it.
> >
> > 
> >
> > ```python
> > import struct, sys
> >
> > d = open(sys.argv[1], "rb").read()
> > magic = d[:4].hex()
> > if magic != "d4c3b2a1":
> >     sys.exit(f"not a little-endian microsecond pcap (magic={magic}); use capinfos instead")
> > ver_maj, ver_min, _, _, snaplen, linktype = struct.unpack("<HHiIII", d[4:24])
> > print(f"version={ver_maj}.{ver_min} header_snaplen={snaplen} linktype={linktype}")
> > off = 24
> > total = cut = 0
> > while off < len(d):
> >     ts_s, ts_us, caplen, origlen = struct.unpack("<IIII", d[off:off+16])
> >     total += 1
> >     cut += caplen < origlen
> >     if total <= 3:
> >         print(f"pkt{total}: ts={ts_s}.{ts_us:06d} caplen={caplen} origlen={origlen}")
> >     off += 16 + caplen
> > print(f"packets={total} truncated={cut}")
> > ```
> >
> > Observed (Python 3.12.3): `dns-mdns.pcap` gives `version=2.4 header_snaplen=1600 linktype=1` and `packets=587 truncated=0`. `dhcp_s100.pcap` gives `caplen=100 origlen=314` for pkt1 and `packets=4 truncated=4`. `http.pcap` gives `packets=1 truncated=0`. `dhcp.pcapng` is refused.

### Retention Anchors

- **Primitives:** a pcap is 24-byte global header, then (16-byte record header + `caplen` bytes) repeated; pcapng is typed blocks with one interface block per interface; link type and `snaplen` are per file (pcap) or per interface (pcapng); the timestamp is stored in each record.
- **Causal edges:** snaplen cuts bytes, `caplen < origlen` is the only honest evidence, truncated payloads break later reassembly, and `origlen` survives so sizes remain usable.
- **Refuted misconceptions:** (1) "every packet is full" is killed by the 100-byte inferred limit against a 328-byte average; (2) "pcap and pcapng are interchangeable" is killed by the comment lost with no error; (3) "pcapng is a renamed pcap" is killed by the `0a0d0d0a` magic.
- **Trigger sentence for your log:** *If caplen < origlen on most packets, stop payload work and re-triage.*

Next: ch01.it02 opens one packet and reads it as nested header bytes.

## One frame as nested header bytes

## One frame as nested header bytes

### Advance Organizer

**Where you are.** Chapter 1 teaches you to look at an unfamiliar capture and say, within five minutes, what it is and where the interesting part lives. This unit covers the lowest level of that skill: taking one frame and proving what it says from its raw bytes.

**What you already have (one line each).**

- *ch01.it01:* a capture file is a list of frames, each with a timestamp, a captured length, and an original length.
- *ch00.it02:* two hex digits make one byte, and bytes can be read as ASCII (`0x47` is `G`).
- *Layered model:* Ethernet wraps IP, IP wraps TCP, and TCP wraps the application's bytes.

**The problem this unit solves.** The Protocol column in Wireshark and tshark is a guess made by a program. When the guess is wrong or says "unknown", you need a way to read the bytes yourself and check it.

**Pre-trained terms.**

- **Frame:** one captured packet, including its link-layer header.
- **Dissector:** Wireshark's code that reads bytes and attaches names to them. Its output is an interpretation, not the wire.
- **Offset:** the number of bytes from the start of the frame. The first byte is offset 0.
- **Big-endian:** in a multi-byte number, the most significant byte comes first, so port 80 is `00 50`.
- **Nibble:** half a byte, which is one hex digit.

> [!question] Entry Prediction  
> A captured frame is 62 bytes long. An Ethernet header is always 14 bytes. An IPv4 header is 20 bytes when it has no options. (1) At which offset does the TCP header begin? (2) If the IPv4 header were 24 bytes instead, what would happen to the offset of every TCP field? Commit to both answers before opening the check.
>
> > [!check]- Answer & Why  
> > (1) TCP begins at offset $14 + 20 = 34$. Each layer starts where the previous header ends. (2) Every TCP field would shift by 4 bytes. A field's position inside its own header never changes, but the layer's start moves. Reading a field therefore requires first finding the start of its layer, and that depends on header-length values inside the bytes themselves. A fixed offset memorised from one frame is not safe to reuse on another.

### Concrete-to-Abstract Model

**Concrete.** Think of three nested envelopes. The outer one (Ethernet) says what kind of envelope is inside. The middle one (IP) has a flap recording its own thickness. The inner one (TCP) also records its own thickness. You find the letter (the payload) by adding up thicknesses, not by guessing.

**Structural.**

```mermaid
flowchart TD
  E["Ethernet header: offset 0, always 14 bytes"]
  I["IPv4 header: starts at 14, length = IHL x 4"]
  T["TCP header: starts at 14 + IHL x 4, length = data offset x 4"]
  P["Payload: starts after TCP header, ends at 14 + ip.len"]
  E -->|"eth.type = 0x0800 says next is IPv4"| I
  I -->|"ip.proto = 6 says next is TCP; IHL says where"| T
  T -->|"data offset says where payload begins"| P
```

**Field name vs byte range.** A field name such as `ip.ttl` is a label the dissector attaches. The byte range is where the value lives. These are different things, and your job is to move between them.

| Field name | Layer-relative bytes | Frame offset (when IHL = 5) |
| --- | --- | --- |
| `eth.type` | 12–13 | 12–13 |
| IHL (low nibble) → `ip.hdr_len` | 0 | 14 |
| `ip.len` | 2–3 | 16–17 |
| `ip.ttl` | 8 | 22 |
| `ip.proto` | 9 | 23 |
| `ip.src` | 12–15 | 26–29 |
| `ip.dst` | 16–19 | 30–33 |
| `tcp.srcport` | 0–1 | 34–35 |
| `tcp.dstport` | 2–3 | 36–37 |
| `tcp.hdr_len` (high nibble) | 12 | 46 |

IHL is stored as a count of 4-byte words. A stored `5` means 20 bytes, and `ip.hdr_len` displays the converted byte count.

**Invariant.** For any field, frame offset = (layer start) + (offset inside the header). Layer start = previous layer start + previous header length. Header lengths are read from the bytes, not assumed.

### Worked → Faded Practice + Misconception Repair

> [!warning] Provenance  
> This unit was written without executing the commands below, so no output is pasted as if I had observed it. Every "Record yours" slot is for your own output from the pinned lab. The offsets and arithmetic come from the Ethernet, IPv4, and TCP header layouts. Statements about the sample's contents are marked `[Unverified]` until your output confirms them.

**Artifact.** `http.cap` from the Wireshark wiki's *SampleCaptures* page. This is a public, long-standing sample. I recall frame 1 as the client's first packet toward a web server on port 80 `[Unverified]`.

```bash
# base: Debian 12 or Kali rolling (the pinned capture lab)
# packages: tshark (Wireshark CLI), coreutils; versions = whatever the lab pins
tshark --version | head -1          # Record yours: ________
sha256sum http.cap                  # Record yours: ________  (hash first, read-only after)
tshark -r http.cap -c 1 -V -x       # Record yours: paste verbatim below
```

**Worked example: find `tcp.dstport` from bytes.**

1. **Read the tree.** In the `-V` text, each unindented line (`Frame`, `Ethernet II`, `Internet Protocol Version 4`, `Transmission Control Protocol`) is one layer. The indented lines under it are its fields.
2. **Confirm the link layer.** In the `-x` dump, offsets 12–13 should read `08 00`. That means IPv4 follows a 14-byte Ethernet header. This check *is* the re-triage trigger: if it fails, stop.
3. **Read IHL.** The byte at offset 14 is a version-and-length pair. `45` means version 4 and IHL 5, so the IP header is $5 \times 4 = 20$ bytes.
4. **Find TCP.** It starts at $14 + 20 = 34$.
5. **Locate the field.** `tcp.dstport` sits at TCP-relative bytes 2–3, which is frame offsets 36–37. In the dump, offset 36 is row `0020`, column 4, because $36 - 32 = 4$.
6. **Decode.** Two bytes, big-endian. If the bytes are `00 50`, the value is $0 \times 256 + 80 = 80$. If you see `0D 2C`, the value is $13 \times 256 + 44 = 3372$.
7. **Compare to the label.** The number must equal the `Destination Port` in `-V`. If it does, the dissector and the bytes agree.

**Decision shown.** I read bytes at computed offsets instead of trusting the Protocol column. I also rejected trusting `-V` alone, because it is the same dissector's opinion presented in more detail.

> [!question] Faded step  
> Using the table, answer without looking at the verbatim output: (a) At which frame offset, in which `-x` row and column, is `ip.ttl`? (b) You see the byte `06` at offset 23. Which field is that, and what does it tell you?
>
> > [!check]- Answer & Why  
> > (a) Offset 22, which is row `0010`, column 6, because $22 - 16 = 6$. (b) It is `ip.proto`, and 6 means the payload of the IP packet is TCP. This is the reverse direction, from bytes to a field name, and the *same* table serves both. If the byte at 23 were `11` (decimal 17), the next layer would be UDP.

**Repeatable version.** The script below reads the first record of a classic pcap and maps fields to byte ranges. The `& 0x0F` step keeps the low nibble, and `>> 4` moves the high nibble down.

```python
#!/usr/bin/env python3
# base: Debian 12 or Kali rolling | python3 standard library only, no packages
import struct, sys
data = open(sys.argv[1], 'rb').read()          # read-only evidence
magic = data[:4]
if   magic == bytes.fromhex('d4c3b2a1'): e = '<'   # classic pcap, little-endian
elif magic == bytes.fromhex('a1b2c3d4'): e = '>'   # classic pcap, big-endian
else: sys.exit(f'magic {magic.hex()}: not classic pcap -> re-triage')
(linktype,) = struct.unpack(e + 'I', data[20:24])
if linktype != 1: sys.exit(f'link type {linktype}, not Ethernet -> re-triage')
incl, orig = struct.unpack(e + 'II', data[32:40])  # captured vs original length
f = data[40:40 + incl]                             # frame 1 bytes
if f[12:14] != b'\x08\x00': sys.exit('eth.type is not 0x0800 -> re-triage')
if f[23] != 6: sys.exit('ip.proto is not 6 (TCP) -> re-triage')
ihl = (f[14] & 0x0F) * 4
t = 14 + ihl
doff = (f[t + 12] >> 4) * 4
(ip_len,) = struct.unpack('>H', f[16:18])
sport, dport = struct.unpack('>HH', f[t:t + 4])
print(f'captured={incl} original={orig}')
print(f'ip.ttl      [22]          = {f[22]}')
print(f'ip.src      [26:30]       = {".".join(map(str, f[26:30]))}')
print(f'ip.dst      [30:34]       = {".".join(map(str, f[30:34]))}')
print(f'tcp.srcport [{t}:{t+2}]       = {sport}')
print(f'tcp.dstport [{t+2}:{t+4}]       = {dport}')
print(f'payload     [{t+doff}:{14+ip_len}] = {14 + ip_len - (t + doff)} bytes')
```

```bash
python3 frame1.py http.cap          # Record yours: ________ (compare line by line to -V)
```

**Timebox (novice): 30 minutes.** Allow 5 for hashing and running tshark, 10 for reading `-V` and `-x`, 10 for the script, and 5 for comparing. **Stop and re-triage if** the offsets do not match the field list. That almost always means the link-layer type is not Ethernet. For example, type 113 (Linux cooked capture) uses a 16-byte link header, and type 101 (raw IP) has none.

**Failed path: the wrong hypothesis.**

> *"The Protocol column states what the traffic really is."*

Test it on the same capture. The `-d` option tells tshark to apply a Decode-As mapping, which means "treat this port as that protocol". It is not a display filter, since filters come in later units.

```bash
# base/package as above. Syntax of the second command is [Unverified]; run `tshark -h` if it is rejected
tshark -r http.cap -c 5                         # Record Protocol column: ________
tshark -r http.cap -c 5 -d tcp.port==80,data    # Record Protocol column: ________
tshark -r http.cap -c 5 -x                      # find the frame with readable text in the gutter
```

The Protocol column should change between the first two runs, but the bytes in the third cannot, because `-d` rewrites labels and never touches the file. In the frame that carries the client's request, read the first payload bytes: `47 45 54 20` is ASCII `G E T` plus a space (`0x47` = `G`, `0x45` = `E`, `0x54` = `T`, `0x20` = space). That is the start of an HTTP request, whatever the column says. A web server on a port the dissector does not associate with HTTP will show as plain TCP in exactly the same way.

> [!question] Faded step: two more beliefs to refute  
> (1) "Every layer's header has a fixed size." (2) "IP and TCP headers carry length fields." One of these is false and one is true. Say which, and say what you would do differently when scripting.
>
> > [!check]- Answer & Why  
> > (1) is false. The Ethernet header here is fixed at 14 bytes, but IPv4 is 20–60 bytes (IHL ranges 5–15) and TCP is 20–60 bytes (its data-offset nibble does the same job). (2) is true: IHL, `ip.len`, and the TCP data-offset nibble let you compute everything. TCP has no payload-length field of its own, so payload = `ip.len` − IP header − TCP header. Scripts should read those fields and compute the layer start, never hard-code 34.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> A teammate's capture has a frame whose IPv4 header is 24 bytes (IHL 6) and whose TCP header is 32 bytes (data offset 8). `ip.len` is 1500 and the link type is Ethernet. (1) At which frame offset does `tcp.srcport` start? (2) Where does the payload start, and how many payload bytes are there? (3) Explain in two sentences why a script that always reads the port at offset 34 would give wrong output here, and what the first symptom would likely be.
>
> > [!check]- Answer & Why  
> > (1) $14 + 24 = 38$. (2) Payload starts at $14 + 24 + 32 = 70$ and holds $1500 - 24 - 32 = 1444$ bytes. (3) The port moved because the IP header grew by 4 bytes, so offset 34 now holds the *middle* of the IP options and the script would decode garbage as a port. The first symptom is a nonsense port that disagrees with the `-V` line, which is your cue to compare bytes with the dissector and re-check header lengths.

### Retention Anchors

- **Core primitives:** frame offset (starts at 0); field name vs byte range; `tshark -r f -c 1 -V -x` as ground truth; big-endian decoding; the IHL and data-offset nibbles.
- **Causal edges:** `eth.type` → IP start. IHL → TCP start. Data offset → payload start. `ip.len` → payload end. Each layer's position depends on the previous layer's bytes.
- **Decision rule:** the Protocol column is a dissector guess. Bytes at computed offsets are evidence. Use `-V` to find the field, `-x` to check the bytes, and a script when you need to repeat it.
- **Boundary conditions:**
  - A non-Ethernet link type, a VLAN tag, or IP options each move offsets; stop and re-triage.
  - If the captured length is less than `14 + ip.len`, the payload was truncated by the snaplen, so your payload byte count is partial.
  - The script handles classic pcap only; a pcapng file fails the magic check by design.
- **Next unit:** ch01.it03 uses this skill at scale, to decide which streams deserve a byte-level look.

## Three-table triage: protocol hierarchy, conversations, endpoints

## Three-table triage: protocol hierarchy, conversations, endpoints

### Advance Organizer

**Goal.** Given a capture you have never seen, run three statistics commands and name the one conversation worth opening, with a stated reason. Budget: 5 minutes.

**You already have:**

- The frame dissection tree (Ethernet > IP > TCP/UDP > application) from ch01.it02, where one frame is nested header bytes.
- The rule to hash a pcap before analysing it and treat it as read-only.
- `capinfos` for file facts and `tshark` for packet-level work.

**New terms, defined before use:**

- **`-q`** ("quiet"): tells `tshark` not to print one line per packet, so only the table you ask for appears.
- **`-z`**: asks `tshark` to compute a statistics table over the whole file.
- **Conversation**: every packet exchanged between one pair of endpoints. For TCP, "endpoint" means `IP address:port`, so the same two hosts on two different ports are two conversations.
- **Endpoint** (in the third table): a single address, with its totals across all of its conversations.
- **Well-known port**: a low port number conventionally tied to a service (80 for HTTP, 443 for TLS web traffic, 53 for DNS).
- **Ephemeral port**: the high, throwaway port a client picks for its own side of a connection.

**When to use this procedure:** any unfamiliar capture, before anything else. **When to skip it:** you were already handed a stream number or a host.

**Why not scroll the packet list?** It does not scale. Past a couple hundred packets you are reading, not triaging. A conversation table has one row per pair of endpoints, not one row per packet, so it stays small.

**Artifact (retired, public).** The first infection in the October 2021 forensic contest pcap from malware-traffic-analysis.net. The site's zip files are password-protected, and the password is documented on the site's "about" page, so follow the site's own instructions. Pin the exact filename and SHA-256 at authoring. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2015/10/13/page2.html)

| Pin sheet (fill at authoring; the unit author did not run these) | Value |
| --- | --- |
| Pcap filename | `[pin at authoring]` |
| SHA-256 | `[pin at authoring]` |
| `tshark --version` in the pinned Kali image | `[pin at authoring]` |

---

> [!question] Entry Prediction  
> The capture comes from a small office network with a few dozen hosts. Before running anything, which conversation would you open first: the one with the most bytes, or something else? Name one case where "most bytes" gives the wrong answer.

> [!check]- Answer & Why  
> "Most bytes" is the natural first guess, and it fails in a predictable way. Bulk transfers such as updates, video and file shares dominate byte counts on healthy networks. A command channel, beacon, or small exfiltration can be a few kilobytes spread over a long time. Bytes measure volume. They do not measure oddness. This unit gives you three signals: **rare protocol**, **unusual port or destination**, and **odd bytes or duration**. Byte count is only one of them, and often the least useful.

---

### Conceptual Why + Worked Example

#### Why three tables, in this order

Each table answers a different question and costs a different amount of attention.

```mermaid
flowchart TD
  A["Hash + capinfos<br/>(what is this file?)"] --> B["Table 1: -z io,phs<br/>WHAT protocols are present?"]
  B --> C["Table 2: -z conv,tcp (or conv,udp)<br/>WHO talked to WHOM, how much, how long?"]
  C --> D["Table 3: -z endpoints,ip<br/>WHICH single hosts are the actors?"]
  D --> E["Verdict: one conversation + one reason"]
  B -. ">90% bytes in one TLS conversation,<br/>nothing else odd" .-> F["STOP: go to ch05"]
```

- **Table 1 (protocol hierarchy)** shows which protocols exist in the file. A protocol you did not expect is itself a lead.
- **Table 2 (conversations)** turns that into pairs of endpoints with frames, bytes and duration. This is where you name a candidate.
- **Table 3 (endpoints)** tells you which side is the internal client and which is a stranger.

**What these tables cannot do.** They show shape, not content. They will never show you a hostname, a URL, or a flag. They tell you where to look. Reading content comes later in the course.

#### Step 0: Hash and file facts (about 30 seconds)

```bash
# Base image: pinned Kali capture lab. Packages: wireshark-common (capinfos), tshark. Versions: [pin at authoring]
sha256sum CAPTURE.pcap
capinfos CAPTURE.pcap
```

**Observed output:** not captured by this unit's author. Record your own on the pin sheet.

**Rationale.** Hashing first proves you analysed the same bytes as everyone else. `capinfos` gives packet count, duration, and snaplen. The snaplen matters in the Boundary Conditions section.

#### Step 1: Protocol hierarchy (about 1 minute)

```bash
# Base image: pinned Kali capture lab. Package: tshark. Version: [pin at authoring]
tshark -r CAPTURE.pcap -q -z io,phs
```

**Observed output:** not captured by this unit's author. The shape you will see is an indented tree, one line per protocol, each ending in counts:

```
frame                 frames:<N> bytes:<N>
  eth                 frames:<N> bytes:<N>
    ip                frames:<N> bytes:<N>
      tcp             frames:<N> bytes:<N>
        <application> frames:<N> bytes:<N>
      udp             frames:<N> bytes:<N>
        <application> frames:<N> bytes:<N>
```

Each indented line is a subset of the line above it. This is the nesting from ch01.it02 turned sideways.

**What to read for.** Two things:

1. A protocol you would not expect on this kind of network.
2. A line named `data` under `tcp` or `udp`. That means the tool could not match the payload to a known application protocol. It is not proof of anything, but it is a lead.

#### Step 2: Conversations (about 2 minutes)

```bash
# Same image/package as above
tshark -r CAPTURE.pcap -q -z conv,tcp
tshark -r CAPTURE.pcap -q -z conv,udp
```

**Observed output:** not captured by this unit's author. The columns, left to right, are the two endpoints, then frames and bytes in total and in each direction, then **Relative Start** (seconds since the first packet) and **Duration**.

Relative Start and Duration come from the per-packet timestamps your pcap records. This is the same field family as in ch01.it01. Read down the **Bytes** and **Duration** columns by eye.

**Outlier heuristics, in the order to apply them:**

| Heuristic | What it looks like in the table | Why it matters |
| --- | --- | --- |
| **Rare protocol** | A protocol from Table 1 that has only one or two conversations | Normal traffic repeats. Odd traffic is often singular. |
| **Odd port or destination** | A non-well-known port on the server side, to a public address | Services have conventional ports. Custom tools often do not. |
| **Odd bytes or duration** | Very few bytes over a long duration, or a perfectly regular small exchange | Command channels are chatty-small, not bulk-large. |

#### Step 3: Endpoints (about 1 minute)

```bash
# Same image/package as above
tshark -r CAPTURE.pcap -q -z endpoints,ip
```

**Observed output:** not captured by this unit's author. One row per IP address with its total frames and bytes.

**Use.** Confirm which address in your candidate row is inside the network and which is outside. A private address range (such as `10.x.x.x`) is internal. Anything else is a stranger.

#### The decision, worked on the real artifact

Below is the published ground truth for the first infection in this capture. It is what your tables should lead you to, so use it to check your own verdict. These facts come from Brad Duncan's published answers:

| Fact | Published value |
| --- | --- |
| Domain | enemywatch.net, with a domain controller at 10.10.22.22 named ENEMYWATCH-DC |
| First infected host | Windows client 10.10.22.157, beginning at 14:34:56 UTC |
| Name lookup | The host asked DNS for kamuchehddhgfgf.ddns.net, which resolved to 37.0.10.22 |
| Follow-on traffic | TCP traffic to 37.0.10.22 over port 1187 [October 2021 Forensic Contest: Answers and Analysis +3](https://isc.sans.edu/diary/27998) |

**What to look for in Table 2** (derived from those facts, not copied tool output):

```
10.10.22.157:<ephemeral port>  <->  37.0.10.22:1187
```

**Reasoning, step by step:**

1. **Odd destination.** 37.0.10.22 is not in the internal `10.10.22.x` range, so it is outside the network.
2. **Odd port.** 1187 is not a well-known port. A normal client would not be sending an office workstation's traffic there.
3. **The client is a workstation.** Table 3 shows 10.10.22.157 is internal.

**Alternatives rejected:**

- Open the biggest conversation: rejected, because bytes do not measure oddness (see the Entry Prediction).
- Scroll all packets: rejected, because it does not scale.
- Open the domain controller's conversations: rejected, because an AD environment generates heavy routine traffic to the domain controller, so that proves nothing.

**What this triage cannot tell you.** The hostname `kamuchehddhgfgf.ddns.net` appears in none of the three tables. It lives inside DNS packet content. The tables point at an IP and a port. Content comes later.

**Verdict sentence (template).** "Candidate: `<internal host> <-> <external host>:<port>`, because `<heuristic>`; not yet known: `<what content will show>`."

> [!question] Wrong hypothesis to test yourself against  
> Suppose in your own run the `37.0.10.22:1187` row is *not* the largest by bytes. Does that make it uninteresting?

> [!check]- Answer & Why  
> No. Bytes only rank volume, and this row is picked for its odd destination and port. The unit's misconception is the claim "the largest conversation is the interesting one". Here is how to test it on your own capture:
>
> 1. Note the rank of the 1187 row by bytes in your run.
> 2. Note the rank of the largest row and what it is (a routine service or a known destination).
>
> **Author note:** the actual rank of the 1187 row was not observed by this unit's author. `[Unverified]` — pin it at authoring, because the claim "the payload hides in a smaller conversation" needs real numbers from the table.

---

### Faded Example

Same capture. Fill in the blanks, then check.

**Step 0.** Hash the file with `sha256sum`. *(done for you)*

**Step 1.** Run Table 1 with: `tshark -r CAPTURE.pcap -q -z io,____`. What are you scanning for?

**Step 2.** Run Table 2 with: `tshark -r CAPTURE.pcap -q -z ____,tcp`. For the row `10.10.22.157:<ephemeral> <-> 37.0.10.22:1187`, which of the three heuristics can you already confirm from the published facts, and which still need the table?

**Step 3.** Run Table 3 with: `tshark -r CAPTURE.pcap -q -z endpoints,____`. What question does this answer that Table 2 did not?

> [!question] Fill in the blanks  
> Complete Steps 1 to 3 and answer both questions before opening the key.

> [!check]- Answer & Why
>
> - **Step 1:** `io,phs`. You scan for a protocol you would not expect, or a `data` line under `tcp` or `udp`.
> - **Step 2:** `conv,tcp`. **Odd destination** is confirmed: 37.0.10.22 is outside the `10.10.22.x` range. **Odd port** is confirmed: 1187 is not a well-known port. **Odd bytes or duration** cannot be confirmed from the published facts, because neither the byte count nor the duration was published. You need the table for that, and you should not claim it without reading it.
> - **Step 3:** `endpoints,ip`. It tells you which single host is the actor: that 10.10.22.157 is an internal workstation and 37.0.10.22 is an outside address. Table 2 shows pairs, not roles.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| **One TLS conversation holds over 90% of the bytes and nothing else is odd** | Statistics show shape only, and encrypted payload shows nothing | **Stop and re-triage:** go to ch05. Do not stay here. |
| **The odd traffic uses a well-known port** (malware on 443 or 53) | "Odd port" fails. A port is a convention, not a protocol. | Rely on Table 1: does the protocol on that port match what the port claims? A `data` line where TLS or DNS should be is a lead. |
| **Truncated capture** (small snaplen) | Byte counts can understate real traffic. `[Inference]` which length the statistics sum depends on the tool version. | Check snaplen in `capinfos` first. Verify against its totals. |
| **Everything is one protocol** (all DNS, say) | Table 1 looks boring | Move to Table 2 and read volumes per pair, since an unusual use of a normal protocol still shows as an unusual pair. |
| **Hundreds of conversations** | Reading by eye is slow | Use the heuristics as a filter on your attention. Do not read every row. |

**Timebox.** A novice's realistic total is 5 minutes. If you are past 5 minutes with no candidate, write down what you have ruled out and re-triage rather than looking harder at the same table.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> From memory, with no notes: write the three `tshark` commands you would run on an unfamiliar `capture.pcap`, then write the verdict sentence for the October 2021 first infection using only what the tables can show. Time yourself against 5 minutes.

> [!check]- Answer & Why  
> **Commands:**
>
> 
>
```
tshark -r capture.pcap -q -z io,phs
tshark -r capture.pcap -q -z conv,tcp
tshark -r capture.pcap -q -z endpoints,ip
```
>
> (Add `conv,udp` if Table 1 shows UDP traffic you cannot account for.)
>
> **Verdict:** "Candidate: `10.10.22.157 <-> 37.0.10.22:1187`, because the destination is outside the internal `10.10.22.x` range and port 1187 is not a well-known service port; not yet known: the content of the exchange and the hostname behind that IP." Note what is *absent*: the hostname. If you wrote it, you used information the tables do not contain.

> [!question] Transfer  
> Take the 2024-07-30 exercise pcap from malware-traffic-analysis.net (about 10.75 MB zipped). Run the three tables and write a verdict sentence. Before you start, write down the one condition under which you would stop and go to ch05. [malware-traffic-analysis](https://malware-traffic-analysis.net/2024/07/30/index.html)

> [!check]- Answer & Why  
> **Re-triage condition:** more than 90% of bytes sit in one TLS conversation and nothing else looks odd. In that case the content is encrypted, and these tables cannot go further.
>
> **Verdict:** your sentence must contain a named conversation (`A <-> B:port`) and a heuristic from the table (rare protocol, odd port or destination, or odd bytes or duration). A sentence that says only "the biggest conversation" fails the unit's own test.
>
> **Author note:** this unit's author did not run this pcap, so no expected rows are given. `[Unverified]` — pin the expected candidate at authoring before using this as a graded item.

---

### Retention Anchors

**Decision triggers**

- Unfamiliar pcap → hash it, then run the three tables in order: protocol hierarchy, conversations, endpoints.
- A `data` line under `tcp` or `udp` in Table 1 → there is a payload the tool cannot name. Look for its conversation in Table 2.
- A non-well-known port to an outside address from an internal host → candidate conversation.
- More than 90% of bytes in one TLS conversation with nothing else odd → stop and go to ch05.

**Invariants**

- Statistics tables show shape, not content. A hostname, URL or flag never appears in them.
- A conversation is a pair of endpoints. For TCP, that includes the port.
- Each indented line in the hierarchy is a subset of the line above it.

**Common error traps**

- "The largest conversation is the interesting one." Bytes rank volume, not oddness.
- Claiming a hostname or content from a table. If you cannot point to the column it came from, you do not know it yet.
- Treating a port number as proof of protocol. It is only a convention.
- Staying past 5 minutes without a candidate instead of writing down what you ruled out.

**Next:** ch01.it04, a timed drill where you run this triage from memory.

## Timed drill: triage one-liner from memory

## Timed drill: triage one-liner from memory

### Advance Organizer

**Goal.** Given a capture you have never seen, type the triage commands from memory, read three tables, and write one falsifiable sentence saying what the traffic is and where to look. Total time is 5 minutes.

**Prerequisites (one-line refreshers).**

- *ch01.it03:* the three tables are protocol hierarchy (which protocols), conversations (which pairs of hosts and ports talk, and how much), and endpoints (which single addresses appear).
- *ch00.it04:* a timebox is a clock you set before you start. When it expires you stop and change approach instead of continuing.

**When this applies.** Any first contact with a pcap, before you open a GUI or scroll packets.

**Two new ideas.**

1. **Triage command sequence recalled unaided.** You can type the whole sequence without looking at notes.
2. **Written one-sentence verdict.** One sentence says what it is and where to look, and names the evidence that would prove it wrong.

> [!note] Evidence rule  
> This unit was written without a capture or shell, so it contains no pasted tool output, because I will not invent any. Every "observed" slot below is for **your** run. The published answers PDFs are the check, and you open them only after submitting your verdict.

---

> [!question] Entry Prediction  
> A teammate says: "I know every one of these commands, so I'll skip the drill and do it live in the competition." On your first timed run on an unseen capture, what is most likely to go wrong, and what would the clock show at 5:00?
>
> > [!check]- Answer & Why  
> > Most likely no verdict is written at 5:00. Knowing what a command does is recognition, which is easy. Typing it correctly from nothing is recall, which is harder. The typical failures are a missing flag (forgetting `-q` makes `tshark` print every packet before the table, burying it), a wrong table name, or the wrong order. A second failure is wandering into one interesting-looking row and never writing a sentence. The first timed run shows you which flag is missing. That is why the drill exists, and it is why "I remember the commands" is a hypothesis to test, not a fact.

---

### Conceptual Why + Worked Example

**Why this sequence works.** Each step answers a question that costs seconds and narrows the next one. File facts tell you how much capture there is and whether it was truncated. The protocol table tells you what kinds of traffic exist. The conversation table tells you which pair of hosts and ports carries the weight. The endpoint table tells you which single address is the center. You never read a packet to get a verdict. That is the **fast and falsifiable** rule: a triage verdict is a bet you can lose cheaply, not a complete report.

**The pinned captures** (retired exercises, written up publicly, by Malware-Traffic-Analysis.net). Download only the pcap zip link, not the answers file:

- **D1:** `2014-12-08-traffic-analysis-exercise.pcap.zip`. The zip is 1,297,244 bytes. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2014/12/08/index.html)
- **D2:** `2014-12-04-traffic-analysis-exercise.pcap.zip`. The zip is 2,820,942 bytes. [malware-traffic-analysis](https://malware-traffic-analysis.net/2014/12/04/index.html)
- **D3:** `2014-11-08-traffic-analysis-exercise.pcap.zip`. The zip is 5,005,627 bytes. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2014/11/08/index2.html)

If you already used one of these in ch01.it03, swap in `2015-03-31-traffic-analysis-exercise.pcap.zip`. The site says its zips use a password listed on its "about" page. I did not hash these files, so I do not paste a SHA-256. Your first hash becomes your pin. [malware-traffic-analysis](https://malware-traffic-analysis.net/2015/03/31/page2.html)

**The clock.**

```mermaid
flowchart TD
  A["0:00 hash, make read-only"] --> B["0:20 capinfos: size, duration, snaplen"]
  B --> C["0:40 tcpdump peek: 5 packets"]
  C --> D["1:00 protocol hierarchy"]
  D --> E["1:45 conversations: tcp then udp"]
  E --> F["3:30 endpoints: ip"]
  F --> G["4:15 write ONE sentence"]
  G --> H{"Sentence written by 5:00?"}
  H -- yes --> I["Compare with published write-up"]
  H -- no --> J["STOP: log what was missing, repeat in 24h"]
```

---

### Worked Example (D1, every step with its reason)

```bash
# Base image: kali-rolling (Debian-based). Packages: tshark, wireshark-common (provides capinfos), tcpdump.
# First, run `tshark --version | head -1` and write the line in your log.
F=2014-12-08-traffic-analysis-exercise.pcap   # [Inference] name is the zip name minus ".zip"; check with ls
sha256sum "$F'' && chmod 444 ''$F"
```

*Why:* hash first, then analyse. A **hash** is a fixed-length fingerprint of the file's bytes. Making the file read-only means your work cannot alter the evidence. **Observed:** the hash, which you record as your pin.

```bash
capinfos "$F"
```

*Read only:* file type, encapsulation (the link-layer type), packet size limit, number of packets, capture duration, and first and last packet time. *Decision:* a packet size limit smaller than typical frames means snaplen truncation, so payloads may be cut off. *Rejected:* `tshark -V` on frame 1, which is detail you cannot use yet.

```bash
tcpdump -nn -r "$F" -c 5
```

`-nn` skips turning addresses and ports into names, so nothing waits on DNS. `-r` reads from the file and `-c 5` stops after five packets. *Why:* this is a 20-second sanity peek at timestamps and address families. You do not scroll further.

```bash
tshark -r "$F" -q -z io,phs
tshark -r "$F" -q -z conv,tcp
tshark -r "$F" -q -z conv,udp
tshark -r "$F" -q -z endpoints,ip
```

`-q` suppresses the per-packet printout. `-z` asks for a statistics table. Read columns by their role: frames, bytes per direction, relative start and duration. [Inference] Exact header spelling varies by version, so note yours.

**Decision table (heuristics, not laws):**

| You see | Reading | Verdict slot |
| --- | --- | --- |
| A protocol that is a tiny share of frames but present | Rare protocol: candidate hidden channel | Name the protocol |
| One conversation with far more bytes than the rest | Bulk transfer: candidate payload | Name its two address:port pairs |
| A long duration with very few bytes | Periodic check-in or idle channel | Name it and its duration |
| Many short conversations to many addresses | Scanning or browsing noise | Say "no single stream yet" |

---

### Verdict template and misconception

> **"This is a [N-frame, duration] capture dominated by [protocol]; the interesting conversation is [addrA:portA ↔ addrB:portB] because [one number from a table]; I would abandon this if [specific table row] shows [observation]."**

The last clause is the **falsifiable** part. A verdict that cannot be wrong cannot be checked.

**Wrong hypothesis (named):** "Triage must be exhaustive." **Evidence that kills it:** the clock. In 5 minutes you cannot account for every row, and you do not need to. You need a bet that the next unit's tools can confirm or reject.

---

### Faded Example

Run D2 with part of the work done for you.

```bash
# Base image: kali-rolling. Packages: tshark, wireshark-common, tcpdump.
F=2014-12-04-traffic-analysis-exercise.pcap
sha256sum "$F'' && chmod 444 ''$F"       # step 1 (done)
capinfos "$F"                          # step 2 (done)
# step 3: ______ (type the protocol-hierarchy command)
# step 4: ______ (type the TCP conversation table command)
# step 5: ______ (type the endpoint table command, IPv4)
```

> [!question] Fill in  
> Write steps 3 to 5 from memory. Then state in one sentence what you must read from each table's output.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > tshark -r "$F" -q -z io,phs        # 3: which protocols exist
> > tshark -r "$F" -q -z conv,tcp      # 4: which pair carries the bytes
> > tshark -r "$F" -q -z endpoints,ip  # 5: which address is the center
> > ```
> >
> > From each table you read: the protocol rows by frame share, the conversation rows by bytes and duration, and the endpoint rows by which address appears most. `-q` is the flag people drop. Without it, the table is buried in a packet list, and that is exactly the lost-minute failure the drill is meant to expose. Record any step where you hesitated in your missing-items log.

---

### Boundary Conditions & Failure Modes

- **Encrypted traffic (TLS).** The payload is unreadable, but the three tables still work, because they use addresses, ports, sizes and times.
- **Snaplen truncation.** If `capinfos` shows a small packet size limit, byte totals can understate the original traffic. Say so in the verdict.
- **Mixed noise.** If several conversations look similar, the honest verdict is "no single stream yet; candidates are X and Y", not a guess.
- **Re-triage trigger:** if no verdict is written by minute 5, stop. Write down what you did not have ready (a flag, a table name, the order). Repeat the drill after 24 hours without reading your notes first. That is re-production, not re-reading.
- **Realistic novice timebox:** the first attempt will likely overrun. The overrun log is the product.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> On **D3** (2014-11-08), with 5 minutes on a visible clock and no notes, run the full sequence, write the one-sentence verdict, and only then open the published answers PDF. That exercise's questions ask for the infected host's IP, MAC address and name, plus the domain and address that delivered the malware. Score yourself: does your "where to look" name the right host?  
> [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2014/11/08/index2.html)
>
> > [!check]- Answer & Why  
> > A pass means a sentence by 5:00 whose named conversation or host agrees with the published answers, and whose falsifier clause names a table row. A miss on the host is data, not failure: record which table you misread. If the sentence was late, the log of missing commands decides what you drill again in 24 hours.

> [!question] Transfer  
> On D1 you named an outlier from bytes. On D3, suppose the biggest conversation turns out to be ordinary bulk traffic and a *rare protocol* row looks more suspicious. Which table do you re-read first, and what does your verdict now say?
>
> > [!check]- Answer & Why  
> > Re-read the protocol hierarchy, then find the conversation or endpoint belonging to that protocol. Your verdict now says "interesting conversation is the rare-protocol one, because the bytes-leader looked ordinary". The point is that the heuristic order (rare protocol, bytes, duration) is a guide, not a rule, and your falsifier clause lets you switch.

---

### Retention Anchors

- **Decision trigger:** unseen pcap, clock running → hash, `capinfos`, protocol hierarchy, conversations, endpoints, sentence.
- **Invariant:** the sentence names an address and port pair and a falsifier. A verdict with neither is not finished.
- **Invariant:** the pcap is evidence. Hash it first and keep it read-only.
- **Error traps:** forgetting `-q`; reading answers before submitting; chasing one row past minute 3; skipping the UDP table.
- **Spiral link:** this is ch01.it03's three-table triage, now under a clock and without notes.

## Chapter 1 Synthesis: Capture Anatomy and the Five-Minute Triage

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    subgraph U1["Unit 1: What the file records"]
        A["File format: pcap or pcapng"] --> B["Link type and snaplen - per file in pcap, per interface in pcapng"]
        B --> C["Per record: timestamp, caplen, origlen"]
        C --> D{"caplen smaller than origlen on most packets?"}
        D -- "yes" --> E["Payloads truncated: later reassembly breaks"]
        D -- "no" --> F["Payload bytes are complete"]
    end

    subgraph U2["Unit 2: One frame as nested headers"]
        G["Frame offset 0, link type confirmed Ethernet"] --> H["eth.type gives IP start"]
        H --> I["IHL gives TCP start"]
        I --> J["Data offset gives payload start"]
        J --> K["ip.len gives payload end"]
        L["VLAN tag, IP options, non-Ethernet link type"] -. "moves offsets" .-> H
    end

    subgraph U3U4["Units 3 and 4: Triage at scale and under a clock"]
        M["Hash the pcap, keep it read-only"] --> N["capinfos"]
        N --> O["Table 1: protocol hierarchy"]
        O --> P["Table 2: conversations - TCP and UDP"]
        P --> Q["Table 3: endpoints"]
        Q --> R["One sentence: address and port pair plus a falsifier"]
    end

    C --> N
    E --> S["Stop payload work, re-triage"]
    S --> N
    P --> T{"Which stream deserves a byte-level look?"}
    T --> G
    K --> V["Payload byte count - partial if caplen is under 14 plus ip.len"]
    E --> V
    L --> S
    R --> W["Falsifier tells you what byte-level check to run next"]
    W --> G
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you confuse them | Tell that you've mixed them up |
| --- | --- | --- | --- | --- |
| **pcap vs pcapng** | pcap: you need the simple layout of a 24-byte global header, then 16-byte record headers plus `caplen` bytes. One link type and one `snaplen` cover the whole file. | pcapng: the file has typed blocks, one interface block per interface, and comments. Link type and `snaplen` are per interface. | Treating them as interchangeable loses the comment with no error. Running a classic-pcap script on a pcapng fails the magic check. | The first four bytes are `0a0d0d0a`, not a pcap magic, whatever the filename says. |
| **`caplen` vs `origlen`** | `caplen`: how many bytes are actually in the file for this packet. This is what bounds payload work. | `origlen`: how long the packet was on the wire. It survives truncation, so sizes stay usable. | Assuming "every packet is full" and building payload conclusions on cut bytes. | `caplen < origlen` on most packets, or a 100-byte inferred limit against a 328-byte average. |
| **Protocol column vs bytes at offsets** | Protocol column: a quick first guess from the dissector. | Bytes at computed offsets: evidence. Use `-V` to find the field, `-x` to check the bytes, and a script to repeat it. | Trusting a label the dissector guessed. | You can't point to the byte range that supports the claim. |
| **Header-length fields vs fixed offsets** | IHL and TCP data offset: compute where each layer starts from the bytes. | Fixed offsets (14, 34, 54): only after you have confirmed Ethernet, no VLAN, and no IP options. | Reading payload from the wrong byte, silently. | Payload looks like garbage, or starts inside the TCP header. |
| **Protocol hierarchy vs conversations vs endpoints** | Hierarchy: the shape of the protocols, and where an unnamed `data` line sits under `tcp` or `udp`. | Conversations: who talked to whom (address plus port for TCP) and how much. Endpoints: which single hosts dominate or appear only once. | Looking for a hostname, URL or flag in a table. These tables show shape, not content. | You claim a fact and can't name the column it came from. |
| **Bytes ranking vs oddness** | Bytes ranking: finds the heavy conversations. | Oddness: finds the candidate. Look for a non-well-known port from an internal host to an outside address, or an unnamed `data` line. | Spending the five minutes on the biggest conversation. | One big TLS stream eats the clock while a small odd UDP flow goes unread. |
| **Port as convention vs protocol as fact** | Port: a hint about what to expect. | Bytes in the payload, or the hierarchy line: what is actually there. | Declaring "this is DNS" or "this is HTTP" from a port number. | No byte-level check backs the label. |
| **Stopping rule vs rabbit hole** | "More than 90% of bytes in one TLS conversation and nothing else odd" means go to ch05. | No candidate by minute 5 means write down what you ruled out. | Chasing one row past minute 3, or skipping the UDP table. | Minute 4 and you have no sentence yet. |

### Interleaved Practice Set

> [!question] **Problem 1: The clean-looking capture**  
> A classic pcap has `snaplen` 96 and a link type of Ethernet. `capinfos` shows an average packet size of about 90 bytes. Table 1 shows `eth > ip > tcp > http`, and your teammate asks you to run a regex for URLs across the payloads. Table 2 shows one internal host with a few thousand short connections to a single outside address. What do you do first, and what can you still trust?

> [!check]- Answer & Why  
> Check `caplen` against `origlen` before any payload work. A 96-byte `snaplen` leaves headers but very little payload: Ethernet plus IP plus TCP use about 54 bytes if there are no options, VLAN tag or IP options. Whatever sits past that is cut, and truncated payloads break later reassembly.
>
> If `caplen < origlen` on most packets, follow your trigger sentence: stop payload work and re-triage.
>
> The tables stay usable because headers survived and `origlen` is still stored. Conversations, endpoints and byte volumes are still sound. A URL regex is not: it would only find the first few dozen payload bytes, and "no match" would prove nothing.
>
> Also remember that the "http" label is the dissector's guess. A port or protocol label is not evidence of content.

> [!question] **Problem 2: Reading one frame at the byte level**  
> From a classic pcap, `tshark -r f -c 1 -V -x` shows `eth.type` = `0x0800`. The first IP byte is `0x46`. The byte at TCP offset 12 is `0x80`. `ip.len` = 300 and the record's `caplen` is 200. (a) Where does the TCP header start? (b) Where does the payload start and end? (c) How much payload is actually in the file? (d) Why might a script that hard-codes "payload starts at byte 54" give wrong output here?

> [!check]- Answer & Why  
> (a) `eth.type` says IPv4, so IP starts at frame offset 14. IHL is the low nibble of `0x46`, which is 6, so the IP header is 6 x 4 = 24 bytes (it has options). TCP starts at 14 + 24 = **38**.
>
> (b) Data offset is the high nibble of `0x80`, which is 8, so the TCP header is 8 x 4 = 32 bytes. The payload starts at 38 + 32 = **70**. It ends at 14 + `ip.len` = **314**, so the full payload is 244 bytes (300 - 24 - 32).
>
> (c) `caplen` is 200, which is less than 314. The capture holds only bytes 70 to 199, which is **130 of 244 payload bytes**. The `snaplen` cut the rest, so any payload byte count is partial.
>
> (d) Hard-coding 54 assumes a 20-byte IP header and a 20-byte TCP header. Here, IP options and TCP options move every later layer. The script would start reading inside the TCP header. Each layer's position depends on the previous layer's bytes, so compute from IHL and data offset, or stop and re-triage if the frame is unusual.

> [!question] **Problem 3: Triage under the clock**  
> You are given an unseen capture and have five minutes. Table 1 shows `eth > ip > tcp > tls` carrying 88% of bytes, plus a small `udp > data` line. Table 2 (TCP) shows one internal-to-outside TLS conversation as the clear byte leader. Table 2 (UDP) shows `10.20.0.15:51822 → 203.0.113.9:7777`, small but regular, with no name attached. It is minute 3. What is your next step, and what does a finished verdict look like?

> [!check]- Answer & Why  
> The `data` line under `udp` means there is a payload the tool cannot name, and the UDP conversation to a non-well-known port from an internal host to an outside address is the candidate. The big TLS conversation ranks volume, not oddness, and "more than 90% of bytes in one TLS conversation with nothing else odd" is the stop rule. Here something else is odd, so do not stop and hand it off to ch05.
>
> Do not chase one row past minute 3, and do not skip the UDP table, which is where this candidate appeared.
>
> A finished verdict names an address and port pair and a falsifier. For example: "`10.20.0.15:51822` to `203.0.113.9:7777` over UDP is the candidate. It would be ruled out if the payload bytes of a few frames show a known protocol or no repeated structure." A verdict with neither is not finished.
>
> Hash the file first and keep it read-only. The pcap is evidence.

> [!question] **Problem 4: The file that wouldn't parse**  
> A colleague sends `capture.pcap`. Your frame-offset script exits with a magic-number error. `xxd` shows the file starts with `0a0d0d0a`. They also say they added a comment to the file. What is going on, and what is the safe way to proceed?

> [!check]- Answer & Why  
> The filename is a hint, not evidence. `0a0d0d0a` is the pcapng block-type magic, so this is pcapng with typed blocks, not a renamed pcap. Your script handles classic pcap only, so the magic check failing is by design.
>
> Hash the original first and keep it read-only. Do not rename it. The triage tools (`capinfos`, the three tables) read both formats, so start there.
>
> Converting to classic pcap is possible but lossy: the comment is dropped with no error. If you need the byte-level view, work on a converted copy and keep the original as evidence. Remember that link type and `snaplen` are per interface in pcapng. A classic-pcap script assumes one for the whole file, so check each interface.

### Novel Transfer Challenge

> [!question] **A two-interface capture**  
> A laptop captured on two interfaces at once and saved one pcapng file. `capinfos` reports two interface blocks. Interface 0 is Ethernet with a large `snaplen`. Interface 1 is a different link type with a `snaplen` of 128. The file-level average packet size is 140 bytes, and your teammate says "the average is small, so these are all tiny control packets." Table 1 shows an unnamed `data` line under `udp`. You have five minutes. Plan your triage: what do you check, which of your tools and claims break, and what verdict would you write?

> [!check]- Answer & Why  
> **1. Do not trust the file-level average.** A mix of two interfaces hides two different stories. Check `caplen` against `origlen` per interface. A small average can come from a 128-byte `snaplen` on interface 1 cutting packets, not from packets being small. "Every packet is full" and "every packet is tiny" are both claims you cannot make from one number. Only `caplen < origlen` is honest evidence of truncation.
>
> **2. Know which tools break.** Link type is per interface in pcapng, so the offset script's "Ethernet, frame starts at 0, IP at 14" assumption holds only for interface 0, and the script fails the magic check anyway because it handles classic pcap only. A different link type on interface 1 moves offsets, so stop and re-triage rather than compute from IHL.
>
> **3. Triage as usual.** Hash the file and keep it read-only. Run `capinfos`, then protocol hierarchy, conversations (TCP and UDP) and endpoints. Headers and `origlen` survive truncation, so the tables remain usable for volume and shape. They still never show content such as hostnames or URLs.
>
> **4. Chase oddness, not size.** The `data` line under `udp` means the tool cannot name a payload. Find its conversation in the UDP table, looking for a non-well-known port from an internal host to an outside address.
>
> **5. Write a finished sentence.** Name the address and port pair and a falsifier, for example: "Candidate is `<internal>:<port>` to `<external>:<port>` over UDP, seen on interface 0. It would be ruled out if its payload shows a known protocol, and any claim about interface 1 payloads is withheld because `caplen < origlen` there."
>
> The trigger sentence still applies per interface: if `caplen < origlen` on most packets, stop payload work for that interface and re-triage.


# Filters Are the Speed: Display Filters, BPF, and Field Extraction

## Display filter grammar

## Display filter grammar

### Advance Organizer

**Goal.** Write a display filter that selects exactly the packets you mean, and predict how many packets it will select before you run it. The target question for this unit: *"Show me HTTP requests to any host other than X whose address contains a given string."*

**Refresher (ch01.it02).** A frame is nested header bytes (Ethernet, then IP, then TCP, then HTTP). Every field you can filter on is a named slice of those bytes, so `ip.addr` is a slice of the IP header and `http.host` is text from the HTTP header.

**Words you need.**

| Term | Meaning here |
| --- | --- |
| **Display filter** | A one-line condition. Packets that satisfy it stay visible. Packets that do not are hidden but not deleted. |
| **Field** | A named slice of a packet, such as `ip.addr` or `http.host`. |
| **Hit** | A packet that satisfies the filter. |
| **Operator** | A symbol or word between pieces of a filter, such as `==`, `and`, or `contains`. |
| **Literal** | A value you type into the filter. Text literals go in double quotes: `"www.example.com"`. |

**When to use this.** You have a capture and a question that Find Packet (Ctrl+F) answers once, but you need a *repeatable* answer: one you can rerun on another file, count, or put in a script. Find Packet is rejected because it jumps to one match, gives no count, and cannot be saved or scripted. A filter is text, so you can version it and rerun it.

**Timebox for a novice: 25 minutes.** **Stop and re-triage if** a filter returns 0 packets twice and you did not predict zero. Stop editing the expression and check the field name with `tshark -G fields | grep` (shown below).

**Lab (Debian or Kali).**

```bash
# Base image: Debian 12 or current Kali (rolling)
sudo apt update && sudo apt install -y tshark wireshark-common
tshark --version | head -1     # record this line; behaviour below depends on the major version
```

**Artifact.** `http.cap`, a small public sample capture from the Wireshark wiki "Sample Captures" page. Download it and treat it as read-only evidence: hash it first.

> [!warning] Authoring status  
> This unit was written without a lab run, so no tool output is pasted. Every "Record" cell below is yours to fill in from your own terminal. A unit that invented numbers would teach you to trust fabricated evidence. Anything version-dependent is flagged `[Unverified]`, meaning run it and look.

---

### Entry Prediction

> [!question] Entry Prediction  
> This is a thought experiment, not tool output. A packet has source `192.0.2.1` and destination `192.0.2.99` (documentation-reserved addresses). You want to hide everything involving `192.0.2.1`.
>
> Will `ip.addr != 192.0.2.1` hide this packet? Will `!(ip.addr == 192.0.2.1)` hide it?
>
> Commit to an answer for each before opening the box.
>
> > [!check]- Answer & Why  
> > `ip.addr` is a field that matches *either* the source or the destination address, so a packet has two values for it.
> >
> > **Older Wireshark (3.x), by the classic reading.** `!=` meant "some value differs from X". The destination `192.0.2.99` differs, so the packet **still shows**. That is the trap: the filter does not exclude X. `!(ip.addr == 192.0.2.1)` means "it is not true that any address equals X". The source equals X, so the packet is **hidden**. This is the working form.
> >
> > **Newer Wireshark (4.x).** The 4.0 release notes changed `!=` to mean the same as `!(… == …)`, so both forms hide it. `[Unverified for your build]`: you will test this in Step 4 below.
> >
> > Takeaway: **`!(field == X)` means the same thing on every version.** Use it, and never rely on a bare `!=` for fields that can hold two values.

---

### Conceptual Why + Worked Example

#### Why the grammar looks like this

A display filter is a tiny sentence made of three layers. Learn the layers and you can build any filter from parts.

```mermaid
flowchart LR
  F["Field name
(slice of header bytes)
http.host"] --> T{"One test per field"}
  T -->|"exists?"| E["http.host"]
  T -->|"compare"| C["http.host == &quot;x&quot;"]
  T -->|"string search"| S["http.request.uri contains &quot;gif&quot;"]
  E --> B["Boolean glue: and / or / not ( )"]
  C --> B
  S --> B
  B --> R["Whole filter = true or false per packet"]
```

1. **Tests.** There are three kinds of test on a field.
   - *Existence*: just the field name, such as `http.cookie`. It is true if the packet has that field at all, whatever its value.
   - *Comparison*: `==`, `!=`, `>`, `<`, `>=`, `<=`, true if the value matches.
   - *String operators*: `contains` (literal substring, **case-sensitive**) and `matches` (a regular expression, which is a mini pattern language).
2. **Boolean glue.** `and` (`&&`), `or` (`||`), `not` (`!`), plus parentheses. Each test is true or false for a given packet. `and` binds tighter than `or`, so write parentheses rather than memorising precedence.
3. **One verdict per packet.** The whole expression is true or false for each packet.

#### Existence versus value

`http.cookie` and `http.cookie == "a=b"` are different questions. The first asks *"does this request carry a Cookie header?"* and the second asks *"is the value exactly this?"*. A field that is **absent** makes every comparison on it false. That is why "requests without a Host header" cannot be written as `http.host != "x"`. You must test existence and negate: `http.request and not http.host`.

#### Worked example: *HTTP requests to any host other than X whose URI contains S*

**Why this decomposes.** For any filter F, every packet is in F or in `!(F)`, never both, never neither. So `count(F) + count(!(F)) = count(all)`. That identity is how you predict counts instead of guessing.

**Step 0: Hash and orient (read-only evidence).**

```bash
sha256sum http.cap          # Record: ______ (first 16 hex chars)
capinfos -c http.cap        # Record packet count: ______
```

**Step 1: Count all HTTP requests.** `http.request` is an existence test: it is true on requests only, not responses. Counting lines is a quick way to count hits.

```bash
tshark -r http.cap -Y 'http.request' | wc -l     # Record N_req = ______
```

**Step 2: Discover X from the evidence, do not assume it.** `-V` prints the full dissection of each match (ground truth, as in ch01).

```bash
tshark -r http.cap -Y 'http.request' -V | grep -a 'Host:'
# Record each distinct Host value: ______ , ______
```

Pick the host that appears on the most requests as **X**. You will reuse the exact spelling.

**Step 3: Check the field name before trusting it.** This is the re-triage move from the Advance Organizer.

```bash
tshark -G fields | awk -F'\t' '$1==''F'' && $3=="http.host"'
# Record: the line should list http.host with type FT_STRING   __________
```

Lines starting with `F` are fields. The third tab-separated column is the name you type in a filter. If this prints nothing, your field name is wrong. Fix that before editing the expression.

**Step 4: Split requests by host (the partition identity).** Test the misconception directly.

```bash
tshark -r http.cap -Y 'http.request and http.host == "X"'       | wc -l   # n_X     = ____
tshark -r http.cap -Y 'http.request and !(http.host == "X")'    | wc -l   # n_other = ____
tshark -r http.cap -Y 'http.request and http.host != "X"'       | wc -l   # n_ne    = ____
```

*Prediction before you run:* `n_X + n_other` must equal `N_req`. Any packet missing a Host header lands in `n_other` (absent field, so the comparison is false, so the `!( )` is true). If `n_ne` differs from `n_other`, your `!=` follows the old "any value differs" rule or hits an absent-Host edge case. Write the reason beside the number.

**Step 5: Choose S from the evidence.**

```bash
tshark -r http.cap -Y 'http.request and !(http.host == "X")'
```

Read the Info column of the lines this prints. Pick a short, lowercase substring that appears in *some* of those lines but not all (say, a word from the path). Call it **S**. **Predict by eye** how many of those lines contain S: ______.

**Step 6: Add the string test, then run.**

```bash
tshark -r http.cap -Y 'http.request and !(http.host == "X") and http.request.uri contains "S"' | wc -l
# Record n_hit = ______   (must satisfy 1 <= n_hit <= n_other if S was chosen as above)
```

**Step 7: Prove `contains` is case-sensitive (the second misconception).** Uppercase S, or lowercase it if S had capitals:

```bash
tshark -r http.cap -Y 'http.request and http.request.uri contains "S_IN_UPPERCASE"' | wc -l
# Predict ______ (expect 0 unless that casing really appears). Record: ______
```

A zero here is a *predicted* zero with a known cause, so it does not trigger re-triage. If you want case-insensitive search, use a regex with an explicit flag: `http.request.uri matches "(?i)s"`.

**Decision record.**

| Alternative | Rejected because |
| --- | --- |
| Find Packet | One-off, no count, not scriptable |
| `frame contains "S"` | Searches *all* bytes, including responses and Referer text, so it over-counts |
| `http.host != "X"` | Meaning of `!=` on multi-valued fields differs by version, and a missing Host is skipped |

---

### Faded Example

Same capture, same X and S. You fill in the two blanks. **Task:** requests to host X whose URI does *not* contain S.

```bash
tshark -r http.cap -Y 'http.request and http.host == "X" and ____(http.request.uri ____ "S")' | wc -l
```

> [!question] Fill the two blanks, then predict
>
> 1. Which word goes in each blank?
> 2. Using your Step 4 and Step 6 records, predict the count if every S-containing request were to X. Then predict it if every one were to another host.
>
> > [!check]- Answer & Why
> >
> > 1. `not` (or `!`) and `contains`: `http.request and http.host == "X" and not (http.request.uri contains "S")`. The parentheses wrap the *whole* string test so the `not` negates the test, not just the field.
> > 2. Requests to X split into "contains S" and "does not contain S", so `n_X = hits_X + answer`. If all S-requests went to another host, then `hits_X = 0` and the answer equals `n_X`. If all went to X, the answer is `n_X - n_hit`. Your own records decide which case you are in.
> >
> > Why this works: `http.request.uri` exists on every request, so negating the string test is safe. If you negated a field that can be *absent*, you would also capture the packets where it is missing.

---

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| Count is 0 and a red error appears | Syntax error (typo, unquoted string, missing closing quote). In scripts `| wc -l` hides the failure | Run once without `| wc -l`, or check the exit status `$?` |
| Count is 0, no error | Wrong field name, or the field is absent in these packets | `tshark -G fields | awk ...` as in Step 3 |
| `!= X` still shows X | Old "any value differs" reading on a field with two values | Use `!(field == X)` |
| `contains "Gif"` misses `gif` | `contains` is case-sensitive | Match the casing, or use `matches "(?i)gif"` |
| Regex `\.gif` matches nothing | Backslashes in a filter string are escape characters | Double them: `matches "\\.gif$"` |
| `tcp.port contains "80"` errors | `contains` needs a text or bytes field, not a number | Use `tcp.port == 80` |
| `a or b and c` selects the wrong packets | `and` binds tighter than `or` | Add parentheses: `(a or b) and c` |
| Shell eats your quotes | Filter contains `"` inside an unquoted argument | Single quotes outside, double inside: `-Y '… == "x"'` |

**When the procedure breaks completely.** If the data you want is encrypted (TLS), `http.*` fields never exist, and no filter can create them. Switch to what is visible: addresses, ports, and `dns.qry.name`.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem 1 (unassisted, ~8 min)  
> On `http.cap`, write one filter for: *HTTP requests to any host other than X whose URI ends in `.gif`, `.png`, or `.jpg`.* Before running it, write down which two counts you will compare to sanity-check the result. Then run and record.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > http.request and !(http.host == "X") and http.request.uri matches "\\.(gif|png|jpg)$"
> > ```
> >
> > The `\\.` is a literal dot, `( | | )` is "any of these", and `$` anchors to the end, so `.gif?x=1` does not match. Sanity check: `n_hit` must be at most `n_other` from Step 4, and at most the count of `http.request.uri contains "."`. If you got 0, first check whether *any* such URI exists by eye before editing the regex. A predicted zero is not a failure.

> [!question] Problem 2 (transfer, ~6 min)  
> New question, same capture: *list HTTP **responses** whose status code is not 200, and DNS queries whose name contains `"ethereal"`.* Write both filters. Which of the two needs an existence guard, and why?
>
> > [!check]- Answer & Why
> >
> > - `http.response and !(http.response.code == 200)`
> > - `dns.qry.name contains "ethereal"`
> >
> > The first needs the guard `http.response and`. Without it, `!(http.response.code == 200)` is true for *every packet that has no status code* (all requests, all DNS, all handshake packets), so you would get a huge, meaningless list. Negating a test on a field that is often absent selects "everything missing the field" plus your intended packets. The second needs no guard because `contains` is false on packets without the field, and nothing is negated. (If you rerun it on a different capture, remember case: `"Ethereal"` would not match.)

---

### Retention Anchors

**Decision triggers**

| You see | Do this |
| --- | --- |
| "any host *other than* X" | `!(http.host == "X")`, plus `http.request and` to bound it |
| "has a cookie / has a Host" | Existence test: bare field name |
| "contains this word" | `contains` (case-sensitive), or `matches "(?i)…"` |
| Zero hits, unpredicted, **twice** | Stop. `tshark -G fields | awk -F'\t' '$3=="name"'` |
| You need a number | Predict first with `count(F) + count(!F) = count(all)` |

**Invariants**

- A filter and its negation split the packets exactly in two.
- `A and B` can never have more hits than `A`.
- An absent field makes every comparison false, so negating it makes it true.

**Error traps**

- ✗ `ip.addr != X` as "exclude X" (use `!(ip.addr == X)`).
- ✗ `contains` as case-insensitive.
- ✗ `frame contains "S"` as a request search (it also hits responses).
- ✗ Reading a 0 as "no traffic" before checking syntax and the field name.

**Chapter drill (timed, from memory, then check).** Close this page. In 5 minutes, write the filter for *"HTTP requests to any host other than X containing S"* on a fresh capture, and predict its count from two simpler counts before running it.

Next: ch02.it02 introduces BPF capture filters, which are a different language from the one you just learned.

## BPF capture filters are a different language

## BPF capture filters are a different language

> **Lab record notice.** The authoring environment for this unit had no `tcpdump` and no network, so no tool output was typed from memory. Every `RECORD:` slot below must be pasted from the pinned Debian/Kali lab (ch00.it01) on the **same sample you used in ch02.it01** before this unit ships. The explanations stay true whatever the sample contains.

### Advance Organizer

**Where this fits.** In ch02.it01 you learned display-filter grammar: `field operator value`, joined with `&&`, `||`, `!`, as in `ip.src == 1.2.3.4`. Wireshark and `tshark` read that language. This unit covers the other filter language, used by `tcpdump`.

**The problem it solves.** In a CTF you sometimes get a capture too large to open comfortably. A fast, crude filter can shrink it before the careful tools run. That crude filter is called **BPF** (Berkeley Packet Filter). It looks similar to display filters, and mixing them up is the commonest way to lose five minutes.

**Three terms, defined now:**

- **BPF primitive:** a word in a BPF expression that tests one thing, such as `host`, `port`, or a protocol name like `tcp`.
- **Capture-time filtering:** packets are discarded as they arrive, before they are stored. You cannot get them back.
- **Display-time filtering:** every packet is stored and fully parsed. The filter only chooses which ones to show.

**Timebox:** 15 minutes for a novice. **Stop and re-triage if:** `tcpdump` prints a filter parse error. First check whether display-filter syntax slipped into a BPF expression.

---

> [!question] Entry Prediction  
> You type `tcpdump -nn -r "$SAMPLE" 'ip.src == 1.2.3.4'`, using exactly the display filter that worked in Wireshark. Predict what happens. Pick one: (a) it works identically, (b) it works but is slower, (c) it refuses to run.
>
> > [!check]- Answer & Why  
> > **(c).** `tcpdump` compiles its filter with libpcap's BPF grammar, which has no `ip.src` field name and no `==` operator in that form. The expression fails to parse, and `tcpdump` prints a syntax error without showing any packets. You will confirm this in the worked example. Any commitment you made to (a) or (b) is the misconception this unit targets.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a very large file and one question

Imagine a capture so big that every `tshark -Y` pass takes minutes. Your triage from ch01 already told you the interesting traffic is TCP to one port. You do not need the other 95% of packets. The cheapest move is to cut the file down first and run the expensive protocol-aware tools on the small copy.

#### Representational: same goal, two languages

| Task | Display filter (`tshark -Y`, Wireshark) | BPF (`tcpdump`, `tshark -f` when live) |
| --- | --- | --- |
| Packets from one address | `ip.src == 192.0.2.10` | `src host 192.0.2.10` |
| TCP on one port | `tcp.port == 80` | `tcp port 80` |
| Not DNS | `!dns` | `not port 53` |
| Only HTTP POST requests | `http.request.method == "POST"` | **no clean equivalent** |

`192.0.2.10` is a reserved documentation address, used here only to show syntax.

```mermaid
flowchart LR
    W[Wire / pcap file] --> B["BPF filter<br/>(tcpdump)<br/>sees: raw bytes at fixed offsets"]
    B --> S[Smaller file]
    S --> D["Dissector<br/>(tshark / Wireshark)<br/>builds named fields"]
    D --> F["Display filter<br/>(-Y)<br/>sees: http.request.method, dns.qry.name, ..."]
    F --> R[Result]
```

#### Abstract: the invariant

> A BPF expression can only test **bytes at fixed positions** in the packet and the **header facts** libpcap understands (addresses, ports, protocol). A display filter tests **named fields** produced by a dissector. If the answer needs the *meaning* of the payload, use a display filter.

---

### First-Principles Mechanism & Misconceptions

**Why the two languages differ.** BPF was designed to run *before* storage, inside the operating system's packet path, so it must be tiny and fast. libpcap compiles your expression into a short program of byte-compare instructions. You can see that program with `tcpdump -d 'tcp port 80'`, where `-d` dumps the compiled instructions and exits. It is a list of "load byte at offset N, compare" steps, not protocol logic.

A display filter runs *after* a **dissector** (a parser that turns bytes into named fields, such as the frame tree from ch01). Only then does `http.request.method` exist as something to compare.

**What BPF can see (primitives):**

- `host A`, `src host A`, `dst host A`
- `port N`, `src port N`, `dst port N`
- protocol words: `tcp`, `udp`, `icmp`, `ip`, `ip6`
- combinations: `and`, `or`, `not`, parentheses

The authoritative reference is `man pcap-filter` in the lab.

**Boundary condition: BPF can fake an application test.** You can write the following to match packets whose TCP payload starts with the bytes for `POST` (`50 4f 53 54`):

```
tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x504f5354
```

It reads the TCP header length from byte 12, jumps past the header, and compares four bytes. This does not refute the invariant, because it never parses HTTP. It will:

- match any protocol whose payload starts with those four bytes,
- miss a request whose first bytes arrive in a different packet,
- say nothing about TLS-encrypted traffic, where the bytes are ciphertext,
- fail for IPv6, since libpcap's `tcp[...]` byte indexing is documented for IPv4 only (see `man pcap-filter`).

Use it only as a last-resort prefilter, never as evidence.

#### Misconception 1: "The same filter string works in tcpdump and Wireshark"

- **Predict:** `ip.src == 1.2.3.4` is a valid filter, so it will work in both.
- **Refute:** run it (worked example, step 2). `tcpdump` rejects it with a syntax error. No packets are printed, and the failure is the evidence.
- **Repair:** the two tools share a *purpose* (select packets) but not a *grammar*. Check which language the tool reads before you type.

#### Misconception 2: "Filtering a file deletes the other packets"

- **Predict:** after `tcpdump -r in.pcap -w out.pcap 'tcp port 80'`, `in.pcap` has lost its non-HTTP packets.
- **Refute:** `-r` only reads. The filtered packets go to a *new* file named after `-w`. A hash of the original taken before and after is identical (step 5).
- **Repair:** filtering a file is a copy-and-select, never an edit. This is hash-then-analyse from ch00 applied to filters. Capture-time filtering on a *live* interface is different: discarded packets are never stored.

---

### Worked Example (every step with its reason)

**Environment:** pinned Debian/Kali capture lab (ch00.it01). Packages: `tcpdump` and `tshark`. Record each version with `tcpdump --version` and `tshark --version` and write it in the lab log. `SAMPLE` is the same file as ch02.it01. Work in `~/work/`; the evidence directory stays read-only.

**Decision before typing.** Your ch01 triage (`-z conv,tcp`) said the interesting TCP conversation uses port 80. You reject two alternatives:

- Running `tshark -Y` on the whole file: correct but slow on a large file.
- Opening everything in Wireshark: slow and invites scrolling instead of filtering.

So the plan is BPF prefilter, then display filter.

**Step 1: hash the evidence first.**

```bash
mkdir -p ~/work && sha256sum "$SAMPLE" | tee ~/work/sample.sha256
```

`RECORD: sha256 line for $SAMPLE`

*Why:* you will prove in step 5 that nothing touched the original.

**Step 2: show the failed path.**

```bash
tcpdump -nn -r "$SAMPLE'' 'ip.src == 1.2.3.4'; echo ''exit=$?"
```

`RECORD: exact error text and exit code`

*Expectation:* a syntax error, no packets, and a non-zero exit. `-nn` turns off name and port-name lookups so outputs are reproducible.

*Why this kills the hypothesis:* the string is valid display-filter grammar and invalid BPF grammar. **Re-triage trigger fired:** a parse error means you wrote the wrong language, so stop and translate instead of retrying.

**Step 3: translate to BPF.**

```bash
tcpdump -nn -r "$SAMPLE" -c 5 'src host 1.2.3.4'
```

`RECORD: first 5 lines, or empty if 1.2.3.4 is absent from the sample`

*Why:* `src host` is the BPF primitive pair for "source address". `-c 5` only caps how many lines print and is not a check on the filter.

**Step 4: prefilter into a new file, then go protocol-aware.**

```bash
tcpdump -r "$SAMPLE" -w ~/work/web.pcap 'tcp port 80'
tshark -r ~/work/web.pcap -Y 'http.request.method == "POST"'
```

`RECORD: tshark output (or empty)`

*Why two tools:* BPF narrowed by port, which it can see. The display filter selected `POST`, which only a dissector can see.

*Cost you accepted:* if the interesting HTTP ran on another port, `web.pcap` lacks it. If `tshark` returns nothing when triage said HTTP exists, suspect your port assumption and re-run triage rather than editing filters at random.

**Step 5: prove the original is untouched.**

```bash
sha256sum -c ~/work/sample.sha256
```

*Observed form:* one line of the shape `<path>: OK`. `RECORD: the actual line.`

---

### Faded Example: you do the translating

> [!question]  
> A teammate hands you the display filter `udp.port == 53 && ip.dst == 192.0.2.53` and asks for a `tcpdump` version for prefiltering a big file. (1) Write the BPF expression. (2) Say why you would not push `dns.qry.name contains "example"` into BPF.
>
> > [!check]- Answer & Why  
> > (1) `udp port 53 and dst host 192.0.2.53`. Each display-filter field maps to a BPF primitive: `udp.port == 53` becomes `udp port 53`, and `ip.dst == ...` becomes `dst host ...`. (2) `dns.qry.name` is a named field that exists only after DNS is dissected, and BPF sees bytes, not fields. DNS stores names as length-prefixed labels, so a plain byte match is fragile. Prefilter by port in BPF, then apply the name test with `tshark -Y`.

---

### Contrasting Cases

| Case | Goal | Right tool | Why |
| --- | --- | --- | --- |
| A. Huge file, known single port | Shrink before analysis | BPF `tcp port 80` → `-w` | Port is a header fact BPF sees; saves time later |
| B. Find every request with a specific cookie header | Select by application meaning | Display filter on HTTP fields | Needs a dissector; BPF has no header concept |
| C. Live interface, disk is small | Never store irrelevant packets | BPF at capture time | Only a capture-time filter avoids storing them. [Inference: practical in lab only if you capture live; this course uses stored files] |
| **Non-example** | `tcpdump ... 'http.request.method == "POST"'` | Neither works | It is display-filter grammar fed to BPF, so it parse-fails |

**Contrast to notice:** A and C use BPF for what it can see, addresses and ports. B needs meaning. The non-example is the trap: it names the right *idea* in the wrong *language*.

---

### Exit Check (Unassisted Production)

> [!question]  
> **Mechanism recall.** Without notes, explain in two sentences why a BPF expression cannot select "HTTP POST" cleanly.
>
> > [!check]- Answer & Why  
> > BPF compiles to byte comparisons at fixed offsets and knows only addresses, ports, and protocol headers. "POST" is the *meaning* of the first bytes of an HTTP payload, which only a dissector's `http.request.method` field exposes. The byte-offset hack can imitate it, but it can match non-HTTP data and miss split requests.

> [!question]  
> **Discrimination.** For each, answer BPF or display filter: (a) keep only traffic to port 443 while shrinking a file, (b) show frames where `http.response.code == 404`, (c) drop everything except host 192.0.2.7.
>
> > [!check]- Answer & Why  
> > (a) BPF, `tcp port 443`. (b) Display filter, because the status code is an application field. (c) BPF, `host 192.0.2.7`. Port and address are header facts BPF can see, while a status code needs HTTP parsing.

> [!question]  
> **Novel transfer.** Your first tcpdump attempt at `dns.qry.name contains "example"` returns a syntax error. Name the likely cause, the one-line repair strategy, and when you would stop and re-triage.
>
> > [!check]- Answer & Why  
> > Display-filter syntax was fed to BPF. Repair: prefilter with BPF primitives (`udp port 53`) into a new file, then use `tshark -Y 'dns.qry.name contains "example"'`. Re-triage if the BPF-filtered file is empty when triage says DNS exists, since your assumed port or transport may be wrong.

> [!question]  
> **Spiral link (ch00.it01 + ch02.it01).** Which of `capinfos`, `tcpdump`, `tshark` would you use for each of: a file's packet count and timespan; a BPF prefilter; a `-Y` display filter?
>
> > [!check]- Answer & Why  
> > `capinfos` for file facts; `tcpdump` for BPF; `tshark` for display filters. This follows the tool roles pinned in ch00.it01, and it shows why the grammar you must type depends on the tool you picked, which is the lesson of this unit.

---

### Retention Anchors

- **Primitives:** `host`, `port`, `tcp`/`udp`/`icmp`/`ip`/`ip6`, with `and`/`or`/`not`. These are the whole useful BPF vocabulary at novice level.
- **Causal edge 1:** BPF compiles to byte compares → it cannot know protocol meaning → application fields need a dissector.
- **Causal edge 2:** a display filter runs after dissection → every packet must be parsed first → slower, but protocol-aware.
- **Decision rule:** BPF to shrink a large file by address or port; display filter for anything protocol-aware.
- **Refuted misconception 1:** the same string does not work in both tools; `ip.src == 1.2.3.4` is a syntax error in `tcpdump`.
- **Refuted misconception 2:** filtering a *file* copies a subset to a new file; the original's hash does not change.
- **Stop-and-re-triage:** a parse error means wrong language; an empty prefilter means a wrong port or transport assumption.

## Field extraction and stack-counting pipelines

## Field extraction and stack-counting pipelines

### Advance Organizer

**Goal.** Turn "scroll and squint" into a repeatable pipeline. You print one field for every packet, count how often each value occurs, and read the *rare* values first. Then you script the extraction so someone else can rerun it.

**When it applies.** Triage (protocol hierarchy and conversation tables) says "lots of one protocol, no obvious stream." Here that protocol is UDP. A **field** is a named slot in a decoded packet, such as `udp.dstport` (the destination port). Fields were your filter vocabulary in ch02.it01. Now you print them instead of filtering on them.

**Refreshers.**

- *Display filter grammar (ch02.it01):* `-Y` takes the same `field operator value` grammar you already know, and a bare field name tests existence.
- *Python and bytes (ch00.it03):* you convert numbers to characters explicitly (`chr`, `int`) and never trust how something prints.

**Timebox (novice).** 20 minutes total. Spend 5 counting, 5 forming a hypothesis, and 10 scripting.

**Stop and re-triage if** the counts are flat (every value about equally common, no rare value). Then the signal is probably in the payload or in packet *ordering*, not in a header field. Go back to the three-table triage and inspect a sample frame with `-V` and `-x`.

**Artifact.** picoCTF 2019 "shark on wire 2" (Forensics, 300 pts, retired). The file is `capture.pcap`. Fetch it from the picoCTF archive, run `sha256sum capture.pcap`, and record the hash *before* analysis (read-only evidence).

**Provenance.**

- Facts about this capture come from public write-ups. I have not run the pcap in this authoring pass, so I print no output I did not derive.
- Where a result is *expected* rather than observed, it is labelled.
- Base image for all blocks: your pinned Debian/Kali capture lab.
- Packages: `tshark` (record `tshark --version | head -1`), `coreutils` (`sort`, `uniq`), and `python3` (standard library only). This replaces the `scapy` that the write-ups use.

> [!question] Entry Prediction  
> A capture contains UDP *and* some non-UDP frames. You run this:
>
> 
>
```bash
tshark -r capture.pcap -T fields -e udp.dstport | sort | uniq -c | sort -n | tail -3
```
>
> What kind of lines do you expect to see, and why is this the wrong way to hunt for an odd port?
>
> > [!check]- Answer & Why  
> > `sort -n` sorts ascending, so `tail -3` shows the three **most common** buckets. That is the boring, high-volume traffic. It also likely includes a **blank bucket**, because `-e` prints an empty line for every frame that lacks the field, which here means every non-UDP frame. Both mistakes come from the same belief, that the most frequent value is the interesting one. A hidden channel is usually small. Read the low-count end (`head`), and remove blanks with a `-Y` existence test.

### Conceptual Why + Worked Example

#### Concrete: a hand-typed toy

This toy list is typed by hand and is **not** from the pcap. Its output is deterministic coreutils behavior.

```bash
export LC_ALL=C          # fixes sort order so results repeat on every machine
printf '443\n443\n53\n443\n22\n53\n' | sort | uniq -c | sort -n
```

```
      1 22
      2 53
      3 443
```

`uniq -c` collapses only *adjacent* duplicate lines. Without the first `sort`, the same input gives `2 443`, `1 53`, `1 443`, `1 22`, `1 53`, which is wrong. The second `sort -n` orders the buckets by count. The odd port, 22, lands on top.

#### Representational: the pipeline

```mermaid
flowchart LR
  A["capture.pcap (read-only)"] -->|"tshark -r -Y -T fields -e FIELD"| B["one value per line, frame order"]
  B -->|"sort: put equal values side by side"| C["grouped lines"]
  C -->|"uniq -c: collapse neighbours, prefix count"| D["one line per distinct value"]
  D -->|"sort -n: order by count"| E["rare values at top"]
  B -.->|"decode from THIS copy: order intact"| F["decoder script"]
```

The dashed arrow matters. Counting destroys packet order, so the decoder must read the unsorted stream.

#### Abstract: the rule

This technique is called **stack counting**: group identical values, count them, and inspect the low counts first. Rare means either *few packets carry this value* or *the value does not belong here*. Here is why it beats the alternatives:

- Scrolling is rejected because it does not scale.
- Sampling `head -100` is rejected because rare packets can sit anywhere. One write-up reports that the "start" marker in this capture is frame 1104 [Unverified in this lab; you check it in step 3].
- The ch01 conversation table made this channel look like noise. A UDP conversation row is keyed on address *and port* pairs, so a changing source port becomes many one-packet rows. Counting the field instead makes the pattern visible.

#### Worked example, steps 1 to 3

**Step 1: count destination ports.** `-n` stops name resolution (22 stays 22, not "ssh"). The `-Y udp.dstport` existence test removes the blank bucket.

```bash
tshark -n -r capture.pcap -Y 'udp.dstport' -T fields -e udp.dstport \
| sort | uniq -c | sort -n | head -15
```

*Expected shape (not observed here):* lines of `<count> <port>`, rarest on top. Look for ports that are rare or out of place. UDP port 22 is out of place, because SSH conventionally runs over TCP. Public write-ups agree the interesting traffic goes to UDP 22. This capture also has decoy UDP chatter (red herrings), so the top of the *common* end is not where to look.

**Step 2: count the pair (source port, destination port) inside that channel.** `-E separator=/` sets the column separator, which defaults to a tab.

```bash
tshark -n -r capture.pcap -Y 'udp.dstport == 22' -T fields \
  -e udp.srcport -e udp.dstport -E separator=/ \
| sort | uniq -c | sort -n
```

*Expected, derived from the public write-ups, not observed:*

- Every row ends in `/22`.
- Source ports sit in a narrow band starting at 5000, with `5000/22` appearing at least twice (a start and an end marker).
- Rows like `5112/22`, `5105/22`, `5099/22` and `5111/22` exist.
- Per-character ports repeat at most 3 times. Count the flag's repeated characters and the maximum is 3, for `a`, `3` and `_`. [Inference: this assumes no other traffic uses those source ports.]

**Step 3: confirm the order and the first marker** (the frame-1104 claim from the write-up):

```bash
tshark -n -r capture.pcap -Y 'udp.dstport == 22' -T fields -e frame.number -e udp.srcport | head -3
```

*Expected per one write-up:* the first row is frame 1104 with source port 5000. Confirm it yourself.

### Worked example, steps 4 and 5

**Step 4: form the hypothesis.** The source ports sit in a band starting at 5000. If the last three digits are a character code, then 5112 is `chr(112)`:

```bash
python3 -c "print([chr(p-5000) for p in (5112,5105,5099,5111,5067,5084,5070,5123)])"
```

These codes come from the decoded list in one write-up. They spell `picoCTF{`, a valid flag prefix, so the hypothesis survives. A hypothesis that decodes to a recognizable prefix on the first eight characters is worth scripting.

**Step 5: script it.** Save as `extract.sh`:

```bash
#!/usr/bin/env bash
# Base image: pinned Debian/Kali lab. Needs: tshark, python3 (stdlib).
set -euo pipefail
tshark -n -r "$1" -Y 'udp.dstport == 22' -T fields -e udp.srcport \
| python3 -c '
import sys
print("".join(chr(int(l) - 5000) for l in sys.stdin if int(l) != 5000))' \
| grep -E '^picoCTF\{[^}]+\}$'
```

Run it with `./extract.sh capture.pcap`.

*Expected, per two independent public write-ups (not run by me):* `picoCTF{p1LLf3r3d_data_v1a_st3g0}`. The `grep` is your format check, and it exits non-zero if the candidate is not flag-shaped. The `!= 5000` guard skips the start and end markers.

**Rejected alternatives:**

- `scapy` is a heavier dependency for something `tshark` already does.
- `% 1000` also works, but it hides the real structure (offset 5000).
- Doing this by hand in the GUI is not repeatable.

### Faded Example

You have decided the channel is `udp.dstport == 22`. Fill in the blanks.

| Step | Your task |
| --- | --- |
| 1 | Complete: `tshark -n -r capture.pcap -Y '___' -T fields -e udp.srcport -e udp.dstport -E separator=/ | ___ | uniq -c | ___` |
| 2 | You see a tight band of source ports starting at 5000. State one hypothesis and the first thing you test. |
| 3 | You will feed a decoder. Do you give it the counted output or the plain `tshark` output? Why? |
| 4 | You forgot `-Y` in step 1. What is the first bucket you see, and what does it mean? |

> [!question] Fill in the table, then open the key
>
> > [!check]- Answer & Why
> >
> > 1. Filter `udp.dstport == 22`, then `sort`, then `sort -n`. `uniq -c` needs equal lines adjacent, so the first `sort` is mandatory. The final `sort -n` puts rare buckets on top.
> > 2. Hypothesis: the low three digits are an ASCII code, so subtract 5000 and apply `chr`. Test the first eight values. They should spell a plausible prefix such as `picoCTF{`.
> > 3. Give it the plain, unsorted output. Sorting scrambles packet order, so the decoded text would be scrambled too.
> > 4. A blank bucket with a large count. Every non-UDP frame prints an empty line for a missing field. A blank is the absence of a value, not a port, so filter it out with a bare `-Y udp.dstport`.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Fix or trigger |
| --- | --- | --- |
| Counts are flat (no rare values) | The signal is not in this field | Re-triage: look at payload bytes (`-x`) or at packet order |
| Field absent in some frames | Blank bucket, or `int('')` crashes your script | `-Y 'field'` existence test |
| `-E header=y` in a pipeline | The header text becomes a bucket (count 1) and breaks `int()` | Use `header=y` only when reading by eye |
| Field occurs twice in a frame (e.g. a UDP header quoted inside an ICMP error) | Output like `22,5000` | `-E occurrence=f` takes the first occurrence |
| High-cardinality field (ephemeral source ports, timestamps) | Every value is rare, so rare stops being a signal | Count the low-cardinality field first, then look at the *shape*, such as a narrow band |
| Offset hard-coded (`5000`) | Wrong on any other capture | Test on the first few characters before trusting it |

**Wrong hypothesis, killed.** "The most frequent value is the interesting one." The flag-channel source ports each occur only a handful of times. Only the sorted low end shows them.

**Wrong hypothesis, second form.** "`-e` prints only packets that have the field." It prints one line per frame, blank when the field is missing. Use `-Y` to select.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted, from memory)  
> You get a fresh UDP-heavy pcap and have 20 minutes. Write one pipeline that shows the ten rarest UDP destination ports with counts and no blank bucket. Then state your re-triage trigger in one sentence.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > tshark -n -r cap.pcap -Y 'udp.dstport' -T fields -e udp.dstport | sort | uniq -c | sort -n | head -10
> > ```
> >
> > `-Y udp.dstport` removes frames with no UDP, so no blank bucket. `sort` groups, `uniq -c` counts, `sort -n` puts rare values first, and `head -10` keeps the rare end. Trigger: if the counts are flat, stop. The signal is in the payload or the ordering, so return to triage rather than spending the rest of the box on more fields.

> [!question] Transfer (novel case)  
> In the retired picoCTF 2019 "shark on wire 1", one public write-up reports flag fragments in UDP packets whose payload is **1 byte**, mixed with decoy packets. Which field would you count, which value is your lead, and what must you *not* do with the counted output?
>
> > [!check]- Answer & Why  
> > Count `udp.length`, which covers the 8-byte UDP header plus the payload. A 1-byte payload gives 9, and the write-up names `udp.length == 9`. The sorted low end should expose it [Unverified: confirm the bucket and its count in your copy]. Inspect those frames with `-V` and `-x` to see the payload. Do not decode in counted order, because counting discards packet order. Recovering the data in the right order is later material, so stop at the lead for now.

### Retention Anchors

- **Decision trigger:** "lots of one protocol, no stream stands out" means stack-count a low-cardinality field.
- **Pipeline:** `tshark -n -r F -Y 'field' -T fields -e field | sort | uniq -c | sort -n | head`.
- **Invariant:** `uniq -c` needs sorted input, and the rare end is the *top* of `sort -n` output. The "tail" in tail-of-the-distribution is not the `tail` command.
- **Invariant:** counting destroys order, so decode from the unsorted copy.
- **Error trap:** blank bucket, from `-e` without a `-Y` existence test.
- **Error trap:** the frequency assumption, "common means interesting."
- **Timebox:** 20 minutes. Flat counts mean re-triage.

## Timed drill: write the filter and extractor from memory

## Timed drill: write the filter and extractor from memory

### Advance Organizer

**Goal.** Within 10 minutes, write one display filter that isolates the packet carrying the answer. Prove it is the right filter by its hit count. Then turn it into a script you can rerun.

**Words you need.**

- A *display filter* is a rule typed after `-Y` that keeps only the packets matching it.
- A *hit count* is how many packets survive the filter. You get it by piping tshark's output into `wc -l`, which counts lines. tshark prints one line per packet.
- *Payload* is the application data a packet carries, after the Ethernet, IP and TCP headers.

**Refresher (ch02.it03).** `tshark -T fields -e <field>` prints one column per packet, and `sort | uniq -c` counts repeated values. A rare value is the signal.

**Artifacts.**

- Worked and faded examples use the retired picoCTF 2022 "Packets Primer" capture, `network-dump.flag.pcap` (download: `https://artifacts.picoctf.net/c/204/network-dump.flag.pcap`).
- The exit check uses the retired picoCTF 2022 "Eavesdrop" capture.

**Timebox.** 10 minutes per capture. **Re-triage if** 5 minutes pass and your filter returns 0 packets or every packet. Go back to stack-counting; the full rule is in the Conceptual Why section.

> [!warning] Pin at authoring  
> I could not reach the capture from this authoring environment, so nothing below is an observed run on your lab. Lines marked `[Unverified]` are expected values taken from published write-ups. Before shipping, record the following and replace the markers:
>
> - the file's `sha256sum`;
> - the output of `tshark --version` on the pinned Kali image;
> - the real output of each command.
>
> Never trust a number in this unit over a number your own lab prints.

---

> [!question] Entry Prediction  
> The flag is somewhere inside the pcap file. You run `strings network-dump.flag.pcap | grep picoCTF`. Predict the result, and give one reason it might not be what you expect.

> [!check]- Answer & Why  
> Prediction: the command may print nothing, even though the flag really is in the file.
>
> - `grep` only matches the exact bytes you typed. If the sender put a space between letters, `picoCTF` never appears as a continuous string.
> - [Inference] A published write-up of this challenge (it-sec.fail) searches for `p i c o` and then deletes the spaces with `tr -d ' '`. That only makes sense if the letters are space-separated.
> - Lesson: "the flag is in there" and "my search string matches the bytes in there" are two separate claims. A filter has to be checked against the question, not just against "it printed something".

---

### Conceptual Why + Worked Example

A display filter works on one packet at a time and decides yes or no. That makes it a fast question-asker. The weakness is that you must already know roughly what to ask. So the procedure alternates between *widening* (find which packets carry data at all) and *narrowing* (ask for the specific text). A hit count tells you whether the question matched your expectation.

**The loop the drill trains:**

```mermaid
flowchart TD
  A["Hash the pcap, treat it as read-only"] --> B["Count all packets"]
  B --> C["Write filter and PREDICT the hit count"]
  C --> D["Run filter and count hits"]
  D --> E{"Count matches prediction?"}
  E -- "yes" --> F["Extract with -T fields"]
  E -- "0 or all packets after 5 min" --> G["Re-triage: stack-count a field"]
  G --> C
  F --> H["Validate against flag format"]
```

#### Worked example: Packets Primer

**Environment:** Kali (pinned capture lab), `tshark` from the Kali package, version `[Unverified — record tshark --version]`.

**Step 1: Hash first.** This proves later that you never modified the evidence.

```bash
sha256sum network-dump.flag.pcap
# Expected: [Unverified — record 64-hex digest at authoring]
```

**Step 2: Count packets.** Small captures can be read directly, so check the size first.

```bash
tshark -r network-dump.flag.pcap | wc -l
# Expected per Tan Junwei's write-up: 9 packets (re-record)
```

*Why:* at 9 packets you could scroll. Wireshark scrolling was fine here, but the drill trains the habit that still works at 90,000.

**Step 3: Naive filter, with a prediction.** Predicted hit count if the flag were plain text: 1.

```bash
tshark -r network-dump.flag.pcap -Y 'frame contains "picoCTF"' | wc -l
# Expected: [Inference] 0, because the letters are space-separated
```

`frame contains "..."` tests the raw bytes of the whole frame. **This is the failed path:** a result of 0 kills the hypothesis that a grep for the flag prefix always works.

**Step 4: Widen.** List which packets carry any application data.

```bash
tshark -r network-dump.flag.pcap -Y 'tcp.len > 0'
# Expected: [Unverified] a short list of TCP packets with payload
```

`tcp.len` is the payload length. "Greater than 0" means the packet carries data, so empty handshake-style packets drop out.

**Step 4b: Alternatives rejected.**

| Alternative | Why rejected |
| --- | --- |
| `strings | grep picoCTF` | Same exact-match problem as Step 3 |
| Scrolling the packet list | Works at 9 packets, fails at scale |
| `frame contains "pico"` | Still an exact-match search; fails on spaced letters |

---

### Worked Example, continued: narrow, extract, validate

**Step 5: Narrow with the spaced text.** Prediction: exactly 1 packet, because the flag is one string.

```bash
tshark -r network-dump.flag.pcap -Y 'frame contains "p i c o"' | wc -l
# Expected: 1 [Unverified; write-ups place the flag in a single packet, number 4]
```

If you get 1, the question matched your expectation. If you get 0 or 9, stop and think before extracting.

**Step 6: Extract the payload as hex.**

```bash
tshark -r network-dump.flag.pcap -Y 'frame contains "p i c o"' \
  -T fields -e tcp.payload | tr -d ':' | xxd -r -p | tr -d ' '
# Expected: one line shaped like picoCTF{...} [Unverified exact text]
```

- `-e tcp.payload` prints the data bytes as a hex string.
- `tr -d ':'` removes colons, in case your tshark version separates bytes with them.
- `xxd -r -p` turns hex text back into bytes.
- `tr -d ' '` removes the spaces.

**Step 7: Script it so it is repeatable.** Python 3 standard library only.

```python
#!/usr/bin/env python3
# usage: extract.py network-dump.flag.pcap "p i c o"
import re, subprocess, sys

pcap, needle = sys.argv[1], sys.argv[2]
cmd = ["tshark", "-r", pcap, "-Y", f'frame contains "{needle}"',
       "-T", "fields", "-e", "frame.number", "-e", "tcp.payload"]
out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
hits = [l for l in out.splitlines() if l.strip()]
print(f"hit count: {len(hits)}", file=sys.stderr)
for line in hits:
    num, _, hexs = line.partition("\t")
    text = bytes.fromhex(hexs.replace(":", "")).decode("ascii", "replace")
    m = re.search(r"picoCTF\{[^}]*\}", text.replace(" ", ""))
    print(num, m.group(0) if m else "NO FLAG-SHAPED MATCH")
# Expected: hit count: 1, then one frame number and a picoCTF{...} string [Unverified]
```

*Decision recorded:* the script prints the hit count to stderr so every run re-verifies the filter, and it validates the flag format before you submit (established concept).

---

### Faded Example

Same capture, same environment. Some steps are blank. Fill each blank on paper first, then check.

> [!question] Fill the blanks
>
> 
>
```bash
# 1. Prove the evidence is unchanged later:
______ network-dump.flag.pcap

# 2. Which packets carry any data? (field: TCP payload length)
tshark -r network-dump.flag.pcap -Y '______'

# 3. Predict: how many packets hold the spaced-out flag text? ____
#    Write the hit-count command:
tshark -r network-dump.flag.pcap -Y 'frame ______ "p i c o"' | ______

# 4. Extractor: output ONE column, the payload hex:
tshark -r network-dump.flag.pcap -Y 'frame contains "p i c o"' -T ______ -e ______
```

> [!check]- Answer & Why
>
> 1. `sha256sum`. Hash first, so the evidence stays provably read-only.
> 2. `tcp.len > 0`. A comparison on a field. It keeps only packets that carry data.
> 3. Prediction: 1. Command: `frame contains` and `wc -l`. The hit count verifies the filter against the question "which packet holds this one string?"
> 4. `-T fields -e tcp.payload`. `-T fields` selects column output and `-e` names the field.
>
> The common slip is `-e data`. That is a protocol name, not a field. Fields have a protocol prefix and a dotted name.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | Next move |
| --- | --- | --- |
| Hit count is 0 | The text is encoded (Base64 or hex) or spelled differently | Widen with `tcp.len > 0`, read one payload with `-x`, then guess the encoding |
| Hit count is "all packets" | Filter too loose (for example `frame contains "a"`) | Add a longer or rarer string |
| `contains` misses upper/lower case variants | `contains` is case-sensitive | Use `matches` with `(?i)` |
| Captured length is shorter than original length | Snaplen truncated the payload, so the text isn't in the file | Check the capture header; the data may not exist |
| Flag split across several packets | Each packet shows only a fragment; per-packet filters can't join them | Streams are later-chapter material. For now, note it and move on |
| Filter returns packets but they are wrong ones | Matching string appears in unrelated traffic | Cross-check the hit count against what the question implies |

**Re-triage rule (written).** If 5 minutes pass and your filter returns 0 or all packets, stop editing the filter. Run this and read the rare values:

```bash
tshark -r network-dump.flag.pcap -T fields -e tcp.len | sort -n | uniq -c
# Expected: [Unverified] mostly small counts; a rare nonzero length is a lead
```

---

### Exit Check (Unassisted Problem & Transfer)

**Timer: 10 minutes. No notes.** Capture: retired picoCTF 2022 "Eavesdrop", a pcap of a chat between two parties.

> [!question] Problem  
> Published write-ups say the interesting item is encrypted file data that begins with the text `Salted__` (the file magic bytes OpenSSL writes at the start of a salted encrypted file).
>
> 1. Write the display filter that selects packets containing that text.
> 2. State your predicted hit count range before running it, and say what count would make you distrust the filter.
> 3. Write the extraction pipeline that writes the packet's payload bytes to `file.des3`, with no scrolling.

> [!check]- Answer & Why
>
> 1. `frame contains "Salted__"`.
> 2. Prediction: a small count, 1 or a few, since the write-up exports a single packet's bytes. A count of 0 means the text is absent or mangled. A count near the total packet count means the filter is too loose. Exact count: `[Unverified — record on your lab]`.
> 3. 
>
   ```bash
   tshark -r capture.pcap -Y 'frame contains "Salted__"' \
     -T fields -e tcp.payload | tr -d ':' | xxd -r -p > file.des3
   ```
>
>    Then validate by checking the file starts with `Salted__` before you attempt decryption.
>
> *Why this transfers:* only the search string and the destination changed. The loop is the same: predict, count, extract, validate.

---

### Retention Anchors

**Decision triggers**

- Small file, unknown content → count packets, then widen with `tcp.len > 0`.
- An exact match returns 0 → suspect spacing or encoding before suspecting an empty file.
- A filter returned packets → compare the count to your prediction before extracting.

**Invariants**

- Hash first. The pcap is read-only evidence.
- Predict the hit count before running the filter.
- Validate the candidate against the flag format before submitting.

**Error traps**

- Believing a grep for the flag prefix always works. Spacing or encoding defeats it.
- Believing "it returned packets" means "it's right".
- Using `-e data` instead of a real field name such as `tcp.payload`.
- Editing the same filter for more than 5 minutes instead of stack-counting.

**Looking ahead.** A filter sees one packet at a time, so a flag split across packets needs a way to join them. That is the next chapter's subject.

## Chapter 2 Synthesis: Filters Are the Speed: Display Filters, BPF, and Field Extraction

The four units form one loop. **Shrink** the evidence with the right language, **filter** with a prediction, **extract and count**, and **re-triage** when the result surprises you. The practice below mixes the units on purpose, so you have to decide which tool and which language fits before you apply it.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    H["Hash the pcap first - read-only evidence"] --> Q{"File large, scope known by address or port?"}
    Q -->|"yes"| B["BPF prefilter: host / port / tcp / udp / icmp - and / or / not"]
    Q -->|"no"| D
    B -->|"compiles to byte compares, so no protocol meaning"| S["Smaller copy written to a new file - original hash unchanged"]
    S --> D["Display filter: runs after dissection - slower but protocol-aware"]
    D --> P["Predict the count: count F + count not F = count all - and A-and-B is never more than A"]
    P -->|"count matches prediction"| X["Extract: -Y existence test, then -T fields -e real field name"]
    P -->|"0 hits twice, or count off prediction"| R["Re-triage: wrong language? wrong port or transport? wrong field name? Check tshark -G fields"]
    R --> D
    X --> C["Stack-count a low-cardinality field: sort, uniq -c, sort -n, head"]
    C -->|"flat counts after 20 min"| R
    C --> O["Decode the rare bucket from the unsorted copy - counting destroyed order"]
    O --> V["Validate the candidate against the flag format"]
    V -->|"flag split across packets"| N["Next chapter: joining packets"]
```

### Side-by-Side Discrimination Table

| Pair (A vs B) | Use A when | Use B when | Failure mode of mixing them up |
| --- | --- | --- | --- |
| **BPF capture filter** vs **display filter** | A: you need to shrink a big file by address or port (`host`, `port`, `tcp`/`udp`/`icmp`). | B: you need anything protocol-aware (`http.host`, `dns.qry.name`). | `ip.src == 1.2.3.4` in `tcpdump` is a syntax error. A BPF expression can't see application fields. A parse error means wrong language. |
| **`!(ip.addr == X)`** vs **`ip.addr != X`** | A: the request says "exclude X" or "any host other than X". | B: you only want packets where some address differs from X. | B keeps packets *from* X whenever the other side differs. A split-in-two filter and its negation stop being exact complements. |
| **`contains`** vs **`matches "(?i)…"`** | A: the string's exact case is known. | B: case may vary, or you only have the word. | `contains` is case-sensitive. A 0 here is a result about case, not about the file. |
| **Existence test** (bare field) vs **comparison** (`field == v`) | A: "has a cookie", "has a Host", or guarding `-e` so no blank bucket appears. | B: you know the value you want. | A comparison on an absent field is false, so its negation is true. Without the existence test you pull in packets that have no such field. |
| **`http.request and …`** vs **`frame contains "S"`** | A: you want requests only. | B: you want any packet whose bytes contain S, request or response. | Using `frame contains "S"` as a request search also hits responses. |
| **`-Y` filter** vs **`-e` extract** | `-Y` selects which packets. | `-e` chooses which field to print. | `-e` without a `-Y` existence test prints blank lines, and the blank bucket then dominates the counts. |
| **Stack-count** vs **keep editing the filter** | A: lots of one protocol and no stream stands out. Count a low-cardinality field. | B: only while each edit tests a specific hypothesis (about 5 minutes). | Re-editing the same filter past 5 minutes burns time. Flat counts after 20 minutes mean re-triage, not more counting. |
| **`-e tcp.payload`** vs **`-e data`** | A: a real, verified field name. | B: never as a guess. | A guessed name returns nothing or errors. Verify with `tshark -G fields | awk -F'\t' '$3=="name"'`. |

### Interleaved Practice Set

> [!question] **Problem 1: The filter that won't exclude**  
> A 900-packet capture contains ARP, DNS, and HTTP traffic. You want everything *not* involving `10.0.0.5`, so you run `ip.addr != 10.0.0.5` and still see packets sent by `10.0.0.5`.  
> (a) Why do they survive? (b) Write the correct filter. (c) A teammate says it "will also return the ARP packets." Is that a bug in the filter? (d) If `!(ip.addr == 10.0.0.5)` returns 612 packets, what must `ip.addr == 10.0.0.5` return?

> [!check]- Answer & Why  
> (a) `ip.addr` matches the source *or* the destination. A packet from `10.0.0.5` to `10.0.0.9` has a destination that differs from `10.0.0.5`, so the `!=` comparison is true for it. It is the "`ip.addr != X` as exclude X" trap.  
> (b) `!(ip.addr == 10.0.0.5)`. This is the unambiguous form of "exclude X", whatever the tool version.  
> (c) No, it is the invariant working as designed. ARP has no `ip.addr` field, an absent field makes every comparison false, and negating a false comparison gives true. If you only want IP traffic, bound it with `ip and !(ip.addr == 10.0.0.5)`.  
> (d) 288. A filter and its negation split the packets exactly in two: 900 − 612 = 288. Predicting this before running it is the check that catches a wrong filter.

> [!question] **Problem 2: Four gigabytes, one host**  
> You get a 4 GB capture. The task says only `192.168.1.20` matters and that it spoke plain HTTP on port 80. One of its requests carries an unusual `User-Agent`.  
> (a) Name the first three steps, with the tool and language for each. (b) Your prefilter produces an empty file. What do you suspect first? (c) Why does the extraction include a `-Y` test?

> [!check]- Answer & Why  
> (a) 1) Hash the original pcap, because it is read-only evidence. 2) Shrink it with BPF, since the scope is by address and port and BPF is fast on a large file: `tcpdump -r big.pcap -w small.pcap 'host 192.168.1.20 and tcp port 80'`. The original's hash does not change, because filtering writes a copy. 3) Switch to the display-filter language for the protocol-aware part: `tshark -n -r small.pcap -Y 'http.user_agent' -T fields -e http.user_agent | sort | uniq -c | sort -n | head`. The rare user agents sit at the *top* of `sort -n` output, which is what `head` shows.  
> (b) A wrong port or transport assumption (for example, the service actually runs on 8080). An empty prefilter is not "no traffic".  
> (c) The existence test keeps packets without a `User-Agent` out of the output. Without it you get a blank bucket, and the blank bucket would be the biggest line in the count.

> [!question] **Problem 3: Predict, then judge**  
> The goal is "HTTP requests to any host other than `intranet.local` containing `admin`". On a fresh capture you run `http.request` (140 hits) and `http.request and !(http.host == "intranet.local")` (52 hits). Then you run `http.request and !(http.host == "intranet.local") and frame contains "admin"` and get 37 hits.  
> (a) Is 37 consistent with your predictions? (b) What does the 52 include that surprises people? (c) What could the 37 be missing, and how do you fix it?

> [!check]- Answer & Why  
> (a) Yes. `A and B` can never have more hits than `A`, and 37 ≤ 52 ≤ 140. If you had seen 60, the filter or your reading of it would be wrong.  
> (b) Requests with no `Host` header at all (for example, HTTP/1.0 clients). The field is absent, so `http.host == "intranet.local"` is false and its negation is true. If you need only requests that *have* a host, add the bare existence test `http.host`.  
> (c) Case variants such as `Admin` or `ADMIN`, because `contains` is case-sensitive. Use `frame matches "(?i)admin"`, or better, aim at the field you care about, such as `http.request.uri matches "(?i)admin"`. Bounding with `http.request` already protects you from the response-hit problem of `frame contains` on its own.

> [!question] **Problem 4: Two zeros and a flat table**  
> In a small capture, `frame contains "flag{"` returns 0. Your second attempt with slightly different quoting also returns 0. You then stack-count `ip.dst` and every count is 1 or 2.  
> (a) What does the "twice" rule tell you to do now? (b) Give a sensible order for the next three moves. (c) Once a candidate string appears, what must you do before submitting it?

> [!check]- Answer & Why  
> (a) Stop editing the same filter. Two unpredicted zeros mean something about the assumption is wrong. For a filter that uses a field name, check it with `tshark -G fields | awk -F'\t' '$3=="name"'`. For a string match, suspect spacing or encoding before suspecting an empty file.  
> (b) 1) Count all packets, then widen with `tcp.len > 0` to confirm there is any payload at all. 2) Pick a different low-cardinality field (a request path, a query name, a frame length) rather than one with a unique value per packet, since `ip.dst` was flat. 3) Decode the rare bucket from the *unsorted* copy, because counting destroyed the order. Keep the 20-minute timebox and re-triage if the counts stay flat.  
> (c) Validate it against the flag format. Having got packets back does not mean the answer is right.

### Novel Transfer Challenge

> [!question] **The odd ping**  
> A 1.5 GB gateway capture is mostly ICMP echo traffic between a handful of hosts. The task says a single echo request carries the flag in its payload. You have never worked with ICMP payloads in this course. Nothing stands out when you scroll.  
> Lay out your plan using only what this chapter taught: which tool and language at each step, what you predict before running, what you stack-count, how you extract the payload, and what tells you to stop and re-triage.

> [!check]- Answer & Why
>
> 1. **Hash first.** The pcap is evidence and stays read-only.
> 2. **BPF to shrink.** The scope is a transport, so use capture-filter language: `tcpdump -r big.pcap -w icmp.pcap 'icmp'`. Note `icmp` matches IPv4 ICMP only. If the result is empty, suspect the transport assumption (try `icmp6`) before suspecting no traffic. `icmp.type` is *not* BPF; it is a display-filter field.
> 3. **Display filter, with a prediction.** Switch languages and select the requests: `icmp.type == 8`. Predict from two simpler counts: `count(icmp.type == 8) + count(!(icmp.type == 8)) = count(all)`. The negation includes the echo replies, which are valid packets that simply aren't type 8. If the total doesn't add up, stop and re-triage.
> 4. **Stack-count a low-cardinality field.** With lots of one protocol and no stream standing out, count something like frame length: `tshark -n -r icmp.pcap -Y 'icmp.type == 8' -T fields -e frame.len | sort | uniq -c | sort -n | head`. The `-Y` test avoids a blank bucket. The rare length sits at the top of `sort -n` output, so the odd echo request is a bucket with a count of 1.
> 5. **Extract from the unsorted copy.** Counting destroyed order, so filter again with `icmp.type == 8 and frame.len == N` (N from the rare bucket) and print the payload with a real field name. Don't guess `-e data`. Confirm the name with the `-G fields` lookup first (the ICMP payload field is expected to be `data.data`, but verify).
> 6. **Validate** the decoded candidate against the flag format before submitting.
> 7. **Re-triage triggers.** A parse error means you are in the wrong language. An empty prefilter means a wrong transport or address assumption. Flat counts after 20 minutes mean pick a different field. If the payload turns out to be only a fragment, the flag is split across packets, and that needs the next chapter's technique rather than more filtering.
>
> **Why it works:** every step maps to a unit. BPF handles the size problem without needing protocol knowledge, the display filter handles the protocol-aware selection, the prediction guards against false confidence, and stack-counting finds the outlier without a filter hypothesis.


# Streams: Identity, Reassembly, and Finding the Interesting One

## TCP stream identity and handshake flags

## TCP stream identity and handshake flags

> **[Unverified] Authoring status.** I did not run any command in this unit, so there is no tool output pasted verbatim at authoring. The spec asks for that, and it is a gap the unit owner must close.
>
> - The only numbers shown below come from published solutions to the textbook version of this trace, and each is cited.
> - Every "Observed output" slot is blank for you to fill from your own run.
> - **Artifact identity.** The spec names `tcp-ethereal-file1.trace`. The sources I found name the textbook capture `tcp-ethereal-trace-1`. They also list the Wireshark wiki attachment as `tcp-wireshark-file1.trace`, a large POST request spread over many TCP segments. That attachment was once reported damaged on the wiki (2007).
> - [Inference] These are the same capture family. [Unverified] They may not be byte-identical. Step 2 below tests this. [wireshark](https://lists.wireshark.org/archives/wireshark-bugs/201509/msg00174.html)[wireshark](https://lists.wireshark.org/archives/wireshark-dev/200711/msg00258.html)

**Timebox (novice): 30 minutes.**  
**Stop and re-triage if:**

- Your sequence arithmetic fails **twice**. Stop calculating and check whether the capture is incomplete. A later unit teaches how to detect lost or repeated segments, and for now the action is to stop and ask rather than keep calculating.
- Your file fails the identity check in Step 2.

---

### Advance Organizer

You already know a capture is a pile of **packets** and that a **stream** is the conversation those packets belong to. This unit makes "conversation" precise.

- **Problem it solves:** in a capture of thousands of packets, you must say "the interesting traffic is *this one connection*" and then isolate it. That needs a reliable name for a connection, and a way to read when it started, ended, or broke.
- **Where it sits:** Chapter 3 is about finding the interesting stream. This unit gives you the identity (a stream index) and the vocabulary (flags and sequence numbers). Next unit (ch03.it02) uses them to rebuild the data.
- **Prerequisite refresher (ch02.it01):** a display filter is a boolean test on named fields (`tcp.port == 80`), and a packet is one frame while a stream is the ordered conversation across many frames.

**New terms, defined as we go:** *4-tuple*, *`tcp.stream`*, *SYN*, *SYN-ACK*, *ACK*, *FIN*, *RST*, *sequence number*, *relative vs raw*.

---

> [!question] Entry Prediction  
> A client sends 565 bytes of data to a server in its first data packet. Its second data packet starts right after. Before reading further, commit to a guess: if the first packet's sequence number is 1, what will the second packet's sequence number be, and why? (If you think it is 2, say what you think the number counts.)
>
> > [!check]- Answer & Why  
> > It is **566**. A sequence number labels the position of a packet's first *byte* in the stream, so the next packet starts at `1 + 565`. A guess of 2 means you were counting packets, which is the misconception refuted below. The next section shows the real trace behaving this way.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a phone call

Picture a phone call.

- Dialing is the **SYN**: "I want to talk."
- The other side picking up and saying "I'm here, and I heard you want to talk" is the **SYN-ACK**.
- Your "great, go ahead" is the **ACK**.
- Hanging up politely is **FIN**.
- Slamming the phone down is **RST** (reset).

To say *which* call a sentence belongs to, you need the two phone numbers. In TCP, a "phone number" is an IP address plus a port.

#### Representational: one real trace

The capture is a client uploading a roughly 150 KB text file with an HTTP POST. The textbook lab describes it exactly that way. [liu](https://www.ida.liu.se/~TDDE35/labs/2020/TCP/default.html)

- The client is `192.168.1.102` on port `1161`.
- The server is `128.119.245.12` on port `80`. (Temple University lab solutions) [temple](https://cis.temple.edu/~tug29203/18spring-3329/reading/Lab_7_Solutions.pdf)

These are the values Wireshark shows, with sequence numbers in **relative** form:

| Direction | Role | Flags | seq | len | ack | Source |
| --- | --- | --- | --- | --- | --- | --- |
| C → S | open | SYN | 0 | 0 | – | SYN has relative seq 0 (Studocu solution copy) |
| S → C | accept | SYN, ACK | 0 | 0 | 1 | SYN-ACK has seq 0 and ack 1 |
| C → S | data 1 (HTTP POST) | PSH, ACK | 1 | 565 | 1 | Ethereal mailing-list post (2005) |
| C → S | data 2 | PSH, ACK | 566 | 1460 | 1 | same post |
| C → S | data 3 | ACK | 2026 | 1460 | 1 | same post |
| S → C | acknowledge | ACK | 1 | 0 | 2026 | same post [www.studocu.com +2](https://www.studocu.com/en-us/document/northeastern-university/computer-and-telecommunication-networks/lab-7-solutions-tcp-syn-analysis-for-computer-networking-6th-ed/122639063) |

[Inference] Frames 1–3 are SYN, SYN-ACK, and the client's final ACK. The solutions say the first six data segments start at seq 1, 566, 2026, 3486, 4946, 6406, and the first data segment is frame 4. They do not list the frame numbers of the handshake itself. [utk](https://web.eecs.utk.edu/~jysun/files1/Solution-Wireshark-TCP)[temple](https://cis.temple.edu/~tug29203/18spring-3329/reading/Lab_7_Solutions.pdf)

```mermaid
sequenceDiagram
    participant C as Client 192.168.1.102 port 1161
    participant S as Server 128.119.245.12 port 80
    C->>S: SYN seq=0
    S->>C: SYN-ACK seq=0 ack=1
    C->>S: ACK seq=1 ack=1
    C->>S: data seq=1 len=565
    C->>S: data seq=566 len=1460
    S->>C: ACK ack=566
```

(The final client ACK is the [Inference] above. The `ack=566` in the last arrow is from the mailing-list post.)

#### Abstract: the invariants

1. **Connection identity.** A TCP conversation is named by its **4-tuple** (source IP, source port, destination IP, destination port). A dissector (the code that decodes protocol fields) assigns each conversation an index in **`tcp.stream`**. Filter on that index, not on hand-typed addresses.
2. **Flags are the lifecycle.** SYN means "open", SYN+ACK means "accepted", FIN means "I'm done sending", and RST means "abort now".
3. **Sequence numbers count bytes.** `next_seq = seq + len`. SYN and FIN each consume **one** sequence number, which is why the first data byte after the handshake is seq 1, not 0.
4. **Relative vs raw.** On the wire, the starting number (the initial sequence number, ISN) is a large unpredictable value. Wireshark subtracts it so the SYN reads 0. Wireshark shows relative numbers by default, so a question that asks for the actual wire values needs the raw ones. [liu](https://www.ida.liu.se/~TDTS04/labs/2019/TCP/default.html)

---

### First-Principles Mechanism & Misconceptions

#### The worked example: from artifact to stream

**Lab setup.**

- **Base image:** the pinned Debian/Kali capture lab. Either works.
- **Packages:** `tshark` and `capinfos` (I believe `capinfos` ships in `wireshark-common`; [Unverified]). Record your version with `tshark --version | head -1`.
- **Observed output:** none from me. Paste yours beside each step.

**Step 1: hash first (treat the pcap as read-only evidence).**

```bash
PCAP=tcp-ethereal-file1.trace   # name as given in the unit spec; use your download's actual name
sha256sum "$PCAP'' && capinfos ''$PCAP"
```

*Observed output:* `<paste>`

**Step 2: identity check.** The published solution says the last ACK in the textbook trace is frame 202 and acknowledges 164091 bytes. Test that: [studocu](https://www.studocu.com/en-us/document/northeastern-university/computer-and-telecommunication-networks/lab-7-solutions-tcp-syn-analysis-for-computer-networking-6th-ed/122639063)

```bash
tshark -r "$PCAP" -Y 'frame.number==202' -T fields -e tcp.ack
```

*Expected if it is the same capture:* `164091` [Inference]. *Observed output:* `<paste>`.  
If it does not match, you have a different file. Stop and re-triage.

**Step 3: let the dissector tell you the stream index.**

```bash
tshark -r "$PCAP" -Y 'tcp.flags.syn==1' -T fields \
  -e frame.number -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
  -e tcp.flags.syn -e tcp.flags.ack -e tcp.seq -e tcp.ack -e tcp.seq_raw \
  -E header=y -E separator=/t
```

*Observed output:* `<paste>`. Note the `tcp.stream` value and the raw ISN of the SYN.

- **Why `tcp.flags.syn==1` finds two rows:** both the SYN and the SYN-ACK have the SYN bit set. The client's final ACK does not, so it is not listed.
- **Alternatives rejected:**
  - Typing `ip.addr==… && tcp.port==…`. It cannot separate two connections that reuse the same addresses and ports.
  - A BPF capture filter. BPF sees header bytes and not `tcp.stream`, because the stream index is computed by the dissector.
- **Field check:** if a `-e` field is rejected, run `tshark -G fields | grep -w tcp.seq_raw`. Field availability varies by tshark version [Unverified].

**Step 4: view the whole stream with a reusable script.**

```bash
#!/usr/bin/env bash
# usage: ./streamflags.sh FILE.pcap STREAM_INDEX
tshark -r "$1'' -Y ''tcp.stream==$2" -T fields \
  -e frame.number -e tcp.flags.syn -e tcp.flags.ack -e tcp.flags.fin -e tcp.flags.reset \
  -e tcp.seq -e tcp.len -e tcp.ack -E header=y -E separator=/t
```

*Observed output:* `<paste>`. Compare it with the table above.

**Step 5: do the arithmetic.** For the first data row, take `seq + len`. It should equal the next client row's `seq` (the table says 1 + 565 = 566). The table's ACK of 566 means "everything before byte 566 has arrived."

#### Faded example

> [!question] Faded step A  
> From the table, data 2 has seq 566 and len 1460. What is data 3's seq, and what does the server's `ack 2026` tell you about data 2?
>
> > [!check]- Answer & Why  
> > `566 + 1460 = 2026`, which matches data 3's seq. An ack of 2026 means "I have every byte up to 2025," so data 1 and data 2 (bytes 1–2025) are both acknowledged. Acks name the *next byte wanted*, not a packet.

> [!question] Faded step B  
> Data 3 is seq 2026 with len 1460, and data 4 is seq 3486. Predict data 5's seq if it is also len 1460, and say which published value should confirm it.
>
> > [!check]- Answer & Why  
> > `3486 + 1460 = 4946`. The published first-six-segment list gives 4946 for the fifth segment. If your own run disagrees, count that as your first of two allowed arithmetic failures. [utk](https://web.eecs.utk.edu/~jysun/files1/Solution-Wireshark-TCP)

#### Misconception 1 (the failed path): "one connection equals one 4-tuple forever"

> [!question] Predict  
> A capture runs for hours and a client opens many connections to the same server. Will every packet with the same 4-tuple belong to one stream index?
>
> > [!check]- Answer & Why  
> > No. Predict → Refute → Repair:
> >
> > - **Refute.** In one reported long capture, every stream flagged with a reused port had an earlier stream with the same client-side port number. A single 4-tuple therefore appeared in more than one stream. The same post explains the cause: older Windows cycled its ephemeral ports through 1025–5000 and wrapped around. [Unverified] I did not obtain that pcap, so this rests on the forum text only.
> > - **Repair.** The dissector's rule, flagging a new SYN on an existing 4-tuple when its sequence number differs from the first connection's ISN, is why you key on **SYN plus a different ISN**, not on the tuple. This is why the decision above prefers `tcp.stream` to manual matching.
> >
> > [Inference] A repeated SYN with the *same* ISN looks like a repeat of one attempt, not a new connection. In the reused-port forum example, all rows sit in stream 0, so I did not conclude each SYN there starts a new stream. [is it a bad thing to see many tcp port numbers reused +3](https://ask.wireshark.org/questions/17955/is-it-a-bad-thing-to-see-many-tcp-port-numbers-reused)

**Reuse detector (run on any capture).** Distinct ISNs on one tuple are the signature:

```bash
tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields \
  -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.seq_raw \
| sort -u | cut -f1-4 | sort | uniq -c | awk '$1>1'
```

*Observed output:* `<paste>`. Any row is a tuple used by two different ISNs, so two connections. [Inference] On this capture you will see nothing, because the lab describes one upload. Verify that yourself.

#### Misconception 2: "sequence numbers count packets"

The refutation is already on your screen. If the number counted packets, data 2 would be 2. In the real trace it is **566**, because data 1 carried 565 bytes. The 2005 mailing-list reply states it directly: sequence and ack numbers refer to bytes in the stream. [wireshark](https://lists.wireshark.org/archives/ethereal-users/200509/msg00210.html)

**Boundary conditions:**

- SYN and FIN use one sequence number even with no data, so "+1" follows a SYN.
- An ACK-only packet (len 0) does not advance the sender's sequence.

---

### Contrasting Cases

| Case | Artifact | Flags and sequence pattern | Reading |
| --- | --- | --- | --- |
| **A. Normal open** | Textbook upload trace (above) | SYN (seq 0) → SYN-ACK (seq 0, ack 1) → data from seq 1 | Connection established and carrying data |
| **B. Reset after handshake** | Forum capture: client 10.83.12.253:54321 to 10.92.54.95:447, a SYN then a SYN-ACK, then an RST at seq 1 with window 0 and length 0 | SYN, SYN-ACK, RST | Opened, then aborted by the client side. No data exchanged |
| **C. Reused 4-tuple** | Long-running capture (forum, above) | Second SYN on an old tuple with a new ISN | New connection that shares an old name |
| **Non-example** | Any ACK-only packet mid-stream | ACK set, SYN clear | **Not** a handshake. ACK appears on almost every packet after the open [wireshark](https://ask.wireshark.org/questions/34307/revisions/)[wireshark](https://ask-test.wireshark.org/question/34307/tcp-port-numbers-reused) |

**What this teaches:**

- Case B shows how to read a failed open without a FIN.
- Case C shows why the index, not the tuple, is the unit.
- The non-example shows why `tcp.flags.syn==1` alone matches two packets, and why `&& tcp.flags.ack==0` isolates the true opener.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> A segment has `seq=3486` and `len=1460`. What `seq` should the same sender's next segment carry? What does SYN do to the numbering?
>
> > [!check]- Answer & Why  
> > 4946, since `next = seq + len`. SYN consumes one sequence number, so the first data byte follows it at seq 1 in relative terms.

> [!question] 2. Discrimination  
> You see a row with `syn=1, ack=1`. Is that the opener? Write the filter that matches only openers.
>
> > [!check]- Answer & Why  
> > No, it is the SYN-ACK (the server's reply). The opener filter is `tcp.flags.syn==1 && tcp.flags.ack==0`. It excludes the reply because that has ACK set.

> [!question] 3. Novel transfer  
> Your detector prints one tuple twice, with ISNs `1000` and `7000`. Another tuple prints once but you see two SYN frames with the same ISN. Which is port reuse, and which is not (or is uncertain)?
>
> > [!check]- Answer & Why  
> > The first is port reuse: two connections share a tuple but have different ISNs. The second has identical ISNs, so it looks like a repeat of one attempt. A later unit teaches how to tell that apart from capture problems. Do not call it reuse without the ISN difference.

> [!question] 4. Spiral link (ch01.it02: one frame as nested header bytes)  
> In a frame's byte layout, which part of the TCP header holds the 4-byte `seq`, and where do the SYN/ACK/FIN/RST bits live?
>
> > [!check]- Answer & Why  
> > In the TCP header, bytes 4–7 hold `seq` and bytes 8–11 hold `ack`. The flag bits are in byte 13 (FIN=0x01, SYN=0x02, RST=0x04, ACK=0x10), per the standard TCP header layout. Your `tcp.flags.*` columns are Wireshark reading those bits. `tshark -x` on one frame is the ground truth.

> [!question] 5. Timed drill (2 minutes, from memory, no notes)  
> Write the filter that shows only stream `N`'s flag and sequence columns, and the one-liner that finds tuples with more than one ISN.
>
> > [!check]- Answer & Why  
> > Stream view: `tshark -r F -Y 'tcp.stream==N' -T fields -e frame.number -e tcp.flags.syn -e tcp.flags.ack -e tcp.seq -e tcp.len -e tcp.ack`.  
> > Reuse: SYN-only filter with the tuple and `tcp.seq_raw` columns piped through `sort -u | cut -f1-4 | sort | uniq -c | awk '$1>1'`.  
> > Score yourself on whether you chose `tcp.stream` over a typed tuple.

---

### Retention Anchors

- **Primitives:** a stream is named by a 4-tuple, and the dissector indexes it as `tcp.stream`. Flags show the lifecycle (SYN, SYN-ACK, ACK, FIN, RST). Sequence numbers are byte positions, and relative values are the raw ones minus the ISN.
- **Causal edges:**
  - Each segment's number is the previous `seq + len`.
  - SYN and FIN each consume one number.
  - An `ack` is the next byte wanted.
  - A new SYN with a different ISN on an old tuple means a new connection.
- **Refuted misconceptions:**
  - One tuple forever (killed by a reused tuple with a new ISN).
  - Sequence numbers count packets (killed by 1 → 566 after a 565-byte segment).
- **Decision to remember:** pull `tcp.stream` from the dissector rather than matching tuples by hand, because it survives port reuse.

## Reassembly and following a stream

## Reassembly and following a stream

### Advance Organizer

**Goal:** Pull one TCP stream's bytes out of a capture in both directions, explain why a message that spans several packets only reads correctly after reassembly, and turn the steps into a script you can rerun.

**Prerequisites (one-line refreshers):**

- *ch03.it01:* a TCP stream is one conversation, identified by its 4-tuple (source IP, source port, destination IP, destination port). `tcp.stream eq N` selects it, and SYN, SYN-ACK, ACK open it.
- *ch02.it03:* `tshark -T fields -e ... | sort | uniq -c` counts values, and a rare value is a signal.

**New terms, defined once:**

- **Segment:** the chunk of application data one TCP packet carries. TCP cuts a long message into segments because each packet has a size limit (about 1,460 data bytes on typical Ethernet).
- **Reassembly:** putting the segments back in order, by sequence number, into the original byte sequence.
- **Retransmission:** the sender sends the same bytes again because it did not see an acknowledgement in time. The capture then holds duplicate copies.
- **Out-of-order:** a segment with a higher sequence number arrived before one with a lower number.

**Use this procedure when** triage (`-z io,phs`, `-z conv,tcp`) points at one stream and you need its contents.

**Authoring honesty note.** The authoring environment had no network and no copy of the pcap, so I could not run the commands below. I have not pasted any tool output, because pasting output I did not observe would be fabrication. Facts I recall but did not observe are tagged `[Unverified]`. Where the unit says "record", you paste your own observed output into your lab notes. That record is the artifact.

**Artifact:** the retired picoCTF challenge **"Wireshark doo dooo do doo..."** (forensics, picoGym archive). The writeups I recall name the file `shark1.pcapng` `[Unverified]`.

**Environment:** Kali (`kali-rolling`) or Debian 12 from the pinned capture lab, with packages `tshark`, `xxd` and `python3`. Record `tshark --version` in your notes. Everything used here is free.

**Timebox:** 20 minutes for a novice. **Stop and re-triage if** the followed text is garbled. Check the direction, then ask whether the bytes are compressed or encrypted (they look random, not like text), before you edit your filter.

---

> [!question] Entry Prediction  
> A stream carries a 3,000-byte message. A teammate runs `tshark -r cap.pcapng -Y 'frame contains "secret phrase"'` and gets zero hits, so they conclude the phrase is not in the capture. Give **two different reasons** this conclusion could be wrong.
>
> > [!check]- Answer & Why
> >
> > 1. **Segment boundary:** 3,000 bytes cannot fit in one packet, so TCP sends at least 3 segments. If the phrase straddles a boundary, half of it is in one frame and half in the next. `frame contains` tests one frame at a time, so neither frame contains the whole phrase.
> > 2. **Transformed bytes:** the text may be stored in a different form (shifted letters, Base64, compressed), so the search string never appears literally. The hit count is zero even though the information is there.
> >
> > The false belief behind both is "one packet is one message". A packet is a transport unit chosen by TCP. A message is whatever the application sent.

---

### Conceptual Why + Worked Example

#### Why reassembly works

TCP numbers every **byte**, not every packet (the sequence numbers you met in ch03.it01). A segment says "my first data byte is number $s$, and I carry $L$ bytes". The next in-order segment must start at $s + L$. A reader can therefore rebuild the stream by sorting segments by $s$ and skipping any whose bytes it already has.

```mermaid
flowchart LR
  A["Frame 12<br/>seq 1, len 1460<br/>'...The flag is cv'"] --> R
  B["Frame 14<br/>seq 1461, len 1460<br/>'pbPGS{...'"] --> R
  C["Frame 15<br/>seq 1461, len 1460<br/>retransmission (same bytes)"] -. "dropped: bytes already held" .-> R
  R["Reassembly:<br/>sort by seq, drop duplicates"] --> S["Stream bytes, one direction:<br/>'...The flag is cvpbPGS{...'"]
```

The frame numbers, lengths and text in the diagram are **illustrative, not captured**. The point is the mechanism: a phrase split between frames 12 and 14 exists only in the reassembled stream. This is why per-packet grep is rejected here: it breaks exactly when a string crosses a segment boundary.

`tshark -z follow,tcp,<mode>,N` performs this reassembly and prints stream `N`. For `<mode>` we use:

- `ascii`, to read the stream. Non-printable bytes are shown as dots, so it **loses data**.
- `raw`, to extract the stream. It prints exact bytes as hex digits, which `xxd -r -p` or `bytes.fromhex` turns back into the original file or text.

#### Worked example, step by step

**Step 1: Hash the evidence (read-only rule).**

```bash
sha256sum shark1.pcapng | tee shark1.sha256
```

Rationale: you must be able to prove later that the evidence did not change. Record the observed hash. I did not observe one, so none is printed here.

**Step 2: Triage to find the stream (not by trusting a remembered index).**

```bash
tshark -r shark1.pcapng -q -z io,phs
tshark -r shark1.pcapng -q -z conv,tcp
```

Rationale: the protocol hierarchy says what the traffic is, and the conversation table gives each stream's index and byte counts. The writeups I recall put the interesting stream near index 5 `[Unverified]`. Your table decides. Pick the stream that is an outlier by the ch02 heuristics (rare, or carrying data when its neighbours are empty), and write your one-sentence verdict.

**Step 3: Read it.** Substitute your stream number for `N`.

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,N | less
```

Rationale: `-q` suppresses the per-packet listing so only the follow report prints. The header shows `Node 0` and `Node 1`, the two endpoints. Data from `Node 1` is printed tab-indented, so you can tell directions apart `[Unverified: format recalled from the tshark manual; confirm on your version]`.

**Step 4: Decide what you are looking at.** The writeups I recall describe a sentence whose letters look like gibberish but have English word shapes (short words like "vf") `[Unverified]`. Your decision rule:

- If the text is readable, go to validation.
- If it looks like English with the letters swapped, suspect a letter-shift cipher. You can test that cheaply, as in Step 5.
- If it is random-looking bytes, stop. That is the re-triage trigger (compressed or encrypted).

**Step 5: Script the extraction (repeatable).**

```bash
cat > follow_extract.sh <<'EOF'
#!/usr/bin/env bash
# usage: ./follow_extract.sh CAPTURE STREAM_INDEX
set -euo pipefail
pcap=$1; n=$2
tshark -r "$pcap'' -q -z ''follow,tcp,raw,$n" > "s$n.follow.txt"
python3 - "$n" <<'PY'
import sys
n = sys.argv[1]
node0 = node1 = ""
for line in open(f"s{n}.follow.txt"):
    if line.startswith(("=", "Follow", "Filter", "Node")):
        continue                      # report header/footer, not data
    if line.startswith("\t"):
        node1 += line.strip()         # tab-indented = Node 1's bytes
    else:
        node0 += line.strip()         # unindented = Node 0's bytes
open(f"s{n}.node0.bin", "wb").write(bytes.fromhex(node0))
open(f"s{n}.node1.bin", "wb").write(bytes.fromhex(node1))
print("node0 bytes:", len(node0)//2, " node1 bytes:", len(node1)//2)
PY
EOF
chmod +x follow_extract.sh && ./follow_extract.sh shark1.pcapng N
cat sN.node0.bin sN.node1.bin   # replace N with your stream number
```

Rationale: the script writes two binary files, one per direction. We never edit the hex by hand, and binary output means no printable-only loss. The script depends on the header and tab conventions from Step 3. If your tshark version differs, fix the parser and record the change.

**Step 6: Undo a letter shift and validate.**

```bash
python3 -c "import codecs,sys; print(codecs.decode(sys.stdin.read(),'rot13'))" < sN.node1.bin
```

ROT13 replaces each letter with the one 13 places later, so applying it twice returns the original. This is the challenge's own twist, not a new concept to master. It also explains the failed path: in ROT13, `picoCTF` becomes `cvpbPGS`, so `frame contains "picoCTF"` returns nothing **even on the correct stream**. `[Inference]` from the cipher definition. Confirm with your own hit counts. Then check the candidate against the flag format `picoCTF{...}` before you submit.

---

### Faded Example

Same technique, new question: **how do you prove the follow output is complete when the stream had retransmissions?**

Retransmissions have their own filter flags (`tcp.analysis.retransmission`, `tcp.analysis.out_of_order`). Fill the blanks, with `P` as the sender's port and `N` as your stream number.

```bash
# 1. How many data-carrying packets in this direction were flagged?
tshark -r shark1.pcapng -Y 'tcp.stream eq N && tcp.srcport == P && ____1____' | wc -l

# 2. Sum the data bytes of the NON-duplicated segments:
tshark -r shark1.pcapng -Y 'tcp.stream eq N && tcp.srcport == P && tcp.len > 0 && ____2____' \
  -T fields -e tcp.len | awk '{s+=$1} END {print s}'

# 3. Compare with the byte count your script printed for that direction.
```

> [!question] Fill blanks 1 and 2, and say what a mismatch would mean.
>
> > [!check]- Answer & Why  
> > **Blank 1:** `tcp.analysis.retransmission` (or `tcp.analysis.flags` for any anomaly). It counts how many packets are duplicate copies, so you know whether reassembly had to drop anything.  
> > **Blank 2:** `!tcp.analysis.retransmission`. Dropping the duplicates from the sum leaves each original byte counted once, which is exactly what reassembly produces.  
> > **If the numbers match,** every byte was reassembled once and none was invented. **If they differ,** suspect a gap (capture missed packets, or snaplen truncation from ch01) or an anomaly flag you did not exclude, such as `out_of_order`, which still carries needed data. Check both before trusting the stream. Whether follow skips retransmitted copies is `[Inference]` from how the dissector works. This test is how you check it on your capture.

---

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Next move |
| --- | --- | --- |
| Follow text is dots and symbols | You used `ascii` on binary data, or the data is compressed or encrypted | Redo with `raw`. If it is still random-looking, **stop and re-triage** (timebox rule) |
| Only one side's bytes appear | You read the wrong node, or the other side sent nothing | Print both node files, and check `Node 0/1` against the SYN direction |
| Byte count lower than the sum of `tcp.len` | Gap in the capture (lost or truncated packets) | Compare captured vs original length (ch01 snaplen) |
| Wrong stream | You trusted a remembered index | Return to `-z conv,tcp` and choose by evidence |
| Zero hits on a known format string | Text transformed (shifted, encoded) | Search a transformed needle (`cvpbPGS`), or decode first |

**Failed path to practice (misconception test).** Pick a multi-segment stream (the largest in your conversation table). List its segments with `tshark -r shark1.pcapng -Y 'tcp.stream eq N && tcp.len>0' -T fields -e frame.number -e tcp.len`. Choose two adjacent characters that straddle the first segment boundary. Run `frame contains` on that pair, then search the followed output. If the stream fits in one segment per direction, this demonstration cannot work on it. Use another stream, and record which one you used.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timed, 5 min, no notes)  
> Given `cap.pcapng` and the knowledge that stream `7` holds the evidence, write from memory: (a) the command that prints stream 7 as readable text, (b) the command that extracts both directions as exact bytes into a file, and (c) the check that proves your extraction is complete.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r cap.pcapng -q -z follow,tcp,ascii,7`  
> > (b) `tshark -r cap.pcapng -q -z follow,tcp,raw,7`, then convert the hex to bytes (`xxd -r -p`, or `bytes.fromhex` in a script like `follow_extract.sh`).  
> > (c) Sum `tcp.len` over non-retransmitted data packets per direction and compare with your extracted byte counts.  
> > Why each: `ascii` is for reading and `raw` is for evidence, because the ASCII view silently loses non-printable bytes. The byte-count comparison is the only check that does not rely on your eyes.

> [!question] Transfer  
> On another capture, `follow,tcp,ascii` shows a short readable header and then thousands of dots and random symbols. Your timer reads 15 of 20 minutes. What do you do, and what do you not do?
>
> > [!check]- Answer & Why  
> > **Do:** switch to `raw`, extract the binary, and record that the body is not plain text, then **stop and re-triage**. Your stop trigger says garbled output means check direction, then compression or encryption, before editing filters.  
> > **Do not:** keep rewriting display filters or hand-editing hex. The bytes are probably fine and your interpretation is what is missing. Identifying binary content is covered in later units, so for now the correct output is a written note, not a guess.

---

### Retention Anchors

**Decision triggers**

- A string must span packets, or per-packet filters give zero hits → follow the stream.
- Reading → `ascii`. Evidence or binary → `raw`. Never edit evidence from the ASCII view.
- Output garbled → direction first, then encoding or encryption, then stop and re-triage.

**Invariants**

- TCP numbers bytes, so reassembly = sort by sequence number and drop duplicate bytes.
- A packet is a transport unit. A message is an application unit. They are not the same.
- Zero hits on `frame contains` means "not in a single frame in that form", not "not in the capture".

**Common error traps**

- Trusting a remembered stream index instead of the conversation table.
- Reading only one direction.
- Submitting a candidate flag without checking the `picoCTF{...}` format.
- Pasting output you did not observe into your notes. Record only what your terminal printed.

**Timed recall (end of unit):** with the pcap open and no notes, write the triage-to-follow command sequence, then the extraction script skeleton, in under 5 minutes.

## Ranking streams: UDP flows, asymmetry, first bytes

## Ranking streams: UDP flows, asymmetry, first bytes

### Advance Organizer

**Where you are:** Chapter 3, Unit 15 of 38. In ch03.it02 you learned that TCP numbers its bytes, so tshark can glue segments back into one stream and `-z follow,tcp,ascii,N` can show it. In ch01.it03 you learned the three-table triage (protocol hierarchy, conversations, endpoints).

**Problem this unit solves:** a real capture has dozens to thousands of streams, and opening them one by one burns the clock. You need a way to **shortlist three streams in under 3 minutes**, each justified by a field value, and to know when to stop and re-triage.

**New terms, defined before use:**

- **Datagram:** one self-contained UDP message. UDP has no handshake, no byte numbering and no close.
- **Pseudo-stream:** tshark's own grouping of datagrams that share the same 4-tuple (source IP, source port, destination IP, destination port). The index is `udp.stream`. It is bookkeeping added by tshark, not something stored inside the packets.
- **Direction asymmetry:** how unevenly bytes flow in the two directions of one stream.
- **First-bytes check:** reading the first few payload bytes of a stream to classify what it carries.

**Artifact:** the retired picoCTF 2019 *shark on wire 1* pcap, taken from the pinned course archive. You work on a read-only copy.

> [!info] Verification status  
> The archived pcap could not be fetched or run in the environment where this unit was written. Every command below is written against standard tshark behaviour. **Every "Record:" line is for you to fill in from your own run.** Where this unit relies on public-writeup knowledge, it is marked `[Unverified]`. Nothing here is a pasted tool output.

> [!question] Entry Prediction  
> UDP has no handshake and no sequence numbers, yet tshark prints a `udp.stream` field. Predict two things:
>
> 1. What must tshark use to decide that two datagrams belong to the same "stream"?
> 2. Name one thing a UDP stream cannot give you that a TCP stream can.
>
> > [!check]- Answer & Why
> >
> > 1. The **4-tuple**, with direction ignored. A request and its reply have swapped sources and destinations, and they must land in the same stream. With no handshake, "same endpoints" is the only available signal.
> > 2. **Reassembly and ordering.** UDP has no byte offsets, so Follow UDP Stream can only show payloads in **arrival order**. It cannot flag retransmissions or out-of-order delivery, because there is nothing to compare against. TCP's sequence numbers (ch03.it02) are what make those flags possible.

---

### Concrete-to-Abstract Model

**Concrete.** In the capture lab you run `tshark -r "$PCAP" -q -z conv,udp`. You get one row per UDP conversation. Each row carries these fields (the exact column set varies by tshark version, so record yours):

| Field in the row | What it measures |
| --- | --- |
| Address A ↔ Address B | The two endpoints (IP:port) |
| Frames / Bytes, A→B and B→A | Volume per direction |
| Rel Start, Duration | First-to-last datagram span |

You already read this table in ch01.it03. The new move is to **rank** the rows instead of just reading them.

**Representational.** This is the decision flow, including the exit condition.

```mermaid
flowchart TD
  A["Hash pcap, then protocol hierarchy: is UDP present?"] --> B["conv,udp table: one row per udp.stream"]
  B --> C["Lens 1: direction asymmetry, bytes_rev = 0 or far from the median"]
  B --> D["Lens 2: duration and packet count outliers"]
  B --> E["Lens 3: bytes, used to REJECT bulk streams, not to pick"]
  C --> F["Shortlist of 3, each with one field value as reason"]
  D --> F
  E --> F
  F --> G["First-bytes check on each of the 3"]
  G --> H{"Any stream classed as text, base64, hex, or known magic?"}
  H -- yes --> I["One-sentence verdict: what it is, where to look"]
  H -- "no, all noise after 3 inspections" --> J["STOP: re-open protocol hierarchy, look for a missed protocol"]
```

**Abstract invariant.**

> *Rank streams by how far they deviate from the capture's own baseline, then confirm with the payload's first bytes. Size is a rejection tool, never the selector.*

Direction asymmetry can be written as a ratio over bytes sent each way:

$$
r = \frac{\text{bytes}_{A\to B}}{\text{bytes}_{B\to A}}
$$

For UDP, $\text{bytes}_{B\to A} = 0$ is possible and means a **one-way** stream. Request/reply protocols such as DNS sit near $r \approx 1$ with small datagrams.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: three-minute shortlist on *shark on wire 1*

**Step 0: Evidence handling (reflex from CTF 01).** Hash first and make the file read-only.

```bash
# Base image: pinned Debian/Kali capture lab | package: tshark (Wireshark project)
# Already present in the lab image; otherwise: DEBIAN_FRONTEND=noninteractive apt-get install -y tshark
PCAP=capture.pcap     # [Unverified] file name; use the name in your course archive manifest
sha256sum "$PCAP'' && chmod a-w ''$PCAP"
tshark --version | head -n 1
tshark -G fields | grep -w 'udp.stream'   # proves this build has the field
```

Record: hash ____ | tshark version ____ | `udp.stream` field listed? ____

**Step 1: Protocol hierarchy.** `tshark -r "$PCAP" -q -z io,phs`  
*Why first:* it answers "is UDP even here, and what is above it?" in one table. A missed protocol is the main failure mode, so this step also feeds the re-triage trigger.  
Record: UDP present? ____ | protocols above UDP ____

**Step 2: Per-stream summary, scripted so it is repeatable.** `-z conv,udp` shows the same facts, but a script adds sorting and filtering and can be re-run in seconds.

```bash
#!/usr/bin/env bash
# rank_udp.sh  one row per udp.stream: packets, bytes each way, duration
# Base image: pinned Debian/Kali capture lab | package: tshark | assumes IPv4 [Unverified for this capture]
set -euo pipefail
PCAP="${1:?usage: rank_udp.sh file.pcap}"
tshark -r "$PCAP" -Y udp -T fields -E separator=/t -E occurrence=f \
  -e udp.stream -e ip.src -e udp.length -e frame.time_relative |
awk -F'\t' '
  BEGIN { print "stream\tpkts\tbytes_fwd\tbytes_rev\tdur_s" }
  { k=$1
    if (!(k in n)) { src[k]=$2; t0[k]=$4 }
    if ($2==src[k]) fwd[k]+=$3; else rev[k]+=$3
    n[k]++; t1[k]=$4 }
  END { for (k in n) printf "%s\t%d\t%d\t%d\t%.3f\n", k, n[k], fwd[k]+0, rev[k]+0, t1[k]-t0[k] }' |
{ IFS= read -r header; echo "$header"; sort -n; }
```

Notes on the script:

- "fwd" means "sent by whoever spoke first in that stream".
- `udp.length` counts the payload plus the 8-byte UDP header.
- Expected shape of the output: five tab-separated columns, one row per stream.

Record: number of UDP streams ____ | the median-looking row ____

**Step 3: Apply the three lenses.**

| Lens | Query | Pick when… | Trap |
| --- | --- | --- | --- |
| Asymmetry | `./rank_udp.sh "$PCAP'' | awk -F'\t' 'NR>1 && $4==0'` | one-way streams exist while most rows are two-way | legitimate one-way traffic exists (logging, discovery) |
| Duration/count | `sort -t$'\t' -k2,2n` | packet count differs sharply from the median | a lone datagram has `dur_s` = 0 |
| Bytes | `sort -t$'\t' -k3,3nr` | **reject** the top rows as bulk | picking them just finds transfers |

*Alternatives rejected:* (a) rank by bytes alone, which surfaces bulk transfers; (b) scroll the packet list, which does not scale; (c) follow every stream in index order, which costs N × ~20 s.  
*Kept as a 5-second side probe, not the method:* `tshark -r "$PCAP" -Y 'frame contains "picoCTF"' -T fields -e frame.number -e udp.stream`. A hit points at a stream. A miss proves nothing, because the flag may be encoded or split.

Record your shortlist, one field value per pick:

1. stream ___ because (field = value) ______
2. stream ___ because ______
3. stream ___ because ______

---

#### First-bytes check

For each shortlisted stream `N`, look at the raw bytes of the first datagrams:

```bash
# Base image: pinned Debian/Kali capture lab | package: tshark
N=0   # replace with a stream from your shortlist
tshark -r "$PCAP'' -Y ''udp.stream eq $N" -x | head -n 24
```

`-x` is the ground truth for a frame (from ch02). Classify the payload head:

| What you see | Class | Next move |
| --- | --- | --- |
| Bytes in `20`–`7e`, readable | Printable ASCII | Read it |
| Only `A–Z a–z 0–9 + / =` | Base64 candidate | `base64.b64decode` |
| Only hex digits `0–9 a–f` as text | Hex-as-text | `bytes.fromhex` |
| `89 50 4e 47` / `ff d8 ff` / `50 4b 03 04` / `25 50 44 46` | PNG / JPEG / ZIP / PDF magic | Carve the payload |
| No pattern, no printable runs | Encrypted or compressed | Lowest priority |

Flag-prefix shortcut: `picoCTF{` is `70 69 63 6f 43 54 46 7b` in hex. Its Base64 form at offset 0 is `cGljb0NURns=`.

> [!question] Faded step  
> The first payload bytes of a shortlisted stream are `89 50 4e 47 0d 0a 1a 0a`. (This is the published PNG signature, not captured data.)
>
> 1. Which class is this?
> 2. Does it fit "interesting"?
> 3. What would you check next, in the lens table, before spending time on it?
>
> > [!check]- Answer & Why
> >
> > 1. Known magic bytes: a PNG image.
> > 2. It is a real file, but a PNG sent over UDP is only worth chasing if its stream also stands out on a lens (for example, one-way). Magic bytes identify the *content*, not whether it matters to the challenge.
> > 3. Compare the stream's `pkts` and `bytes_rev` with the median row. If it is balanced and large, it may just be bulk. The first-bytes check and the lenses must agree before you commit time.

---

#### Misconception repair

**Wrong hypothesis (the failed path):** *"UDP has no streams, so there is nothing to follow, and the interesting stream is the biggest TCP one."*

**Evidence that kills it:**

- *UDP has no streams:* the command `tshark -r "$PCAP" -Y udp -T fields -e udp.stream | sort -un | wc -l` prints a number greater than zero whenever UDP is present. `-z follow,udp,ascii,N` then prints the payloads of stream `N`.
- *Always TCP:* this artifact was chosen because its interesting stream is UDP. Any ranking over `tcp.stream` alone cannot contain it. The mistake is mixing up "followable" with "TCP".

**Stop-and-re-triage trigger:** if all three shortlisted streams look like noise after **3 inspections**, stop. Go back to the protocol hierarchy and look for a protocol you skipped. **Timebox:** 15 minutes for the whole unit procedure, with the shortlist inside the first 3.

---

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Explain in two sentences why ranking by bytes alone is rejected as the selector, and why a one-way UDP stream is a candidate but not a verdict.
>
> > [!check]- Answer & Why  
> > Bytes rank bulk transfers highest, and bulk transfers are usually the least interesting streams. Using size as the selector therefore points you at the wrong place. A one-way stream (`bytes_rev = 0`) deviates from request/reply behaviour, which makes it worth opening. But legitimate one-way traffic exists too, so only the first-bytes check can promote it to "where to look".

> [!question] Novel application  
> A different capture has three UDP streams (scenario sketch, not tool output):  
> (a) port 123, 48-byte payloads, balanced in both directions;  
> (b) a one-way run of small datagrams to a high port, first byte `63` (`c`);  
> (c) the largest stream by bytes, two-way, first bytes `1f 9d`-like noise with no printable runs.
>
> Rank them for inspection and justify each placement with one field.
>
> > [!check]- Answer & Why
> >
> > 1. **(b) first:** `bytes_rev = 0` (asymmetry lens) and a printable first byte (first-bytes check). `63` is in `20`–`7e` and could start Base64 text.
> > 2. **(a) last:** a 48-byte payload in both directions at port 123 matches the baseline of a time-sync exchange. It deviates from nothing.
> > 3. **(c) middle:** it is the biggest, which is a bulk-transfer signal (rejection lens), and it has no printable runs. It is the lowest-yield stream to open first.
> >
> > The stop-and-re-triage trigger applies if (b) turns out to be plain readable noise too.

---

### Retention Anchors

**Core primitives**

- `udp.stream` is tshark's index for datagrams sharing a 4-tuple (direction ignored).
- Per-stream triage fields are packets, bytes each way, and duration.
- The first-bytes classes are printable ASCII, Base64 charset, hex-as-text, known magic, and none of these.

**Causal edges**

- No sequence numbers → no reassembly → Follow UDP shows **arrival order** only.
- Request/reply protocols → balanced small bytes both ways → a one-way stream deviates from the baseline.
- Bulk transfers → highest bytes → size is a **rejection** lens.
- Lens agreement + first-bytes class → shortlist → one-sentence verdict.

**Boundary conditions**

- One-way UDP is also produced by legitimate services, so the lens alone is only a candidate.
- A miss on `frame contains` proves nothing, because payloads may be encoded or split.
- The script assumes IPv4 and uses `udp.length` (payload + 8 bytes).

**Next unit:** ch03.it04 is a timed drill: find the stream, follow it, decode it.

## Timed drill: find the stream, follow it, decode it

## Timed drill: find the stream, follow it, decode it

> [!warning] Verification status (read first)  
> The authoring sandbox had no `tshark`, no network and no copy of the capture, so **I did not run the tshark commands below.** Wherever an `Observed` line holds a value, it is quoted from a named public write-up. Wherever it says `RECORD`, you paste your own output; that is the point of a drill. Two things I did run: the decode arithmetic (the numbers in the Exit Check decode to the flag) and `bytes.fromhex("636f6e6e")`, which gives `b'conn'`. Write-ups disagree on shark on wire 1's stream index ("fifth", "sixth", `udp.stream eq 6`), so your own run has to confirm the index.

### Advance Organizer

**Goal.** From a cold capture, write down in 6 minutes what it is and which stream is the candidate. Then pull that stream's bytes and script the pull so you can repeat it.

**Refresher.** In ch03.it03 you ranked streams by bytes, duration and direction asymmetry, ran the first-bytes check, and treated UDP flows as pseudo-streams via `udp.stream`.

**Two new ideas (budget 2):**

- **Triage-to-extraction handoff.** Before you extract anything, you write an *evidence card*. It holds one stream index, the filter that picked it, that filter's hit count, and the stream's first bytes. The card is what makes the extraction a test of a hypothesis rather than a guess.
- **Unaided follow command.** You type `tshark -r FILE -q -z follow,udp,ascii,N` from memory (`tcp` for TCP).

**Artifact.** picoCTF 2019 "shark on wire 1" (Forensics, 150 pts), file `capture.pcap`, retired. One write-up reports 2317 packets, so check your `capinfos` count against that. Get it from the picoCTF practice gym, then run `sha256sum capture.pcap | tee evidence.sha256` and `chmod a-w capture.pcap`. I will not print a hash I have not computed, so your hash goes in your log. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/shark-on-a-wire-1)

**Timebox: 12 minutes.**

| Minutes | Do |
| --- | --- |
| 0–2 | hash, `capinfos`, `io,phs` |
| 2–4 | `conv,udp` and `conv,tcp` |
| 4–6 | state a hypothesis, test it with a filter hit count |
| **6** | **Checkpoint: the evidence card must exist.** |
| 6–9 | follow, then pull bytes |
| 9–12 | script it and validate |

**Stop and re-triage if:** at minute 6 you have no stream candidate. Go back to the ch01 triage tables and rerun the one-liner; do not keep scrolling.

> [!question] Entry Prediction  
> You have a cold UDP-heavy capture. You run `tshark -r capture.pcap -q -z follow,udp,ascii,0`, because "stream 0 is a fair sample." Separately, you run `-Y 'udp contains "picoCTF"'` and get zero hits. Does either result tell you the flag is absent?
>
> > [!check]- Answer & Why  
> > No to both.
> >
> > - **Stream 0 is one stream.** It samples nothing. The write-ups put the flag in a later stream (the fifth stream shows a repeated "pico" and the sixth gives the flag), with a decoy next to it (a fake flag in the 7th stream).
> > - **`contains` tests one frame at a time.** Write-ups report the flag sent one character per packet, so no single frame ever holds the string `picoCTF`. [Inference from those reports; your hit count in step 3 settles it.]
> >
> > The misconception here is that sampling a stream, or grepping one frame, can rule a payload out. Only a count over the right unit can: bytes of one stream, not text of one frame. [shark on wire 1 +2](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/shark-on-wire-1)

### Conceptual Why + Worked Example

**Why the handoff works.** `udp.stream` is a label the tool assigns to each flow in order of first appearance. A label is only an address, and it tells you nothing about content. So the sequence is: ranking or filtering produces a *hypothesis*, a hit count *tests* it, and follow *reads* the stream. The evidence card is the record that joins those steps. It is also what you inspect at minute 6.

```mermaid
flowchart TD
A["Cold pcap: hash, capinfos, io,phs, conv"] --> B{"Minute 6: candidate index written?"}
B -- no --> R["STOP: re-triage with ch01 tables"]
R --> A
B -- yes --> C["Hypothesis test: filter + hit count"]
C --> D["Evidence card: index, filter, count, first bytes"]
D --> E["Follow: -z follow,udp,ascii,N"]
E --> F{"Readable?"}
F -- yes --> G["Script: -T fields -e data.data + decode"]
F -- no --> H["Wrong stream or channel not in payload: check neighbors and header fields"]
H --> C
G --> V{"Reads sensibly and matches flag format?"}
V -- "no (decoy)" --> H
V -- yes --> S["Submit"]
```

**Worked example: shark on wire 1.** Every command block uses the pinned Debian/Kali lab image from ch01, with `tshark` from the `tshark` package (first log line: `tshark --version | head -1`).

**Step 0. Evidence hygiene and size.**

```bash
# Env: pinned Debian/Kali lab. Pkg: wireshark-common (capinfos), tshark
sha256sum capture.pcap | tee evidence.sha256
capinfos capture.pcap
# Observed: RECORD hash. Packet count reported by one write-up: 2317
```

*Why:* the hash comes first, so the file is evidence before it is analysed. A packet count that differs from 2317 means you have a different file or version.

**Step 1. What is it?**

```bash
tshark -r capture.pcap -q -z io,phs
# Observed: RECORD. Two write-ups report using this, then narrowing to UDP.
```

*Trigger:* UDP dominating the hierarchy. *Rejected:* scrolling the packet list, which is the slow way to learn the same thing.

**Step 2. Which flows exist?**

```bash
tshark -r capture.pcap -q -z conv,udp
# Observed: RECORD each flow's 4-tuple, bytes, duration
```

*Rejected:* ranking by bytes alone. A flow that sends one byte per packet never looks big. Note the direction asymmetry: the flag bytes are reported as coming from one sender, 10.0.0.2. [github](https://onealmond.github.io/ctf/picoctf-2019/shark-on-wire1.html)

**Step 3. State a hypothesis, then test it with a count.**

Hypothesis: *some flows send exactly one payload byte per packet.* A UDP header is 8 bytes, so `udp.length == 9` means a 1-byte payload. That is the filter one write-up used (`udp.length == 9`). [github](https://robinva-uit.github.io/posts/SharkOnWire1)

```bash
tshark -r capture.pcap -Y 'udp.length == 9' -T fields -e udp.stream | sort -n | uniq -c
# Observed: RECORD (count, stream index) pairs.
# Reported indices, which the write-ups count differently: 5, 6, 7. Your output decides.
```

*Why this and not "largest stream":* the ranking now justifies a hypothesis you can falsify. If one index dominates, it goes on the card. If two do, you have a decoy; do not pick by size.

**Step 4. Fill the evidence card and follow.**

```bash
tshark -r capture.pcap -q -z follow,udp,ascii,N     # N = your index from step 3
# Observed: RECORD. Reported by write-ups: text in picoCTF{...} format
```

The card (copy it into your log):

```
FILE: capture.pcap  SHA256: <first 12 hex>
WHAT IT IS: <one sentence>
CANDIDATE: udp.stream eq N
WHY: <filter> -> <hit count>
FIRST BYTES: <hex> = <ascii>      (hint: 0x70)
REJECTED: stream 0, because <evidence>
```

### Faded Example

Steps 5–7 are yours to finish. Step 4 gave you a readable stream; now make it repeatable.

> [!question] Faded step  
> (a) Write the `tshark` command that prints, for only your stream, each packet's payload bytes as one hex string per line, with no packet summaries.  
> (b) Write a one-line shell pipeline *or* a short Python script that turns those hex lines into the raw bytes.  
> (c) State the two checks that decide the candidate is the real answer, not the decoy.
>
> > [!check]- Answer & Why  
> > **(a)**
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -Y 'udp.stream eq N' -T fields -e data.data
> > ```
> >
> > `-T fields -e` prints only the named field. `data.data` is the payload that no other protocol claimed. It is empty if some protocol dissected the payload, so see Boundary Conditions.
> >
> > **(b)**
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -Y 'udp.stream eq N' -T fields -e data.data | xxd -r -p; echo
> > ```
> >
> > (Package `xxd`.) Or in Python:
> >
> > 
> >
> > ```python
> > import subprocess, sys
> > pcap, idx = sys.argv[1], sys.argv[2]
> > out = subprocess.run(
> >     ["tshark", "-r", pcap, "-Y", f"udp.stream eq {idx}", "-T", "fields", "-e", "data.data"],
> >     capture_output=True, text=True, check=True).stdout
> > print(b"".join(bytes.fromhex(l.strip()) for l in out.splitlines() if l.strip()))
> > ```
> >
> > This is unexecuted against the real file; the hex-line parsing is plain `bytes.fromhex`. The step is order-sensitive: UDP has no sequence numbers, so you get capture order.
> >
> > **(c)** (1) The string matches `^picoCTF\{[^}]+\}$`, and (2) it *reads* as a deliberate flag. The decoy passes check 1: one write-up reports a format-valid fake that spells `N0t_a_fLag`. Run the same extraction on the neighbor indices and compare.
> >
> > The real flag, reported identically by five write-ups, is `picoCTF{StaT31355_636f6e6e}`. The tail `636f6e6e` is hex for `conn` (0x63 c, 0x6f o, 0x6e n, 0x6e n). One write-up warns the suffix may vary between versions, so submit what your own extraction gives. [github](https://onealmond.github.io/ctf/picoctf-2019/shark-on-wire1.html)[github](https://robinva-uit.github.io/posts/SharkOnWire1)

### Boundary Conditions & Failure Modes

| Failure | Evidence | Move |
| --- | --- | --- |
| `data.data` prints nothing | Some dissector claimed the payload | `tshark -r capture.pcap -V -Y 'frame.number==K'`, or `-x` for the bytes |
| Follow shows only noise | Wrong stream, or the data is not in the payload | Test neighbor indices. Then inspect header fields (Exit Check 2). |
| Index from a write-up does not match | Write-ups count "fifth"/"sixth" inconsistently | Never reuse an index across files or sources. Re-derive it. |
| Truncated capture | Captured length < original length (snaplen) | Reassembly is incomplete. State that limit in your verdict. |
| Two format-valid candidates | One is a decoy | Read both. Compare sender and destination. |
| No candidate at minute 6 | Evidence card empty | Re-triage using the ch01 tables. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] 1. Closed-book, 90 seconds  
> Without looking: write the tshark command that follows UDP stream 6 as ASCII with no packet lines, the filter for 1-byte UDP payloads, and the pipeline that counts which streams contain them.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -q -z follow,udp,ascii,6
> > tshark -r capture.pcap -Y 'udp.length == 9' -T fields -e udp.stream | sort -n | uniq -c
> > ```
> >
> > `-q` suppresses per-packet output, `-z follow,PROTO,MODE,N` selects the stream, and `udp.length == 9` is 8 header bytes plus 1 payload byte. `sort -n | uniq -c` stacks by stream so a rare or lone index stands out. If you needed the index looked up, the filter step is your gap.

> [!question] 2. Unassisted: a different hidden channel  
> picoCTF 2019 "shark on wire 2" (retired). Stream follows show only the words `start` and `end` and some red herrings. Using the same triage-then-test loop, write the filter and the script. Hint: the payload is not where the data is. *Steganography* means hiding data in a place not meant to carry it.
>
> > [!check]- Answer & Why  
> > Filter: `udp.port == 22`, as in the filter one write-up used. The `start` and `end` payloads are markers, so the data must be in headers. Destination port, length and checksum are constant or not easily forged, which leaves the **source port**.
> >
> > Write-ups agree each source port is in the 5000s and decodes as ASCII after subtracting 5000, skipping the 5000 markers. The two write-ups' scripts differ (`% 1000` vs `- 5000`) but agree on the range 5000–5127.
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -Y 'udp.dstport == 22' -T fields -e udp.srcport
> > ```
> >
> > 
> >
> > ```python
> > ports = [int(x) for x in open("ports.txt").read().split()]
> > vals = [p - 5000 for p in ports if p != 5000]
> > assert all(32 <= v < 127 for v in vals)
> > print("".join(map(chr, vals)))
> > ```
> >
> > The numbers one write-up lists decode, when I ran them, to `picoCTF{p1LLf3r3d_data_v1a_st3g0}`. That agrees with the published flag. The `assert` is the validation: the decode is only believable if every value is printable ASCII. [johantannh.github.io +2](https://johantannh.github.io/picoctf2019-writeup/forensics)

> [!question] 3. Transfer: the two unseen Gym pcaps  
> Run the full 12-minute loop on Gym pcap A, then pcap B (each pinned and hashed). Fill one scoreboard row per file.
>
| File | sha256 (12 hex) | Verdict sentence | Index + filter + hit count | Minute-6 card? | Extracted | Total min |
| --- | --- | --- | --- | --- | --- | --- |
>
> > [!check]- Answer & Why  
> > Pass criteria: a one-sentence verdict by minute 6; one index backed by a filter *and a count* (not a guess); an extraction script that reruns from a clean shell and reproduces the same bytes. If you missed minute 6, mark the row "re-triage" and redo it; that response is the skill being trained. Your recorded answers are the key, because I cannot hold these files' contents here.

### Retention Anchors

**Decision triggers**

- Cold pcap → hash, `capinfos`, `io,phs`, `conv`, in that order.
- Many tiny same-size packets in one flow → test a one-byte-per-packet channel with `udp.length == N`.
- Payload reads as noise or markers → check header fields and neighbor streams before concluding "nothing".
- Minute 6 with no candidate → stop and re-triage.

**Invariants**

- Evidence card before extraction: index, filter, count, first bytes.
- A stream index is only an address, valid for one file in one tool run.
- UDP has no sequence numbers. Capture order is all you get, so say so.

**Error traps**

- Following stream 0 "as a sample."
- Searching a single frame for a string that is spread across many frames.
- Submitting the first format-valid string. Decoys pass the format check.
- Copying an index or hash from a write-up instead of re-deriving it.

Next: HTTP in captures (ch04.it01).

## Chapter 3 Synthesis: Streams: Identity, Reassembly, and Finding the Interesting One

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Cold pcap: hash, capinfos, io,phs, conv"] --> B["Group packets into streams: tcp.stream / udp.stream"]
    B --> C["Rank: packets, bytes each way, duration, first bytes"]
    C --> D["Shortlist with an evidence card"]
    D --> E{"Transport?"}
    E -->|TCP| F["Sequence numbers number bytes"]
    F --> G["Reassemble: order by seq, drop duplicate bytes"]
    E -->|UDP| H["No sequence numbers"]
    H --> I["Concatenate in arrival order and state that limit"]
    G --> J["Read one direction at a time"]
    I --> J
    J --> K{"What are the bytes?"}
    K -->|Readable text| L["Candidate"]
    K -->|"Encoded or known magic"| M["Extract raw bytes, then decode"]
    M --> L
    K -->|"Noise or markers"| N["Check header fields and neighbor streams"]
    N --> C
    L --> O["Verify format and context, watch for decoys"]
    O -->|Fails| C
```

**The chain in one sentence:** identity tells you *which packets belong together*, ordering tells you *what bytes they form*, and ranking tells you *which group to read first*.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode if mixed up |
| --- | --- | --- | --- |
| **A:** `tcp.stream` / **B:** 4-tuple | Selecting one specific connection | Describing endpoints, or finding it again in another file | A reused tuple merges two connections. A copied index points to the wrong stream. |
| **A:** retransmitted SYN / **B:** new connection | Same tuple, **same** ISN | Same tuple, new SYN with a **different** ISN | You glue two conversations together, or split one in two. |
| **A:** `frame contains` / **B:** Follow stream | The string sits whole and unencoded in one frame | The string may span segments | Zero hits gets read as "not in the capture". |
| **A:** Follow TCP / **B:** Follow UDP | You want a byte stream ordered by sequence number | You want datagrams in arrival order | You trust UDP order as if it were guaranteed. |
| **A:** `ascii` view / **B:** `raw` view | Reading and orienting | Extracting binary data or evidence | Dots replace non-printable bytes and corrupt your file. |
| **A:** size lens / **B:** asymmetry lens | Setting aside likely bulk transfers | Spotting traffic that breaks a request/reply baseline | You chase the biggest flow, or treat every one-way flow as proof. |
| **A:** hex-as-text / **B:** Base64 | Only `0-9a-f` (or `A-F`), usually even length | Mixed case, wider letters, maybe `+ /` or `=` | Hex characters are also valid Base64 characters, so test for hex first. |
| **A:** conversation table / **B:** stream index | Comparing endpoints, bytes and duration | Addressing one stream in a filter or follow command | A row position in the table is mistaken for the index. |

### Interleaved Practice Set

All captures below are hypothetical. Do not copy their values into your lab notes.

> [!question] Problem 1: The missing string  
> In `tcp.stream == 4`, the client sends these segments (relative sequence numbers):
>
| Order seen | seq | len | payload |
| --- | --- | --- | --- |
| 1 | 1 | 7 | `key=pic` |
| 2 | 8 | 10 | `oCTF{demo_` |
| 3 | 8 | 10 | `oCTF{demo_` |
| 4 | 18 | 5 | `only}` |
| 5 | 23 | 0 | FIN |
>
> `frame contains "picoCTF{"` returns nothing.
>
> 1. Why are there zero hits?
> 2. What is the reassembled message, and how many bytes is it?
> 3. What `ack` acknowledges all the data? What `ack` acknowledges the FIN?
> 4. Later, a SYN with a different ISN appears on the same 4-tuple. What does it mean?

> [!check]- Answer & Why
>
> 1. `picoCTF{` is split between segments 1 and 2, so no single frame holds it.
> 2. `key=picoCTF{demo_only}`, which is **22 bytes** (7 + 10 + 5). Row 3 repeats row 2's byte range, so it is dropped.
> 3. The data occupies bytes 1 to 22, so `ack = 23`. The FIN consumes one number, so its acknowledgment is `ack = 24`.
> 4. It is a new connection. Expect a different `tcp.stream` index.
>
> **Why it matters:** joining payloads in packet order would duplicate `oCTF{demo_`. Reassembly works on byte positions, not on packet count.

> [!question] Problem 2: Which flow first?  
> You have three UDP streams:
>
| Stream | Pattern | First bytes |
| --- | --- | --- |
| 2 | 1 request, 1 reply, port 53, small both ways | DNS-like header |
| 7 | 40 datagrams, one way, every `udp.length == 9` | joined: `cGljb0NURn...` |
| 9 | 900 datagrams, about 1.2 MB, mostly one way | no recognized class |
>
> Which do you open first? How many payload bytes does stream 7 carry? How do you extract it, and what limit must you state?

> [!check]- Answer & Why  
> **Open stream 7 first.** It breaks the request/reply baseline, uses tiny equal-sized datagrams, and its joined bytes fit the Base64 charset. `cGljb0NURn` is how Base64 text begins when the plaintext starts with `picoCTF`.
>
> Each datagram carries 9 − 8 = **1 byte**, so the total is **40 bytes**.
>
> 
>
```bash
tshark -r capture.pcap -Y "udp.stream == 7 && udp.length == 9" \
  -T fields -e udp.payload | tr -d ':\n' | xxd -r -p | base64 -d
```
>
> **Limit:** UDP has no sequence numbers, so this is capture order only.
>
> Stream 2 looks like baseline traffic. Stream 9 is deprioritized as likely bulk data, though it is not proven irrelevant.

> [!question] Problem 3: Garbage on screen  
> Following `tcp.stream == 3` in `ascii`, you see a readable client request, `GET_BACKUP`. The server's reply is mostly dots and odd symbols. In the raw view, the reply begins `1f8b08`.
>
> What is your diagnosis, and how do you recover the content without damaging it?

> [!check]- Answer & Why  
> **Check direction first:** the request is readable and only the server side looks garbled. `1f 8b` is the **gzip** magic number, so this is a known format rather than noise.
>
> Extract only the server direction from the raw view. In `tshark` follow output, Node 1's lines are tab-indented. Check the header to confirm that Node 1 is the server.
>
> 
>
> ```bash
> tshark -r capture.pcap -q -z follow,tcp,raw,3 \
| grep -P '^\t[0-9a-f]+$' | tr -d '\t' | xxd -r -p > server.bin
> file server.bin
> gzip -dc server.bin > server.out
> ```
>
> **Why not copy from `ascii`?** It substitutes non-printable bytes, so the archive would be corrupted.
>
> **Why not just dump `tcp.payload` per packet?** That can include retransmitted bytes, which also corrupts the file.

> [!question] Problem 4: The teammate's note  
> A teammate writes: "Flag is in stream 12." You open your copy, which was re-exported with some packets removed. Stream 12 is ordinary traffic. You then find a `picoCTF{...}` string in stream 2. Are you done?

> [!check]- Answer & Why  
> **Not yet.**
>
> - A stream index is valid only for one file in one tool run. Ask for the 4-tuple, time, first bytes and file hash, then find the stream again.
> - A format-valid string can be a decoy. Check its direction, its surrounding messages and the neighbor streams, and compare it with what the challenge asks for.
> - Write an evidence card for **your** file: hash, index, filter, count and first bytes.

### Novel Transfer Challenge

> [!question] Twenty-four tiny conversations  
> A hypothetical capture has 24 UDP datagrams from one host to `10.0.0.9:8888`. Every payload is the same word, `ping`. `tshark` lists them as **24 different UDP streams**. `frame contains "picoCTF"` returns nothing, and following any one stream shows only `ping`.
>
> The first eight source ports, in capture order, are:
>
> `5112, 5105, 5099, 5111, 5067, 5084, 5070, 5123`
>
> Where is the message, why did stream-by-stream triage miss it, and how would you test your idea?

> [!check]- Answer & Why  
> **The message is in the header field `udp.srcport`**, not in the payload. Subtracting 5000 gives:
>
| Port − 5000 | 112 | 105 | 99 | 111 | 67 | 84 | 70 | 123 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ASCII | `p` | `i` | `c` | `o` | `C` | `T` | `F` | `{` |
>
> **Why triage missed it:**
>
> - Each new source port makes a new 4-tuple, so each datagram becomes its own stream.
> - The message spans **streams**, so following a single stream cannot assemble it.
> - Identical payloads are a clue to look at the headers and neighbor streams.
>
> **Test it on all 24 datagrams:**
>
> 
>
> ```bash
> tshark -r capture.pcap -Y "ip.dst == 10.0.0.9 && udp.dstport == 8888" \
>   -T fields -e udp.srcport \
| python3 -c 'import sys; print("".join(chr(int(p) - 5000) for p in sys.stdin))'
> ```
>
> The offset of 5000 is a **hypothesis** suggested by the known prefix. It holds only if the other 16 values also decode sensibly and the result ends in `}`. State that the order is capture order.
>
> **Transferable idea:** the tool's grouping is a helpful default, but the sender's message does not have to follow it.


# Cleartext Protocols: Objects, Files, and Credentials

## HTTP in captures and object export

## HTTP in captures and object export

### Advance Organizer

**Goal.** Take an HTTP capture and, within the 20-minute timebox, list every request/response pair. Export every file that crossed the wire, and explain any case where an exported file's size differs from the number the response header advertised. Then run the same job with a script, so the result is repeatable.

**Use this when:** triage (`-z io,phs`, `-z conv,tcp`) shows HTTP and a stream carries a lot of bytes in the server-to-client direction. A web page, image, archive, or script is probably in there.

**You already have:** reassembly and following a stream (ch03.it02), and HTTP request/response, headers, cookies, and status codes. This unit adds four things:

1. **Pairing.** Which response answers which request.
2. **Declared size and type.** `Content-Type` and `Content-Length`.
3. **Two body wrappers.** *Chunked* transfer and *gzip* compression.
4. **Bulk export.** `tshark --export-objects http`.

> [!warning] Authoring status (read before trusting any output slot)  
> The sandbox this unit was written in had no `tshark` and no network access to the capture files. Two things were executed and verified there: the script below passed `bash -n` (syntax only), and the chunk arithmetic in the worked example was checked with Python. The capture descriptions come from the Wireshark wiki, and each is cited where it is used.  
> Every "Observed output" slot is marked `[PASTE]`. Fill it from your own lab run before this unit is published. No output has been invented here.

> [!question] Entry Prediction  
> You run `tshark -z follow,tcp,ascii,0` (or Follow TCP Stream in the GUI) on a stream where the server sent a compressed web page, copy the response bytes into a file, and open it. **Predict: what will the first two bytes of the file be, and why won't it open?**

> [!check]- Answer & Why  
> The first two bytes will be `1f 8b`, the gzip magic bytes, not the characters of an HTML tag or the signature of the format `Content-Type` names. Follow Stream shows the bytes exactly as they crossed the wire, and the server compressed the body before sending. The server also writes the status line and headers into the same byte stream, so the copied bytes carry that extra text in front of the real data. Opening the file as HTML or as an image fails because the file is a pile of wire framing around a compressed payload.  
> Your first hypothesis was probably "the response body is the file." That is wrong whenever a body is chunked or compressed.

### Conceptual Why + Worked Example

#### Pairing: why one packet is never the whole story

HTTP is **stateless**, meaning the protocol itself carries no memory between requests. Each request/response pair is self-contained, but a capture is not. Two things link pairs together:

- **Order on a connection.** On one TCP stream (`tcp.stream`), responses come back in the order the requests were sent. The dissector exposes the link as `http.response_in` (on a request) and `http.request_in` (on a response).
- **Cookies.** A response with `Set-Cookie` hands the client a token, and later requests send it back in `Cookie`. A request that looks innocent alone can belong to a logged-in session. Filter fields: `http.set_cookie`, `http.cookie`.

So "HTTP is stateless, analyse each request alone" fails in practice. The protocol is stateless, but the *conversation* is not, and the pairing and the cookie are the links.

#### Declared vs actual: Content-Type, Content-Length, and the two wrappers

| Header | What it declares | What it does *not* promise |
| --- | --- | --- |
| `Content-Type` | What kind of data the body is (for example an image or HTML) | That the bytes you hold right now are that kind |
| `Content-Length` | How many bytes of body are sent on the wire | That the final file is that size, since decompression changes it |
| `Transfer-Encoding: chunked` | Body arrives in pieces, each preceded by its size in hex, ending with a size of `0` | There is **no** `Content-Length` to check against |
| `Content-Encoding: gzip` | Body is compressed; undo it to get the real file | That `Content-Type` describes the compressed bytes |

Think of chunked as a delivery truck dropping off numbered boxes with a label on each box. The label is wire framing, and the data is inside. gzip is the vacuum bag around the contents. The `Content-Type` label on the door describes the contents, not the bag.

```mermaid
flowchart LR
  A["Raw TCP stream bytes - what Follow Stream shows"] --> B["Status line and headers"]
  A --> C["Message body as sent"]
  C -->|"Transfer-Encoding: chunked"| D["Body with chunk size lines removed"]
  C -->|"not chunked"| D
  D -->|"Content-Encoding: gzip"| E["Decompressed body"]
  D -->|"no Content-Encoding"| F["Object file - what export writes"]
  E --> F
```

**Why export beats copying from Follow Stream (alternative rejected).** Follow Stream gives wire bytes, including chunk-size lines and compressed data. You would have to strip the framing and decompress by hand, per object. `--export-objects` runs the same dissector that already understands the framing, then writes the finished body to disk, one file per object. Choose it whenever the question is "what files were transferred."

#### Worked example, Step 0: lab header

```bash
# Base image: pinned Debian/Kali capture lab from ch01 (check: cat /etc/os-release)
# Package:    tshark  (apt-get install -y tshark xxd)   Version: whatever `tshark --version` prints in YOUR lab
tshark --version | head -1
# Observed output: [PASTE]

# Artifact 1: http.cap from https://wiki.wireshark.org/SampleCaptures
# (the wiki describes it as a simple HTTP request and response)
sha256sum http.cap
capinfos http.cap
# Observed output: [PASTE]  (record the hash now; the pcap is read-only evidence)
```

The wiki describes `http.cap` as a simple HTTP request and response, so expect a small result. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

#### Worked example, Step 1: triage to HTTP (recalled commands)

```bash
tshark -r http.cap -q -z io,phs
tshark -r http.cap -q -z conv,tcp
# Observed output: [PASTE]
```

**Decision:** if `http` appears in the hierarchy and a conversation has bytes in one direction, go on. If the hierarchy shows only `tls` for the large flows, stop. Export sees nothing inside encrypted traffic, and that case belongs to a later chapter.

#### Worked example, Step 2: list pairs and the size-predicting fields

```bash
tshark -r http.cap -Y 'http.response' -T fields \
  -e frame.number -e http.response.code -e http.content_type \
  -e http.content_length -e http.content_encoding -e http.transfer_encoding \
  -E separator=/t -E header=y
# Observed output: [PASTE]
```

Rationale: a single listing tells you before exporting which objects will surprise you. A blank `http.content_length` with `chunked` in the last column means size can only be checked on disk. Anything in the `http.content_encoding` column predicts a size mismatch.

#### Worked example, Step 3: export, then compare

```bash
rm -rf out && mkdir out
tshark -r http.cap -q --export-objects http,out
ls -l out
# Observed output: [PASTE]
```

Compare each exported file's size to the Step 2 row for the same response and apply this table:

| Step 2 shows | Expect on disk |
| --- | --- |
| `Content-Length: N`, no encoding, no chunking | Size is `N`. The body *is* the file. |
| `Content-Encoding: gzip` | Size differs from `Content-Length` (the export is decompressed by default) |
| `Transfer-Encoding: chunked`, no `Content-Length` | Nothing to compare. Wire bytes exceed the file bytes by the framing |

Check which body-handling preferences your build has with `tshark -G currentprefs | grep -i -E 'dechunk|decompress'`. Do this once, because defaults differ across versions.

#### Worked example, Step 4: why chunking changes size (concrete arithmetic)

The next block is a **format illustration built from the chunk syntax in RFC 9112, not a capture**. Each chunk is a size in hex, a line break, that many bytes, then a line break. A size of `0` ends the body. `⏎` marks a line break (two bytes: `0d 0a`).

```plaintext
4⏎Wiki⏎5⏎pedia⏎0⏎⏎
```

- Body bytes: `Wiki` (4) + `pedia` (5) = **9**.
- Wire bytes: 3 + 6 + 3 + 7 + 3 + 2 = **24** (checked in Python).

Fifteen of those 24 bytes are framing. A tool that saves wire bytes produces a 24-byte file that is not the 9-byte object, and no `Content-Length` exists to warn you.

#### Worked example, Step 5: script it

```bash
# Base image: pinned Debian/Kali lab. Needs: tshark, xxd, coreutils.
# Status: syntax-checked with `bash -n`; NOT executed at authoring (no tshark in sandbox).
cat > export_http.sh <<'EOF'
#!/usr/bin/env bash
# usage: ./export_http.sh <capture> <outdir>
set -euo pipefail
pcap="${1:?usage: $0 <capture> <outdir>}"
out="${2:?usage: $0 <capture> <outdir>}"

sha256sum "$pcap"                       # record evidence hash first
rm -rf "$out''; mkdir -p ''$out"          # fresh dir so stale files cannot mislead

tshark -r "$pcap" -Y 'http.response' -T fields \
  -e frame.number -e http.response.code -e http.content_type \
  -e http.content_length -e http.content_encoding -e http.transfer_encoding \
  -E separator=/t -E header=y

tshark -r "$pcap'' -q --export-objects ''http,$out"

for f in "$out"/*; do
  [ -f "$f" ] || continue
  printf '%s\t%s bytes\tfirst2=%s\n' "$(basename ''$f")" "$(stat -c \%s ''$f")" "$(head -c 2 ''$f" | xxd -p)"
done
EOF
chmod +x export_http.sh && ./export_http.sh http.cap out
# Observed output: [PASTE]
```

The script ends with a first-bytes check on every file, so a bad export shows up immediately. `1f8b` means gzip bytes are still on disk.

**Stop and re-triage if:** an exported file will not open, or 20 minutes pass. Check `Content-Encoding` and `Transfer-Encoding` in the Step 2 listing **before** changing tools. Switching to a different extractor first wastes time on the wrong problem.

### Faded Example

Artifact 2: `http_gzip.cap`, which the Wireshark wiki describes as a simple HTTP request and a one-packet gzip Content-Encoded response. The commands are real, and the blanks are yours. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

```bash
sha256sum http_gzip.cap                                    # done for you
tshark -r http_gzip.cap -Y '______' -T fields \
  -e http.content_length -e ______ -E header=y             # blanks 1, 2
tshark -r http_gzip.cap -q --export-objects http,out2
head -c 2 out2/* | xxd -p                                  # blank 3: what do you expect, and why?
```

> [!question]  
> Fill blanks 1 to 3. Then predict: will the exported file's size equal `Content-Length`? Is the Follow Stream hex of the body the same bytes as the exported file?

> [!check]- Answer & Why  
> **Blank 1:** `http.response`. This selects responses, and the field-existence test is the same grammar you used in ch02.it01.  
> **Blank 2:** `http.content_encoding`. This is the field that tells you a wrapper exists.  
> **Blank 3:** the **exported** file should *not* begin `1f8b`, because export decompresses by default and writes the real object. If you instead copied the body from Follow Stream, those bytes **would** begin `1f8b`.  
> **Size:** the export will not equal `Content-Length`, since `Content-Length` counts the compressed wire bytes and the file is decompressed. Follow Stream and the export are therefore different byte sequences, which is the misconception from the Entry Prediction. Compressed data is usually smaller than the original. [Inference] That is a tendency, not a law, and a tiny payload can come out the same size or larger.

### Boundary Conditions & Failure Modes

| Failure | Evidence | Fix |
| --- | --- | --- |
| Export directory empty | Phase 1 shows `tls`, not `http` | Not exportable here. Do not keep re-running export. |
| HTTP on an unusual port not decoded | Large TCP stream, but `http` absent from `-z io,phs` | Tell tshark to decode that port as HTTP: `tshark -d tcp.port==8000,http ...` (use your port) |
| Missing or truncated object | Stream cut short, or captured length below original length (snaplen, an established concept) | Compare `frame.cap_len` vs `frame.len`. The data is not in the file, so no tool recovers it. |
| Filename collision or odd names | Files named from the URI path; repeats may get suffixes | Match files to responses by order and size, not by name alone |
| Chunked header not recognised | A `Transfer-Encoding` value with extra tokens before `chunked`. A Wireshark bug report describes a field ending in ",chunked" that the dissector failed to treat as chunked. | Filter with `contains "chunked"`, not `== "chunked"`, and inspect the frame with `-V` |
| A `.gz` that is *supposed* to be gzip | `Content-Type` names an archive, and there is **no** `Content-Encoding` | The compression is the payload, not a wrapper. Do not decompress it twice. |
| A zero-length compressed body | A Wireshark bug report covers a zero-length gzip payload that showed as a failed decompression | A tiny or empty compressed body can be legitimate. Check `http.content_length` before suspecting corruption. [wireshark](https://www.wireshark.org/lists/wireshark-bugs/201511/msg00909.html)[wireshark](https://bugs.wireshark.org/bugzilla/show_bug.cgi?id=6480) |

**Failed path, stated plainly.** Wrong hypothesis: *"the response body is the file."* Evidence that kills it: the first two bytes `1f8b` on a body whose `Content-Type` says something else, or a missing `Content-Length` with chunked framing. Correct mental model: body, then remove chunking, then decompress, then file.

### Exit Check (Unassisted Problem & Transfer)

**Timed task (set a clock for 3 minutes).** From memory, write a display filter that selects every HTTP response that is either compressed or chunked. Then write the `tshark -T fields` command line that prints, per response, the frame number, status code, and the three headers needed to predict a size mismatch. Verify by hit count against a capture you have, and do not look back at this unit.

> [!question]  
> **Unassisted:** write the filter and the field list. **Transfer:** you export a file from an unfamiliar capture, and it begins `1f 8b`. Its `Content-Type` is `application/gzip` and no `Content-Encoding` header is present. Is the export broken? What is your next move?

> [!check]- Answer & Why  
> **Filter** (several forms work):  
> `http.response && (http.content_encoding || http.transfer_encoding contains "chunked")`  
> It uses the existence test (a bare field means "present") and `contains` for robustness against values like `...,chunked`. Check the hit count against your Step 2 listing.  
> **Fields:**  
> `tshark -r X -Y 'http.response' -T fields -e frame.number -e http.response.code -e http.content_length -e http.content_encoding -e http.transfer_encoding -e http.content_type -E header=y`  
> **Transfer case:** the export is **not** broken. With no `Content-Encoding`, the gzip is the file format the server meant to deliver, so the `1f8b` start is correct. Do not look for a second decompression step in the HTTP layer. Next move: treat the file as an archive artifact and handle it in the next unit (carving and verifying), where checking what the file really is gets its own procedure.

### Retention Anchors

**Decision triggers**

- `http` in the hierarchy plus a large server-to-client stream → list pairs, then export.
- `Content-Encoding` present → expect size ≠ `Content-Length`.
- `Transfer-Encoding: chunked` → expect no `Content-Length`; expect wire bytes > file bytes.
- File won't open → read `Content-Encoding` and `Transfer-Encoding` first (the written re-triage trigger), and only then consider other tools.

**Invariants**

- The body on the wire and the object on disk are different things.
- Export runs the dissector, so what it can't reassemble (truncated, encrypted, undecoded port) it can't write.
- Hash the pcap before anything else; keep the pcap read-only.
- `Content-Type` describes the object, not the wrapper around it.

**Common error traps**

- Saving bytes straight from Follow Stream and calling that "the file."
- Using `== "chunked"` when the value may carry other tokens.
- Treating a legitimate `.gz` download as a decoding failure.
- Analysing a request in isolation when a `Cookie` or an earlier `Set-Cookie` links it to the session.
- Forgetting that `Content-Length` counts wire bytes, not final bytes.

## Carving and verifying files from streams

## Carving and verifying files from streams

### Advance Organizer

**Goal.** Cut a file out of one TCP stream at the exact byte where it begins. Then prove it is intact by checking its format, not by looking at it.

**Prerequisites, one line each.**

- *ch04.it01:* `tshark --export-objects http` saves the files that tshark's HTTP parser recognized, but it only works when the parser recognized them.
- *ch00.it03:* In Python you slice `bytes` with `[start:end]`, convert hex with `bytes.fromhex`, and write with `open(..., "wb")`.

**Use this procedure when** an export gives you nothing, the wrong thing, or fewer files than there were requests. It also applies whenever you must prove a file is intact.

**Timebox: 25 minutes for a novice.**

**Stop and re-triage if** the carved file fails to parse twice. Then compare your carved byte count with the response's `Content-Length`, because truncation is the usual cause.

**New terms, defined once:**

- **Header/body boundary:** the byte sequence `0d 0a 0d 0a` (CRLF CRLF). CRLF is "carriage return, line feed", the two bytes that end every HTTP header line. The empty line after the last header produces the second pair, and the body starts on the next byte.
- **Magic-byte validation with `file`:** `file` reads the first few bytes and names the format (PNG starts `89 50 4e 47 0d 0a 1a 0a`, ZIP starts `50 4b 03 04`).
- **Integrity check:** proof that every byte arrived. Use a hash comparison or a format parse, meaning a tool that reads the whole structure and fails if any part is missing.

> [!warning] Provenance: read this before trusting any output below  
> I could not fetch a retired picoCTF Gym pcap from the authoring environment, because its network allow-list excludes the picoCTF artifact host. So I did not pin one, and nothing below claims to be that capture.
>
> - The **lab pcap** is built locally from a real public file: a 512×512 PNG from the icon theme on the authoring image. Every output shown was observed in this authoring run on **Ubuntu 24.04.5** (Debian-family): tshark 4.2.2-1.1build3, file 1:5.45-3build1, pngcheck 3.0.3-3, Python 3.12.3, scapy 2.8.0 via pip.
> - Behavior on your pinned Kali lab is `[Unverified]`. Package names are the same, but versions may differ.
> - The two real retired-CTF cases in the Exit Check are **cited, not re-run** by me.
> - **Pin a retired picoCTF Gym capture before release.** Re-run the commands against it and replace the lab numbers.

> [!question] Entry Prediction  
> You follow stream 0 of a capture of someone downloading a PNG. You dump every server byte to `stream0.bin` and run `file stream0.bin`.
>
> 1. What do you predict `file` reports?
> 2. You later cut the file correctly and `file` says "PNG image data". Does that prove you have the whole image?

> [!check]- Answer & Why
>
> 1. **`data`.** A TCP stream is the whole conversation. The server's first bytes are the text `HTTP/1.1 200 OK` and the headers. The image starts only after them, so `file` sees no magic at byte 0. This kills the wrong hypothesis "the file starts at byte 0 of the stream" (observed below).
> 2. **No.** `file` only reads the beginning of the file. A file missing its middle still begins with valid magic bytes, and the lab below shows `file` accepting a broken PNG.

### Conceptual Why + Worked Example

**Why it works.** An HTTP response is *text first, then bytes*. The headers describe the body, and one blank line separates them. Cut at that blank line and everything after it is the file, exactly as the server sent it.

```mermaid
flowchart LR
  A["Server-to-client bytes of one TCP stream"] --> B["Status line + headers: ASCII text"]
  B --> C["Boundary: 0d 0a 0d 0a, the FIRST occurrence"]
  C --> D["Body = the file: magic bytes first"]
  B -. "Content-Length: N" .-> E{"Does len of body equal N?"}
  D --> E
  E -- "no" --> F["Truncated or holed stream: re-triage"]
  E -- "yes" --> G{"Does a format parse succeed?"}
  G -- "no" --> F
  G -- "yes" --> H["Intact: hash it and record it"]
```

**Decision: which technique, and what I rejected.**

| Option | Verdict | Reason |
| --- | --- | --- |
| `--export-objects http` | Try first (5 seconds) | Cheapest. Fall back when it exports fewer files than there were requests. |
| Guess the offset in a hex editor | **Rejected** | The header length differs per server. In this lab the body began at byte 100 for the PNG and byte 106 for the ZIP. |
| Magic-scanning carvers (`binwalk`, `foremost`) | Cross-check only | They search for signatures, not for this response's declared length. |
| Follow raw stream, cut at CRLF CRLF, verify | **Chosen** | Deterministic, scriptable, and it gives you the declared length to check against. |

#### Step 0: Build the lab

```bash
# Base: Ubuntu 24.04.5 (Debian-family). Kali equivalent: same package names.
apt-get install -y tshark pngcheck zip unzip file xxd python3-pip
pip install --break-system-packages scapy        # scapy 2.8.0 observed
cp /usr/share/icons/hicolor/512x512/mimetypes/libreoffice-oasis-drawing-template.png src.png
# any PNG on your box works; your hash will differ from mine
sha256sum src.png; stat -c %s src.png
```

```
d078985174694e07b082e0e15aa827587dccb4740fda32ed250c85a0ec8036f7  src.png
8604
```

Save this as `mklab.py`. Stream 0 serves the file intact. Stream 1 loses one middle segment, as if the capture dropped a packet.

```python
#!/usr/bin/env python3
"""mklab.py FILE CONTENT_TYPE OUT.pcap"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap
path, ctype, out = sys.argv[1:4]
body = open(path, "rb").read()
resp = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: " + ctype.encode() +
        b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n") + body
req = b"GET /dl/file HTTP/1.1\r\nHost: files.lab.test\r\n\r\n"
C, S = "10.0.0.5", "10.0.0.9"
def session(sport, drop=None):
    cs, ss, pk = 1000, 5000, []
    f = lambda a, b, **k: Ether() / IP(src=a, dst=b) / TCP(**k)
    pk.append(f(C, S, sport=sport, dport=80, flags="S", seq=cs)); cs += 1
    pk.append(f(S, C, sport=80, dport=sport, flags="SA", seq=ss, ack=cs)); ss += 1
    pk.append(f(C, S, sport=sport, dport=80, flags="A", seq=cs, ack=ss))
    pk.append(f(C, S, sport=sport, dport=80, flags="PA", seq=cs, ack=ss) / Raw(req)); cs += len(req)
    segs = [resp[i:i + 1400] for i in range(0, len(resp), 1400)]
    for n, seg in enumerate(segs):
        if n == drop: ss += len(seg); continue          # lost in capture
        pk.append(f(S, C, sport=80, dport=sport, flags="PA", seq=ss, ack=cs) / Raw(seg)); ss += len(seg)
    pk.append(f(S, C, sport=80, dport=sport, flags="FA", seq=ss, ack=cs))
    return pk, len(segs)
p0, n = session(40001)
p1, _ = session(40002, drop=n // 2)
allp = p0 + p1
for i, p in enumerate(allp): p.time = 1700000000 + i * 0.01
wrpcap(out, allp)
print("response bytes:", len(resp), "segments:", n)
```

```
$ python3 mklab.py src.png image/png lab.pcap
response bytes: 8704 segments: 7
```

Hash your pcap before analysing it and treat it as read-only. The hash will differ from mine, so record yours.

#### Step 1: Triage, which streams matter?

```bash
tshark -r lab.pcap -q -z conv,tcp          # tshark 4.2.2
```

```
10.0.0.5:40001  <-> 10.0.0.9:80   9 9190 bytes   3 209 bytes   12 9399 bytes   0.000000000   0.1100
10.0.0.5:40002  <-> 10.0.0.9:80   8 7736 bytes   3 209 bytes   11 7945 bytes   0.120000000   0.1000
```

*(Columns trimmed to the first six fields. The two lines are the capture's only conversations.)*

**Reading it:** about 9 KB flows server-to-client and 209 bytes go the other way. That is a small request and a big response, which is the shape of a download. There are two such streams.

#### Step 2: Try the cheap path and read its silence

```bash
mkdir exp; tshark -r lab.pcap --export-objects http,exp -q; ls exp
```

```
file
```

Two download-shaped streams produced **one** exported file. Treat that as evidence. The second stream never became a parseable HTTP response, so the exporter skipped it without an error. Carving is how you investigate it.

#### Step 3: Kill the wrong hypothesis

```bash
tshark -r lab.pcap -q -z follow,tcp,raw,0 | grep -P '^\t[0-9a-f]+$' | tr -d '\t\n' | xxd -r -p > stream0.bin
file stream0.bin
xxd stream0.bin | sed -n '1,7p'
```

*(In `follow,raw` output, hex lines from the server start with one TAB, which is why the `grep` keeps only server bytes. `file` ran on the full dump. The first 0x70 bytes were identical in an earlier run of this lab, which is where the `data` result was observed.)*

```
stream0.bin: data
00000000: 4854 5450 2f31 2e31 2032 3030 204f 4b0d  HTTP/1.1 200 OK.
00000010: 0a53 6572 7665 723a 206e 6769 6e78 0d0a  .Server: nginx..
00000020: 436f 6e74 656e 742d 5479 7065 3a20 696d  Content-Type: im
00000030: 6167 652f 706e 670d 0a43 6f6e 7465 6e74  age/png..Content
00000040: 2d4c 656e 6774 683a 2038 3630 340d 0a43  -Length: 8604..C
00000050: 6f6e 6e65 6374 696f 6e3a 2063 6c6f 7365  onnection: close
00000060: 0d0a 0d0a 8950 4e47 0d0a 1a0a 0000 000d  .....PNG........
```

**Reading it.** At `0x60` you see `0d0a 0d0a`, which is the boundary at offset 96. The PNG magic `89 50 4e 47` starts four bytes later, at offset 100. The hypothesis is dead: the file starts at **100**, not 0.

The header also tells you what to expect: `Content-Length: 8604`, so the body must be exactly 8,604 bytes.

#### Step 4: Script it

Save as `carve.py`. The cut is the **first** `\r\n\r\n`, because a binary body could contain that sequence by chance.

```python
#!/usr/bin/env python3
"""carve.py PCAP STREAM_INDEX OUTFILE : cut one HTTP response body out of a TCP stream."""
import hashlib, re, subprocess, sys
pcap, stream, out = sys.argv[1:4]
MAGIC = {b"\x89PNG\r\n\x1a\n": "PNG", b"PK\x03\x04": "ZIP", b"\xff\xd8\xff": "JPEG"}
dump = subprocess.run(["tshark", "-r", pcap, "-q", "-z", f"follow,tcp,raw,{stream}"],
                      capture_output=True, text=True).stdout
srv = bytes.fromhex("".join(l.strip() for l in dump.splitlines()
                            if l.startswith("\t") and re.fullmatch(r"[0-9a-f]+", l.strip())))
sep = srv.find(b"\r\n\r\n")                      # header/body boundary
assert sep != -1, "no CRLF CRLF found"
head, body = srv[:sep], srv[sep + 4:]
m = re.search(rb"content-length:\s*(\d+)", head, re.I)
want = int(m.group(1)) if m else None
kind = next((n for k, n in MAGIC.items() if body.startswith(k)), "UNKNOWN")
open(out, "wb").write(body)
print(f"boundary at offset {sep}; body starts at {sep + 4}")
print(f"magic: {kind}")
print(f"Content-Length {want} vs carved {len(body)} -> {'MATCH' if want == len(body) else 'MISMATCH'}")
print("sha256", hashlib.sha256(body).hexdigest())
```

```
$ python3 carve.py lab.pcap 0 out0.png
boundary at offset 96; body starts at 100
magic: PNG
Content-Length 8604 vs carved 8604 -> MATCH
sha256 d078985174694e07b082e0e15aa827587dccb4740fda32ed250c85a0ec8036f7
```

#### Step 5: Run the failed path, and verify by format

```
$ python3 carve.py lab.pcap 1 out1.png
boundary at offset 96; body starts at 100
magic: PNG
Content-Length 8604 vs carved 4100 -> MISMATCH
sha256 b9fe6080ae2d319ad1f5b40f8213c4774044c8fdaf7039a5f95d6ed7474a25a2
```

```bash
file out0.png out1.png; pngcheck out0.png out1.png; tail -c 12 out1.png | xxd
```

```
out0.png: PNG image data, 512 x 512, 8-bit/color RGBA, non-interlaced
out1.png: PNG image data, 512 x 512, 8-bit/color RGBA, non-interlaced
OK: out0.png (512x512, 32-bit RGB+alpha, non-interlaced, 99.2%).
out1.png  EOF while reading IDAT data
ERROR: out1.png
00000000: 43dc 59a5 c357 fcda 1ab9 530c            C.Y..W....S.
```

| Check | `out0.png` (intact) | `out1.png` (holed) | What it proves |
| --- | --- | --- | --- |
| `file` | PNG | **PNG** | Only that the *start* is right |
| Length vs `Content-Length` | 8604 = 8604 | 4100 ≠ 8604 | Bytes are missing, or not |
| `pngcheck` (format parse) | OK | **ERROR** | The whole structure is present |
| Last 12 bytes | not shown | no `IEND` | Not the PNG ending |
| `sha256` vs `src.png` | **equal** | different | Identical to the original (lab only) |

**Why `out1` is 4,100 bytes.** Three 1,400-byte segments arrived before the hole, and 3 × 1,400 − 100 header bytes = 4,100. This arithmetic is consistent with the follow output stopping at the gap `[Inference]`.

`file` approved a broken file. That kills the second misconception: a file that is recognized or opens is **not** thereby complete.

In a real CTF you have no `src.png` to hash against. There, your oracle is the Content-Length match plus a format parse, plus ideally a second independent extraction that gives the same hash.

### Faded Example

Same procedure, different server and format. This is a ZIP archive served with a different header set. Here is the first 0x78 bytes of the server's side of stream 0:

```
00000000: 4854 5450 2f31 2e31 2032 3030 204f 4b0d  HTTP/1.1 200 OK.
00000010: 0a53 6572 7665 723a 206e 6769 6e78 0d0a  .Server: nginx..
00000020: 436f 6e74 656e 742d 5479 7065 3a20 6170  Content-Type: ap
00000030: 706c 6963 6174 696f 6e2f 7a69 700d 0a43  plication/zip..C
00000040: 6f6e 7465 6e74 2d4c 656e 6774 683a 2039  ontent-Length: 9
00000050: 3034 380d 0a43 6f6e 6e65 6374 696f 6e3a  048..Connection:
00000060: 2063 6c6f 7365 0d0a 0d0a 504b 0304 0a00   close....PK....
00000070: 0000 0000 4305 855d 2030 3a36 0600 0000  ....C..] 0:6....
```

The whole server stream is **9,154** bytes. Fill in the blanks:

```python
sep  = srv.find(b"____")      # (a) which four bytes?
body = srv[____:]             # (b) start index
want = ____                   # (c) from the header text
assert len(body) == want      # (d) what must len(body) be, given 9154 total?
assert body[:4] == bytes.fromhex("____")   # (e) magic
# (f) which command parses the format, and what does a pass look like?
```

> [!question] Faded Step  
> Complete (a) to (f) from the dump. Then say what `sep` equals as a number.

> [!check]- Answer & Why
>
> - **(a)** `b"\r\n\r\n"`. In hex it is `0d0a 0d0a`, and in the dump it sits at `0x66`, which is 102.
> - **(b)** `sep + 4`, which is **106**. The `PK` starts at `0x6a`, and 0x6a = 106.
> - **(c)** `9048`. The header text spans two dump rows, `Content-Length: 9` then `048`.
> - **(d)** 9154 − 106 = **9048**, matching (c). Always do this subtraction before opening the file.
> - **(e)** `504b0304`, the ZIP magic.
> - **(f)** `unzip -t out.zip`, a format parse that reads every member. A pass ends with "No errors detected in compressed data".
>
> In my observed run, `carve.py lab2.pcap 0 out2.zip` printed `boundary at offset 102; body starts at 106`, `magic: ZIP`, and `Content-Length 9048 vs carved 9048 -> MATCH`. `unzip -t` passed, and the carved hash equaled the source ZIP's hash.
>
> The offset moved from 100 for the PNG to 106 here (the ZIP response used different headers). A hard-coded offset would have corrupted this file.

### Boundary Conditions & Failure Modes

- **Truncation or holes.** The stream is missing bytes. Symptoms: Content-Length mismatch, a parse error, and `file` still happily naming the format. Fix: look for the missing segment before blaming your script. A carve cannot restore bytes that were never captured.
- **Wrong end of the headers.** `find` takes the *first* `\r\n\r\n`. Using the last occurrence, or searching for the magic bytes alone, can cut inside the file or at an embedded copy.
- **No `Content-Length`.** `chunked` responses interleave size lines with data, so slicing at the boundary leaves those size lines inside your "file". `gzip`-encoded bodies carry compressed bytes, so the magic you expect is not at the boundary. This script handles neither. In both cases `carve.py` misreports, and your first signal is `magic: UNKNOWN`.
- **Uploads and multipart bodies.** `A Wireshark Q&A thread about an HTTP upload of an image reports that Export Objects returned the whole POST body including multipart boundary text, and that trimming the leading text lines up to the PNG signature produced the correct image.` That is a **second** boundary inside the body. `[Unverified]`: I did not re-run that capture. [wireshark](https://osqa-ask.wireshark.org/questions/48309/extract-file-included-in-http-upload)
- **Parse success is not "no extra bytes".** A parser accepting the image does not mean the file holds nothing else. `A write-up of a 2023 CTF challenge, "Some Traffic", carved a PNG by deleting the leading header lines, and an analysis tool then flagged two bytes of data after the image's end marker.` A correct cut can still contain data the sender appended. `[Unverified]`: not re-run here. [gitbook](https://woyag.gitbook.io/blog/ctfs/2023/thefewchosen/2023-07-29-some-traffic)
- **Timebox trigger.** If the carved file fails to parse twice, stop editing offsets. Compare byte counts with `Content-Length` and re-triage.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timebox 10 minutes, no `carve.py` in front of you)
>
> 1. Make a ZIP of any two files and build a lab capture with `mklab.py <zip> application/zip lab2.pcap`.
> 2. Using only tshark and shell or Python, state the boundary offset and the declared length for stream 0.
> 3. Carve stream 0, then prove it intact in two independent ways.
> 4. Do the same for stream 1 and write a one-sentence verdict.

> [!check]- Answer & Why  
> **Sequence.**
>
> - `tshark -r lab2.pcap -q -z conv,tcp` to list the streams.
> - `tshark -r lab2.pcap -q -z follow,tcp,raw,0` to get the stream bytes (server lines are the TAB-indented hex).
> - Decode with `xxd -r -p`.
> - Find the first `0d0a0d0a`.
> - Read `Content-Length`.
> - Slice from `sep + 4` and write it in binary mode.
>
> **Proof for stream 0.**
>
> - `len(body) == Content-Length`.
> - `unzip -t` reports no errors.
> - `sha256sum` against your source ZIP matches. This is lab-only, since a real capture gives you no original.
>
> **Reference values (mine, from a zip of `hello` and `seq 1 4000`; yours will differ because ZIP embeds timestamps):**
>
> 
>
```
boundary at offset 102; body starts at 106
magic: ZIP
Content-Length 9048 vs carved 9048 -> MATCH
```
>
> `unzip -t` ended with "No errors detected in compressed data of out2.zip", and the carved hash equaled `bundle.zip`'s.
>
> **Verdict for stream 1.** The reference run printed `Content-Length 9048 vs carved 4094 -> MISMATCH`. `unzip` said it cannot find the zipfile directory. Why: a ZIP keeps its member index at the **end**, so a stream cut short loses exactly the part `unzip` reads first. Verdict: truncated, not carvable without recapture.
>
> **Re-triage trigger:** if stream 0 fails to parse twice, compare byte counts before touching offsets again.

> [!question] Transfer: a case you have not seen  
> From the Wireshark Q&A thread above: Export Objects on an HTTP **upload** gave a file whose first lines are text, followed later by `%PNG`. Without the original image:
>
> 1. How many boundaries exist between the stream start and the image bytes?
> 2. Name the evidence that tells you where the image starts.
> 3. Which integrity checks could you use?

> [!check]- Answer & Why
>
> 1. **Two.** The first is the HTTP header/body boundary (`0d0a0d0a`). The second is inside the body, where the multipart section has its own header lines and its own blank line before the file bytes. The exporter returned the body, so the multipart header lines are still in front of the image. That is exactly the text the thread says to trim.
> 2. The PNG magic `89 50 4e 47 0d 0a 1a 0a` is the start of the image, but only once you confirm it comes immediately after a blank line in the multipart part headers. A match elsewhere in a binary body could be a coincidence.
> 3. With no original to hash, use a format parse (`pngcheck`, or any decoder that reads the whole file) and any length the headers declare. The multipart part's own length is not reliably given there, so the HTTP `Content-Length` covers the whole body, not just the image. That makes the format parse the stronger check here.
>
> The invariant is unchanged: find the first boundary, then verify by structure. What changes is that a nested body means repeating the step.

### Retention Anchors

**Decision triggers**

- Export gave fewer files than there were big server-to-client streams → carve the missing stream.
- Stream bytes begin with `HTTP/` instead of magic → cut at the first `0d0a0d0a`, never at a guessed offset.
- Anything touching the carve → compare `len(body)` to `Content-Length` before opening the file.

**Invariants**

- The body starts at `sep + 4`.
- The declared length must equal the carved length.
- A format **parse** proves completeness. `file` proves only that the start is right.

**Error traps**

- Trusting `file` or an image viewer as proof of completeness (observed: `file` accepted a holed PNG).
- Hard-coding an offset from a previous capture (100 for the PNG, 106 for the ZIP).
- Searching for the last `\r\n\r\n` instead of the first.
- Forgetting `chunked` and `gzip` bodies, which make the slice at the boundary wrong.
- Editing offsets a third time instead of checking byte counts, which is the stop-and-re-triage trigger.

## FTP, Telnet, and mail credentials

## FTP, Telnet, and mail credentials

### Advance Organizer

**Where you are.** Chapter 4, unit 3 of 4. Last unit you pulled objects out of HTTP using headers and `Content-Length`. FTP, Telnet and mail are older cleartext protocols that put logins on the wire as ordinary bytes, so the same read-the-stream skill finds usernames and passwords.

**Two refreshers.**

- (ch03.it02) `tshark -z follow,tcp,ascii,N` glues one TCP stream's segments back together in sequence-number order.
- (ch00.it02) Base64 writes bytes as printable text with no key, so it hides nothing.

**Problem solved.** One login or transfer can span several TCP streams, or hundreds of one-byte packets, so following a single stream can miss what you want.

| New idea | Meaning |
| --- | --- |
| FTP control vs data channel | Commands travel on one TCP connection. File bytes travel on a second one, and the server announces its port with `PASV`. |
| Telnet per-keystroke packets | One typed character is often one packet. "Lines" only exist after you join them. |
| Base64 mail auth | SMTP/POP3 login values are Base64 text you must decode. |

**Timebox: 25 min** for a novice: 5 orient, 10 FTP, 5 Telnet, 5 mail.  
**Stop and re-triage if:** you have a username and password but no file bytes after 10 minutes. Look for the data connection on a high port named in the `PASV` reply.

### Lab Setup and Evidence Status

Base image: the pinned Debian/Kali capture lab from ch00. Everything here is free software.

```bash
sudo apt-get install -y tshark
tshark --version | head -1
tshark -G fields | awk -F'\t' '$3==''ftp.passive.port''||$3=="telnet.data"||$3==''smtp.auth.username''{print $3}'
```

- `[Verified]` on Ubuntu 24.04.5, the only image I could run: `TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).` All three field names exist there.
- `[Unverified]` on Debian/Kali: write down your version line. If it is older than 4.0, rerun the field check before trusting any filter below.
- My sandbox could not reach the capture hosts. I therefore claim no output from these captures except where marked `[Verified: source]`. Wherever you see **RECORD**, run the command and write your observed output in your lab log. That log is your evidence.

| Artifact (pinned at authoring) | What the listing says | Status |
| --- | --- | --- |
| `iseries.cap`, Wireshark wiki SampleCaptures | FTP and Telnet traffic between two AS/400 LPARs, stored as an IBM iSeries communications trace | Listing `[Verified]`. Passive vs active mode `[Unverified]`. |
| `telnet-cooked.pcap`, `telnet-raw.pcap`, same wiki | Cooked is a per-line Telnet session; raw is a per-character one | Listing `[Verified]`. Whether either contains a login `[Unverified]`. |
| The Ultimate PCAP `v20260710`, weberblog.net | Includes FTP with and without AUTH TLS, clear-text SMTP on port 25, SMTP with STARTTLS on 587 and implicit TLS on 465, and Telnet over IPv6 | Listing `[Verified]`. Whether the port-25 session has AUTH `[Unverified]`. [Find everything you need to learn and troubleshoot Wireshark +2](https://wireshark.org/resources) |

Treat each file as read-only evidence. Hash it first with `sha256sum FILE` and record the hash (**RECORD**).

> [!question] Entry Prediction  
> You follow the FTP stream that shows `USER`, `PASS`, `RETR report.zip` and `226 Transfer complete`. The output is only readable text and no zip bytes appear. Where are the file's bytes, and which packet tells you how to find them?
>
> > [!check]- Answer & Why  
> > The bytes are in a different TCP connection. The `227` reply to `PASV` carries the server's IP and a port, and the file travels to that port. The `226` line on the control connection only reports that the transfer finished, so a design that keeps commands apart from data lets the control connection stay readable while the bulk data flows elsewhere.

### Concrete-to-Abstract Model

**Concrete: the FTP port arithmetic.** After `PASV`, the server replies `227` followed by six comma-separated numbers. The first four are the IP address and the last two are `p1,p2`. The port is `p1 × 256 + p2`. A port is 16 bits, which is two bytes, so `p1` is the high byte and `p2` the low byte. `[Verified]` arithmetic: `python3 -c "print(195*256+80)"` printed `50000`. The inputs are illustrative, not from a capture.

**Representational.**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 250" width="100%" role="img" aria-label="FTP passive mode: two TCP streams between client and server (svg_diagram)" font-family="sans-serif" font-size="13">  
<title>FTP passive mode: two TCP streams (svg_diagram)</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="10" y="20" width="110" height="190" rx="6" />  
<rect x="560" y="20" width="110" height="190" rx="6" />  
<line x1="120" y1="70" x2="560" y2="70" />  
<line x1="120" y1="160" x2="560" y2="160" stroke-dasharray="6 4" />  
</g>  
<g fill="currentColor">  
<text x="65" y="120" text-anchor="middle">Client</text>  
<text x="615" y="120" text-anchor="middle">Server</text>  
<text x="340" y="52" text-anchor="middle">Stream A, server port 21 (control)</text>  
<text x="340" y="90" text-anchor="middle">USER, PASS, PASV, RETR, 227 (...p1,p2), 226</text>  
<text x="340" y="142" text-anchor="middle">Stream B, server port = p1 x 256 + p2 (data)</text>  
<text x="340" y="180" text-anchor="middle">file bytes, mostly one direction</text>  
<text x="340" y="232" text-anchor="middle">The 227 reply inside A names the port of B</text>  
</g>  
</svg>

**Abstract invariant.** A protocol conversation is not one TCP stream. The stream holding the secret or file is the one the protocol assigns it to, and the packet naming that stream lives in a different stream.

**Telnet.** Many clients send each keypress immediately, and the server echoes it back. A forum poster capturing PuTTY to Cisco IOS saw doubled characters when both directions were shown `[Verified: archived post]`. So read one direction at a time. Servers normally do not echo a typed password `[Inference]`; you will test it by comparing directions. [wireshark](https://osqa-ask.wireshark.org/questions/23778/how-to-capture-telnet-traffic-in-cooked-per-line-mode)

**Mail.** SMTP `AUTH LOGIN` has the server send two challenges, `334 VXNlcm5hbWU6` and `334 UGFzc3dvcmQ6`. `[Verified]` with `base64.b64decode`: these decode to `Username:` and `Password:`. The client's next line after each is the Base64 of the value. `AUTH PLAIN` sends one blob that usually decodes to NUL, username, NUL, password.

### Worked → Faded Practice + Misconception Repair

**Worked example A: FTP (decision at each step).**

```bash
CAP=iseries.cap     # or the FTP IPv4 section of The-Ultimate-PCAP.pcapng (gunzip -k first)
sha256sum "$CAP"                                                          # RECORD
tshark -r "$CAP" -q -z io,phs | grep -iE 'ftp|telnet|smtp|pop'            # RECORD
tshark -r "$CAP" -Y 'ftp.request.command == "USER" || ftp.request.command == "PASS"' \
  -T fields -e tcp.stream -e ftp.request.command -e ftp.request.arg       # RECORD
tshark -r "$CAP" -Y 'ftp.passive.port' -T fields \
  -e tcp.stream -e ftp.passive.ip -e ftp.passive.port                     # RECORD
python3 cred_extract.py ftp "$CAP" --out out                              # RECORD
file out/*.bin; sha256sum out/*.bin                                       # RECORD
```

1. **Hierarchy.** Seeing `ftp-data` next to `ftp` suggests Wireshark saw a `PASV` reply and labelled the second connection `[Inference]`. Rejected: scrolling the packet list.
2. **Credentials.** The first column of the `USER`/`PASS` rows names the control stream.
3. **Data port.** No rows from `ftp.passive.port` means active mode, no transfer, or a non-standard setup. Re-triage there. Rejected: assuming port 20 or 21, because passive data goes to the announced port.
4. **Data stream.** The script finds the stream with a SYN (without ACK) to that port. This is the ch03.it01 handshake flag test.
5. **Bytes.** The script rebuilds the data from `tcp.seq_raw` offsets, skips retransmitted overlap and counts gaps (ch03.it02). Rejected: `follow,tcp,ascii` on the data stream, which turns binary into noise.
6. **Check.** `file` reads the magic bytes and `sha256sum` records integrity.

**Failed path (kill this hypothesis).** *"The file crossed port 21."* Run `tshark -r "$CAP" -q -z follow,tcp,ascii,<control stream>`. You will see commands and replies with no file bytes, and the `227` port is not 21.

**Worked example B: Telnet (`[Verified: source]`).**

- `tshark -r telnet-cooked.pcap -T fields -e tcp.stream | sort -n | uniq` printed a single stream, `0`. [wireshark](https://ask.wireshark.org/answers/20427/revisions)
- Following it in hex with `-z follow,tcp,hex,0 -q` gave Node 0 `192.168.0.2:1550`, Node 1 `192.168.0.1:23`, and a first line starting `ff fd 03 ff fb 18`. [wireshark](https://ask.wireshark.org/answers/20427/revisions)
- Use hex, not ASCII, because `0xff` is not printable. It begins option negotiation (a command, not text).
- Node 1 holds port 23, the server.

```bash
python3 cred_extract.py telnet telnet-raw.pcap      # RECORD
python3 cred_extract.py telnet telnet-cooked.pcap   # RECORD
```

The last lines read `N client->server packets carried M bytes`. Per-character mode should make `M` close to `N`, and per-line mode should make `M` much larger `[Inference]`. If your capture has no login prompt, point the script at the Ultimate PCAP Telnet session (`--port 23`).

**`cred_extract.py`** (`[Verified]` it compiles, and the reassembler passed a toy-bytes test in the sandbox; end-to-end on real captures is `[Unverified]`):

```python
#!/usr/bin/env python3
"""cred_extract.py - read-only helper for CTF 05, ch04.it03.
Usage:
  python3 cred_extract.py ftp    CAPTURE [--out DIR]
  python3 cred_extract.py telnet CAPTURE [--port 23]
  python3 cred_extract.py mail   CAPTURE [--port 25]
Needs tshark 4.2.x on PATH and Python 3.8+. Never writes beside the capture."""
import argparse, base64, binascii, hashlib, pathlib, subprocess, sys

def rows(pcap, dfilter, *names):
    cmd = ["tshark", "-r", pcap, "-Y", dfilter, "-T", "fields"]
    for n in names:
        cmd += ["-e", n]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.exit("tshark failed: " + res.stderr.strip())
    return [ln.split("\t") for ln in res.stdout.splitlines()]

def to_bytes(hexstr):
    return bytes.fromhex(hexstr.replace(":", ""))

def reassemble(segments):
    """segments: [(raw_seq, bytes)]. Returns (data, gap_count)."""
    if not segments:
        return b"", 0
    base = segments[0][0]
    fixed = []
    for seq, b in segments:
        off = (seq - base) % 2**32
        if off >= 2**31:               # arrived before the first segment we saw
            off -= 2**32
        fixed.append((off, b))
    fixed.sort(key=lambda t: t[0])
    out, expected, gaps = bytearray(), fixed[0][0], 0
    for off, b in fixed:
        if off > expected:             # bytes missing: count it, never pad silently
            gaps += 1
            expected = off
        skip = expected - off          # overlap with bytes already held = retransmission
        if skip < len(b):
            out += b[skip:]
            expected = off + len(b)
    return bytes(out), gaps

def try_b64(token):
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None
    ok = len(raw) >= 3 and any(raw) and all(32 <= c < 127 or c == 0 for c in raw)
    return raw if ok else None

def cmd_ftp(pcap, outdir):
    ctl = rows(pcap, " || ".join('ftp.request.command == "%s"' % c
               for c in ("USER", "PASS", "PASV", "RETR", "STOR")),
               "frame.number", "tcp.stream", "ftp.request.command", "ftp.request.arg")
    print("== control channel (frame, stream, command, argument)")
    for r in ctl:
        print(*r, sep="\t")
    pas = rows(pcap, "ftp.passive.port", "frame.number", "tcp.stream",
               "ftp.passive.ip", "ftp.passive.port")
    print("== PASV replies (frame, control stream, ip, data port)")
    for r in pas:
        print(*r, sep="\t")
    outdir = pathlib.Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for _, _, _, port in pas:
        syns = rows(pcap, "tcp.port == %s && tcp.flags.syn == 1 && tcp.flags.ack == 0" % port,
                    "tcp.stream")
        for (stream,) in syns:
            segs = rows(pcap, "tcp.stream == %s && tcp.len > 0" % stream,
                        "tcp.srcport", "tcp.seq_raw", "tcp.payload")
            by_dir = {}
            for sp, seq, hx in segs:
                by_dir.setdefault(sp, []).append((int(seq), to_bytes(hx)))
            if not by_dir:
                print("stream", stream, "port", port, ": no payload bytes")
                continue
            best = max(by_dir, key=lambda k: sum(len(b) for _, b in by_dir[k]))
            data, gaps = reassemble(by_dir[best])
            path = outdir / ("ftp_stream%s_port%s.bin" % (stream, port))
            path.write_bytes(data)
            print("== data stream %s, sender port %s: %d bytes, %d gaps, sha256 %s"
                  % (stream, best, len(data), gaps, hashlib.sha256(data).hexdigest()))
            print("   first 16 bytes:", data[:16].hex(), "->", path)

def cmd_telnet(pcap, port):
    segs = rows(pcap, "tcp.dstport == %d && tcp.len > 0" % port, "frame.number", "tcp.payload")
    kept, total = [], 0
    for fr, hx in segs:
        b = to_bytes(hx)
        total += len(b)
        tag = "IAC" if b[:1] == b"\xff" else "data"
        print(fr, len(b), tag, repr(b))
        if tag == "data":
            kept.append(b)
    print("%d client->server packets carried %d bytes" % (len(segs), total))
    print("typed (IAC-led packets dropped):", repr(b"".join(kept)))

def cmd_mail(pcap, port):
    segs = rows(pcap, "tcp.dstport == %d && tcp.len > 0" % port, "frame.number", "tcp.payload")
    for fr, hx in segs:
        for line in to_bytes(hx).split(b"\r\n"):
            toks = line.split()
            if not toks:
                continue
            raw = try_b64(toks[-1].decode("ascii", "replace"))
            if raw is not None:
                print(fr, repr(line[:60]), "->", repr(raw))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("ftp", "telnet", "mail"))
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int)
    ap.add_argument("--out", default="out")
    a = ap.parse_args()
    if a.mode == "ftp":
        cmd_ftp(a.pcap, a.out)
    elif a.mode == "telnet":
        cmd_telnet(a.pcap, a.port or 23)
    else:
        cmd_mail(a.pcap, a.port or 25)
```

The mail mode treats the last word of each client line as a Base64 candidate and keeps it only if the decoded bytes are printable or NUL. A hostname can pass by chance `[Inference]`, so read the frame context. Run `python3 cred_extract.py mail CAP --port 25` on the Ultimate PCAP (**RECORD**).

**Faded steps.**

> [!question] Faded step 1 (FTP port)  
> The server's `227` reply ends in `...,156,64)`, or you need to tell a colleague that data port 40000 corresponds to which `p1,p2`. Compute both directions: what is the port for `156,64`, and what are `p1,p2` for 40000?
>
> > [!check]- Answer & Why  
> > `156 × 256 + 64 = 40000`, so the data port is 40000. In reverse, `divmod(40000, 256)` gives `(156, 64)`. Division by 256 splits the 16-bit port back into its high and low byte, and the quotient is `p1` and the remainder is `p2`.

> [!question] Faded step 2 (mail)  
> In an SMTP capture the server sends `334 VXNlcm5hbWU6`, the client replies with one Base64 line, the server sends `334 UGFzc3dvcmQ6`, and the client replies with another. What do the two server lines decode to, and which client line holds the password?
>
> > [!check]- Answer & Why  
> > `VXNlcm5hbWU6` is `Username:` and `UGFzc3dvcmQ6` is `Password:` (`[Verified]`). The client line right after the second challenge holds the Base64 password, because each challenge is answered by the next client line. Decode it with `base64.b64decode`, since Base64 is reversible without a key.

**Misconception repair.**

| Wrong belief | Evidence that kills it | Correction |
| --- | --- | --- |
| "FTP sends the file over port 21." | The `PASV` reply names a different port, and the port-21 stream shows no file bytes. | Port 21 carries commands. The announced high port carries the data. |
| "Telnet text appears as whole lines in the packet list." | In raw mode the script's `M` is close to `N`, and a both-direction follow shows doubled characters. | Keystrokes are often one packet each. Filter one direction and join the bytes. |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (causal)  
> Why can following the FTP control stream, however carefully, never give you a transferred file? Name the packet that tells you where to look instead.
>
> > [!check]- Answer & Why  
> > The file bytes are sent on a separate TCP connection, so they never appear in the control stream's sequence numbers. The `227` reply to `PASV` carries the IP and `p1,p2` of that connection, and the port is `p1 × 256 + p2`. Sequence numbers only order bytes within one stream, so no amount of reassembly can merge two streams.

> [!question] Exit Check 2 (novel application, timed)  
> A capture has one long one-way stream to port 51234 and a short stream to port 21. Filtering `ftp.passive.port` returns nothing, and `-z io,phs` shows no `ftp-data`. In 90 seconds, write (a) the display filter that lists the SYNs opening the connections to port 51234, and (b) your hypothesis for why Wireshark never labelled the data, with the next command you would run.
>
> > [!check]- Answer & Why  
> > (a) `tcp.port == 51234 && tcp.flags.syn == 1 && tcp.flags.ack == 0`. Confirm with a hit count, since one SYN means one stream. (b) Possible explanations `[Inference]`:
> >
> > - The `PASV` reply was missing, for example because the capture began after the control login.
> > - FTP ran on an unexpected port, so the `ftp.*` fields stay empty.
> >
> > Next, run the first-bytes check on the long stream (`follow,tcp,hex` or the script's first-16-bytes output) and compare the magic bytes with `file`. Look for the control connection's credentials in the port-21 stream. Time check: if either step takes more than 5 minutes, stop and re-triage.

> [!question] Exit Check 3 (timed recall)  
> From memory, in under 60 seconds: write the display filter for client-to-server Telnet packets that carry data, and the one-line filter that finds SMTP `AUTH` commands.
>
> > [!check]- Answer & Why  
> > `tcp.dstport == 23 && tcp.len > 0` and `smtp.req.command == "AUTH"`. Both depend only on field names verified on tshark 4.2.2. Test each by hit count against the unfiltered packet count. A count of zero means a different port or version, so check `tshark -G fields` first.

### Retention Anchors

- **Primitives.**
  - Control stream = commands and replies.
  - `227 (a,b,c,d,p1,p2)` gives data port = `p1 × 256 + p2`.
  - Telnet: read one direction, drop `0xff`-led packets, and join the bytes.
  - Mail: `334` challenges decode to `Username:` and `Password:`. `AUTH PLAIN` decodes to NUL, user, NUL, password.
- **Causal edges.**
  - Two connections mean two sets of sequence numbers.
  - The data stream's SYN lets you find it.
  - Retransmission overlap is skipped because sequence numbers are byte offsets.
  - Echo is why a both-direction Telnet follow doubles characters.
- **Boundary conditions.**
  - Active mode swaps roles: the `PORT` command names the client's port and the server connects out.
  - Tshark picks dissectors by port number, so a non-standard port leaves `ftp.*` and `smtp.*` empty. Fall back to stream ranking and the first-bytes check. [pypi](https://pypi.org/project/CredSLayer/)
  - Ports 465 and 587 in the Ultimate PCAP use TLS (`[Verified]` listing), so no cleartext credentials there.
  - `[Unverified]` until you record them: PASV vs active in `iseries.cap`, login content in the Telnet files, and AUTH in the port-25 session.
- **Next unit (ch04.it04):** a timed drill of exporting, carving and checking.

## Timed drill: export, carve, verify

## Timed drill: export, carve, verify

### Advance Organizer

**Goal.** On an unseen capture, in 15 minutes or less:

1. Say which protocol carried a file.
2. Get the file out with commands you type from memory.
3. Prove the file is intact before you submit anything.

**Three terms, defined once:**

- An **object** is a whole file or message that the tool stitches back together from many packets.
- **Carving** means cutting the bytes of one TCP stream out yourself, because the exporter did not.
- An **oracle** is a known-good value to compare against. It can be a published hash, a magic-byte signature, or a flag format.

**Refreshers.**

- *ch04.it02:* you can follow a stream, cut its bytes out, and check the magic bytes.
- *ch04.it03:* FTP uses a control channel (USER, PASS, RETR commands) and a separate data channel (the PASV port) that carries the file bytes.

**Spiral links.**

- *ch04.it01:* HTTP object export is the first stop, not the only stop.
- *ch03.it04:* find the stream, follow it, decode it. Carving reuses that loop.

**Applies when** triage points at a cleartext protocol moving bytes. **Does not apply when** the bulk of the bytes sit in a flow you cannot read (see Boundary Conditions).

**Lab pin and artifacts**

| Item | Value |
| --- | --- |
| Base image | Kali rolling, or Debian 12 |
| Packages | `tshark` (Wireshark 4.x; ≥ 4.0.0 is needed for FTP-data export), `python3` (stdlib only), `file`, `coreutils` (`sha256sum`), `unzip` |
| Artifact set | Unit 42 "Wireshark Tutorial: Exporting Objects From a Pcap" by Brad Duncan (published 2024-03-01, first published 2019). Five pcaps in `Wireshark-tutorial-extracting-objects-5-pcaps.zip` at `github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials`, ZIP password `infected` |
| Tool version context | Unit 42 asks for Wireshark 3.6.2 or later and shows version 4.2.2 |
| Pcap pin | I did not fetch the pcaps, so I cannot give you their hashes. Run `sha256sum` on first download and keep that value as your pin. |
| Handling | These pcaps carry live Windows malware. Analyse on Linux, never execute anything, and save carved files as `.bin`. [paloaltonetworks](https://unit42.paloaltonetworks.com/?p=98978) |

**Honesty about outputs.** I could not run a lab while writing this. Output marked **Published** is from Unit 42, who ran Wireshark 4.2.2 on Xubuntu. Output marked **[Unverified]** is what the command should print. Your real pass test is always the hash or format check, not my prediction.

**Clock for the drill (15 min)**

| Minute | Do | Gate |
| --- | --- | --- |
| 0–2 | Pin, triage, write the one-sentence verdict | Verdict names a protocol |
| 2–5 | Control channel or object list | **Stop and re-triage** if no HTTP or FTP objects are found by minute 5. Go back to the protocol hierarchy and look for an encrypted or tunnelled flow. |
| 5–10 | Export, then reconcile the count | Exporter count equals what the traffic promised |
| 10–13 | Verify against the pass condition you wrote | All checks pass |
| 13–15 | Write the verdict and evidence | Hash recorded |

A first pass through the worked example below will take a novice 25–30 minutes. The 15-minute target is for the drill itself.

---

> [!question] Entry Prediction  
> You run an HTTP object export on a capture and the output folder is empty. A teammate says, "No files in this capture." Name two separate ways that conclusion can be wrong.

> [!check]- Answer & Why
>
> 1. **Wrong protocol.** The HTTP exporter only rebuilds files that travelled over HTTP. A file sent over FTP or SMB is invisible to it.
> 2. **Exporter coverage is incomplete even for the right protocol.** In the capture below, Wireshark's FTP-data export listed the HTML files but not five executables that the same session had retrieved.
>
> An empty export is evidence about the exporter, not about the capture.

---

### Conceptual Why + Worked Example

**Why the steps work.** A pcap stores packets, not files. An exporter is a program that knows how one protocol frames a file, so it only helps where the protocol is recognised and the transfer looks the way it expects. Carving works for any cleartext transfer because the bytes of a file are the payload of one TCP stream. If you can pick the stream, you can rebuild the file. Verification matters because both paths can silently give you a truncated or wrong object.

**Artifact:** `Wireshark-tutorial-extracting-objects-from-a-pcap-5-of-5.pcap`. Published description: a Windows host retrieves executables from an FTP server and sends stolen data back to the same server.

#### Step 0: Pin (read-only evidence)

```bash
# Kali rolling / Debian 12; unzip, coreutils
unzip -P infected Wireshark-tutorial-extracting-objects-5-pcaps.zip
P=Wireshark-tutorial-extracting-objects-from-a-pcap-5-of-5.pcap
sha256sum "$P" | tee pcap5.sha256
chmod a-w Wireshark-tutorial-extracting-objects-from-a-pcap-*.pcap
```

Output: none captured. The digest is yours to save. If `unzip` rejects the archive's compression method, try `7z x -pinfected` from `p7zip-full` **[Unverified which the archive needs]**.

#### Step 1: Triage and write the verdict (minutes 0–2)

```bash
capinfos "$P"
tshark -r "$P" -q -z io,phs
tshark -r "$P" -q -z conv,tcp
```

**[Unverified]:** FTP should appear in the protocol hierarchy. The conversation table should show a long-lived control connection plus several shorter data connections.

**Verdict written down:** "FTP session. Files move on data connections opened by commands on the control channel. Look at the FTP commands, then the data streams."

---

#### Step 2: Read the control channel (minutes 2–5)

```bash
tshark -r "$P" -Y 'ftp.request.command or (ftp-data and tcp.seq eq 1)'
```

**Published** (Unit 42 used this filter):

- USER and PASS lines appear.
- RETR requests follow for `q.exe`, `w.exe`, `e.exe`, `r.exe` and `t.exe`.
- STOR requests then send HTML log files back roughly every 18 seconds.

**Decision.**

- `ftp.request.command` puts the commands on screen.
- `tcp.seq eq 1` is the relative sequence number of a stream's first data byte, so it keeps one row per data connection.
- **Rejected:** scrolling the whole capture, which is slow.
- **Rejected:** `ftp` alone, which shows replies you do not need yet.

**Expectation recorded:** 5 executables retrieved, plus HTML uploads.

#### Step 3: The naive path, and why it fails (minutes 5–8)

```bash
mkdir -p out_http out_ftp
tshark -r "$P" -q --export-objects http,out_http
tshark -r "$P" -q --export-objects ftp-data,out_ftp
ls -l out_http out_ftp
```

Run `tshark --export-objects help` first and use the exact protocol name it prints.

**Published (GUI equivalent):** the FTP-data object list holds the HTML files but **none of the five `.exe` files**. Unit 42 does not say why. **[Unverified]:** tshark should list the same.

**Reconcile.** Step 2 promised 5 executables. The exporter delivered 0. That gap is the signal to carve.

**Wrong hypothesis killed.** "No HTTP objects means no files" is false here, because the files moved over FTP. "The exporter gave me files, so I have all the files" is also false.

---

#### Step 4: Find the data streams (minutes 8–9)

```bash
tshark -r "$P" -Y 'ftp-data.command contains ".exe" and tcp.seq eq 1' \
  -T fields -E separator='|' -e tcp.stream -e ftp-data.command
```

**Published:** one data stream per `.exe`. The Info column of the first result reads `(SIZE q.exe)`, so the command text is **not always RETR**. Match the filename, not the verb. **[Unverified]:** 5 rows. Stream numbers are not published.

#### Step 5a: Write the pass condition BEFORE running anything (minute 9)

```text
ACCEPT each file only if ALL hold:
 1. first two bytes are 4d 5a ("MZ", the Windows executable signature)
 2. `file` output begins "PE32 executable"
 3. sha256 equals the published value for that filename
 4. 5 files carved = 5 RETR commands seen
Otherwise: not accepted; re-triage.
```

In a real CTF, check 3 usually has no published value. Replace it with a format parse or the flag-format check, and keep the rest.

#### Step 5b: Carve and verify with a script (minutes 9–13)

```python
#!/usr/bin/env python3
# carve_ftp_exe.py - Debian 12 / Kali rolling; python3 stdlib + tshark (Wireshark >= 4.0.0)
import hashlib, os, re, subprocess, sys

pcap = sys.argv[1]
OUT = "out_carve"
os.makedirs(OUT, exist_ok=True)

# Published SHA-256 values (Unit 42, Table 3). The oracle for THIS lab only.
EXPECTED = {
    "q.exe": "ca34b0926cdc3242bbfad1c4a0b42cc2750d90db9a272d92cfb6cb7034d2a3bd",
    "w.exe": "08eb941447078ef2c6ad8d91bb2f52256c09657ecd3d5344023edccf7291e9fc",
    "e.exe": "32e1b3732cd779af1bf7730d0ec8a7a87a084319f6a0870dc7362a15ddbd3199",
    "r.exe": "4ebd58007ee933a0a8348aee2922904a7110b7fb6a316b1c7fb2c6677e613884",
    "t.exe": "10ce4b79180a2ddd924fdc95951d968191af2ee3b7dfc96dd6a5714dbeae613a",
}

def tshark(*args):
    return subprocess.run(["tshark", "-r", pcap, *args],
                          check=True, capture_output=True, text=True).stdout

# 1. Which TCP streams are FTP data connections for .exe files?
streams = {}
for row in tshark("-Y", 'ftp-data.command contains ".exe" and tcp.seq eq 1',
                  "-T", "fields", "-E", "separator=|",
                  "-e", "tcp.stream", "-e", "ftp-data.command").splitlines():
    idx, _, cmd = row.partition("|")
    m = re.search(r"[A-Za-z0-9_.-]+\.exe", cmd)   # filename only: no slashes, no path tricks
    if idx and m:
        streams[idx] = m.group(0)

# 2. Raw hex of one stream -> bytes
def carve(stream):
    out = tshark("-q", "-z", f"follow,tcp,raw,{stream}")
    side = {0: bytearray(), 1: bytearray()}
    for line in out.splitlines():
        text = line.strip()
        if text and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", text):   # skip header lines
            side[1 if line.startswith("\t") else 0] += bytes.fromhex(text)
    return bytes(max(side.values(), key=len))   # a download flows one way: keep the bigger side

# 3. Carve, save as .bin, test the pass condition
bad = 0
print(f"{'name':8} {'bytes':>9} {'MZ':3} sha256")
for idx, name in sorted(streams.items(), key=lambda kv: int(kv[0])):
    data = carve(idx)
    ok_magic = data[:2] == b"MZ"
    ok_hash = EXPECTED.get(name) == hashlib.sha256(data).hexdigest()
    with open(os.path.join(OUT, name + ".bin"), "wb") as f:
        f.write(data)
    print(f"{name:8} {len(data):>9} {'yes' if ok_magic else 'NO':3} {'MATCH' if ok_hash else 'MISMATCH'}")
    bad += not (ok_magic and ok_hash)
sys.exit(1 if bad or len(streams) != 5 else 0)
```

```bash
python3 carve_ftp_exe.py "$P''; echo ''exit=$?"
file out_carve/*.bin
```

**[Unverified]:** five rows with `MZ yes` and `MATCH`, then `exit=0`. Byte counts are not published, so I give none.

**Published `file` result for `q.exe`:** `PE32 executable (GUI) Intel 80386, for MS Windows`. Newer `file` releases may word this differently **[Inference]**, so test for the prefix "PE32 executable".

**Alternatives rejected.**

- GUI Follow Stream, then Save As (Unit 42's method). It works, but it is not repeatable under a clock.
- Trusting the exporter list. It missed the executables.
- Hashing only. A hash with no published value tells you nothing.

#### Representational view: the decision

```mermaid
flowchart TD
  A["Pin: sha256sum pcap, read-only"] --> B["Triage: protocol hierarchy + conversations"]
  B --> C{"Which readable protocol carries bytes?"}
  C -->|"HTTP"| D["export-objects http"]
  C -->|"SMB or mail"| E["export-objects smb or imf"]
  C -->|"FTP"| F["export-objects ftp-data, then reconcile with control channel"]
  C -->|"Nothing readable by minute 5"| G["STOP: back to protocol hierarchy"]
  D --> H["Verify: magic, file, size, hash vs pass condition written first"]
  E --> H
  F --> I{"Every file the commands promised exported?"}
  I -->|"Yes"| H
  I -->|"No"| J["Carve: follow,tcp,raw,N then bytes.fromhex"]
  J --> H
```

**The abstract rule:** export, reconcile the count against the traffic, carve what is missing, and accept nothing that has not passed a condition you wrote before looking.

---

### Faded Example

**Artifact:** pcap 1 of 5. **Published:** filtering on `http.request` shows two GET requests to smart-fax[.]com, one ending in .doc and one in .exe. Triage says HTTP, so the exporter is the right first tool. Fill in the blanks. [paloaltonetworks](https://unit42.paloaltonetworks.com/?p=98978)

```bash
P1=Wireshark-tutorial-extracting-objects-from-a-pcap-1-of-5.pcap
mkdir -p out_http1
tshark -r "$P1" -q ______ http,out_http1       # (a)
ls out_http1                                   # (b) why before typing any filename?
head -c 8 out_http1/* | xxd                    # (c) what do you expect for each file?
file out_http1/*
sha256sum ______                               # (d)
```

Also: **(e)** The HTTP object list has a Content-Type column. Do you trust it for the `.exe`?

> [!question] Fill in (a)–(e) and state your pass condition in one line.

> [!check]- Answer & Why
>
> - **(a)** `--export-objects`.
> - **(b)** `ls` first. One filename is `Invoice&MSO-Request.doc`, and `&` is a shell operator, so it must be quoted. Copy what `ls` prints. Do not retype it from memory.
> - **(c)** Expect `4d5a` (MZ) for the `.exe`. Expect `d0cf 11e0 a1b1 1ae1` for the `.doc`. That is the signature of the old OLE2 Office container, which `file` reports as "Composite Document File V2".
> - **(d)** `sha256sum out_http1/*`. Hash everything, because the exporter may write other objects too.
> - **(e)** No. The column shows what the server *claimed*. Unit 42 notes that malware hosts sometimes label executables as something else. Magic bytes decide.
>
> **Published results:**
>
| Object | `file` output | SHA-256 |
| --- | --- | --- |
| `Invoice&MSO-Request.doc` | Composite Document File V2 Document, Microsoft Office Word | `f808229aa516ba134889f81cd699b8d246d46d796b55e13bee87435889a054fb` |
| `knr.exe` | PE32 executable (GUI) Intel 80386, for MS Windows | `749e161661290e8a2d190b1a66469744127bc25bf46e5d0c6f2e835f4b92db18` |
>
> **Pass condition:** "Two objects: one OLE2 magic, one MZ; both hashes match the table."

---

### Boundary Conditions & Failure Modes

| Failure | Symptom | Response |
| --- | --- | --- |
| Exporter incomplete | Control channel promised N files and the exporter gave fewer | Carve the missing streams (Step 4–5) |
| Wrong protocol exporter | Empty folder | Re-triage. Try `smb`, `imf`, or `ftp-data`. |
| Loss in the capture | SMB list shows less than 100% for a file. Unit 42's rule is that anything under 100% is a corrupt or incomplete copy. | Reject the copy. Check `tcp.analysis` retransmission and out-of-order flags. |
| Truncated capture | Captured length is shorter than original length (snaplen) | The file cannot be complete. Say so; do not submit. |
| Label lies | Content-Type disagrees with magic bytes | Trust the bytes |
| Carved file parses as `data` | `file` says `data`, no MZ | Wrong direction or wrong stream. Check the other side and the stream number. |
| No readable transfer | Protocol hierarchy shows the volume in an encrypted (TLS) or tunnelled flow | **Stop.** This procedure does not apply. Return to triage; later chapters cover it. |

**Safety.** These are live samples. Never execute them, and keep the `.bin` suffix.

---

### Exit Check (Unassisted Problem & Transfer)

Close this page. Timebox: **10 minutes** for both parts.

> [!question] **Problem A (unassisted, re-triage).** Artifact: pcap 3 of 5, a June 2019 Trickbot infection on the cliffstone[.]net network. At minute 5, `--export-objects http` has produced an empty folder. From memory, write (1) the re-triage command, (2) the export command, (3) the completeness check, and (4) the verify commands. State your pass condition before you run anything.

> [!check]- Answer & Why
>
> 1. **Re-triage:** `tshark -r "$P3" -q -z io,phs` (and `-z conv,tcp`). The empty export means "wrong protocol", not "no files". You are looking for SMB.
> 2. **Export:** `mkdir out_smb; tshark -r "$P3" -q --export-objects smb,out_smb`
> 3. **Completeness:** in the object list the Content Type column must read `[100.0%]`. Under 100% means a corrupt or incomplete copy (Unit 42's rule).
> 4. **Verify:** `file out_smb/*` and `sha256sum out_smb/*`.
>
> **Pass condition:** two PE32 executables, both complete, with these hashes:
>
> - `59896ae5f3edcb999243c7bfdc0b17eb7fe28f3a66259d797386ea470c010040` (~712 kB)
> - `cf99990bee6c378cbf56239b3cc88276eec348d82740f84e9d5c343751f82560` (~115 kB)
>
> **Published context:** the two objects came from host `\\10.6.26[.]6\C$` (the domain controller), at packets 7058 and 7936, under `\WINDOWS\`. The SMB list has other entries, so hash everything and look for the two matches rather than expecting only two files.
>
> **Why:** the minute-5 gate caught a wrong-protocol guess. The completeness check and the hashes catch a bad copy.

> [!question] **Problem B (novel case, no hash published).** Artifact: pcap 4 of 5, which holds about five seconds of spambot traffic over unencrypted SMTP. Unit 42 says filtering on `smtp.data.fragment` reveals 50 subject lines. Export the messages and write a pass condition that does not depend on a known hash.

> [!check]- Answer & Why
>
> 
>
```bash
P4=Wireshark-tutorial-extracting-objects-from-a-pcap-4-of-5.pcap
tshark -r "$P4" -Y smtp.data.fragment | wc -l          # expect 50 (published) [Unverified wc]
mkdir out_imf; tshark -r "$P4" -q --export-objects imf,out_imf
ls out_imf | wc -l                                      # reconcile with the line above
python3 - <<'EOF'
import email, glob
n = 0
for p in sorted(glob.glob("out_imf/*")):
    with open(p, "rb") as f:
        m = email.message_from_binary_file(f)
    assert m["Subject"] is not None and m["From"] is not None, p
    n += 1
print(n, "messages parsed")
EOF
```
>
> **Pass condition (written first):** the exported count equals the filter count (50, per Unit 42); every file parses as an email; each has `From` and `Subject` headers. Where no hash exists, the oracle becomes **format parse plus a count that reconciles**. IMF is Internet Message Format, saved as `.eml`. Never open the messages in a mail client on a live machine.

---

### Retention Anchors

**Decision triggers**

- Empty export means the exporter failed, not that the capture has no files. Re-triage.
- Count what the control channel or the filter promised, then count what the exporter delivered. A gap means carve.
- Minute 5 with no HTTP or FTP objects means back to the protocol hierarchy.

**Invariants**

- The pcap is read-only evidence. Pin it first.
- The pass condition is written before the extraction runs.
- Magic bytes beat labels. A hash only helps when you have something to compare it to.
- The script is the deliverable, so the next capture is a one-line rerun.

**Error traps**

- Matching `RETR` when the data stream's command text read `SIZE q.exe`.
- Typing a filename with `&` unquoted.
- Treating `[100.0%]` below 100 as "close enough".
- Executing a carved sample. Never.

**Written verdict template:** "This is *(protocol)*. The file is in *(stream N / object list)*. It passed *(checks)*, sha256 *(…)*."

## Chapter 4 Synthesis: Cleartext Protocols: Objects, Files, and Credentials

This chapter has one workflow with several branches. Pin the evidence, triage by protocol, extract by the cheapest method that works, then verify against a written pass condition. Every unit fills in one step of that loop.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Pcap arrives"] --> B["Hash it, keep read-only"]
    B --> C["Protocol hierarchy triage"]
    C --> D{"Which protocol?"}
    D -->|"http plus big server-to-client stream"| E["List request/response pairs"]
    D -->|"ftp control commands and replies"| F["Read control stream, get 227 data port"]
    D -->|"telnet or mail login"| G["Read one direction, decode 334 or AUTH PLAIN"]
    D -->|"filters empty, odd port"| H["Rank streams, check first bytes"]
    H --> D
    E --> I["Export Objects"]
    F --> J["Find data stream by its SYN"]
    I --> K{"Files delivered equals files promised?"}
    J --> K
    K -->|"yes"| N["Verify"]
    K -->|"no, gap"| L["Carve: cut at first 0d0a0d0a, body at sep + 4"]
    I -->|"file will not open"| M["Re-triage: read Content-Encoding and Transfer-Encoding"]
    M --> L
    L --> N
    N --> O["Compare len body to Content-Length, then parse the format"]
    O -->|"mismatch, 3rd offset edit"| M
    O -->|"pass"| P["Written verdict: protocol, location, checks, sha256"]
    G --> P
```

The diagram has three loops. A silent filter sends you back to protocol identification. A file that won't open sends you back to the headers. A failed length check sends you back to the headers instead of to another offset edit.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when… | Use the second when… | Typical failure mode |
| --- | --- | --- | --- |
| **Export Objects** vs **carving from Follow Stream** | The dissector can reassemble the object (HTTP, and FTP data on a recognised port). | Export gave fewer files than there were big server-to-client streams. | Exporting once, getting nothing, and concluding "no files". Or carving first and skipping the cheap export. |
| **Follow Stream bytes** vs **the file** | You are reading the conversation. | You need the object, so cut the headers off at the first `0d0a0d0a`. | Saving Follow Stream output as "the file" with headers and wrapper still attached. |
| **`Content-Length`** vs **`Transfer-Encoding: chunked`** | A length is declared, so compare it to the carved length. | There is no `Content-Length`, and wire bytes exceed file bytes. | Expecting a length that was never sent. Or forgetting that `Content-Length` counts wire bytes, not final bytes. |
| **`Content-Encoding`** vs **`Content-Type`** | The body is wrapped (for example gzip), so size ≠ `Content-Length`. | You want to know what the object is. | Treating `Content-Type` as a description of the wrapper. Treating a legitimate `.gz` download as a decoding failure. |
| **`file` / viewer** vs **a format parse** | You only need to know the start is right. | You need to prove completeness. | A holed PNG passes `file` and still shows as a PNG. |
| **FTP control stream** vs **data stream** | You want commands, replies, and the `227` port. | You want the transferred bytes, found by the data stream's SYN. | Looking for file bytes in the control stream, or mixing up the two sets of sequence numbers. |
| **PASV (`227`)** vs **active (`PORT`)** | The `227 (a,b,c,d,p1,p2)` reply gives the data port as `p1 × 256 + p2`. | `PORT` names the client's port and the server connects out. | Assuming the server is always the listener. |
| **Telnet one direction** vs **both directions** | You are reconstructing what was typed: read one direction, drop `0xff`-led packets, join the bytes. | You want to read the dialogue. | Echo makes both-direction follow double the characters. |
| **Mail `334` challenges** vs **`AUTH PLAIN`** | `334` base64 decodes to `Username:` and `Password:`, and the credentials follow as separate base64 lines. | `AUTH PLAIN` decodes to NUL, user, NUL, password. | Decoding the challenge and mistaking it for the credential. |
| **Empty `ftp.*` / `smtp.*` filter** vs **no such traffic** | The port is standard, so empty means the traffic isn't there. | The port is non-standard, so tshark never picked the dissector. Use stream ranking and the first-bytes check. | Concluding "nothing here" when the dissector just didn't fire. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The missing fourth file.**  
> A capture's protocol hierarchy shows `http`. The conversation list shows four large server-to-client streams. Export Objects → HTTP lists three files. One of the three is `report.csv.gz`, and its saved size differs from the `Content-Length` in its response headers. A teammate says, "The gz export is corrupt, and the fourth stream is just noise." What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Hash the pcap first and keep it read-only.** All later work compares against this evidence.
> 2. **Don't treat the `.gz` as corrupt yet.** `Content-Encoding` means size ≠ `Content-Length` is expected, because `Content-Length` counts wire bytes and the saved object is a different thing. A legitimate `.gz` download is not a decoding failure. Read `Content-Encoding` and `Transfer-Encoding` first.
> 3. **The fourth stream is not noise.** Three files from four big streams is a gap, and a gap means carve. Export runs the dissector, so a truncated, encrypted, or undecoded-port stream can't be written.
> 4. **Carve it.** Cut at the first `0d0a0d0a`, take the body from `sep + 4`, and compare `len(body)` to `Content-Length` (or check for `chunked`, which has no length and needs de-chunking).
> 5. **Verify by parsing the format**, then write the verdict.
>
> This blends the HTTP unit (headers explain the size mismatch) with the carving unit (count the gap, then carve).

> [!question]  
> **Problem 2: The FTP capture where every filter is empty.**  
> `ftp.request.command` returns nothing, and the protocol hierarchy shows only generic TCP. The server is listening on a non-standard port. Stream ranking surfaces a stream whose first bytes start with `220` . Later in that stream you find `227 Entering Passive Mode (10,0,0,5,195,80)`. The control channel shows two `RETR` commands. The exporter delivers one file. (a) What is the data port? (b) Why were the filters empty? (c) What next?

> [!check]- Answer & Why  
> **(a)** The port is `p1 × 256 + p2 = 195 × 256 + 80 = 49920 + 80 = 50000`.
>
> **(b)** Tshark picks dissectors by port number, so a non-standard port leaves `ftp.*` empty. The traffic is there, but the dissector never fired. The fallback is stream ranking plus the first-bytes check, which is exactly how you found the `220`  banner.
>
> **(c)** Count what the control channel promised (two `RETR`s) against what the exporter delivered (one). A gap means carve. Find the missing data stream by its SYN to port 50000 (or by looking for the second `227` reply), since it is a separate connection with its own sequence numbers. Skip retransmission overlap, since sequence numbers are byte offsets. Then verify with a format parse.
>
> Watch the trap in the drill: if the data stream's command text reads `SIZE q.exe`, it is not a `RETR`, so don't count it as a promised file.

> [!question]  
> **Problem 3: Three login sources, one capture.**  
> You have (i) a Telnet session where Follow Stream (both directions) shows `llooggiinn:`, (ii) an SMTP session with the client lines `VXNlcm5hbWU6` and `UGFzc3dvcmQ6` from the server after `334`, and then a line `AGFsaWNlAHMzY3JldA==` after `AUTH PLAIN`, and (iii) SMTP traffic on ports 465 and 587 in the Ultimate PCAP. Which of these can give you cleartext credentials, and how do you read each?

> [!check]- Answer & Why  
> **(i) Telnet:** The doubling is echo. The server echoes each typed character, so a both-direction follow shows each one twice. Read one direction only, drop packets led by `0xff` (option negotiation), and join the bytes.
>
> **(ii) SMTP port 25:** The two `334` challenges decode to `Username:` and `Password:`. They are prompts, not credentials. The `AUTH PLAIN` string decodes to NUL, user, NUL, password, which here gives user `alice` and password `s3cret`.
>
> **(iii) Ports 465 and 587:** In the Ultimate PCAP these use TLS (`[Verified]` listing), so there are no cleartext credentials there. Don't spend time decoding them.
>
> What each session actually contains in your own capture stays `[Unverified]` until you record it. Check the real streams before you report anything.

> [!question]  
> **Problem 4: The PNG that opens with holes.**  
> You carved a PNG from a stream. `file` says "PNG image data", and the viewer shows an image with a missing band. You have already changed the slice offset twice (first 100, then 106 after a different capture "needed" 106). The response had no `Content-Length`. What is wrong with your process, and what should you do now?

> [!check]- Answer & Why
>
> - **Stop editing offsets.** A third offset edit is the stop-and-re-triage trigger. The offsets 100 and 106 came from earlier captures, and hard-coding an offset from a previous capture is a trap. The body starts at `sep + 4`, where `sep` is the first `0d0a0d0a`.
> - **Re-triage with the headers.** No `Content-Length` points to `Transfer-Encoding: chunked`. Chunked bodies carry chunk-size lines on the wire, so wire bytes exceed file bytes. A raw slice at the boundary leaves those chunk markers inside the image, which would explain the damage. Check `Content-Encoding` too.
> - **Don't trust `file` or a viewer for completeness.** They show the start is right. `file` accepted a holed PNG in the unit's observation. A format parse proves completeness.
> - **Fix:** de-chunk the body, then parse the PNG. If a length is declared, compare it to the carved length. Hash the result.

### Novel Transfer Challenge

> [!question]  
> You are handed `device.pcap` from a small IoT gateway. Protocol hierarchy shows almost all traffic as generic TCP, with no `http`, `ftp`, or `smtp` entries. Stream ranking puts two streams on top. **Stream A** (port 8081) is large and mostly server-to-client. Its first bytes are `HTTP/1.1 200 OK` and the header block includes `Content-Encoding: gzip` and `Transfer-Encoding: chunked`. **Stream B** (port 2110) is small. Its first bytes are `+OK` and a short login exchange follows in clear text. You must (1) recover the firmware image from Stream A, (2) report the login from Stream B, and (3) write a verdict a teammate can trust. You have not seen this device before. Give your plan and the pass condition.

> [!check]- Answer & Why  
> **Step 0: Evidence.** Hash `device.pcap` and keep it read-only.
>
> **Step 1: Why the filters are blank.** The ports are non-standard (8081, 2110), so the dissectors never fired and the empty `http` and `smtp` entries mean nothing. Fall back on stream ranking and the first-bytes check, which have already told you Stream A is HTTP-shaped and Stream B is a `+OK`-style text dialogue. Don't conclude "nothing here".
>
> **Step 2: Stream A.**
>
> - Export Objects can't be relied on for an undecoded port, so plan to carve.
> - Cut at the **first** `0d0a0d0a` and start the body at `sep + 4`. Never use the last `\r\n\r\n` or an offset from another capture.
> - `chunked` means no `Content-Length` and wire bytes > file bytes, so de-chunk before anything else. Test with `Transfer-Encoding` containing `chunked`, not `== "chunked"`, since the header may carry other tokens.
> - `Content-Encoding: gzip` means the de-chunked body is still a wrapper, so decompress it. A `.gz` that is meant to be a `.gz` is not a failure, but here the wrapper hides the real object.
> - `Content-Type` describes the firmware object, not the gzip wrapper.
>
> **Step 3: Stream B.** Read one direction at a time (the client side for what was typed), the way you would for Telnet, so echo can't double characters. Report only what you actually see in the stream. Treat anything you haven't recorded as `[Unverified]`.
>
> **Pass condition, written before extraction:** the de-chunked, decompressed result parses as the expected format (not just `file` agreeing on the first bytes). Magic bytes outrank labels. Compare the carved length to the declared length wherever a length exists, and hash the output. A hash only helps when you have something to compare it to.
>
> **Never execute the carved sample.** Put the steps in a script, so the next capture is a one-line rerun.
>
> **Verdict template:** "This is *HTTP on a non-standard port (8081), plus a plaintext mail-style login on 2110*. The file is in *stream A*. It passed *chunk reassembly, gzip decompression, and a format parse*, sha256 *(…)*."
>
> This one problem draws on all four units. Unit 1 supplies the header reading, Unit 2 the carve and length discipline, Unit 3 the non-standard-port fallback and one-direction reading, and Unit 4 the pass condition, script, and verdict.


# Encrypted Traffic: Decrypt with Keys, Reason from Metadata

## What a TLS handshake exposes on the wire

## What a TLS handshake exposes on the wire

You have a capture, and the first protocol-hierarchy line says `tls`. The tempting conclusion is "encrypted, nothing to see, move on." This unit trains the opposite reflex: **read the handshake before you declare traffic opaque.** The handshake is the one part of a TLS connection that is mostly sent in the clear, and it tells you who was contacted, with what settings, and how much the certificate says about the server.

**Lab and provenance (read this first):**

| Item | Value |
| --- | --- |
| Authoring environment | Ubuntu 24.04.5, `tshark` 4.2.2 (`4.2.2-1.1build3`), `openssl` 3.0.13. The course image is Debian/Kali. The `tshark` package and its output format are the same, but versions can differ slightly. |
| Capture A (retired, public) | `tls12-dsb.pcapng`, from `wireshark/wireshark` repo, `test/captures/`, linked from the Wireshark wiki TLS page. SHA-256 `d6034147…bd02a206cca5d335d11c1292e7ed44a42d58f342c05bbd31318f81d8`. 17 packets. |
| Capture A′ (derived) | Capture A rewritten with `editcap -F pcap tls12-dsb.pcapng tls12-plain.pcap`. SHA-256 `9aa4da3b…acbc76be15`. Explained below. |
| Capture B (retired, public) | `tls13-rfc8446.pcap`, same repo and directory. SHA-256 `e24aaedb…c0bc783aa`. 13 packets. |
| Capture C (generated here, not public) | A loopback TLS 1.3 capture made with `openssl s_server` and `s_client` so you can see SNI in TLS 1.3. Labeled again where used. |
| Timebox | 20 minutes for a novice. |
| Stop and re-triage if | No handshake is present (see the first Misconception check), or the capture starts mid-session so the ClientHello is missing. A ClientHello missing from the capture means the name and settings are gone for good, and you re-triage to metadata-only reasoning. |

Treat every pcap as read-only evidence. Hash it before you touch it, as you did in the triage unit.

---

### Advance Organizer

**Where this fits.** In earlier units you triaged a capture (protocol hierarchy, conversation table), narrowed with filters, and extracted payloads from cleartext protocols like HTTP and FTP. Chapter 5 asks what to do when the payload is inside TLS. There are two possible moves: decrypt it (needs secret material, next unit) or reason from what is still visible. This unit is the second move, because it is always available and always comes first.

**The problem it solves.** Before you spend time hunting for keys, you want to answer three questions in about two minutes:

1. Which server name did the client ask for?
2. Which TLS version and cipher suite did the two sides agree on?
3. What is still observable once encryption starts?

**Terms you need (all introduced here):**

- **Record.** TLS chops its traffic into *records*. A record is a small chunk with a type label (handshake, alert, application data), a version, and a length, all in cleartext, followed by the content.
- **ClientHello.** The first record. The client says "here is what I can do," in the clear.
- **ServerHello.** The server's reply. It says "here is what I picked," in the clear.
- **Certificate record.** The server sends its certificate, a signed document containing names. In TLS 1.2 this travels in the clear.
- **SNI (Server Name Indication).** A field inside the ClientHello that carries the hostname the client wants. One IP address can host many sites, so the client has to say which one it means before the server can choose a certificate.
- **Visible metadata.** Everything that is not content: sizes, timing, direction, and which side spoke first.

---

> [!question] Entry Prediction  
> Capture A is 17 packets. You have not read any packet bytes yet, only the one-line packet list. Predict: **(a)** can you name a website the client asked for, **(b)** can you tell which cipher suite was chosen, **(c)** can you read the HTTP request that follows the handshake? Commit to yes or no for each before opening the answer.
>
> > [!check]- Answer & Why  
> > (a) **Yes.** The ClientHello carries the SNI in cleartext, and the packet list already shows `Client Hello (SNI=example.com)`. (b) **Yes.** The ServerHello states the chosen cipher suite in cleartext. (c) **No.** After the handshake, the HTTP request is wrapped in encrypted records, so you see `Application Data` and a size, not the request line. If you answered "no" to (a) or (b), you were using the "encrypted means invisible" model. The rest of this unit replaces it with a more precise one: *the handshake is negotiated before there is anything to encrypt with, so the negotiation has to be readable.*

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: the capture, packet by packet

Open Capture A′. This is the exact command and the exact output:

```bash
# Debian/Kali; package: tshark 4.2.x (apt install tshark)
tshark -r tls12-plain.pcap -Y tls.handshake
```

```text
    1   0.000000     10.9.0.2 → 93.184.216.34 TLSv1 281 Client Hello (SNI=example.com)
    2   0.000341 93.184.216.34 → 10.9.0.2     TLSv1.2 1500 Server Hello
    3   0.000619 93.184.216.34 → 10.9.0.2     TLSv1.2 1817 Certificate, Server Key Exchange, Server Hello Done
    4   0.000893     10.9.0.2 → 93.184.216.34 TLSv1.2 178 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
    5   0.001150 93.184.216.34 → 10.9.0.2     TLSv1.2 103 Change Cipher Spec, Encrypted Handshake Message
   10   0.002440     10.9.0.2 → 93.184.216.34 TLSv1 281 Client Hello (SNI=example.net)
   11   0.002704 93.184.216.34 → 10.9.0.2     TLSv1.2 3265 Server Hello, Certificate, Server Key Exchange, Server Hello Done
   12   0.003672     10.9.0.2 → 93.184.216.34 TLSv1.2 178 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
   13   0.003947 93.184.216.34 → 10.9.0.2     TLSv1.2 103 Change Cipher Spec, Encrypted Handshake Message
```

**Why I stripped the file.** The original `tls12-dsb.pcapng` carries extra material inside the file that lets `tshark` read the encrypted part for you. That would hide the exact situation you face in a real challenge, where you only have the ciphertext. The `editcap -F pcap` command rewrites it as a plain pcap without that material. The handshake lines are identical either way. Only frames 6–9 and 14–17 change, from decoded HTTP to `Application Data`. We will not explain the extra material here. It is the subject of the next unit.

**Two connections, one capture.** Frames 1–9 are one TLS connection and frames 10–17 are a second one. The client asked for `example.com` in the first and `example.net` in the second, with the same server IP.

Now pull the fields that answer the three questions. This is the unit's "extract with a filter, not by scrolling" step:

```bash
tshark -r tls12-plain.pcap -Y 'tls.handshake.type==1' \
  -T fields -e frame.number -e tls.record.version -e tls.handshake.version \
  -e tls.handshake.extensions_server_name -E separator='|'
echo ---
tshark -r tls12-plain.pcap -Y 'tls.handshake.type==2' \
  -T fields -e frame.number -e tls.handshake.version -e tls.handshake.ciphersuite -E separator='|'
```

```text
1|0x0301|0x0303|example.com
10|0x0301|0x0303|example.net
---
2|0x0303|0xc02f
11|0x0303|0xc02f
```

Reading these:

- **`tls.handshake.type==1`** selects ClientHello records. Type `2` is ServerHello and type `11` is Certificate.
- **SNI:** `example.com`, then `example.net`. That answers question 1.
- **Version:** the ServerHello says `0x0303`, which is TLS 1.2. Question 2, first half.
- **Cipher suite:** `0xc02f`. Question 2, second half. Looking up `0xc02f` in the IANA TLS cipher suite registry gives `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. The two sides chose it; the client offered many (the original capture shows 28 values in the ClientHello's list).

> [!warning] Trap in the output you just read  
> The packet list labels the ClientHello `TLSv1`, but the handshake version inside it is `0x0303` (TLS 1.2). Two version fields exist: the *record layer* version (`0x0301`, a compatibility value) and the *handshake* version. The version that matters is the one in the **ServerHello**, because that is the server's final choice. Never read the version off the ClientHello's protocol column.

#### Representational: what is cleartext and what is not

This table is the "map" for the handshake in Capture A′:

| Frame(s) | What it is | Readable on the wire? | What you get |
| --- | --- | --- | --- |
| 1 | ClientHello | Yes | SNI, offered versions and cipher list |
| 2 | ServerHello | Yes | Chosen version and cipher suite |
| 3 | Certificate, Server Key Exchange, Server Hello Done | Yes (TLS 1.2) | Names in the certificate, issuer, key exchange parameters |
| 4–5 | Change Cipher Spec, then "Encrypted Handshake Message" | The marker is readable; the message after it is not | Evidence that encryption has begun |
| 6–7 | `Application Data` | No (ciphertext) | Direction, timing, size |
| 8–9 | `Encrypted Alert` | No (ciphertext) | Size and timing; consistent with a clean close |

Here is the certificate record's names, from the same capture:

```bash
tshark -r tls12-plain.pcap -Y 'tls.handshake.type==11' \
  -T fields -e frame.number -e x509ce.dNSName -E separator='|'
```

```text
3|www.example.org,example.com,example.edu,example.net,example.org,www.example.com,www.example.edu,www.example.net
11|www.example.org,example.com,example.edu,example.net,example.org,www.example.com,www.example.edu,www.example.net
```

Both names the client asked for (`example.com`, `example.net`) appear in the certificate's name list. In this unit you only *read* those names. Deciding how much a certificate proves is a later skill, so do not draw conclusions from a match or mismatch yet.

#### Abstract: the invariant rule

> **Rule.** A TLS connection must first agree on how to protect itself, and that agreement cannot be protected by something not yet agreed. So the opening messages are readable and carry identity-related hints (SNI, certificate names) and negotiation results (version, cipher suite). Only what comes *after* the point where both sides switch on encryption is hidden. Whatever is not content (sizes, timing, direction) stays observable regardless.

---

### First-Principles Mechanism & Misconceptions

#### Why the opening has to be readable

Imagine two strangers who need a shared secret code but can only speak in a public room. They must first agree, aloud, which kind of code to use. The *choice* is public; only messages sent *using* the code are private. A TLS handshake works the same way. The ClientHello and ServerHello are the aloud part.

The result is a boundary in the packet list:

```mermaid
sequenceDiagram
    participant C as Client 10.9.0.2
    participant S as Server 93.184.216.34
    C->>S: ClientHello (readable: SNI, offered versions and ciphers)
    S->>C: ServerHello (readable: chosen version and cipher suite)
    S->>C: Certificate (readable in TLS 1.2: names, issuer)
    C->>S: Client Key Exchange, Change Cipher Spec
    Note over C,S: Encryption starts here
    S->>C: Change Cipher Spec, Finished (opaque)
    C->>S: Application Data (opaque, size and timing visible)
    S->>C: Application Data (opaque, size and timing visible)
    C->>S: Encrypted Alert (opaque)
    S->>C: Encrypted Alert (opaque)
```

#### Misconception 1: "encrypted traffic reveals nothing"

> [!question] Predict → Refute → Repair  
> **Predict.** A teammate says: "The conversation table says port 443 and TLS. It's encrypted, so we can't tell anything until we get a key." Write down two specific facts you could extract from Capture A′ in under a minute that disprove this.
>
> > [!check]- Answer & Why  
> > **Refute (evidence from the capture).** (1) The ClientHello shows `SNI=example.com` and `SNI=example.net`. (2) The ServerHello shows version `0x0303` and suite `0xc02f`. Also: the `Certificate` record in frame 3 lists names like `www.example.org` and `example.com`. All of this was read from the capture with no key. **Repair.** The accurate sentence is: *the payload inside application data is unreadable without secret material, but the negotiation, the requested name, and the certificate (in TLS 1.2) are readable.* This is the wrong hypothesis for this unit, and the capture kills it.
>
> **Failed path (do not repeat).** Skipping straight to "find the key" before reading the handshake wastes minutes and sometimes the answer to the challenge ("which server is this talking to?") is sitting in frame 1.

Metadata still carries signal after encryption starts. In Capture A′ the encrypted records have these sizes (the TLS record's own length field, not the whole frame):

```bash
tshark -r tls12-plain.pcap -Y 'tls.record.content_type==23 || tls.record.content_type==21' \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e tls.record.content_type -e tls.record.length \
  -E separator='|'
```

```text
6|0.001418000|10.9.0.2|23|100
7|0.001681000|93.184.216.34|23|362
8|0.001937000|10.9.0.2|21|26
9|0.002193000|93.184.216.34|21|26
14|0.004207000|10.9.0.2|23|100
15|0.004467000|93.184.216.34|23|362
16|0.004725000|10.9.0.2|21|26
17|0.004985000|93.184.216.34|21|26
```

Content type `23` is application data and `21` is an alert. Both connections show the same pattern: a small client record (100 bytes), a larger server record (362 bytes), then a 26-byte alert each way. You cannot read the content, but the repeating shape says the two connections did the same kind of exchange. That is a legitimate observation from sizes and ordering alone. Do not push it further than that: the capture alone does not tell you what the exchange was.

#### Misconception 2: "TLS 1.3 hides the server name by default"

> [!question] Predict → Refute → Repair  
> TLS 1.3 encrypts much more of the handshake than TLS 1.2 did. Your teammate concludes: "So in TLS 1.3 the name is hidden too." Predict what you would find in a TLS 1.3 ClientHello. Then check Captures B and C below.
>
> > [!check]- Answer & Why  
> > **Refute.** In Capture C (TLS 1.3, generated here) the ClientHello still shows `SNI=lab.example.test` in frame 4. TLS 1.3 encrypts the Certificate and most of the server's handshake messages, but the ClientHello is sent before any keys exist, so the SNI is normally readable. The exception is Encrypted Client Hello (ECH), an extension that hides it. It requires support on both sides and is not the default. **Repair.** "TLS 1.3 encrypts the certificate and the rest of the server's handshake; the SNI is usually still visible unless ECH is in use." **Second lesson from Capture B:** its ClientHello has *no* SNI at all, because absence is also possible. Do not read absence as proof of ECH. Capture B is a lab test between 10.9.0.1 and 10.9.0.2, and no hostname was requested, so there is none to show.

**Capture B (public, TLS 1.3):** the handshake filter shows far less than TLS 1.2 did.

```bash
tshark -r tls13-rfc8446.pcap -Y tls.handshake
```

```text
    1   0.000000     10.9.0.1 → 10.9.0.2     TLSv1 304 Client Hello
    2   0.002634     10.9.0.2 → 10.9.0.1     TLSv1.3 658 Server Hello, Change Cipher Spec, Application Data
    7   3.302216     10.9.0.1 → 10.9.0.2     TLSv1 583 Client Hello
    9   3.303981     10.9.0.2 → 10.9.0.1     TLSv1.3 675 Server Hello, Change Cipher Spec, Application Data, Application Data
```

Checks I ran on it: a filter for Certificate records (`tls.handshake.type==11`) returned 0 lines, and a filter for `tls.handshake.extensions_server_name` also returned 0 lines. So in TLS 1.3, **the Certificate is gone from view** (it travels inside the `Application Data` records after the ServerHello), and here the SNI was never sent. The `supported_versions` field in the ServerHello shows `0x0304` (TLS 1.3) and the suite `0x1301`. In TLS 1.3 the version is found in the `supported_versions` extension, not in the old version field.

**Capture C (generated in the authoring lab, not public; free equivalent of "a real server"):** a throwaway self-signed certificate on loopback.

```bash
# Debian/Kali; packages: openssl 3.0.x, tshark 4.2.x. Needs root (or dumpcap privileges) for capture on lo.
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 \
  -subj "/CN=lab.example.test" -addext "subjectAltName=DNS:lab.example.test"
tshark -i lo -f "tcp port 44433" -w t13-sni.pcap -a duration:6 &
openssl s_server -accept 44433 -cert c.pem -key k.pem -tls1_3 -naccept 1 -www &
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:44433 \
  -servername lab.example.test -tls1_3 -quiet
tshark -r t13-sni.pcap -Y tls.handshake \
  -T fields -e frame.number -e tls.handshake.type -e tls.handshake.extensions_server_name \
  -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite -E separator='|'
```

```text
4|1|lab.example.test|0x0304|0x1302,0x1303,0x1301,0x00ff
6|2||0x0304|0x1302
```

A Certificate-record filter on this capture also returned 0 lines. So with TLS 1.3 you keep the SNI and the chosen suite (`0x1302`, `TLS_AES_256_GCM_SHA384`) but lose the certificate. Because this capture is local and self-generated, your own values (port numbers, timestamps, cipher order) will differ. The *pattern* (SNI readable, certificate absent, version in `supported_versions`) is what to compare.

---

### Contrasting Cases

|  | Case 1: Capture A′ (TLS 1.2, public) | Case 2: Capture C (TLS 1.3, SNI, generated) | Case 3: Capture B (TLS 1.3, no SNI, public) | Non-example: plain HTTP |
| --- | --- | --- | --- | --- |
| ClientHello readable | Yes | Yes | Yes | n/a (no TLS) |
| SNI | `example.com`, `example.net` | `lab.example.test` | **absent** | n/a |
| Chosen version | 1.2 (`0x0303` in ServerHello) | 1.3 (`0x0304` in `supported_versions`) | 1.3 (`0x0304`) | n/a |
| Certificate record visible | **Yes**, names readable | **No** (0 matches) | **No** (0 matches) | n/a |
| After the handshake | Sizes: 100 / 362 / 26 / 26 | Encrypted application data | Encrypted application data | Request and response readable |
| What you conclude | Name, version, suite, cert names, size pattern | Name, version, suite; no cert names | Version and suite only; cannot name the server from this alone | You can read it all |

The decision this table supports: **which fields are present tells you which questions you can answer.** If the Certificate record is missing and the SNI is also missing (Case 3), you cannot name the server from the handshake. Do not guess; move to conversation-level evidence (IP addresses, ports) or to decryption in the next unit.

**Timebox and stop condition for the procedure:**

1. Run `tshark -r X -Y tls.handshake` (30 seconds).
2. Extract SNI, ServerHello version and suite with `-T fields` (2 minutes).
3. If there are zero handshake lines, **stop and re-triage:** you are looking at a capture that started mid-session, or it is not TLS on this port. Check `-z io,phs` again, and try `-d tcp.port==PORT,tls` on non-standard ports if the first byte of the payload is `0x16`.
4. If the ClientHello is missing but later records are present, decryption will not be possible, so spend your time on metadata instead.

**Alternatives rejected:** scrolling the packet list by eye (slow, misses the second connection in a capture like A′), and opening the GUI to click through each frame (the field extraction above gives the same answer in one command and can be re-run).

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words: why can a passive observer read the SNI in a TLS 1.3 ClientHello even though the rest of the handshake is encrypted? Name the one extension that changes this.
>
> > [!check]- Answer & Why  
> > The ClientHello is sent before the two sides have any shared keys, so there is nothing to encrypt it with. The SNI in it is therefore readable. Encrypted Client Hello (ECH) hides it by using a separate public configuration published ahead of time, but it needs support on both ends and is not the default. This corrects the "TLS 1.3 hides SNI" misconception.

> [!question] 2. Discrimination  
> You are given a capture where the ClientHello shows no `tls.handshake.extensions_server_name` field and the TLS version is 1.3. A teammate says, "Must be ECH." Give two *other* explanations the capture itself could support, and name one thing you would check.
>
> > [!check]- Answer & Why  
> > (1) The client connected by IP address and sent no name (this is what Capture B shows). (2) The client library simply omits SNI (some tools and non-browser clients do). To check: look at the ClientHello's extension list for a `encrypted_client_hello` extension. If it is not there, ECH is not the explanation. Do not conclude ECH from absence alone.

> [!question] 3. Novel transfer (write the filter and the extraction, timed)  
> **Clock: 5 minutes. No notes.** Given an unfamiliar capture `mystery.pcap`, write (a) one `tshark` command that lists only the handshake packets, (b) one `tshark -T fields` command that prints, per ServerHello, the frame number, the version field, the extension-based version, and the cipher suite, and (c) a one-sentence verdict template you would write about what you found.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r mystery.pcap -Y tls.handshake`. (b) `tshark -r mystery.pcap -Y 'tls.handshake.type==2' -T fields -e frame.number -e tls.handshake.version -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite -E separator='|'`. The extension-based version matters because for TLS 1.3 the old version field still says `0x0303`; the real answer is in `supported_versions`. (c) Template: "This is TLS <version> to <SNI or *no SNI*> using <cipher suite>; the interesting stream is tcp.stream N; payload is not readable without secret material, so next I will either decrypt or reason from sizes and timing." Whether you wrote the command with the exact field names matters less than recognizing which two version fields exist.

> [!question] 4. Spiral link (ch03.it01 and ch01.it02)  
> Frame 1 of Capture A′ is 281 bytes on the wire and the ServerHello in frame 2 is 1500 bytes. Using what you know about TCP streams and nested headers, explain why a single TLS message can be bigger than one frame, and which `tshark` field would tell you both frames belong to the same connection.
>
> > [!check]- Answer & Why  
> > A frame holds one Ethernet/IP/TCP segment, and 1500 is the usual maximum payload size on Ethernet. A larger TLS message is split across several TCP segments and reassembled by the dissector. Here, frame 3 (1817 bytes) carries the Certificate and finishes the server's message. Wait: both exceed typical limits because this file's link layer is raw IPv4 and the capture's frame lengths are recorded as-is. The reliable thing to use is `tcp.stream`: in the check above, frames 1–3 all show stream 0, so they belong to one connection. Reading nested headers (frame → IP → TCP → TLS record) is the same skill you used on a single frame earlier.

---

### Retention Anchors

**Lean primitives**

- ClientHello, ServerHello, Certificate are records. The first two are readable in both TLS 1.2 and 1.3.
- SNI = the hostname the client asked for, found in the ClientHello.
- Chosen version and suite come from the **ServerHello**, with the real version in `supported_versions` for TLS 1.3.
- Visible metadata = sizes, timing, direction, and who spoke first.

**Causal edges**

- No shared keys yet → ClientHello and ServerHello must be readable.
- TLS 1.2 sends the Certificate before encryption starts → names readable. TLS 1.3 sends it after → names hidden.
- Encryption started → payload unreadable, but record lengths and timing remain.
- Handshake missing or ClientHello absent → stop, re-triage; decryption is likely impossible.

**Refuted misconceptions**

- "Encrypted traffic reveals nothing" → killed by SNI, ServerHello fields, and record sizes read from Capture A′.
- "TLS 1.3 hides SNI by default" → killed by Capture C; true only with ECH.
- "The ClientHello's `TLSv1` label is the negotiated version" → killed by the ServerHello's `0x0303` or `supported_versions`.

**One command to remember:** `tshark -r FILE -Y tls.handshake`

**Next unit (ch05.it02):** reading the encrypted part, using secret material when you have it.

## Decrypting with a key log or an RSA private key

## Decrypting with a key log or an RSA private key

> [!warning] Authoring status: [Unverified]  
> I could not run a lab while writing this. `tshark` and Wireshark were not installed in my sandbox, and it had no network. **No command output below was observed**, so every "expected" result is labeled. I did read the Wireshark TLS wiki and several archived mailing-list and Q&A threads, and I cite them where I use them. Before this unit ships, a lab pass must fill each `observed:` slot and record the SHA-256 of each sample file. Until then, treat the whole unit as [Unverified].

### Advance Organizer

**Goal.** Given a capture where `tls` dominates, pick the right secret (a key log or an RSA private key) from what the server negotiated, decrypt it, and prove it worked.

**One-sentence refreshers.**

- ch05.it01: a TLS handshake leaves the ClientHello and ServerHello readable, including the TLS version and the cipher suite the server picked.
- ch02.it03: you can count rare values with `sort | uniq -c`. Here we apply it to the suite names in ServerHello frames.

**Use this when** you hold a capture plus *either* a server key file *or* a key log. **Don't use it when** you hold neither; that is the next unit (metadata-only analysis).

**Timebox (novice): 25 min.** Hash and triage 5, read the suite and decide 5, configure and verify 8, slack 7.

**Tooling label.** Decrypting needs the Wireshark GUI (free, GPL; Debian/Kali package `wireshark`). It is not part of the minimal capture lab. This unit stays in the GUI, and a scripted route comes later.

> [!question] Entry Prediction  
> You hold `server.key`, a web server's private key, and a capture of someone browsing to that server over HTTPS. (a) If you load the key into Wireshark, will you always see the pages? (b) If it fails, what appears on screen: garbled text, an error pop-up, or something else? Write both answers down.
>
> > [!check]- Answer & Why  
> > (a) **No.** The key only helps when the browser encrypted its secret *to that key*. Many modern suites never do that (see the table below).  
> > (b) **Usually "something else": nothing happens.** The records stay labeled "Application Data" and no HTTP rows appear. In an archived 2012 thread, a user who could not decrypt the sample reported that the Follow Stream window was always empty (Follow SSL Stream gave empty content). Wireshark does not invent plaintext when it lacks a working key, so garbage is the rare outcome. [Inference] The mechanism is my reading of that behavior, not something I observed. [wireshark](https://lists.wireshark.org/archives/wireshark-users/201209/msg00027.html)

### Conceptual Why + Worked Example

#### Three words, then two ways to agree on a secret

| Word | Plain meaning |
| --- | --- |
| **Pre-master secret** | The raw shared secret both ends hold after the key exchange |
| **Master secret** | One per session, derived from the pre-master secret and both sides' random values |
| **Session keys** | Derived from the master secret; these actually encrypt each record |

Decrypting means recomputing the session keys, so you need the master secret, or something it can be derived from.

**Concrete picture.**

- *RSA key exchange:* the client invents a secret, seals it in a box only the server's long-term private key can open, and sends the box. Anyone who recorded the box can open it later if they obtain the key.
- *(EC)DHE exchange:* each side picks a throwaway number, they swap public halves and combine them. The throwaway numbers are never sent and are discarded. The long-term key only *signs* to prove identity, so stealing it later opens nothing. That property is **forward secrecy** (PFS).

**Representational.**

| ServerHello suite | Can the RSA key file decrypt? | Can a key log? |
| --- | --- | --- |
| `TLS_RSA_WITH_…` (TLS ≤1.2, full handshake) | Yes | Yes |
| `TLS_ECDHE_…` or `TLS_DHE_…` | **No** | Yes |
| TLS 1.3 (`TLS_AES_…`) | **No** | Yes |

The wiki states the rule. The RSA key works only if the suite is not (EC)DHE, the version is SSLv3 through TLS 1.2, the key matches the *server* certificate, and the session was not resumed (a ClientKeyExchange must be present). A key log file works universally, even with Diffie-Hellman. [wireshark](https://wiki.wireshark.org/TLS)[wireshark](https://wiki.wireshark.org/TLS)

**Abstract rule.** The key log hands Wireshark the *result*. The RSA key lets Wireshark *recompute* the result, and only when the pre-master secret travelled on the wire.

```mermaid
flowchart TD
  A["Read ServerHello: version and cipher suite"] --> B{"TLS 1.3?"}
  B -- yes --> K["Need a key log"]
  B -- no --> C{"Suite uses ECDHE or DHE?"}
  C -- yes --> K
  C -- no --> D{"ClientKeyExchange present and key matches server cert?"}
  D -- no --> K
  D -- yes --> R["RSA key file can work"]
  R --> V["Verify: readable decrypted data"]
  K --> V
```

#### Worked Example A: RSA key on `rsasnakeoil2.cap`

**Artifact.** The Wireshark wiki sample `snakeoil2_070531.tgz`, which contains `rsasnakeoil2.cap` and `rsasnakeoil2.key`. The archived thread names this file, and its debug log shows the key loaded with no password and TCP port 443 associated with HTTP (2012 mailing-list debug log). [Unverified] The current SampleCaptures page still lists it under that name; I could not read that section. [seclists](https://seclists.org/wireshark/2012/Sep/79)

**Step 1: hash, then make it read-only.**

```bash
# base image : Kali (pinned lab image; record tag/digest)
# package    : coreutils sha256sum, tar; record version from `sha256sum --version`
# observed   : NOT OBSERVED. Paste your hashes below and pin them on first download.
mkdir -p ~/lab/ch05 && cd ~/lab/ch05 && tar xzf snakeoil2_070531.tgz
cd snakeoil2_070531      # [Inference] directory name taken from a path in an archived Q&A post
sha256sum rsasnakeoil2.cap rsasnakeoil2.key
chmod a-w rsasnakeoil2.cap rsasnakeoil2.key
```

*Why:* evidence is hashed before analysis, and a key file is evidence too.

**Step 2: read the server's choice (the trigger).**

```bash
# base image : Kali (pinned lab image)
# package    : tshark; record version from `tshark --version | head -1`
# observed   : NOT OBSERVED. Record your output here.
tshark -r rsasnakeoil2.cap -Y 'tls.handshake.type == 2' -V | grep -E 'Version:|Cipher Suite:|Supported Version'
tshark -r rsasnakeoil2.cap -Y 'tls.handshake.type == 16' | wc -l
```

Type 2 is ServerHello and type 16 is ClientKeyExchange. The archived log shows type 16 carrying a 128-byte encrypted pre-master secret (handshake type 16, pre master encrypted[128]). [seclists](https://seclists.org/wireshark/2012/Sep/79)

*Decision rule:* a `TLS_RSA_` suite plus at least one type-16 frame means the RSA key is eligible. [Inference] This capture should pass, because the same log shows Wireshark RSA-decrypting a pre-master secret. [Unverified] I did not see the suite name itself.

*Rejected:*

- *Key log:* none exists for this sample.
- *Guessing:* a wrong tool costs minutes, and reading one line costs seconds.

**Step 3: baseline, then configure (GUI).**

1. Open `rsasnakeoil2.cap`. Apply display filter `http` and note the hit count. [Inference] It should be 0, because Wireshark only sees encrypted TLS records.
2. Go to *Edit → Preferences → RSA Keys → Add new keyfile…* and choose `rsasnakeoil2.key`. Since Wireshark 3.0 this dialog is where RSA keys go, and a password is requested only if the key needs one. [wireshark](https://wiki.wireshark.org/TLS)
3. Click OK.

**Step 4: verify with three independent signals.**

1. `tls and (http or http2)` now has hits. This is the wiki's own check. [wireshark](https://wiki.wireshark.org/TLS)
2. *Analyze → Follow → TLS Stream* shows readable `GET …` and `HTTP/…` text. If you see noise, you did **not** succeed.
3. [Unverified] A "Decrypted TLS" tab appears in the packet-bytes pane. I have not confirmed the exact label in your pinned version.

#### Worked Example B: key log on `dump.pcapng`

**Artifact.** `dump.pcapng` plus `premaster.txt`, both attachments linked from the wiki's TLS page (<https://bugs.wireshark.org/bugzilla/attachment.cgi?id=11612> and `…id=11616`). The wiki describes it as a TLSv1.2 capture with 73 cipher suites that needs `premaster.txt`. Seventy-three suites means many are ephemeral, which is exactly where an RSA key would fail. [wireshark](https://wiki.wireshark.org/TLS)

1. Hash both files, then `chmod a-w` them.
2. Peek at the key file's shape: `head -c 300 premaster.txt`. [Unverified] I don't know this file's line format. Modern key logs start lines with labels like `CLIENT_RANDOM`. Write down the first word you see.
3. Count the suites (stack counting, applied to `-V` output):

```bash
# base image : Kali (pinned lab image) | package: tshark (record version)
# observed   : NOT OBSERVED. Record your output here.
tshark -r dump.pcapng -Y 'tls.handshake.type == 2' -V | grep 'Cipher Suite:' | sort | uniq -c | sort -rn
```

4. GUI: *Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename* → path to `premaster.txt`. That preference is `tls.keylog_file`. Reload the file. [wireshark](https://wiki.wireshark.org/TLS)
5. Verify with signals 2 and 3 from Example A. [Unverified] I don't know whether this capture's payload is HTTP, so a zero hit count on `http` alone does not prove failure.

*Why a key log here, and what you rejected:* the ephemeral suites make the RSA key useless, and you don't hold the servers' keys anyway.

> [!failure] Failed path: "the server's private key decrypts any TLS capture"  
> **Evidence that kills it:**
>
> 1. The wiki's four conditions above.
> 2. An archived Q&A thread where the user had an RSA key loaded. Wireshark's debug log reported that the session used a Diffie-Hellman exchange and therefore could not be decrypted (ask.wireshark.org thread "ssl decrypt does not work").
> 3. Hands-on: after Example B, load `rsasnakeoil2.key` into `dump.pcapng` with the key log preference cleared. [Inference] Nothing decrypts, because that key belongs to a different server. This kills misconception 2 ("wrong key means garbled output"): you get silence. [wireshark](https://osqa-ask.wireshark.org/questions/37652/ssl-decrypt-does-not-work)

### Faded Example

**Artifact.** The archived Q&A thread above (an RSA key loaded, a DH-exchange session in the capture). Fill in steps 2 to 4 before opening the answer.

1. *Read the log:* the debug log says the session used a DH key exchange. ✅ *(given)*
2. Was the loaded RSA key file at fault? Why or why not?
3. What do you ask the capture's owner for?
4. After loading it, which preference do you set, and what proves success?
5. *Stop-and-re-triage trigger:* after two failed attempts, re-check suite, key log format, and TLS version. ✅ *(given)*

> [!question] Fill in steps 2 to 4  
> Write your answers first.
>
> > [!check]- Answer & Why  
> > 2. **No, the key was fine.** An ephemeral exchange never encrypts a secret to the server's long-term key, so no RSA key can recover it. Swapping keys wastes time.  
> > 3. **A key log** from the client application (the `SSLKEYLOGFILE` mechanism). Browsers such as Firefox and Chrome write it when that environment variable is set. Ask for the file *for that capture*.  
> > 4. Set `(Pre)-Master-Secret log filename` (`tls.keylog_file`). Success means readable text in *Follow TLS Stream*, not merely that the preference saved. [wireshark](https://wiki.wireshark.org/TLS)

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | First check |
| --- | --- | --- |
| RSA key loaded, nothing decrypts | Ephemeral suite or TLS 1.3 | Step 2 grep. In TLS 1.3 the ServerHello may still say 1.2 in its `Version:` line, so look for the supported-versions line. [Unverified] I haven't confirmed the label text. |
| RSA key fails on a resumed session | No ClientKeyExchange to unwrap | Count type-16 frames |
| Key loaded, still nothing | Key not for the *server* certificate (client, CA, or another server) | An experienced Wireshark developer said this usually means the key does not match the certificate |
| Key log set, nothing decrypts | Secrets for *other* sessions, or capture missing the handshake start | Does the capture include the ClientHello? |
| Intermittent failures | TCP reassembly settings | Reassembly of TCP streams must be on, and reassembling out-of-order segments is off by default since 3.0 (ch03.it02) |
| Unexplained failure | Need a trace | Set the *TLS debug file* preference (`tls.debug_logfile`) and read it [seclists](https://seclists.org/wireshark/2012/Sep/80)[wireshark](https://wiki.wireshark.org/TLS) |

A key log gives plaintext for every session it covers, so treat it as sensitive evidence. A user who hit failures with the sample on an old Linux build was asked to file a bug (2012 thread), which is a reminder that older versions behaved differently. [Unverified] Debug-log wording has changed over time, so don't search for exact old strings. [seclists](https://seclists.org/wireshark/2012/Sep/80)

**Stop and re-triage if:** two attempts yield no decrypted data. Check, in order: (1) cipher suite, (2) key log format or key file match, (3) TLS version. Then read the debug log. Do not try a third key blindly.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (5 minutes, timed, notes closed)  
> From memory, for `dump.pcapng` and `premaster.txt`, write: (a) the command that counts distinct ServerHello suites, (b) the preference you set, (c) what you accept as proof of success, (d) your stop-and-re-triage trigger.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r dump.pcapng -Y 'tls.handshake.type == 2' -V | grep 'Cipher Suite:' | sort | uniq -c | sort -rn`  
> > (b) *Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename* = path to `premaster.txt`.  
> > (c) Readable text in *Follow TLS Stream*, plus a hit count above zero on `tls and (http or http2)` if the payload is HTTP. Saving a preference proves nothing.  
> > (d) Two failed attempts, then check suite, key log format, and TLS version.  
> > *Why:* (a) turns "what is this?" into a counted fact, (b) is the only setting that covers ephemeral suites, and (c) rejects false success.

> [!question] Transfer: no preference set at all  
> Open `tls12-dsb.pcapng` from the Wireshark source tree with the key log preference empty and no RSA keys. Decrypted data appears anyway. What explains it, and how do you confirm?
>
> > [!check]- Answer & Why  
> > The wiki describes this file as a TLS 1.2 trace with decryption keys embedded. The secrets travel inside the file, so Wireshark needs no external key log. To confirm, clear every key preference, reopen the file, and see whether the same data still decrypts. [Unverified] I did not open this file. The explanation rests on the wiki's description only. *Why this matters:* a key log can be **embedded**, so "no preference set" does not mean "no key was used". [wireshark](https://wiki.wireshark.org/TLS)

### Retention Anchors

**Decision triggers**

- ServerHello says `TLS_RSA_…`, TLS ≤1.2, and a type-16 frame exists → the RSA key is eligible.
- ECDHE, DHE, or TLS 1.3 → you need a key log.
- No secret in hand → stop; that is the next unit.

**Invariants**

- The RSA key recovers the pre-master secret only if it travelled on the wire, which means no forward secrecy.
- A key log gives you the answer directly, so it works whatever the exchange.
- Success is *readable decrypted data*. A saved preference is not success.

**Error traps**

- Loading a key and calling it done without a before/after hit count.
- Using the wrong key (client, CA, another server) and expecting garbled output; you get silence.
- Blind-retrying a third time instead of reading the suite line.

**Timed drill (end of chapter):** write the suite-count command and the verification from memory in under 5 minutes.

## Metadata-only analysis when no key exists

## Metadata-only analysis when no key exists

### Advance Organizer

**Where you are.** Chapter 5 so far covered decrypting TLS when you hold a key: `SSLKEYLOGFILE`, or an RSA private key on a non-PFS handshake. This unit covers the opposite case. The capture contains **no key and no way to get one**, and you still owe your team a verdict.

**Two refreshers.**

- ch05.it01: a TLS handshake exposes, in the clear, who the client asked for (SNI) and, in TLS 1.2 and earlier, the server's certificate.
- ch01.it03: three tables (protocol hierarchy, conversations, endpoints) tell you what a capture is before you read any packet.

**Problem solved.** Encrypted payload is unreadable, but *how often*, *how much*, and *who claims to be there* are still visible. You will turn those into a verdict you can defend. The verdict is always a **hypothesis with numbers**, never a claim about content.

**Three new ideas (budget: 3)**

1. **Certificate fields as identity evidence.** The certificate is the server's claim about who it is, and its issuer is who vouched for that claim.
2. **Per-flow size pattern.** The bytes sent each way, compared across many connections to the same server.
3. **Inter-arrival regularity.** The gap $g_i = t_{i+1} - t_i$ between the start of one connection and the start of the next. A regular gap pattern is called beacon-like.

**Artifact.** Malware-Traffic-Analysis.net, 2026-10-01 "Natureforce" exercise pcap. The page lists a SOC alert for CNCmachineRMS RAT C2 traffic to an address on port 443. The page prints it as 195.63.128[.]106:443. A search snippet showed a different third octet, so copy the address from the page and confirm it in your own conversation table. The alert is a claim to test. It is not a fact. The site's zip files are password-protected, and the password is on the site's "about" page. Do not open the answers PDF until your verdict is written. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2026/10/01/index.html)[malware-traffic-analysis](https://www.malware-traffic-analysis.net/2026/10/01/index.html)

> [!warning] Provenance of this unit  
> The authoring session had no network and no copy of the pcap. So no number from the capture appears below. Every command is runnable, and its output is described by **shape** with `<…>` slots. You fill the slots on your own run. Do not treat any shape as observed output.

> [!question] Entry Prediction  
> Two TLS flows go to two servers. You may see only one summary number per flow before deciding. One is **total bytes transferred**. The other is **the gaps between connection starts**. Which separates "a person browsing" from "a script checking in on a timer" better? Commit to an answer, and say which flow type each number would fool you on.

> [!check]- Answer & Why  
> **Gaps** separate them better. Browsing is driven by human actions, so its gaps are irregular. A timer produces evenly spaced starts. Total bytes can fool you both ways. A one-minute check-in that sends tiny messages accumulates little. A single page load can be large and look "busy". Gaps still fail alone, because a legitimate timer looks the same (see the misconception below). So you pair gaps with the per-connection size pattern.

### Concrete-to-Abstract Model

**Concrete.** Think of two mail carriers. One walks a route when residents call, so arrival times vary. The other arrives every 60 s by clock, carrying a similar-sized envelope each time. You never open the envelopes (encryption). You can still log arrival times, envelope sizes, and the return address printed on the sender's label (the certificate).

**Representational.** The schematic below encodes only the timing idea. It is not data from the pcap.

<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 640 175" aria-labelledby="ttl1">  
<title id="ttl1">(svg_diagram) Schematic: connection start times on a time axis. Browsing ticks are irregular; a periodic channel has equal gaps.</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<line x1="40" y1="60" x2="620" y2="60" /><line x1="40" y1="135" x2="620" y2="135" />  
<g stroke-width="3"><line x1="60" y1="45" x2="60" y2="75" /><line x1="78" y1="45" x2="78" y2="75" /><line x1="84" y1="45" x2="84" y2="75" /><line x1="215" y1="45" x2="215" y2="75" /><line x1="228" y1="45" x2="228" y2="75" /><line x1="400" y1="45" x2="400" y2="75" /><line x1="530" y1="45" x2="530" y2="75" /><line x1="540" y1="45" x2="540" y2="75" /></g>  
<g stroke-width="3"><line x1="60" y1="120" x2="60" y2="150" /><line x1="150" y1="120" x2="150" y2="150" /><line x1="240" y1="120" x2="240" y2="150" /><line x1="330" y1="120" x2="330" y2="150" /><line x1="420" y1="120" x2="420" y2="150" /><line x1="510" y1="120" x2="510" y2="150" /><line x1="600" y1="120" x2="600" y2="150" /></g>  
</g>  
<g fill="currentColor" font-family="sans-serif" font-size="13">  
<text x="40" y="25">Browsing: gaps g1, g2, g3 … all different</text>  
<text x="40" y="105">Periodic channel: g1 ≈ g2 ≈ g3 … (one narrow band)</text>  
<text x="40" y="170">time → (schematic only, not data from the pcap)</text>  
</g>  
</svg>

**Abstract invariant.** Encryption hides *content*. It does not hide *when*, *how much*, or *who the server claims to be*. Each of these is evidence for a hypothesis about **behavior**, and none of them is evidence about **intent or content**.

```mermaid
flowchart TD
  A[Server and port from alert or conv table] --> B{Frames matching tls above 0?}
  B -- no --> C[Not TLS: run first-bytes check, re-triage]
  B -- yes --> D[View 1: per-connection bytes, both directions]
  D --> E[View 2: gaps between connection starts]
  E --> F[View 3: SNI plus certificate fields]
  F --> G{Pattern in at least one view?}
  G -- no, after 3 views --> H[Mark stream unresolved, move on]
  G -- yes --> I[Write hypothesis with numbers, claim no content]
```

### Worked -> Faded Practice + Misconception Repair

**Timebox: 15 min total for a novice.** Re-triage trigger: if no pattern emerges from the 3 views, mark the stream **unresolved** and move on. Do not start decrypting.

**Step 0 (2 min). Preserve the evidence.** You hash first and keep the file read-only so your numbers stay reproducible.

```bash
# Base: Kali rolling / Debian (pinned capture lab) | pkg: unzip, coreutils
# Record your version: tshark --version | head -1
unzip 2026-10-01-traffic-analysis-exercise.pcap.zip   # prompts for the password from the site's "about" page
sha256sum *.pcap | tee evidence.sha256
chmod a-w *.pcap
# Output shape: <64-hex-digest>  <name>.pcap
```

**Step 1 (2 min). Check it really is TLS.** An alert that says "port 443" only tells you the port. A custom protocol can also use 443.

```bash
P=$(ls *.pcap); S=195.63.128.106   # copy S from the page; confirm in the conv table
tshark -r "$P'' -Y ''ip.addr==$S && tcp.port==443" | wc -l   # frames on the flow
tshark -r "$P'' -Y ''ip.addr==$S && tls"            | wc -l   # frames dissected as TLS
# Output shape: two integers <N_all> and <N_tls>
```

Decision: if `N_tls` is 0 or far below `N_all`, this is not a clean TLS flow. Stop, do the first-bytes check from ch03, and re-triage. If the numbers are close, continue.

**Step 2 (6 min). Three views, scripted so it is repeatable.**

```bash
# beacon_view.sh — read-only. pkg: tshark, gawk/mawk (both fine), coreutils
#!/usr/bin/env bash
set -eu
pcap=$1; ip=$2
echo "== VIEW 1: conversations with $ip (size pattern) =="
tshark -r "$pcap'' -q -z ''conv,tcp,ip.addr==$ip"
echo "== VIEW 2: gaps between new connections, seconds, rounded (count gap) =="
tshark -r "$pcap'' -Y ''ip.dst==$ip && tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e frame.time_epoch \
| awk 'NR>1{printf "%d\n", ($1-prev)+0.5} {prev=$1}' | sort -n | uniq -c | sort -rn | head
echo "== VIEW 2b: fallback, gaps between client data packets (one long connection) =="
tshark -r "$pcap'' -Y ''ip.dst==$ip && tcp.len>0" -T fields -e frame.time_epoch \
| awk 'NR>1{printf "%d\n", ($1-prev)+0.5} {prev=$1}' | sort -n | uniq -c | sort -rn | head
echo "== VIEW 3a: SNI requested =="
tshark -r "$pcap'' -Y ''ip.addr==$ip && tls.handshake.type==1" \
  -T fields -e tls.handshake.extensions_server_name | sort | uniq -c
echo "== VIEW 3b: certificate fields (TLS 1.2 or earlier only) =="
tshark -r "$pcap'' -Y ''ip.addr==$ip && tls.handshake.type==11" -V \
| grep -E 'id-at-|utcTime|generalTime|dNSName' | sort | uniq -c | head -n 20
```

Run it with `bash beacon_view.sh "$P'' ''$S"`. The output shape is:

- **View 1:** one row per TCP stream, with frames and bytes each way plus start time and duration. Column layout varies by tshark version, so read the header line.
- **View 2:** rows of `<count> <gap_seconds>`.
- **View 3:** `<count> <SNI>`, then subject, issuer and validity lines. The grep patterns match tshark's `-V` text. [Unverified] on your version, so confirm once by reading `-V` output for one packet.

| What you read | Reading | Why |
| --- | --- | --- |
| Many short streams, near-equal bytes each way (View 1) | Scripted, repeated exchange | A person's pages vary in size. A fixed routine does not |
| One gap value holds most of the count (View 2) | Timer-driven | Humans do not click on a clock |
| Gaps spread in a band, not a point | Possibly a timer with jitter | Some tools add random delay on purpose |
| No cert lines, SNI still present | Likely TLS 1.3 | TLS 1.3 encrypts the certificate. The ClientHello stays readable |

**Alternatives rejected, and why.**

- Follow-stream ASCII shows only ciphertext.
- Object export finds no HTTP objects inside TLS.
- Decryption needs a key. A pcap does not contain one.
- The alert's label is a vendor's claim, so you test it and do not copy it.

**Step 3 (faded).**

> [!question]  
> Your View 3 shows SNI = `A`, but the certificate's DNS-name list (`dNSName`) does not contain `A`. Which of these are justified? (i) "The server is malicious." (ii) "The server presented a certificate not issued for the name the client asked for, which is worth recording." (iii) "Cannot tell from this alone whether it is a misconfiguration, a default certificate, or deliberate."

> [!check]- Answer & Why  
> (ii) and (iii) are justified. (i) is not. A mismatch is an observation about identity evidence. Misconfigured servers and shared-hosting default certificates produce it, so it does not establish intent. Record it as one line of evidence and move on to the next view.

**Wrong hypothesis to kill: "a regular interval proves malware."** Reproduce a benign timer in the lab to see that the same regularity appears without malware:

```bash
# Base: Kali rolling / Debian | pkg: tcpdump, curl (record: curl --version | head -1)
IP=$(getent ahostsv4 www.debian.org | awk 'NR==1{print $1}')
sudo timeout 300 tcpdump -i any -w /tmp/benign_periodic.pcap "tcp port 443 and host $IP" &
sleep 2
for i in $(seq 1 8); do
  curl -4 -s -o /dev/null --resolve www.debian.org:443:$IP https://www.debian.org/
  sleep 30
done
sudo kill %1 2>/dev/null; wait; sudo chmod a+r /tmp/benign_periodic.pcap
bash beacon_view.sh /tmp/benign_periodic.pcap "$IP"
# Output shape: View 2 count concentrated at one gap near 30 to 31.
# [Inference]: gap is 30 s plus curl runtime. If the server negotiates TLS 1.3, View 3b is empty.
```

Same regularity, no malware. Legitimate software update checks and monitoring agents behave the same way. **Regularity is a reason to look closer. It is not a verdict.**

**Second misconception: "a valid certificate means safe traffic."** A certificate says which name the server claims and which issuer vouched for it. Issuers such as Let's Encrypt hand out valid certificates to anyone who controls a domain, so a C2 server can have one. The certificate says nothing about what the client and server exchange.

**Step 4 (3 min). Write the verdict.**

> Hypothesis: the flow to `<ip>:443` looks like `<browsing | a periodic channel>`.  
> Evidence: `<N>` connections over `<T>` s; gaps cluster at `<g ± spread>`; bytes out about `<A>`, in about `<B>` per connection (`<spread>`); SNI `<name>`; certificate subject `<…>`, issuer `<…>`, valid `<from–to>` or "not visible (TLS 1.3)".  
> Not claimed: content, malware family, intent.

Only now open the answers PDF and compare.

### Exit Check (Production & Transfer)

> [!question]  
> **(a) Causal.** Explain why gaps and per-connection sizes can be read from an encrypted flow, while "what was sent" cannot. Name what each needs from the packets.  
> **(b) Transfer.** You rerun the benign loop with `sleep $((20 + RANDOM % 21))` (a random 20 to 40 s). Predict what View 2 looks like, and say what you would change so the "regular" signal is still visible.  
> **(c) Transfer.** A new capture negotiates TLS 1.3 for every flow. Which of the three views still work, and which hypothesis wording does that force?

> [!check]- Answer & Why  
> **(a)** Gaps need only packet timestamps and the SYN flag. Sizes need only frame lengths. Both are outside the encrypted record. Content lives inside it, so without a key you cannot read it.  
> **(b)** Gaps now fall across about 20 to 40 s. Each rounded value appears about once, so the stack count looks flat and "irregular". Bin the gaps (for example to 10 s) and the band is visible. This is also why jitter does not make the hypothesis unsupportable. It only means you must look for a band and not for a single value.  
> **(c)** Views 1 and 2 work, and View 3a (SNI) works because the ClientHello is plaintext. View 3b (certificate) is empty, because TLS 1.3 encrypts the certificate. You must word the hypothesis as "identity evidence not visible", not "no certificate".

### Retention Anchors

**Core primitives**

- Gap $g_i = t_{i+1} - t_i$ between connection starts, stack-counted after rounding.
- Per-connection bytes each direction, from the conversation table.
- SNI (requested name), certificate subject/issuer/validity/DNS names (claimed identity).

**Causal edges**

- Encryption hides content, so only timing, size and identity claims remain evidence.
- Timer-driven software produces narrow gap bands, so a narrow band is a reason to look closer.
- A legitimate timer produces the same band, so regularity alone never proves malware.
- A valid certificate proves the name and issuer, not the payload.

**Boundary conditions**

- TLS 1.3 hides the certificate. SNI stays visible unless the client hides it.
- Jitter widens the band. SYN retransmissions create spurious short gaps near 1 s.
- Zero `tls` hits on port 443 means it is not TLS, so re-triage.
- No pattern after 3 views means mark it unresolved and move on at 15 minutes.

**Chapter-end timed drill (preview, ch05.it04):** from memory, write the display filter that isolates the flow's ClientHellos and the loop that prints rounded connection gaps, against a clock.

## Timed drill: decrypt and extract

## Timed drill: decrypt and extract

### Advance Organizer

**Goal.** Given a capture where every byte of web traffic is hidden inside TLS, and a private key that came with the challenge, get the hidden files out. Then script it so anyone can rerun it and get the same bytes.

**You already know.** From ch05.it02, a private key can decrypt TLS only when the server chose RSA key exchange. From ch04.it04, `--export-objects` saves files from HTTP.

**New this unit (two ideas).**

1. **Command-line decryption option.** `-o NAME:VALUE` sets one Wireshark *preference* (a saved setting) for this single run.
2. **Decrypted-object export.** The same `--export-objects http,DIR` you already know, but run *after* decryption.

**Timebox: 12 minutes (novice).**

| Minutes | Job |
| --- | --- |
| 0–2 | Hash the files and write the one-sentence triage verdict |
| 2–6 | Decrypt and confirm that HTTP appears |
| 6–9 | Export |
| 9–12 | Verify with `file` and `sha256sum` |

**Stop and re-triage if decryption is not confirmed by minute 6.** Recheck the key file and the cipher suite (the cipher suite is the encryption recipe the server picked, covered in the Worked Example).

**Artifact and environment.**

- Capture: `rsasnakeoil2.pcap`, with its key `rsasnakeoil2.key`, from the Wireshark source repository's test suite (`github.com/wireshark/wireshark`, `test/captures/` and `test/keys/`). **[Verified]** downloaded 2026-12-05.
- Correction to the planning packet: this is a public test fixture, not a retired Gym challenge. I could not verify a Gym pcap with key material, so I used this one rather than invent one. It contains no flag. The practice target is the extracted files, and their hashes are the success check.
- Lab: Ubuntu 24.04.5 LTS container (Debian family), `tshark 4.2.2-1.1build3`, installed with `apt-get install -y tshark`. **[Unverified]** that Kali rolling prints identical output. Its tshark version may differ, so compare the counts, not the banner.

---

> [!question] Entry Prediction  
> You run `tshark -r rsasnakeoil2.pcap -q --export-objects http,out0` on a machine where you have never decrypted anything. The key file is sitting right next to the pcap. How many files land in `out0`, and why?

> [!check]- Answer & Why  
> **Zero files** **[Verified]**. tshark does not go looking for keys in the folder. The capture contains encrypted TLS records, so tshark never sees any HTTP to export. The key only helps if you tell tshark about it with `-o`.
>
> This kills the wrong hypothesis for this unit, **"GUI settings carry into tshark."** In this clean lab there is no saved profile, so nothing carries over.
>
> **Correction/nuance, [Inference]:** if you saved the key in the Wireshark GUI on your own machine, tshark may read that same saved profile. Don't rely on that. Spelling the setting out with `-o` makes the command self-contained, so it works on any machine and can be rerun.

---

### Conceptual Why + Worked Example

#### Step 0: Hash the evidence (read-only, as always)

```bash
# Ubuntu 24.04 (Debian family), tshark 4.2.2-1.1build3, curl
mkdir -p lab && cd lab
curl -sSfLO https://raw.githubusercontent.com/wireshark/wireshark/master/test/captures/rsasnakeoil2.pcap
curl -sSfLO https://raw.githubusercontent.com/wireshark/wireshark/master/test/keys/rsasnakeoil2.key
sha256sum rsasnakeoil2.pcap rsasnakeoil2.key
```

Observed **[Verified]**:

```
f3f74008e2585d35479b7a234010a584803c240d82723f1f857bac0eb8a8db57  rsasnakeoil2.pcap
4b1970677c88a558bda7ec37320ecbfa2f5f626ba9d0e04f279a63979a56f276  rsasnakeoil2.key
```

If your hashes differ, the upstream `master` branch has changed and your numbers will not match this unit. Stop and compare.

#### Step 1: Triage. What is it, and where do I look?

```bash
tshark -r rsasnakeoil2.pcap -q -z io,phs
tshark -r rsasnakeoil2.pcap -q -z conv,tcp
```

Observed **[Verified]**, trimmed:

```
tls   frames:33 bytes:22423          (nothing under tls; no http)
127.0.0.1:38713 <-> 127.0.0.1:443   37 frames  16 kB   12.37 s
127.0.0.1:38714 <-> 127.0.0.1:443    21 frames  7538 bytes  6.37 s
```

**Verdict (one sentence):** two TLS connections to port 443, with web traffic hidden inside. Look inside both connections, not at the packet list.

#### Step 2: Decide. Can the key work?

```bash
tshark -r rsasnakeoil2.pcap -Y 'tls.handshake.type==2' -V 2>/dev/null | grep "Cipher Suite:"
```

Observed **[Verified]**:

```
Cipher Suite: TLS_RSA_WITH_AES_256_CBC_SHA (0x0035)
Cipher Suite: TLS_RSA_WITH_3DES_EDE_CBC_SHA (0x000a)
```

Both start with `TLS_RSA_`, so the *server's private RSA key* is what protects the session secret. That is the non-PFS case, and a provided private key can open it. If a suite name said `ECDHE`, the same key would be useless.

```mermaid
flowchart TD
  A["pcap: tls frames, no http visible"] --> B{"ServerHello suite starts with TLS_RSA_ ?"}
  B -- "yes" --> C{"Key file provided by the challenge?"}
  B -- "no, ECDHE" --> X["Private key cannot decrypt: need a key log, else reason from metadata"]
  C -- "yes" --> D["tshark -o tls.keys_list:IP,PORT,http,KEYFILE"]
  C -- "no" --> Y["No key: metadata only"]
  D --> E{"http frames greater than 0 ?"}
  E -- "yes" --> F["--export-objects http,DIR"]
  E -- "no" --> G["Minute 6: recheck key file and cipher suite"]
  F --> H["file, then sha256sum"]
```

**Alternatives rejected:**

- `-z follow,tcp,ascii,0` would show only scrambled ciphertext.
- Sizes and timing are too coarse when the key is in hand.
- Using the GUI cannot be scripted.

#### Step 3: Decrypt and confirm

Anatomy of the option (flag, name, then four comma-separated fields):

| Piece | Meaning |
| --- | --- |
| `-o` | Override one preference for this run only |
| `tls.keys_list` | The preference name (the list of private keys) |
| `127.0.0.1,443` | Server address and port |
| `http` | Protocol to hand the decrypted bytes to |
| `rsasnakeoil2.key` | Path to the private key |

```bash
tshark -r rsasnakeoil2.pcap -o 'tls.keys_list:127.0.0.1,443,http,rsasnakeoil2.key' -Y http | head -3
```

Observed **[Verified]**:

```
   11   2.833071  127.0.0.1 → 127.0.0.1  HTTP 503 GET / HTTP/1.1
   19   2.944825  127.0.0.1 → 127.0.0.1  HTTP 5756 HTTP/1.1 200 OK  (text/html)
   21   2.964424  127.0.0.1 → 127.0.0.1  HTTP 471 GET /icons/jhe061.png HTTP/1.1
```

The same filter with no `-o` printed nothing. A hit count above zero (22 in the full run) is your proof that decryption worked.

> [!note] Old name  
> **[Inference]** Before Wireshark 3.0 the preference was called `ssl.keys_list`. If `-o` is rejected on an old build, check the preference name for your version.

#### Step 4: Export, then verify

```bash
mkdir out
tshark -r rsasnakeoil2.pcap -o 'tls.keys_list:127.0.0.1,443,http,rsasnakeoil2.key' -q --export-objects http,out
file out/*
sha256sum out/*
```

Observed **[Verified]** (11 files, trimmed):

```
out/%2f:             HTML document, ASCII text
out/apache_pb.png:   PNG image data, 259 x 32, 8-bit colormap, non-interlaced
out/back.gif:        GIF image data, version 89a, 20 x 22
out/blank.gif:       GIF image data, version 89a, 20 x 22
out/favicon.ico:     HTML document, ASCII text
out/jhe061.png:      HTML document, ASCII text
out/openlogo-25.jpg: HTML document, ASCII text
out/test(1):         ASCII text, with no line terminators
```

Three files named like images are really HTML. The server answered those requests with a 404 error page. `file` reads the first bytes, not the extension, so it catches this. Open `out/favicon.ico` and you see `<title>404 Not Found</title>`.

| File | sha256 |
| --- | --- |
| `%2f` (the `/` page) | `8689530e…96135c08` |
| `apache_pb.png` | `8fbb4375…90b72d37a` |
| `test2` | `b40e8d06…a3618f4d` |
| `test(1)` (12 bytes, `sdfsdfsdfsdf`) | `eac53dde…2153a8` |

> [!tip] Why these flags  
> `-q` silences the per-packet printout. `2>/dev/null` hides the harmless "Running as user root" warning (observed). `%2f` is how tshark names a request for `/`.

---

### Faded Example

New situation, same procedure. Your capture is `evidence.pcap`, the key is `server.key`, and the server is `10.0.0.5:8443`.

1. Hash first: `______ evidence.pcap server.key`
2. Confirm decryption: `tshark -r evidence.pcap ______ -Y http | wc -l`. What number means "go on", and what means "stop"?
3. Export: `tshark -r evidence.pcap ______ -q ______ out`
4. Verify: which two commands, and what do you look for?

> [!question] Fill in the four blanks (use your own paths and the 8443 port), then compare.

> [!check]- Answer & Why
>
> 1. `sha256sum evidence.pcap server.key`. Hash before touching anything, so you can prove the evidence did not change.
> 2. `-o 'tls.keys_list:10.0.0.5,8443,http,server.key'`. A result **greater than 0 means go on. Exactly 0 means stop** and re-triage, since you are not allowed to guess what is inside.
> 3. `-o 'tls.keys_list:10.0.0.5,8443,http,server.key' -q --export-objects http,out`. The `-o` must appear again. Each tshark run starts fresh, and a later command does not remember an earlier one.
> 4. `file out/*`, which checks magic bytes (is a ".png" really a PNG?), and `sha256sum out/*`, which pins the result for repeatability. Look for extension and format mismatches, like the three 404 pages above.
>
> **Why this works.** Decrypt-then-export is the same as the HTTP export you already knew. The only new part is the `-o` string, and the hit count is how you check that it worked.

---

### Boundary Conditions & Failure Modes

**Wrong hypothesis 2: "Decryption either fully works or fully fails."** It can work for some connections and not others.

| Experiment | HTTP frames | Result |
| --- | --- | --- |
| Full capture | 22 | All decrypted, 11 files |
| Only connection 0 (`-Y 'tcp.stream==0'`) | 12 | Partly decrypted, 6 files |
| Only connection 1 | 0 | Nothing |
| Full capture, frame 8 deleted (the key-exchange frame) | 0 | Nothing |
| Full capture, frame 6 deleted (ServerHello and certificate) | 0 | Nothing |

All **[Verified]**. **[Inference]** Connection 1 has no key-exchange message of its own (**[Verified]**: no handshake type 16 in that stream), so it appears to reuse the secret from connection 0's handshake. Connection 1 alone has no way to get that secret. Dropping the handshake frame kills both connections. **A capture that starts after the handshake is undecryptable** with a private key.

**Key-file trap [Verified].**

| Change | tshark result |
| --- | --- |
| Unrelated RSA key (`openssl genrsa`) | 0 frames, no error |
| Missing key file (tshark only) | 0 frames, no error message visible |
| Wrong port (`8443` instead of `443`) | Still 22 frames |

The wrong-port result surprised me. In 4.2.2 the key matched anyway, apparently via the server's certificate. **[Inference]** Do not use "wrong port" as your first explanation when you get zero hits. A missing, wrong, or non-RSA key is far more likely. Zero hits with no error is not "decryption failed loudly". It looks identical to "nothing there".

**The ECDHE limit.** A private key cannot open an `ECDHE` session. That needs a key log (ch05.it02) or a metadata-only approach.

**Repeatable script (bash, no Python).** Save this as `extract.sh`, then `chmod +x extract.sh`:

```bash
#!/usr/bin/env bash
# usage: ./extract.sh capture.pcap key.pem port outdir
set -euo pipefail
pcap=$1; key=$2; port=$3; out=$4
mkdir -p "$out"
sha256sum "$pcap'' ''$key"
n=$(tshark -r ''$pcap" -o "tls.keys_list:127.0.0.1,${port},http,${key}" -Y http 2>/dev/null | wc -l)
echo "decrypted http frames: $n"
[ "$n" -gt 0 ] || { echo "STOP: decryption not confirmed - re-triage"; exit 1; }
tshark -r "$pcap'' -o ''tls.keys_list:127.0.0.1,${port},http,${key}'' -q --export-objects ''http,${out}" 2>/dev/null
file "$out"/* | sed 's/^/  /'
```

Observed **[Verified]**: with the right key it printed `decrypted http frames: 22` and listed 11 files. With the unrelated key it printed `decrypted http frames: 0` then `STOP: decryption not confirmed - re-triage`. The script has the minute-6 stop rule built in. The script hardcodes `127.0.0.1` as the server address. Edit it for a real capture.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (set a 5-minute timer; no looking back)  
> From memory, write (a) the single command that decrypts and exports, and (b) the two verification commands. Run them on `rsasnakeoil2.pcap`. What three numbers or facts must you see?

> [!check]- Answer & Why  
> (a) `tshark -r rsasnakeoil2.pcap -o 'tls.keys_list:127.0.0.1,443,http,rsasnakeoil2.key' -q --export-objects http,out`  
> (b) `file out/*` and `sha256sum out/*`
>
> **Must see:** 11 files in `out`; the full capture gives 22 HTTP frames when you count with `-Y http`; and `jhe061.png`, `openlogo-25.jpg`, `favicon.ico` are reported as HTML, not images.
>
> **Why.** The count confirms decryption, the `file` output confirms the extraction, and the hashes make it repeatable. Skipping `-o` or the verification step is the two failure paths from earlier.

> [!question] Novel case (transfer)  
> A challenge gives you `capture.pcapng` and `keys.log` (a key log that the browser wrote). There is no private key. Write the decrypt-and-export command. Then say what changes in your triage decision.

> [!check]- Answer & Why  
> `tshark -r capture.pcapng -o 'tls.keylog_file:keys.log' -q --export-objects http,out`
>
> **[Inference]** The `tls.keylog_file` preference is the documented key-log counterpart of the RSA preference. I did **not** run this form in this lab, since the sample has only an RSA key, so confirm the hit count before trusting it.
>
> **What changes.** The ServerHello suite check no longer gates the decision, because a key log carries the actual session secrets and works for ECDHE too. Everything else stays the same: hash first, confirm hits above 0, export, `file`, `sha256sum`.

---

### Retention Anchors

**Decision triggers**

- TLS in the protocol hierarchy and no HTTP, plus a key file provided: check the ServerHello suite, then use `-o`.
- Suite starts with `TLS_RSA_`: a private key works. Suite starts with `ECDHE`: it does not.
- Zero hits at minute 6: recheck the key file and the cipher suite, then check that the handshake is in the capture.

**Invariants**

- Every tshark run needs its own `-o`. Nothing carries over.
- The hit count above 0 is your only proof of decryption.
- Verify exports with `file` and a hash, never by the extension.

**Common error traps**

- Reading zero hits as "no HTTP in the capture". It may mean a wrong key.
- Trusting `.png` or `.ico` names (3 of 11 here were 404 HTML pages).
- Using a capture that starts mid-connection and expecting the key to still work.

**Timed drill reminder.** Chapter 5 ends with writing the decrypt-and-export command from memory, against the clock.

## Chapter 5 Synthesis: Encrypted Traffic: Decrypt with Keys, Reason from Metadata

This chapter has one decision tree. First read the handshake. Then check whether you hold a secret that fits. If you do, decrypt and prove it with a hit count. If you don't, reason from metadata and say how far that evidence goes.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Capture with TLS in protocol hierarchy"] --> B["tshark -r FILE -Y tls.handshake"]
    B --> C{"ClientHello and ServerHello present?"}
    C -- "No" --> R["Stop and re-triage: decryption likely impossible"]
    C -- "Yes" --> D["Read ServerHello: version and cipher suite"]
    D --> E["Visible without keys: SNI, sizes, timing, direction, who spoke first"]
    D --> F{"Which secret do you hold?"}
    F -- "RSA private key, suite TLS_RSA, TLS 1.2 or lower, type-16 frame" --> G["Key recovers pre-master secret from the wire: no forward secrecy"]
    F -- "Key log, any suite or TLS 1.3" --> H["Key log gives the secrets directly"]
    F -- "ECDHE or DHE or TLS 1.3 and only a private key" --> I["Key is not eligible: silence, not garbage"]
    F -- "No secret in hand" --> M["Metadata-only analysis"]
    I --> M
    G --> J["Run with its own -o option each time"]
    H --> J
    J --> K{"Hit count above 0?"}
    K -- "No" --> L["Read the suite line, check key file and handshake present, then stop blind retries"]
    K -- "Yes" --> N["Export objects, verify with file and a hash"]
    M --> O["Connection gaps, bytes per direction, SNI, certificate if TLS 1.2"]
    O --> P["Narrow band is a reason to look closer, never proof"]
    P --> Q["No pattern after 3 views or 15 minutes: mark unresolved and move on"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode | Quick check |
| --- | --- | --- | --- | --- |
| **RSA private key** vs **key log** | A: suite starts `TLS_RSA_`, TLS ≤1.2, and a type-16 frame is in the capture | B: ECDHE, DHE or TLS 1.3, or any time you have one. It works whatever the exchange. | Wrong key (client, CA or another server's) gives zero hits, not garbled output. An ECDHE suite with an RSA key is also silent. | Read the ServerHello suite line first. |
| **TLS 1.2** vs **TLS 1.3** handshake | 1.2: Certificate travels before encryption starts, so names are readable | 1.3: Certificate comes after encryption starts, so names are hidden. Real version is in `supported_versions`. | Expecting certificate names in 1.3. Reading the ClientHello `TLSv1` label as the negotiated version. | The ServerHello shows `0x0303` or `supported_versions`. |
| **SNI** vs **certificate names** | SNI: the name the client *asked for*, in the ClientHello | Certificate subject, issuer, validity and DNS names: the identity the server *claims* | Believing 1.3 hides SNI by default. That is true only with ECH. Treating a valid certificate as proof of what the payload is. | Check SNI in the ClientHello. Check the certificate only in 1.2. |
| **Decrypting** vs **metadata analysis** | Decrypt when you hold a secret that fits the suite | Use metadata when you hold no secret, or the secret doesn't fit | Grinding on decryption without a secret. Treating metadata as content. | Do you hold a secret that matches the suite? |
| **Hit count above 0** vs **saved preference** | Hit count: readable decrypted data is the only success | A saved preference or loaded key file shows nothing | Calling it done after loading the key. Reading zero hits as "no HTTP in the capture". | Run the filter before and after, and compare counts. |
| **Regular timing** vs **malware** | Narrow gap band: a reason to look closer | Evidence of malicious behavior needs more than the timer pattern | A legitimate timer makes the same band. Jitter widens it. SYN retransmissions create fake gaps near 1 s. | Round the gaps, count them, and check SNI, bytes and certificate too. |
| **File extension** vs **file type** | Check with `file` and a hash | Don't trust `.png` or `.ico` names | 3 of 11 exports were 404 HTML pages. | `file` plus a hash on every export. |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You hold a server's RSA private key file. The ServerHello suite line starts with `ECDHE_RSA`, and the version is TLS 1.2. You load the key with `-o`, run your HTTP filter, and get 0 hits. A teammate says, "There's just no HTTP in this capture." What do you tell them, and what do you ask for?

> [!check]- Answer & Why  
> Zero hits here doesn't mean "no HTTP". The suite is ECDHE, which has forward secrecy, so the RSA key never recovered the pre-master secret. The key is ineligible, and the result is silence, not garbled output. You need a **key log**. Without one, move to metadata analysis. The decision comes from reading the suite line, not from retrying the command.

> [!question]  
> **Problem 2.** A capture has no key material. The ServerHello carries `supported_versions` showing TLS 1.3. A colleague says, "The SNI is hidden because it's 1.3, and the certificate will tell us the site." You list the connection-start gaps in seconds after rounding: `60, 59, 60, 61, 60, 60, 300, 60`. What is wrong with your colleague's claims, and what can you say about the gaps?
>
> What would you check next?

> [!check]- Answer & Why  
> Both claims are wrong. TLS 1.3 does not hide SNI by default, only with ECH, so read it from the ClientHello. The certificate is **hidden** in 1.3 because it is sent after encryption starts, so it can't name the site. The gaps form a narrow band near 60 s with one outlier. That is a reason to look closer, not proof, because a legitimate timer produces the same band. Next, check the per-direction bytes in the conversation table and the SNI. Add more views if needed. If nothing resolves after 3 views or 15 minutes, mark it unresolved and move on.

> [!question]  
> **Problem 3.** Timed drill. You are given a capture and a key file. The protocol hierarchy shows TLS and no HTTP. The ServerHello suite is `TLS_RSA_WITH_AES_128_GCM_SHA256` on TLS 1.2. At minute 6 you still have 0 hits. After a successful fix, you export 11 files, and 3 turn out to be 404 pages named `.png` or `.ico`.
>
> (a) In what order do you check things?
>
> (b) What mistake do the exports illustrate?

> [!check]- Answer & Why  
> (a) The suite is `TLS_RSA_`, so a private key is eligible and the likely causes are the key file or the capture. Recheck that the key file is the **server's** key, not a client or CA key. Confirm that every tshark run carries its own `-o`, since nothing carries over. Then check that the capture contains the handshake, because a capture that starts mid-connection can't be decrypted even with the right key. Prove success only with a hit count above 0.
>
> (b) Trusting file extensions. Verify every export with `file` and a hash, because the name alone isn't evidence of the content.

> [!question]  
> **Problem 4.** Analyst X says, "The traffic is encrypted, so it reveals nothing, so I can't triage it." Analyst Y says, "The gaps are regular at 30 s and the certificate is valid, so it's benign."
>
> Using only metadata and handshake fields, name two things Analyst X is missing and two things Analyst Y is over-claiming.

> [!check]- Answer & Why  
> **X is missing:** the SNI and ServerHello fields (version and suite) are readable. Record sizes, timing, direction and who spoke first also remain visible. "Encrypted traffic reveals nothing" is refuted. The command `tshark -r FILE -Y tls.handshake` shows the handshake fields.
>
> **Y is over-claiming:** a narrow gap band is produced by legitimate timers and malware alike, so regularity never proves either. A valid certificate proves the name and issuer, not the payload. Y should treat the pattern as a lead and look at bytes per direction and SNI too.

### Novel Transfer Challenge

> [!question]  
> You receive a capture from a smart sensor. It talks to a collector on **port 8883**, not 443, and the traffic is not HTTP. The `tls.handshake` filter shows a ClientHello and ServerHello, and the ServerHello suite is ECDHE with TLS 1.2. The vendor sends you the collector's RSA private key file and says "that should open it." The sensor firmware can't write a key log.
>
> (a) What is your first command, and what do you read from it?
>
> (b) Will the vendor's key work? Why or why not?
>
> (c) What evidence can you still use, and what is the limit of your conclusion?

> [!check]- Answer & Why  
> (a) Run `tshark -r FILE -Y tls.handshake`. Read the SNI from the ClientHello. Read the version and suite from the ServerHello, with the real version in `supported_versions` if it were 1.3. Note the sizes, timing and direction. The port and protocol differ from the practice cases, but the handshake logic is the same.
>
> (b) No. The suite is ECDHE, so the RSA key cannot recover the secrets, and you would get silence rather than garbled output. Loading the key and calling it done would also skip the before/after hit count. You need a key log, and the sensor can't produce one, so you have no secret in hand and should stop trying to decrypt.
>
> (c) Use metadata. The gaps between connection starts (rounded, stack-counted) show whether the sensor reports on a timer. Bytes per direction come from the conversation table. SNI gives the requested name. Because it's TLS 1.2, the certificate subject, issuer, validity and DNS names are also readable, and they are the server's claimed identity. A regular band fits a timer-driven sensor, but a legitimate timer produces the same band, so it cannot prove the traffic is benign or malicious. A valid certificate proves the name and issuer, not the payload. State the finding with that limit, and if no pattern emerges after 3 views or 15 minutes, mark it unresolved and move on.


# Hidden Channels and Layered Encodings

## Header-field covert channels (ports, TTL, IP ID)

## Header-field covert channels (ports, TTL, IP ID)

### Advance Organizer

**Where you are:** Chapter 6 of 9, Hidden Channels and Layered Encodings. You already triage a capture, filter it, follow streams and export objects. Every earlier unit looked for data in the *payload* (the content a packet carries). This unit asks what to do when the payload is junk.

**Two refreshers:**

- *Field extraction and stack-counting (ch02.it03):* `tshark -T fields -e X | sort | uniq -c` counts how often each value of field X appears, so a rare or oddly spread value stands out.
- *Ranking UDP flows (ch03.it03):* you rank UDP pseudo-streams by bytes, duration and direction asymmetry, and check the first bytes of each.

**Problem this unit solves:** you have a capture where every payload is meaningless, yet the capture is clearly "about" something. You need to find which header field is carrying the message, rebuild it in order, and script it.

**New terms (4):**

- **Covert channel:** a path for hidden data inside traffic that looks ordinary.
- **Header field as a data carrier:** a header value the sender chooses freely and the receiver's software ignores, so it can hold a message.
- **Anomaly signature:** a value that varies where the protocol would normally keep it constant.
- **Reconstruction in packet order:** reading the carrier values in `frame.number` order, then mapping them to characters.

**Artifact (retired, public):** picoCTF 2019, *shark on wire 2*, file `capture.pcap`, 300 points.

> **Provenance, read this first.** I could not download `capture.pcap` in the authoring sandbox (its network allowlist excludes the picoCTF archive). Every value below comes from three public write-ups, and every `tshark` command is therefore marked **[Unverified]** until you run it on your own copy. Commands I *did* run are marked **Observed**. Your lab copy is the ground truth. Run `sha256sum capture.pcap` and record the hash, because none was pinned at authoring.

> [!question] Entry Prediction  
> Someone leaks a 33-character secret through a capture. Every packet goes to the same destination IP address and port, and every payload is the same five letters. Using only what you know about how normal programs send UDP, predict which kind of header field must differ from packet to packet. Also predict what that does to the UDP conversation table (`-z conv,udp`).
>
> > [!check]- Answer & Why  
> > The carrier must be a field the sender controls but the receiver ignores. The destination IP and port are fixed because the receiver must keep getting the packets. The payload is identical, so it carries nothing. That leaves fields like the **source port**. A normal program opens one socket and keeps one source port for the whole flow, so a source port that changes every packet is unusual. [Inference] Each distinct source port makes a distinct 4-tuple, so `conv,udp` should list many tiny one-packet conversations, not one long one. That is why ranking by bytes would rank this channel *low*.

### Concrete-to-Abstract Model

**Concrete case.** Write-ups of this capture report that UDP packets to destination port 22 carry decoy payloads. The first and last packets say `start` and `end`, and the packets between them contain `aaaaa`. Searching the payloads for "pico" gave only false positives. Following one of these UDP streams turned out to be a red herring. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)[github](https://robinva-uit.github.io/posts/SharkOnWire2)

**What stood out instead.** The destination port and the UDP length were identical across these packets, but each one had a different source port, always five digits starting with 5. [github](https://zomry1.github.io/shark-on-wire-2)

**Representational table (the dissection tree, read for what each field normally does):**

| Layer | Field | Normal behaviour | This capture |
| --- | --- | --- | --- |
| IP | `ip.ttl` | one value per sender and path | not checked in the sources |
| IP | `ip.id` | a label that follows the sender's own pattern | not checked in the sources |
| UDP | `udp.dstport` | fixed (the service) | constant, 22 |
| UDP | `udp.length` | follows payload size | constant, per the write-up |
| UDP | `udp.srcport` | fixed per socket | **varies every packet** |
| Payload | bytes | the data | decoys |

```mermaid
flowchart LR
  A["Frame: Ethernet > IP > UDP > payload"] --> B["Payload: start / aaaaa / end (decoy)"]
  A --> C["udp.srcport: varies per packet"]
  C --> D["Order by frame.number"]
  D --> E["Subtract 5000 per value"]
  E --> F["chr() gives a printable character"]
  F --> G["Validate: picoCTF{...}"]
```

**Abstract invariant.** A header field is a carrier when three things hold: the sender controls it, the receiver's software ignores it, and its values vary with no protocol reason. The *tell* is variation. The *proof* is that the values, in order, map to printable text.

### Same test, three carriers

| Carrier | Plain-language meaning | Normal pattern | Tell |
| --- | --- | --- | --- |
| Source port | the sender's "return address" number | one per socket | changes per packet within one flow |
| TTL (time to live) | a counter each router lowers by one | one value per sender and path | many different values from one sender |
| IP ID | a 16-bit label used to match fragments | follows the sender's own rule | values that break that rule yet map to text |

Only the source port is confirmed for this pcap. TTL and IP ID share the same recognition test but have no verified example in this unit. `tshark` normally prints `ip.id` as 0x-prefixed hex, so convert it before mapping.

### Worked -> Faded Practice + Misconception Repair

**Worked example (decision first).** You have already triaged and the interesting traffic is UDP to port 22. You want to *rank fields by how much they vary*, which beats scrolling.

*Base image: Kali (pinned lab image). Package: `tshark`, run `tshark --version` and record it, since no version was pinned at authoring.*

```bash
tshark -r capture.pcap -Y 'udp.dstport == 22' -T fields \
  -e frame.number -e frame.time_relative -e udp.srcport -e udp.length -e ip.ttl -e ip.id \
  -E separator=, > fields.csv
wc -l fields.csv
for c in 3 4 5 6; do echo "col $c''; cut -d, -f$c fields.csv | sort | uniq -c | sort -rn | head -n 5; done
```

**[Unverified]**: not run at authoring, so your terminal is the observation. Columns 3-6 are source port, length, TTL and IP ID. A column where one value dominates is constant. A column with many different values is a candidate. Don't assume which one it is. Let the counts decide.

**Alternatives rejected, and why:**

- *Payload search:* the write-ups report decoys and false positives.
- *Follow stream:* reported as a red herring, and a stream view cannot show a header field.
- *Destination port and length:* constant, so they carry nothing.

**Decode, with the causal reason for each step.** The reported source ports run from 5048 to 5125, a band 78 wide, all at or above 5000. That is far too tight for random operating-system ports, which fits ports chosen to encode something. The write-up reports that subtracting 5000 yields readable ASCII, and that the first and last frames carry exactly 5000. Those two markers decode to 0, which is not printable, so the script skips them. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)

**Observed** (Ubuntu 24.04, `mawk` 1.3.4, Python 3.12.3). Not Kali, but the decode stage is plain awk. The port list was derived from the published decimals plus the 5000 offset, not read from the pcap:

```bash
awk '$1 != 5000 { printf ''\%c'', $1 - 5000 } END { print "" }' ports.txt
# picoCTF{p1LLf3r3d_data_v1a_st3g0}
```

The published decimal list decodes to the same string. [github](https://zomry1.github.io/shark-on-wire-2)

> [!question] Faded step: decode by hand  
> The first eight ports in order are 5112, 5105, 5099, 5111, 5067, 5084, 5070, 5123. Subtract 5000 and map each to ASCII. What do the first four spell, and what do the last four tell you about the format?
>
> > [!check]- Answer & Why  
> > 112, 105, 99, 111 are `p`, `i`, `c`, `o`. 67, 84, 70, 123 are `C`, `T`, `F`, `{`. Together that is `picoCTF{`, the flag prefix. A correct decode starts with the known format, so the prefix is your early proof that the offset is right.

> [!question] Faded step: finish the script  
> Complete the front half so it runs on the pcap. Write the filter and the field to extract, then pipe into the awk above.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > #!/usr/bin/env bash
> > tshark -r "$1" -Y 'udp.dstport == 22' -T fields -e udp.srcport \
> >   | awk '$1 != 5000 { printf ''\%c'', $1 - 5000 } END { print "" }'
> > ```
> >
> > The display filter keeps only the carrier stream. The single `-e` field makes the output one value per line, which is what awk reads. The filter and the field come from the decision above. **[Unverified]** as a whole, because the `tshark` front half was not run. Validate before submitting with `./extract.sh capture.pcap | grep -E '^picoCTF\{[^}]+\}$'`.

**Misconceptions repaired:**

| Wrong belief | Evidence that kills it |
| --- | --- |
| "Hidden data lives in the payload." | The payloads are `start`, `aaaaa` and `end`, and payload searches give false positives. |
| "Capture order is data order." | Check `frame.time_relative` in `fields.csv` is non-decreasing. UDP carries no counter, so the real proof is that the decoded text is readable. |

**Failed path:** payload search first. Cost: minutes of scrolling on a stream view that cannot show the answer.

**Timebox and stop trigger.** Budget 25 minutes for a novice. **Re-triage if** after trying the offset (`-5000`) and a shift (`% 1000`) the values show no consistent mapping to printable ASCII. Then switch to another field (`ip.ttl`, `ip.id`, `udp.length`) and re-run the counting loop. Note also that one write-up places the start and end markers at frames 1104 and 1303. I did not reconcile those frame numbers with the 33 decoded characters [Unverified], so print `frame.number` and judge from your own data.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does the source port work as a carrier, and why does a payload search fail on this capture?
>
> > [!check]- Answer & Why  
> > The receiver needs the destination IP and port, so those cannot vary. It ignores the source port for one-way delivery, so the sender can choose it freely. The payload search fails because the payloads are decoys. The data lives where the search never looked.

> [!question] Transfer (hypothetical, no invented data)  
> In some other capture, one sender's packets to one destination have identical payloads and identical source ports, but `ip.ttl` takes dozens of values. What two tests do you run before calling it a channel, and what do you do if the first fails?
>
> > [!check]- Answer & Why  
> > Test 1: do the values, in `frame.number` order, map to printable characters with some offset or shift? Test 2: does a decoded string start with a known format such as `picoCTF{`? If test 1 fails after the offset and the shift, do not keep forcing it. Re-triage to the next field, as the stop trigger says. Many varying TTL values are only a candidate until a mapping proves them.

> [!question] Timed recall (3 minutes, no notes)  
> Write from memory: the display filter, the `-e` field list for counting, and the awk one-liner.
>
> > [!check]- Answer & Why  
> > Filter: `udp.dstport == 22`. Counting: `-e frame.number -e udp.srcport -e udp.length -e ip.ttl -e ip.id` with `-E separator=,`, then `cut | sort | uniq -c | sort -rn`. Decode: `awk '$1 != 5000 { printf ''\%c'', $1 - 5000 }'`. Speed comes from composing these without scrolling.

### Retention Anchors

- **Primitives:** carrier field; anomaly signature (varies where the protocol keeps it constant); order by `frame.number`; map to ASCII; validate the format.
- **Causal edges:** payload is a decoy -> look at headers -> count distinct values per field -> the varying field is the candidate -> a printable mapping proves it.
- **Boundary conditions:** the mapping must be proven, not assumed. If it fails, move to another field. Only the source port is verified for this pcap, and the `tshark` commands need your run to become observed.

## ICMP payload channels

## ICMP payload channels

### Advance Organizer

**Where you are.** Chapter 6 is about traffic that looks ordinary and carries something extra. In ch06.it01 you read hidden values out of header fields (ports, TTL, IP ID). This unit moves to the *body* of an ICMP packet, the bytes after the header. You already know the display-filter grammar from ch02.it01 (field, operator, value, joined by `&&`), and you will use it constantly here.

**New words, defined once.**

- **ICMP** (Internet Control Message Protocol) is the network layer's "are you there?" protocol. It has no ports and no streams.
- **Echo request** (type 8) is the packet `ping` sends. **Echo reply** (type 0) is the answer.
- **Data field** is the chunk of arbitrary bytes after the 8-byte ICMP header. The request fills it and the reply is supposed to hand it back unchanged. Wireshark/tshark name it `data.data` and its length `data.len`.

**The problem this unit solves.** A capture contains tens of thousands of ICMP packets. You must decide in about five minutes whether they are ordinary pings or a hidden channel, and then pull the hidden bytes out with a command you can re-run.

**Timebox: 20 minutes for a novice.** Stop and re-triage if the payloads are identical across packets. Then the channel is probably elsewhere (timing or sizes), not in the content.

**Lab note (read before copying commands).** Every output below was observed on **Ubuntu 24.04.5** with `tshark 4.2.2` (apt `4.2.2-1.1build3`), `xxd 2023-10-25`, `unzip 6.00`, `iputils-ping 20240117` and Python 3.12.3. Your pinned Debian/Kali lab has the same packages, but I did not run it there. Tool versions may differ, so compare your own output to mine before trusting the details.

> [!question] Entry Prediction  
> Pretend you have never seen a ping capture. A normal `ping` sends the same kind of packet repeatedly, each time asking "are you there?". Predict two things before opening the answer. (1) If the same host pings the same target 10,000 times with a normal tool, how many *different* payloads would you expect to find? (2) If someone is smuggling a file inside those pings, which of "packet size" and "payload content" would you expect to change?
>
> > [!check]- Answer & Why  
> > (1) Almost always **one** distinct payload, apart from a timestamp that tshark pulls out separately. A normal ping tool fills the data field with a fixed pattern, so it has no reason to vary. (2) That depends on the smuggler. A careful one keeps every packet the same size, because a size change is easy to spot. That leaves the *content* as the variable. You check both, and you verify which one moves rather than guessing. The case below does exactly this.

### Concrete-to-Abstract Model

**Concrete: a normal ping, captured by me.** This capture is self-generated, not a CTF artifact. It is the baseline we compare against.

```bash
# Base: Ubuntu 24.04.5 (lab: Debian/Kali). Packages: iputils-ping 20240117, tcpdump, tshark 4.2.2
sudo tcpdump -i lo -w base.pcap -c 8 icmp &      # capture on loopback
ping -c 4 127.0.0.1                              # a plain default ping
tshark -r base.pcap -Y icmp -T fields -e icmp.type -e data.len | sort | uniq -c
tshark -r base.pcap -Y 'icmp.type==8' -T fields -e data.data | sort | uniq -c
```

Observed output:

```text
      4 0	40
      4 8	40
      4 101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
```

- Four requests (type 8) and four replies (type 0).
- Every data field is 40 bytes.
- All four requests carry the **same** payload: the counting bytes `0x10, 0x11, 0x12, …, 0x37`.
- The 16 bytes before that are a timestamp, which tshark shows separately as `icmp.data_time`. I saw it differ per packet, for example `00:15:59.388571` then `00:16:00.411454`.

The fixed counting pattern is the **expected pattern** for this ping tool. It is the baseline the anomaly will break.

**Structural: where the extra data hides.**

```mermaid
flowchart LR
  A["IP header<br/>src, dst, TTL"] --> B["ICMP header (8 bytes)<br/>type 8 or 0, checksum,<br/>identifier, sequence"]
  B --> C["Data field<br/>16-byte timestamp +<br/>40 bytes of payload"]
  C --> D{"Same bytes every packet?"}
  D -- "yes" --> E["Normal ping<br/>(tool pattern)"]
  D -- "no, varies" --> F["Candidate channel:<br/>content carries data"]
  C --> G{"Same length every packet?"}
  G -- "no, varies" --> H["Candidate channel:<br/>size carries data"]
===END_DIAGRAM===
```

**Invariant (the rule to keep).** *A normal ping's data field is fixed in size and fixed in content (apart from the timestamp). Whatever varies is where the channel can live.* Two of the three concepts for this unit follow directly. The echo data field is the carrier. The size and content are the signal. A mismatch with the expected pattern is the alarm.

### Worked → Faded Practice + Misconception Repair

#### The artifact

**Challenge:** "Oldest Trick", HTB Cyber Apocalypse 2021, forensics, rated 1/5 stars by the writeup author. It is a **retired** challenge. Its description reads "The invaders have used the oldest trick in the book." The capture is archived in the public writeup repository `lasq88/CTF`, path `HTB Cyber Apocalypse 2021/forensics_oldest_trick/older_trick.pcap`. I fetched it at repository commit `5633bbd4587d`.

Pin it before you touch anything (hash-then-analyse, and the pcap is read-only evidence):

```bash
sha256sum older_trick.pcap
```

```text
875d04c61dd7bb339d42c3c3c239c68c8e263344130a20a55296b05ade7b07f3  older_trick.pcap
```

If your hash differs, stop. You have a different file and none of the numbers below apply.

#### Step 1: triage (target: under 5 minutes)

```bash
capinfos -c -u older_trick.pcap          # packets and duration
tshark -r older_trick.pcap -q -z io,phs  # protocol hierarchy
tshark -r older_trick.pcap -q -z conv,ip # IP conversations
```

Observed: 37,366 packets over 160.67 s. In the protocol hierarchy, `icmp` is **20,232 of the 20,544 IPv4 frames**, which is nearly all of it. The conversation table shows the largest pair by far is `192.168.1.7 <-> 192.168.1.8`: 20,232 frames, 2,023 kB, running 124.1 s. Everything else is small (DNS, TLS, ARP).

**Decision, and the alternatives rejected.** A pcap that is mostly ICMP is unusual, and this one conversation holds all of it.

- *Rejected:* the TLS traffic. It is real, but it is small and spread across many hosts, which looks like ordinary browsing.
- *Rejected:* DNS. Only 94 frames.
- *Chosen:* the ICMP conversation, because it is both the rare protocol and the largest byte count.

**Verdict sentence (written, one sentence):** "Mostly ICMP echo between 192.168.1.7 and 192.168.1.8; look at the echo data field."

#### Step 2: compare against the baseline pattern

```bash
tshark -r older_trick.pcap -Y icmp -T fields -e icmp.type -e data.len | sort | uniq -c
tshark -r older_trick.pcap -Y 'icmp.type==8' -T fields -e data.data | sort -u | wc -l
tshark -r older_trick.pcap -Y 'icmp.type==8' -T fields -e data.data | sort | uniq -c | sort -rn | head -3 | cut -c1-60
```

```text
  10115 0	40
  10117 8	40
9201
    878 0000000000000000000000000000000000000000000000000000
     14 0101010101010101010101010101010101010101010101010101
      7 0404040404040404040404040404040404040404040404040404
```

Read this against the baseline:

| Property | Normal ping (my baseline) | Oldest Trick |
| --- | --- | --- |
| Data length | 40 every time | 40 every time |
| Distinct payloads in requests | 1 of 4 | **9,201 of 10,117** |
| Payload is the counting pattern `10 11 12…` | yes | no |

**The size is identical, so the size is not the signal. The content varies, so the content is.** The most common payload is all zeros (878 times). A file full of padding looks like that, and a ping tool never would.

**Wrong hypothesis, killed.** The wrong hypothesis is *"ICMP carries no data, so it is ignorable"*, and the data above kills it: 9,201 different payloads cannot come from a fixed ping pattern. A second wrong guess is that the hidden data sits in the identifier or sequence fields, as in ch06.it01. Check it:

```bash
tshark -r older_trick.pcap -Y 'icmp.type==8' -T fields -e icmp.ident -e icmp.seq | sed -n '1,3p'
```

Observed on the first requests: identifier `45477, 45478, 45479…`, sequence constantly `1`. The identifier simply counts up. It carries no message, so reject it and move to the data field.

#### Step 3: look at one payload, then see what it is

```bash
tshark -r older_trick.pcap -Y 'frame.number==1811' -V -O icmp | sed -n '12,18p'
```

The data field of frame 1811 is:

```text
504b0304140000000000729e8d52659b 504b0304140000000000729e8d52659b 504b030414000000
```

Notice two things:

- The first bytes `50 4b 03 04` are `PK\x03\x04`, the **magic bytes** of a zip file (you met magic bytes in ch01).
- The 16-byte block `504b…659b` appears **two and a half times** inside the 40 bytes. So each packet carries only **16 useful bytes**, repeated to fill the 40.

**Why 16 repeating bytes?** `ping` can fill the data field with a user-supplied pattern, and `ping -p` accepts up to 16 bytes. I can show that this explains the capture. This is my own reproduction, **not CTF data**:

```bash
sudo tcpdump -i lo -w rep.pcap -c 2 icmp &
ping -c 1 -p 504b0304140000000000729e8d52659b 127.0.0.1
tshark -r rep.pcap -Y 'icmp.type==8' -T fields -e data.len -e data.data
```

```text
40	504b0304140000000000729e8d52659b504b0304140000000000729e8d52659b504b030414000000
```

That matches frame 1811 byte for byte. I stop short of claiming which tool the attacker actually used, but the same behaviour reproduces here. [Inference]

#### Step 4: do replies carry new data?

Each reply should only echo the request. Verify rather than assume:

```bash
tshark -r older_trick.pcap -Y icmp -T fields -e icmp.type -e icmp.ident -e data.data > all.tsv
```

I compared each reply to the request with the same identifier. Result: **10,115 of 10,115 replies are identical to their request**, and 2 requests have no reply. So the replies add nothing. This is the second misconception from the brief: each packet does *not* carry a unique message. Replies mirror requests, so you extract from the requests only and ignore half the traffic.

> [!question] Faded Step: choose the extraction slice  
> Each request has 40 payload bytes made of a repeating 16-byte block. You want to rebuild the file. Do you keep bytes `0:16`, bytes `8:24`, or all 40 bytes of every packet? Predict, then check the hint in the answer.
>
> > [!check]- Answer & Why  
> > Keep `0:16`, which is **32 hex characters**, with `cut -c1-32`. All 40 bytes would repeat the same 16 bytes again and corrupt the file. The slice `8:24` starts in the middle of a block, so it rebuilds the wrong bytes. I tested both on this pcap. Slice `0:16` produced a valid zip (`unzip -t` reported no errors). Slice `8:24` produced data that `file` called plain `data`, with no zip structure. The right slice is the one whose output *parses*, which is why validation comes before submitting.

#### Step 5: extract and script it so it is repeatable

```bash
tshark -r older_trick.pcap -Y 'icmp.type==8 && ip.src==192.168.1.7' \
       -T fields -e data.data | cut -c1-32 | xxd -r -p > oldest.zip
sha256sum oldest.zip
file oldest.zip
unzip -tq oldest.zip
```

```text
76b79f4b31e0452182933d38391055c21a8b5ad4fa931fb6fdf7a38e9337b112  oldest.zip
oldest.zip: Zip archive data, at least v2.0 to extract, compression method=store
No errors detected in compressed data of oldest.zip.
```

It ran in 0.78 s and gave 161,872 bytes (10,117 × 16). A separate Python reassembly using `bytes.fromhex` produced the identical file. The causal chain is: the filter picks requests from the sender only → `data.data` prints each payload as hex → `cut` keeps the first 16 bytes → `xxd -r -p` turns hex back into bytes → the zip parses.

`unzip -l` lists 36 files with names starting `fini/` (for example `fini/cert9.db` and `fini/cookies.sqlite`). It looks like a copy of a browser profile folder. What is in those files, and what the challenge intends you to do with them, is a separate step that this unit does not cover.

**Capture order.** Here the identifier rises in capture order with no repeats, and the zip parses, so capture order was safe. Treat that as something you verify each time, not a guarantee.

**Stop and re-triage if:** the 16-byte slice gives output that `file` calls plain `data`, or `unzip -t` reports errors. Re-check your slice and your sender filter before spending more time on this stream.

> [!question] Faded Step: baseline check on an unfamiliar capture  
> A different capture has 8,000 echo requests, all with `data.len` of 56. `sort | uniq -c` on `data.data` prints a single line with count 8,000. Is there a content channel? What do you test next, and what does your time budget say?
>
> > [!check]- Answer & Why  
> > There is **no content channel**: one distinct payload means the data is a fixed pattern. This is the brief's re-triage condition ("payloads are identical across packets"). Stop digging in the data field and move the search to **timing or sizes**. Plot the inter-arrival gaps (beacon-like regularity) and check whether `data.len` varies by packet. Here length does not vary, so timing is the next candidate. Cut your losses at the timebox. Do not keep rereading bytes that are all the same.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words, why did the 40-byte length make "size" a useless signal in Oldest Trick, and why did counting *distinct payloads* work as the detector?
>
> > [!check]- Answer & Why  
> > A signal is only useful if it varies. All 20,232 data fields were 40 bytes long, so length could not carry or reveal information. The payload content varied in 9,201 different ways, while a normal ping gives one fixed pattern. Counting distinct values (stack counting) turns "does it look odd?" into a number you can compare with the baseline of 1.

> [!question] Novel application, timed (target under 2 minutes)  
> You receive a pcap with 5,000 echo requests and 5,000 replies between two hosts. From memory, write (a) a filter or command that counts payload lengths by direction, and (b) the single decision rule that tells you whether to extract or to stop.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r x.pcap -Y icmp -T fields -e icmp.type -e data.len | sort | uniq -c`. (b) Compare against the fixed-pattern baseline: if requests show many distinct payloads (or varying lengths) while replies merely mirror them, extract from **requests only**. If there is one distinct payload and one length, stop and re-triage to timing. Also keep in mind that the baseline you compare to is the *tool's* pattern, so know what a plain `ping` on your own lab produces before judging.

> [!question] Chapter-end drill preview (unaided, timed)  
> Without looking, write the command that extracts the sender's echo payloads and rebuilds a binary file, then the command that proves the result is valid. Aim for 90 seconds.
>
> > [!check]- Answer & Why  
> > Roughly: `tshark -r in.pcap -Y 'icmp.type==8 && ip.src==<sender>' -T fields -e data.data | cut -c1-32 | xxd -r -p > out.bin`, then `file out.bin` and an integrity test such as `unzip -t out.bin`. The slice width (`1-32`) depends on the block size you measured in the triage step, so measure it first instead of memorising it.

### Retention Anchors

- **Core primitives:** the echo request (type 8) and its reply (type 0); the data field (`data.data`, `data.len`); the fixed tool pattern as the baseline; stack counting (`sort | uniq -c`) on payloads and on lengths.
- **Causal edges:** a normal ping repeats one pattern, so a varying payload means someone is writing the field. Replies mirror requests, so extract from requests only. The repeated 16-byte block exists because the sender fills 40 bytes from a short pattern. Validate the output before you trust it.
- **Boundary conditions:** if payloads are identical across packets, the channel is probably in timing or sizes, so re-triage. If the slice does not parse, change the slice before changing the theory. The numbers here (9,201 distinct payloads, 16 bytes per packet) belong to this one capture. Do not assume them for another.
- **Misconceptions retired:** "ICMP carries no data" is false (9,201 distinct payloads). "Each reply is a new message" is false (10,115 of 10,115 mirrored). The identifier and sequence fields were not the carrier here, and you checked.

**Next:** ch06.it03 takes the same idea, a protocol that looks routine hiding data, to DNS tunnelling and exfiltration.

## DNS tunnelling and exfiltration

## DNS tunnelling and exfiltration

### Advance Organizer

**Where you are:** Chapter 6 (Hidden Channels and Layered Encodings), unit 27 of 38.

**Two refreshers:**

- From ch06.it01: a covert channel hides data in a header field that should be constant (port, TTL, IP ID).
- From ch02.it03: `sort | uniq -c | sort -rn` turns thousands of lines into a ranked list where the rare value stands out.

**The problem:** DNS is allowed through almost every firewall. A program that cannot make a normal connection out can still ask a DNS question, and the question itself carries data.

**Terms for this unit:**

- **Label:** one dot-separated piece of a name. In `cGljb0NU.reddshrimpandherring.com`, `cGljb0NU` is a label.
- **Parent domain:** the registered name at the right-hand end (here `reddshrimpandherring.com`). Everything to its left is a subdomain.
- **Carrier domain:** the parent domain an attacker controls, used only to move data.
- **High-entropy label:** a label that looks random rather than like a word. This is a rule of thumb, not a calculation.

**Artifacts:**

- **Primary:** the retired picoCTF 2021 challenge "Wireshark twoo twooo two twoo…". The challenge ships `shark2.pcapng`, and its hint says to look for suspicious traffic. [github](https://robinva-uit.github.io/posts/WTTT)
- **Tool samples (not CTFs):** `iodine.pcap` and `dnscat2.pcap`, which are listed in a public malicious-DNS dataset on GitHub (dmachard/datasets-malicious-dns). [github](https://dmachard.github.io/posts/0047-dns-tunneling-overview)

**Timebox:** 25 minutes for a novice (5 triage, 5 grouping, 5 isolating, 5 decoding, 5 scripting).

**Evidence status:** the authoring sandbox had no network and no copy of `shark2.pcapng`.

- I ran only the decodes marked "Observed".
- Anything marked **[Unverified]** is expected output taken from public write-ups. Your own run is the evidence.
- Record `sha256sum shark2.pcapng` before analysing. I have no pinned hash to give you **[Unverified]**.

> [!question] Entry Prediction  
> A host makes many DNS queries. Some names repeat again and again. One parent domain shows up with a *different* first label every time. Which ranks the suspect better: (a) total queries per parent domain, or (b) distinct names per parent domain? Give the mechanism, not a guess.

> [!check]- Answer & Why  
> (b). Normal names repeat because the same site is looked up repeatedly, and resolvers cache the answer. A channel has to send a *different* chunk each time. If it reused a name, a resolver could answer from cache and the chunk would never reach the attacker's server, so the channel needs a fresh name per chunk. Many unique names under one parent is therefore the footprint of data movement. Query count mostly measures how popular a name is.

### Concrete-to-Abstract Model

**Concrete case.** The public write-ups quote these real labels from `shark2.pcapng`:

| Part | Example | Role |
| --- | --- | --- |
| Payload label | `cGljb0NU` | one chunk of data |
| Carrier (parent) domain | `reddshrimpandherring.com` | where the chunks are sent |

One write-up reports that the label before the carrier domain was `cGljb0NU`, that it decodes to "picoCT", and that the later DNS packets from 18.217.1.57 held the remaining flag parts. Another write-up flags a label ending in `fQ==` as suspicious. [github](https://robinva-uit.github.io/posts/WTTT)[qiita](https://qiita.com/orangehouse/items/733d1efa6017a5a0e35b)

```bash
# Base image: Debian-family. Verified on an Ubuntu 24.04.5 sandbox
# (coreutils base64; Python 3.12.3 stdlib). Kali's versions behave the same.
printf 'cGljb0NU' | base64 -d; echo
printf 'fQ==' | base64 -d; echo
python3 -c "import base64; print(base64.b64decode('ky0+eTqU'))"
```

Observed output:

```text
picoCT
}
b'\x93->y:\x94'
```

- `picoCT` is the start of the flag format and `}` is its end, so the chunks are readable ASCII.
- `ky0+eTqU` is another label quoted from a write-up. That write-up found it in `udp.stream eq 19` under the same `reddshrimpandherring.com` name. It decodes to non-printable bytes. [squarespace](https://marlin-bird-w9ns.squarespace.com/portfolio/wireshark-packets)
- A third write-up says many of the labels decoded to gibberish, and that only some of the DNS records went to a different destination IP. [ctftime](https://ctftime.org/writeup/27381)
- **[Inference]:** the gibberish queries are noise, and the real chunks are the ones sent to 18.217.1.57.

Note that all three labels are only 8 characters. "Long label" would have missed this channel, while "unique label per parent" catches it.

```mermaid
flowchart LR
  H["Host: each chunk becomes a new name, CHUNK.carrier.example"] -->|"query"| R["Resolver (cache)"]
  R -->|"cache miss, so the query is forwarded"| A["Authoritative server for carrier.example (attacker)"]
  A -->|"reply: A, TXT or NULL record data"| R
  R -->|"reply"| H
  H -.->|"shark2.pcapng variant: query sent straight to the carrier server"| A
```

**Invariant:** upstream data lives in the query name, and downstream data lives in the record of the reply (TXT or NULL). Both leave a footprint of many unique names under one parent. A TXT record can hold up to about 64K of bytes, and NULL is slightly more efficient but marked experimental. [torproject](https://trac.torproject.org/projects/tor/wiki/doc/DnsPluggableTransport/Survey)

### Worked → Faded Practice + Misconception Repair

**Wrong hypothesis:** "The domain with the most queries is the channel."

**Worked example.** All commands: Base image Kali Linux rolling, package `tshark` (record `tshark --version | head -n1`). Authoring status: not executed, no output claimed.

**Step 1: hash and triage (about 1 minute).**

```bash
sha256sum shark2.pcapng
tshark -r shark2.pcapng -q -z io,phs
```

*Decision:* read-only hash first, then the protocol hierarchy.  
*Rejected:* opening the capture and scrolling.  
*Why:* you need the share of DNS before choosing a hypothesis. One write-up reports lots of HTTP too, with repeated GETs for a "flag" file that return fake flags. Treat that as bait until proven otherwise. [github](https://robinva-uit.github.io/posts/WTTT)

**Step 2: who receives the DNS queries (about 2 minutes).**

```bash
tshark -r shark2.pcapng -Y 'dns.flags.response == 0' -T fields -e ip.dst \
| sort | uniq -c | sort -rn
```

*Expected shape* **[Unverified]**: a write-up reports that most DNS traffic runs between the victim host and 8.8.8.8, with one other address left over. That leftover address is what you are hunting.  
*Why:* a rare destination is a stronger signal than any single name. [squarespace](https://marlin-bird-w9ns.squarespace.com/portfolio/wireshark-packets)

**Step 3: rank parent domains twice (about 3 minutes).**

```bash
tshark -r shark2.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
| awk -F. '{print $(NF-1)''.''$NF}' | sort | uniq -c | sort -rn | head      # queries
tshark -r shark2.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
| sort -u | awk -F. '{print $(NF-1)''.''$NF}' | sort | uniq -c | sort -rn | head   # distinct names
```

*Decision:* run both columns and **write both rankings in your notebook**. I could not retrieve per-domain counts, so this is the evidence that confirms or kills the hypothesis. A domain that tops the distinct-names list with distinct names close to its query count is your carrier.  
*Boundary:* the last-two-labels trick fails for suffixes like `co.uk`.

**Step 4: isolate the carrier (about 2 minutes).**

```bash
tshark -r shark2.pcapng -Y 'dns.flags.response == 0 && ip.dst == 18.217.1.57 && dns.qry.name contains "reddshrimpandherring"' | wc -l
```

*Why:* the filter keeps only queries (responses repeat the name), the rare destination, and the carrier name. The hit count tells you whether the filter worked, as in earlier units.

> [!question] Faded step 5 (about 5 minutes)  
> Print only the first label of each carrier query, in capture order, and decode the joined string. Write the pipeline first. Then say how you will know the decode worked.

> [!check]- Answer & Why
>
> 
>
```bash
# decode_labels.py (Python 3 stdlib)
import sys, base64
blob = "".join(l.strip() for l in sys.stdin if l.strip())
sys.stdout.buffer.write(base64.b64decode(blob) + b"\n")
```
>
> 
>
> ```bash
> tshark -r shark2.pcapng \
>   -Y 'dns.flags.response == 0 && ip.dst == 18.217.1.57 && dns.qry.name contains "reddshrimpandherring"' \
>   -T fields -e dns.qry.name | cut -d. -f1 | python3 decode_labels.py \
| grep -aoE 'picoCTF\{[^}]+\}'
> ```
>
> tshark prints packets in capture order, which is the order the chunks were sent. Join first and decode once, because only the last chunk carries `=` padding. Success means printable ASCII in the flag format, which is your validation-before-submit step. If `base64 -d` rejects the input, or you see repeated fragments, run the pipeline again with `uniq` after `cut` and compare. The difference is your evidence of duplicates; proper duplicate handling comes in a later unit. A public write-up lists the decoded flag, so compare yours with it only after you have extracted yours **[Unverified]**.

**Stop and re-triage if** the decode returns binary garbage. Check these in order:

1. You may have the wrong subset. The `ky0+eTqU` decode shows gibberish exists under the *same* name, so redo Step 2.
2. The payload may be compressed or encrypted. Look at the first bytes with `file` and magic bytes.

**Misconception repair.**

- *"Most queries means channel."* The write-ups place the bulk of DNS toward the public resolver and the carrier on a rare path, so popularity is the wrong axis. Your Step 3 table is the test.
- *"DNS is only name resolution."* Names are free-form text up to the length limits (63 bytes per label, 253 characters in total), and replies can hold arbitrary record data. Anything the protocol lets a client ask or a server answer can carry bytes.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does "many unique subdomains under one parent" survive a tool that uses very short labels, while "long labels" does not? When would the unique-subdomain signal fail?

> [!check]- Answer & Why  
> Uniqueness follows from how the channel works: each chunk needs a fresh name, so the number of distinct names tracks the amount of data. Length is just a tuning choice. The labels you decoded are 8 characters, so a length rule would have skipped them. It fails when benign services legitimately generate unique labels (some CDN and tracking names do), so confirm by decoding or checking the destination, and when a channel reuses names heavily (a polling heartbeat).

> [!question] Novel application, timed 3 minutes, from memory  
> You get `iodine.pcap` (a tool sample, not a CTF) and no hints. Write (1) the command that finds which record types are being queried, and (2) what you expect, and why a plain label decode may give garbage here.

> [!check]- Answer & Why
>
> 
>
```bash
tshark -r iodine.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.type | sort | uniq -c | sort -rn
```
>
> iodine uses NULL or PRIVATE records by default for bandwidth, falling back to TXT, SRV, MX, CNAME or A. Expect a rare type, NULL (type 10) or TXT (type 16), instead of mostly A queries. Confirm the field names exist with `tshark -G fields | grep -P '\tdns\.(txt|null)\t'`. iodine tunnels network-layer data and supports password authentication and compression. A plain decode may therefore give binary garbage, and that is the same re-triage trigger as above, not a method failure. By contrast, dnscat2 rotates through MX, TXT and CNAME queries by default. Both type behaviours are documented, but I did not run either sample capture **[Unverified]**. [Cat Scratch Server: Getting Your Paws on DNScat2 & Other Suspicious DNS Activity +2](https://medium.com/adarma-tech-blog/cat-scratch-server-getting-your-paws-on-dnscat2-other-suspicious-dns-activity-757f1065a1f0)

> [!question] Timed production (3 minutes, no notes)  
> Write the display filter that keeps only DNS queries to the rare destination under a carrier you named, and the one-line pipeline that prints distinct names per parent domain.

> [!check]- Answer & Why  
> `dns.flags.response == 0 && ip.dst == <rare IP> && dns.qry.name contains "<carrier>"`, and the Step 3 second pipeline (`sort -u | awk ... | sort | uniq -c | sort -rn`). You are checking that the filter is composed from fields you know and that you verify it by hit count before decoding.

### Retention Anchors

- **Primitives:** label, parent (carrier) domain, query type (A, TXT = 16, NULL = 10), `dns.flags.response == 0`, `dns.qry.name`.
- **Causal edges:**
  - Caching forces unique names per chunk, so many distinct subdomains under one parent signals a channel.
  - The rare destination or rare record type narrows the stream.
  - A readable decode of the isolated subset confirms it.
- **Boundaries:**
  - Short labels exist (8 characters here).
  - Gibberish labels can sit under the carrier name too, so isolate by destination first.
  - Tool tunnels such as iodine may compress or authenticate their payload.
- **Failed path:** "most queries = channel." Kill it with your own two-column table.
- **Next:** ch06.it04, peeling encodings by recognition.

## Peeling encodings by recognition

## Peeling encodings by recognition

### Advance Organizer

**Where you are.** Chapter 6 of 9 (Hidden Channels and Layered Encodings), unit 28 of 38. Earlier units in this chapter showed that data can hide in protocol headers, ping payloads, and DNS names. This unit covers the next step: you have found the stream, and its payload does not read as text yet.

**Two refreshers.**

- *ch00.it02:* a byte is shown as two hex digits, printable ASCII is bytes `0x20`–`0x7e`, and base64 and hex are transport encodings that carry bytes as typeable characters.
- *ch03.it02:* `tshark -z follow,tcp,ascii,N` reassembles the segments of TCP stream `N` into one readable conversation.

**The problem this unit solves.** A followed stream shows a blob of characters. The usual mistake is to try decoders until something changes. This unit replaces that guessing with a loop: **classify the blob by what it looks like, apply one decoder, check the result, then stop or repeat.**

**Introduced here (three concepts):**

1. Alphabet and length fingerprints for hex, base32, and base64. The *alphabet* is the set of characters that encoding is allowed to use.
2. ROT13 and single-byte XOR as lightweight obfuscation, meaning a scramble with no secret that anyone can undo.
3. Layer-by-layer decoding with a stop condition.

**Artifact.** The retired picoCTF 2021 Forensics challenge "Wireshark doo dooo do doo...". Retired challenges only; no active competition material.

**Timebox: 15 minutes for a novice.** Spend about 5 on finding the stream and 10 on decoding. **Stop and re-triage if** you are 3 layers deep with no printable output. At that point, reconsider whether the blob is encrypted rather than encoded.

**Honesty note about the commands.**

- The decode commands below were run by the author in an **Ubuntu 24.04.5 container with GNU coreutils 9.4, Python 3.12.3, and xxd 2023-10-25**. That is not your pinned Debian/Kali lab. `tr` and `base64` should behave the same in the lab `[Inference]`, so re-run every block there and trust your terminal over this page.
- The author could not open the picoCTF capture here. Anything the capture itself would print is marked `[Unverified]`.
- The blob text comes from public writeups of the challenge.

> [!question] Entry Prediction  
> Here is the payload of the followed stream. Do not decode it yet:
>
> `Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}`
>
> Commit to two answers. (1) Is this base64, hex, or neither? Name one thing about its *shape* that tells you, without running any tool. (2) What do you predict happens if you force a base64 decode on it anyway?
>
> > [!check]- Answer & Why  
> > **(1) Neither.** Base64 uses only letters, digits, `+`, `/` and trailing `=`. This blob contains spaces, `{`, `}` and `_`, so it cannot be base64. It has far too many non-hex characters to be hex. It also has word-sized chunks (3, 4, 2 letters) and braces in the position a flag's braces would occupy. That shape suggests *letters were changed and punctuation was left alone*.
> >
> > **(2)** The decode either errors out or produces mostly unreadable bytes. A decoder will accept almost any run of letters, so a successful decode proves nothing. Only the readability of the output does. The sections below show this with real output.

### Concrete-to-Abstract Model

**Concrete: fingerprint the real blob with `tr`.**

`tr -d` deletes every character in the given set. Deleting the whole base64 alphabet leaves only the characters that *break* the hypothesis.

```bash
# Image: Ubuntu 24.04.5 container (not the pinned lab; re-run there)
# Package: coreutils 9.4 (tr, wc), Python 3.12.3
B='Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}'
printf '%s' "$B" | wc -c
printf '%s' "$B" | tr -d 'A-Za-z0-9+/='
```

Observed output:

```
46
   {____}
```

That is three spaces, `{`, four underscores, and `}`: nine characters that base64 does not allow. One violation is enough to reject the hypothesis.

**Representational: the fingerprint table.** Use it before you run any decoder.

| Encoding | Allowed characters | Length rule | Size change | Tell |
| --- | --- | --- | --- | --- |
| Hex | `0-9`, `a-f` (either case) | even | 2 characters per byte, output is half the length | Only hex digits, no spaces |
| Base32 | `A-Z`, `2-7`, `=` padding | multiple of 8 when padded | 8 characters per 5 bytes, output about 62% of the length | All capitals, digits limited to 2–7 |
| Base64 | `A-Z`, `a-z`, `0-9`, `+`, `/`, `=` padding | multiple of 4 when padded | 4 characters per 3 bytes, output about 75% of the length | Mixed case, often ends in `=` or `==` |

*Padding* is the trailing `=` signs that fill the last group to full size.

Applying the other two rows to the real blob:

```bash
printf '%s' "$B" | tr -d '0-9a-fA-F' | wc -c      # characters that are not hex
printf '%s' "$B" | tr -d 'A-Z2-7=' | wc -c        # characters that are not base32
```

Observed output:

```
34
38
```

Of 46 characters, 34 break the hex hypothesis and 38 break base32. All three rows are rejected.

**Introducing ROT13 and single-byte XOR (lightweight obfuscation).**

- **ROT13** replaces each letter with the letter 13 places later in the 26-letter alphabet. Digits and punctuation do not change. Applying it twice returns the original, because 13 + 13 = 26. The tell is that letters change, punctuation stays put, and word lengths survive. The most famous tell is that `Gur` is `The`.
- **Single-byte XOR** combines every byte with the same one-byte key (a value from 0 to 255). XOR is a bit-level operation that flips the bits where the key has a 1. Applying the same key again undoes it. The tell is that the length is unchanged and the output bytes are not confined to any text alphabet, so they often include unprintable values.

**Abstract: the loop and its invariant.**

```mermaid
flowchart TD
  A["Blob from followed stream"] --> B["Classify: alphabet and length fingerprint"]
  B --> C["Pick ONE decoder"]
  C --> D["Check the output"]
  D -->|"Readable and matches goal"| E["STOP: extract and verify"]
  D -->|"Looks like another encoding"| B
  D -->|"Non-printable, no magic bytes"| F["Undo: wrong hypothesis"]
  F --> B
  D -->|"3 layers deep, no printable output"| G["Re-triage: probably encrypted"]
```

**Invariant:** a decoder is judged by its *output*, never by whether the input could be decoded. The check step is what makes the loop safe, and it is also why running every decoder in a loop was rejected as an approach. A decoder that accepts your input but returns noise looks like success unless you check.

### Worked -> Faded Practice + Misconception Repair

**Worked example: find the stream and decode it.**

*Step 1: find the stream.* You do not need to read the whole capture. Search every packet for the fingerprint. `Gur`  is the ROT13 form of `The` , and `cvpbPGS` is the ROT13 form of `picoCTF`.

```bash
# Image: pinned Debian/Kali lab; package: tshark (record: tshark --version | head -1)
# File name as recalled from public writeups: shark1.pcapng [Unverified]
tshark -r shark1.pcapng -Y 'frame contains "cvpbPGS"'
```

Expected: at least one packet line. `[Unverified]`: the author did not run this against the capture. Writeups I recall put the text in TCP stream 5, but find the stream number yourself from this hit, because the number is not guaranteed.

*Step 2: follow that stream.* Substitute the stream number you found for `5`.

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,5
```

Expected: a readable conversation that contains `Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}`. `[Unverified]`: the author recalled this from public writeups and did not re-observe it. Reproduce it in your lab first. If your output differs, your terminal wins and this unit should be corrected.

*Step 3: classify, then decode once.* The blob has spaces and braces, so it is not base64, hex, or base32 (shown above). Letters have changed while punctuation and digits survived, and `Gur` appears at the start. Hypothesis: ROT13.

```bash
# Image: Ubuntu 24.04.5 container, coreutils 9.4
echo "$B" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

Observed output:

```
The flag is picoCTF{p33kab00_1_s33_u_deadbeef}
```

`tr 'A-Za-z' 'N-ZA-Mn-za-m'` maps each letter to the letter 13 places on, in both cases.

*Step 4: check, then stop.* The output is readable English, and it contains the flag format `picoCTF{...}` that the challenge uses. That meets the stop condition for this artifact. One layer was enough here.

*Step 5: make it repeatable.* The whole path is a pipeline, so re-running it needs no reading:

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,5 \
| tr 'A-Za-z' 'N-ZA-Mn-za-m' | grep -o 'picoCTF{[^}]*}'
```

`grep -o` prints only the part that matches the flag pattern. The author ran the `tr | grep -o` half on the blob text and observed:

```
picoCTF{p33kab00_1_s33_u_deadbeef}
```

The `tshark` half is `[Unverified]` for the same reason as Step 2.

**Failed path: "it is base64."** This is the wrong hypothesis for this unit. A learner sees a blob of letters and reaches for `base64 -d`. Here is what the evidence looks like:

```bash
printf '%s' "$B" | base64 -d | xxd
```

Observed output (stderr and stdout interleaved):

```
base64: invalid input
00000000: 1aea                                     ..
```

GNU `base64` printed two bytes (`1a ea`) *before* reporting an error. Those bytes come from the first three letters, `Gur`, and they mean nothing. Never read partial output as a result.

A lenient decoder that throws away the illegal characters first gets further, and it is still wrong:

```python
# Python 3.12.3
import base64, re
B = b'Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}'
s = re.sub(rb'[^A-Za-z0-9+/]', b'', B)
s = s[:len(s)//4*4]
d = base64.b64decode(s)
print(d)
print('printable fraction: %.2f' % (sum(32 <= c < 127 for c in d) / len(d)))
```

Observed output:

```
b'\x1a\xea\xec\xca{o}\xcb\xe9l\xf1\x92s}\xf1\x9e\x8d4\xd5\xfd\xf7\x86\xaa\xe7\xaa\x8a\xeb'
printable fraction: 0.26
```

The decode succeeded and the output is noise. Only 26% of the bytes are printable, so by the output check it fails. A ROT13 shift of the same input produced readable text. This corrects the misconception: **a blob of letters is not automatically base64.**

**Failed path 2: single-byte XOR on a blob that is not XOR'd.** XOR was not applied to this artifact. I run the 256-key test only to show why the check step must be strong.

```python
hits = [k for k in range(256)
        if all(32 <= c < 127 for c in bytes(x ^ k for x in B))]
print(len(hits))
```

Observed output: `15`. Fifteen of the 256 keys give all-printable output, but only key `0x00` gives readable text, and key `0x00` means "no XOR at all". For example, key `0x01` produces `Fts!rxou!wg!bwqcQFRzb22yon11^0^g22^i^psopnssr|`. **"Printable" is a weak check.** Use the check that matches your goal: the expected flag prefix `picoCTF{`, or real words. A positive single-byte XOR example needs its own real retired artifact. I did not source one, so this unit teaches the *recognition* and the scoring lesson for XOR only `[Unverified]` as to a real-capture case.

**Misconception 2: "decoding once finishes the job; nested layers are rare."** The real artifact has one layer, so I built a nested drill from it. **This is constructed locally from the real artifact's plaintext. It is not from any challenge.** I base64-encoded the plaintext twice:

```bash
INNER=$(printf '\%s' ''$B" | tr 'A-Za-z' 'N-ZA-Mn-za-m')
printf '%s' "$INNER" | base64 -w0 > l1.txt
base64 -w0 < l1.txt > l2.txt
cat l2.txt; echo; wc -c < l2.txt
```

Observed output:

```
VkdobElHWnNZV2NnYVhNZ2NHbGpiME5VUm50d016TnJZV0l3TUY4eFgzTXpNMTkxWDJSbFlXUmlaV1ZtZlE9PQ==
88
```

> [!question] Faded step  
> The blob above is `l2.txt`. Classify it from the table (alphabet and length only), decode it **one layer at a time**, and write the check you apply after each layer. Then answer: what does a third `base64 -d` do, and why does that tell you to stop?
>
> > [!check]- Answer & Why  
> > **Classify:** the characters are all within the base64 alphabet (`tr -d 'A-Za-z0-9+/='` leaves 0 characters, observed), the length is 88 (a multiple of 4), and it ends in `==`. That is base64.
> >
> > **Layer 1:** `base64 -d < l2.txt` gives `VGhlIGZsYWcgaXMgcGljb0NURntwMzNrYWIwMF8xX3MzM191X2RlYWRiZWVmfQ==`. The check shows it is *still* in the base64 alphabet, 64 characters long, ending in `==`, and it is not readable. So it is another layer, and you classify again.
> >
> > **Layer 2:** `base64 -d | base64 -d` gives `The flag is picoCTF{p33kab00_1_s33_u_deadbeef}`. The check shows readable English and the flag format, so you stop.
> >
> > **A third decode** is the failure signal. Observed output was `base64: invalid input` and two bytes, `4e 17`. The input to that decode was readable text with spaces and braces, so it could not be base64, and the output is not printable. The rule is that you stop when the output meets your goal, not when a decoder stops complaining.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does the loop check the *output* of each decoder instead of picking the decoder from a list and trusting it? Use the base64 and XOR results from this unit as evidence.
>
> > [!check]- Answer & Why  
> > Because many decoders accept almost any input. In the base64 test, a lenient decoder happily returned 26 bytes of noise with a printable fraction of 0.26. In the XOR test, 15 of 256 keys gave all-printable output, and 14 of them were gibberish. Success of the decoder says nothing about correctness. A check that reflects your goal (the readable sentence, the `picoCTF{` prefix) is what separates a real decode from a coincidence. The loop also needs a stop condition so you do not decode readable text into noise, as the third `base64 -d` did.

> [!question] Transfer  
> You follow a stream and see this payload: `4f6e6520736d616c6c20737465702e` (30 characters). It contains only hex digits.
>
> 1. Which row of the fingerprint table fits, and what output length do you predict?
> 2. What do you check after decoding, and what would make you decode again?
> 3. Suppose that after your third decode you still have unreadable bytes with no known magic number. What do you do, and what is your timebox?
>
> > [!check]- Answer & Why  
> > **1.** Hex: only `0-9a-f`, and the length is even (30). Output is half the length, so 15 bytes. In the lab, `echo '4f6e65...' | xxd -r -p` converts hex text to bytes.
> >
> > **2.** After decoding, check printable fraction, magic bytes (for a file format), or the expected flag format. If the output is again made only of one encoding's alphabet, classify and decode again. If it is readable and matches the goal, stop.
> >
> > **3.** Stop decoding and re-triage. Three layers with no printable output is this unit's trigger to suspect *encryption* rather than encoding, because encoding is reversible by anyone and encryption is not. The unit's total timebox is 15 minutes for a novice, so go back to the stream list and check whether a different stream is the interesting one.
> >
> > *Check on the example:* I composed this blob by hand as a practice string. It is not from any challenge, and I did not run it, so verify it yourself in the lab.

### Retention Anchors

**Core primitives**

- Classify by alphabet and length *before* decoding. Hex: even length, hex digits only. Base32: capitals and `2-7`, multiple of 8. Base64: mixed case, `+`, `/`, `=` padding, multiple of 4.
- ROT13: letters shift by 13, punctuation and digits stay, applying it twice returns the original. `Gur` is `The`. In the lab: `tr 'A-Za-z' 'N-ZA-Mn-za-m'`.
- Single-byte XOR: one key on every byte, length unchanged, output not confined to a text alphabet. Scoring "all printable" is weak (15 of 256 keys passed on a blob that was not XOR'd), so score for your goal instead.

**Causal edges**

- A decoder accepting input does not mean the input was that encoding, so the output check is what makes the loop safe.
- Illegal characters in the blob (spaces, braces) rule out base64 on sight, which is why the alphabet test comes first and costs one `tr`.
- Layers stack, so after each decode you classify again, until the output matches your goal.

**Boundary conditions**

- Re-triage at 3 layers with no printable output: the blob may be encrypted, not encoded.
- Timebox 15 minutes: about 5 to find the stream, about 10 to decode.
- The real artifact here has one ROT13 layer. The nested base64 example is a constructed drill, and a positive single-byte XOR example from a real retired capture was not sourced for this unit. The pcap-side `tshark` outputs are `[Unverified]` until you reproduce them in your lab.

## Timed drill: spot the channel and decode it

## Timed drill: spot the channel and decode it

> [!warning] Provenance and verification status  
> [Unverified] I could not download the pcaps or run `tshark` while writing this (the sandbox had no network and no `tshark`, and ran Ubuntu 24.04, not your Debian/Kali lab).  
> What I did check locally was the decoding half: `tr`, `base32` (GNU coreutils 9.4), `xxd` (2023-10-25) and `mawk` 1.3.4, run on strings copied from the public writeups.  
> Anything marked **writeup-reported** comes from the cited public page, and I cannot verify it. I also cannot verify the `tshark` version those authors used. Run `tshark --version` in your lab and record it.  
> I cannot verify any pcap SHA-256. Run `sha256sum` on first download and write it in your lab notes before you open the file.

### Advance Organizer

**Goal.** Given a capture you have never seen, you will do three things from memory within 15 minutes:

- name the *channel type*, meaning where the hidden data rides in the packets;
- write the display filter that isolates it;
- decode it to a validated candidate flag.

**When it applies.** Use it when the question is "what is hiding in this capture?" and no stream obviously carries a file or a login.

**Refreshers.** You have met each of these already:

- *ICMP payload channels (it02):* the data field of a ping packet can carry bytes.
- *DNS tunnelling (it03):* long, odd subdomain labels can carry encoded data.
- *Peeling encodings (it04):* you recognise hex, base32 and base64 by alphabet and length, and decode until readable text appears.
- *Header-field channels (it01):* a single header field, such as the TTL (a one-byte hop counter in the IP header), can carry one character per packet.

**Two new ideas this unit adds:**

1. **Channel-type identification from tables.** Two tables you already know how to produce (`-z io,phs` and the conversation table) are enough to choose a hypothesis.
2. **Unaided filter-and-decode pipeline.** You write the filter and the decode as one chain from memory, under a clock.

| Minute | Do | If not done by now |
| --- | --- | --- |
| 0–2 | Hash, `capinfos`, protocol hierarchy | — |
| 2–5 | Conversation table, name the rare protocol | — |
| 5–7 | Count distinct values per candidate field | **Minute 7: no anomaly named → stop and re-triage** (recount fields, ch02 style) |
| 7–13 | Extract and decode | — |
| 13–15 | Validate against the flag format | Hard stop at 15 |

> [!question] Entry Prediction  
> A capture is all ICMP echo requests between two hosts. A teammate says "it's always the payload," so you print every packet's `data.data` and decode it. Suppose the data field is identical in every packet. What do you expect to see, and what does it tell you?
>
> > [!check]- Answer & Why  
> > [Inference] You would get the same bytes repeated, or nothing readable. A covert channel needs something that *changes* between packets, because one unchanging value carries no message. So you stop decoding and ask which field varies. Counting distinct values per field (`sort | uniq -c`, which you already know) finds the carrier faster than reading packets one by one.

### Conceptual Why + Worked Example

You cannot read every packet in 15 minutes, so you let the tables point you. A rare protocol or one dominant protocol (from `-z io,phs`) says where to look. A short list of conversations says who is involved. Then you find the one field that varies, and the **alphabet and length** of the values name the encoding.

**Worked example: kashiCTF 2026, "Easy Forensics" (`capture.pcap`)**

This is a retired event whose writeup is public (vkkkv.github.io/wp/kashiCTF2026/kashictf2026-easy-forensics).

```bash
# Base: pinned Debian/Kali capture lab | tshark: record `tshark --version`
sha256sum capture.pcap                  # pin it; evidence stays read-only
chmod a-w capture.pcap
tshark -r capture.pcap -q -z io,phs
# writeup-reported: 100% of traffic is DNS
```

- **Decision.** If one protocol is 100% of the traffic, the channel is almost certainly inside it. This is a rare-protocol or dominance signal, so you skip ICMP and header-field tests for now.
- **Alternative rejected.** The sole protocol could be harmless DNS noise. The next command checks that: do the names look like real sites?

```bash
tshark -r capture.pcap -T fields -e dns.qry.name | grep '\.exfil\.internal'
# writeup-reported (first lines):
# NNQXG2DJINKE.exfil.internal
# M63ENZZV6ZLY.exfil.internal
# MZUWY5DSMF2G.exfil.internal
# S33OL5UXGX3T.exfil.internal
# NZSWC23ZPU.exfil.internal
```

- **Decision.** Many unique subdomains under one parent domain, all uppercase letters with a few digits, make this a DNS tunnel.
- **Alphabet fingerprint.** Uppercase A–Z plus digits 2–7 fits base32. The digits 0, 1, 8 and 9 never appear in base32, and none appear in these labels, which supports the guess.
- **Decode.** I checked this decode locally on the five labels above:

```bash
# Verified here on the five labels only (GNU coreutils 9.4, Ubuntu 24.04)
tshark -r capture.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
| sed 's/\.exfil\.internal$//' | tr -d '\n' | { cat; printf '======'; } | base32 -d
# Joined labels are 58 characters; 58 mod 8 = 2, so 6 "=" pad it to a multiple of 8.
# Result: kashiCTF{dns_exfiltration_is_sneaky}
```

[Inference] The `tshark` front half should behave as written, but I could not run it against the real pcap, so check its hit count yourself.

- **Stop condition.** You stop when the output matches the flag format `kashiCTF{...}`. That is the validation step before you submit.

### Extracting the table

| Evidence from phs / conversations | Channel type | First test | Wrong if… |
| --- | --- | --- | --- |
| DNS dominant, one client, long odd labels | DNS labels | `-Y 'dns.flags.response == 0' -T fields -e dns.qry.name` | Names are ordinary well-known sites (AlphaCTF 3 writeup) |
| ICMP stands out, two hosts, echo requests | ICMP data field | `-e data.data | sort | uniq -c` | One value repeats on every packet |
| ICMP present, data constant, another field varies | Header field (e.g. TTL) | `-e ip.ttl | sort -n | uniq -c` | Only a few normal values appear |
| None of the above | Rare leftover protocol | List its fields, count distinct values | — |

```mermaid
flowchart TD
  A["phs + conversation table: which protocol is rare or dominant?"] --> B{"DNS heavy?"}
  B -- yes --> C["list qry.name for queries only"]
  B -- no --> D{"ICMP stands out?"}
  D -- yes --> E["count distinct data.data and ip.ttl values"]
  E -- "data varies" --> F["payload: data.data then xxd -r -p"]
  E -- "ttl varies" --> G["header field: ttl as decimal characters"]
  D -- no --> H["name rare protocol, list its fields"]
  C --> I["fingerprint alphabet: hex, base32, base64"]
  F --> I
  I --> J["validate against flag format"]
  G --> J
  H --> K["minute 7 rule: recount fields"]
```

### Faded Example

**Drill 1: ACECTF 2025, "Hidden in the Traffic" (`Very_mysterious_file.pcapng`)**

This is a retired event (shreethaar.github.io/ctf-writeups/writeups/2025/acectf/hidden-in-the-traffic).

```bash
sha256sum Very_mysterious_file.pcapng
tshark -r Very_mysterious_file.pcapng -q -z io,phs
# writeup-reported: ICMP stands out
tshark -r Very_mysterious_file.pcapng -q -z conv,ip
# writeup-reported (read in the Conversations view): only 8.8.8.8 and 10.0.2.15 use ICMP
```

[Unverified] I could not run `-z conv,ip`. It is the address-pair version of `conv,tcp`. Now fill in the blanks:

```bash
tshark -r Very_mysterious_file.pcapng -Y 'icmp.type == ___' -T fields -e ___ | ___ -r -p
# then remove the repeating filler text from the decoded bytes
```

> [!question] Fill the three blanks, and name the filler-removal tool  
> Decide which ICMP type carries your data, which field name holds the payload, and which tool turns hex text into bytes. Then say how you would spot the filler without being told.
>
> > [!check]- Answer & Why
> >
> > - Type `8` (echo request), field `data.data`, tool `xxd`. Echo *replies* normally return a copy of the request's data, so including them duplicates everything.
> > - Writeup-reported: removing the string `ABCDEFGHIJKL` with `sed s/ABCDEFGHIJKL//g` leaves `ACECTF{p1n6_0f_D347h}`.
> > - [Inference] Run the decode once *without* `sed`. A string that repeats on every packet is the filler, and the flag appears around it.
> > - I tested the `sed | xxd -r -p` mechanics on a synthetic string. The real pcap is untested here.

### Boundary Conditions & Failure Modes

| Failure | Symptom | Fix |
| --- | --- | --- |
| Count both directions | Every character appears twice | `icmp.type == 8` or `dns.flags.response == 0` |
| Base32 missing padding | Text prints, then `invalid input` (reproduced locally) | Pad with `=` to a multiple of 8 characters |
| Custom alphabet (KICTF 2026 "Dead Frequency" writeup-reported: `YBNDRFG8EJKMCPQXOT1UWISZA345H769`) | Garbage bytes plus `invalid input` | `tr` that alphabet onto `A-Z2-7`, then decode. I verified the `tr` round trip on a synthetic string. |
| Wrong hypothesis: "it is always DNS or payload" | Decoding produces nothing readable | Count distinct values per field. The second drill is a header-field channel. |

Stop and re-triage at minute 7 if you have not named an anomaly. You can also stop if two decode attempts both produce garbage, which usually means the encoding guess is wrong, not the channel.

### Exit Check (Unassisted Problem & Transfer)

Do this **cold, with a 15-minute timer and this page closed.** The misconception here is "I've seen each channel once, so I'll recognise it." Only timed, cold attempts train recognition.

> [!question] Drill 2 (unassisted): PatriotCTF 2024, "Simple Exfiltration" (`exfiltration_activity_pctf_challenge.pcapng`)  
> Hash it, then write the whole sequence from memory:
>
> - triage commands;
> - the test that decides which field varies;
> - the extraction and decode pipeline;
> - your flag-format check.
>
> The flag starts `pctf{`. Write your verdict before you look.
>
> > [!check]- Answer & Why
> >
> > - **Writeup-reported:** the author found ICMP contained a pattern, then used these filters and this extraction (shreethaar.github.io/ctf-writeups/writeups/2024/PatriotCTF/simple-exfiltration):
> >
> > 
> >
> > ```bash
> > ip.addr==192.168.237.132 && ip.addr==192.168.237.1 && icmp
> > tshark -r exfiltration_activity_pctf_challenge.pcapng -Y "icmp" -T fields -e ip.ttl | awk '{ printf "%c", $1 }'
> > # alternative filter in the writeup: ip.ttl && icmp && ip.src==192.168.237.132
> > ```
> >
> > - **Flag:** `pctf{time_to_live_exfiltration}`.
> > - **Why TTL:** a sender normally uses one fixed starting TTL, so a TTL that varies from packet to packet is an anomaly. One byte (0–255) holds one printable ASCII character (32–126), and `awk '%c'` turns each decimal into its character. I tested that conversion on synthetic numbers only.
> > - **Why this kills "always DNS or payload":** the carrier here is an IP header field, not DNS and not the ICMP data field.
> > - [Inference] The writeup's first command takes all ICMP packets, including replies, which come from the *other* host. Rerun it restricted to `ip.src==192.168.237.132` and compare the two outputs. Keep the one that is readable text.

> [!question] Transfer: a channel type that is not in the table  
> AlphaCTF 3 "exfiltration" (Medium writeup by bouss3id.abdelkader). The DNS queries are for well-known sites, and the ICMP payloads look encrypted. Which kind of evidence would you look at next, and what first command would you try?
>
> > [!check]- Answer & Why
> >
> > - **Writeup-reported:** the author ruled out DNS and ICMP, then extracted bytes from the ARP sender MAC address:
> >
> > 
> >
> > ```bash
> > tshark -r chall.pcapng -Y arp -T fields -e arp.src.hw_mac | cut -d ":" -f4-6 | tr -d ":" | tr -d "\n"
> > ```
> >
> > - **Why bytes 4–6:** a MAC address is six bytes. The first three are normally a fixed vendor prefix, so the varying part carries the data.
> > - **Lesson:** the table is not exhaustive. When both obvious rows are dead, return to the protocol hierarchy and ask which remaining protocol has a field that varies.
> > - [Unverified] The next step is probably a hex decode with `xxd -r -p`. My copy of the writeup stops before that step.

### Retention Anchors

**Decision triggers**

- One protocol at ~100% → look inside it.
- ICMP between two hosts → count distinct `data.data` and `ip.ttl` values.
- Many unique subdomains under one parent domain → DNS labels, then fingerprint the alphabet.

**Invariants**

- Always filter to one direction.
- A covert channel needs a value that varies.
- Validate against the flag format before submitting.
- Hash first and keep the pcap read-only.

**Error traps**

- Decoding before you have counted distinct values.
- Forgetting base32 padding.
- Assuming a standard alphabet.
- Staying past minute 7 without naming an anomaly.
- Re-reading this page instead of attempting the drill cold.

## Chapter 6 Synthesis: Hidden Channels and Layered Encodings

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Traffic looks routine<br/>one protocol at about 100%"] --> B["Name the baseline<br/>what a normal flow keeps constant"]
    B --> C["Count distinct values per field<br/>sort then uniq -c"]
    C --> D["A field that varies where the baseline<br/>says it should not is the candidate carrier"]
    A -.->|"payload is a decoy"| H
    D --> H["Header fields<br/>ports, TTL, IP ID"]
    D --> I["ICMP payload<br/>data.data in echo requests"]
    D --> N["DNS labels<br/>many unique subdomains under one parent"]
    H --> F["Filter to one direction<br/>requests only"]
    I --> F
    N --> F
    F --> G["Order by frame.number"]
    G --> K["Classify alphabet and length<br/>before decoding"]
    K --> L["Decode one layer<br/>hex, base32, base64, ROT13, XOR"]
    L --> M{"Output matches<br/>the flag format?"}
    M -->|"yes"| O["Validate, then submit"]
    M -->|"no, still encoded"| K
    M -->|"3 layers, nothing printable"| P["Re-triage<br/>maybe encrypted, or another carrier"]
    C -.->|"nothing varies"| P
    P --> B
```

**How to read it:** The top half answers *where is the data hiding?* It works the same way for every carrier: baseline, count, find the field that varies. The bottom half answers *what is it?* and is the same loop whichever carrier fed it. The dotted edges are the two re-triage exits: nothing varies, or three layers produce nothing printable.

### Side-by-Side Discrimination Table

| Confusable pair | Reach for A when... | Reach for B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Header-field channel** vs **ICMP payload channel** | The payload is a decoy and a header field (for example source port) varies where the protocol keeps it constant | ICMP runs between two hosts and `data.data` varies across echo requests | Reading the payload when the carrier is a header, or assuming a header mapping works without a printable result. Prove the mapping, or move to another field. |
| **Echo request (type 8)** vs **echo reply (type 0)** | You are extracting content: take requests only | You are checking symmetry: replies mirror requests | Treating each reply as a new message. In the lab capture, 10,115 of 10,115 replies mirrored their requests. |
| **Many distinct subdomains under one parent** vs **many queries overall** | You are looking for a DNS channel: caching forces unique names per chunk | You are only measuring volume, which says nothing about a channel | The failed path "most queries = channel". The busiest destination is often ordinary traffic. |
| **Isolate by destination** vs **isolate by carrier name** | The stream is narrowed by a rare destination or rare record type (TXT = 16, NULL = 10) | You already confirmed the parent domain | Gibberish labels can sit under the carrier name too, so name-only isolation pulls in non-payload. |
| **Hex / base32 / base64** | Hex: even length, hex digits only. Base32: capitals and `2-7`, length a multiple of 8, `=` padding. | Base64: mixed case, `+`, `/`, `=` padding, length a multiple of 4 | A decoder accepting input does not prove the encoding. A hex string is also legal base64, so the output check decides. |
| **ROT13** vs **single-byte XOR** | ROT13: letters shift by 13, digits and punctuation stay, applying it twice restores the input (`Gur` is `The`) | XOR: one key on every byte, length unchanged, output not confined to a text alphabet | Scoring XOR keys by "all printable" is weak (15 of 256 keys passed on a blob that was not XOR'd). Score against your goal format. |
| **Encoded** vs **encrypted** | Each decode yields something that classifies as another encoding or as your goal format | Three layers deep with no printable output | Peeling forever on ciphertext. Re-triage at 3 layers and honour the 15-minute timebox (about 5 to find the stream, about 10 to decode). |

### Interleaved Practice Set

These are constructed drills. The numbers are invented for practice and are not from a real capture. Commands are `[Unverified]` until you reproduce them in your lab.

> [!question] **Problem 1: The quiet pair**  
> A capture has 2,000 frames, all ICMP between `10.0.0.5` and `10.0.0.9`. Every `ip.ttl` is 64 and every `data.len` is 40. Counting `data.data` across the type-8 frames gives 1,000 distinct values. Counting it across the type-0 frames gives the same 1,000 values.
>
> 1. Which frames do you extract from?
> 2. Which two counts did you run first, and what did they tell you?
> 3. A teammate says "1,000 requests plus 1,000 replies is 2,000 messages." What do you say?
> 4. What would change your plan if `data.data` had only one distinct value?

> [!check]- Answer & Why
>
> 1. **Type 8 requests only.** Replies mirror requests, so including them duplicates every chunk.
> 2. **Distinct `ip.ttl` (1 value) and distinct `data.data` (1,000 values).** The baseline for a normal ping is one repeated pattern. A constant TTL rules out a header carrier here, and a varying payload means someone is writing the field.
> 3. **It is 1,000 messages, seen twice.** The replies carry the same data as the requests, so they add nothing new.
> 4. **Re-triage.** Identical payloads mean the channel is probably in timing or sizes, so change the carrier before changing the decoder.

> [!question] **Problem 2: Busy is not suspicious**  
> You build your own two-column table of destination against distinct query names. Resolver A received 1,900 queries and 40 distinct names. Resolver B received 120 queries and 120 distinct names, all under one parent, with 8-character labels made of capitals and the digits `2-7`. The first label in frame order is `JBSWY3DP`.
>
> 1. Which resolver is the candidate, and why not the busy one?
> 2. Classify the first label by alphabet and length. What does it decode to?
> 3. What filter fields isolate your subset?

> [!check]- Answer & Why
>
> 1. **Resolver B.** Caching forces unique names per chunk, so many distinct subdomains under one parent signals a channel. "Most queries = channel" is the failed path: Resolver A is busy but repeats the same 40 names.
> 2. **Base32.** It uses capitals and `2-7`, and 8 characters is a multiple of 8. It decodes to `Hello` (5 bytes). Short labels like this are legitimate here.
> 3. **`dns.flags.response == 0` and `dns.qry.name`**, plus the destination address. Isolate by destination first, because gibberish labels can sit under the carrier name too.

> [!question] **Problem 3: Right field, wrong-looking flag**  
> The payload is a decoy. Across 400 packets, `ip.ttl` has 1 distinct value, the destination port has 1, and the source port has 4. Ordered by `frame.number`, the first four source ports are 40080, 40071, 40083, 40123. Subtracting 40000 and mapping to ASCII gives `PGS{`. Your flag format is `CTF{...}`.
>
> 1. Why is the source port the candidate?
> 2. Does the printable mapping prove the channel, and what comes next?
> 3. Which tool do you reach for, and what is your stop condition?

> [!check]- Answer & Why
>
> 1. **It varies where the other fields do not.** One distinct TTL and one distinct destination port are baseline. Four source-port values are the anomaly, and the printable mapping then supports it.
> 2. **Yes, it proves the mapping.** The result is readable text, which an assumed mapping would not give you. But `PGS{` fails the flag-format check, so you classify again instead of submitting. Letters shifted with digits and punctuation untouched point to ROT13.
> 3. **`tr 'A-Za-z' 'N-ZA-Mn-za-m'`** turns `PGS{` into `CTF{`. Stop when the output matches the format. If three layers give nothing printable, re-triage.

> [!question] **Problem 4: Four blobs, one habit**  
> Classify each blob by alphabet and length *before* decoding any of them.
>
> - (a) `48656c6c6f21`
> - (b) `JBSWY3DPEE======`
> - (c) `SGVsbG8h`
> - (d) `{abc} SGVs`
>
> Then answer: blob (a) is also legal base64. What stops you from reporting it as base64?

> [!check]- Answer & Why
>
> - **(a) Hex.** It has even length and hex digits only. It decodes to `Hello!`.
> - **(b) Base32.** It has capitals, `2-7`, and `=` padding, and its 16 characters are a multiple of 8. It decodes to `Hello!`.
> - **(c) Base64.** It has mixed case, no illegal characters, and 8 characters is a multiple of 4. It decodes to `Hello!`.
> - **(d) Not base64.** The space and braces rule it out on sight, which costs one `tr` and is why the alphabet test comes first.
>
> **Why (a) is not base64:** a decoder accepting the input does not prove the input was that encoding. Decoding (a) as base64 produces bytes that do not match your goal format, and the output check is what makes the loop safe.

### Novel Transfer Challenge

This protocol is not covered in the chapter, and this is a constructed drill. A capture holds 600 HTTP GET requests from one client to one server. Method, path (`/status`), `Host` header and response are identical in every frame. The only request header that differs between frames is a custom `X-Request-Tag`. In `frame.number` order, the first four values are `UEdT`, `e3Ni`, `aGFx`, `fQ==`.

> [!question] Recover the flag. State what you count first, which direction you extract from, how you classify the data, and what stops you from submitting too early. You have 15 minutes.

> [!check]- Answer & Why
>
> 1. **Baseline and count.** Everything is constant except one header. That is the same signature as a normal flow with one varying field, so `X-Request-Tag` is the candidate carrier. You count its distinct values to confirm it varies. If nothing varied, you would re-triage toward timing or sizes.
> 2. **Direction.** Extract from the requests, where the tag lives. Server responses are identical, so they carry nothing.
> 3. **Order, then classify.** Order by `frame.number` and join the values: `UEdTe3NiaGFxfQ==`. Mixed case, `=` padding, and a length of 16 (a multiple of 4) mean base64.
> 4. **Decode one layer.** Base64 gives `PGS{sbhaq}`. This does not match `CTF{...}`, so you classify again rather than submit. Letters shifted with punctuation untouched point to ROT13.
> 5. **Decode the second layer and validate.** ROT13 gives `CTF{found}`, which matches the format. Submit. Only now has the chain been validated.
>
> **Why it transfers:** the carrier changed from ICMP, DNS, or a TCP header to an HTTP header, but the method did not. Baseline, count, find the varying field, filter one direction, order, classify, decode one layer, validate, repeat.

**Next Steps**

- Attempt the timed drill cold, without re-reading this sheet. Name an anomaly before minute 7, hash the pcap first, and keep it read-only.
- Re-run any `tshark` commands in your own lab. Until you do, their outputs here are `[Unverified]`.


# Scripting the Extraction So It Is Repeatable

## tshark as a stable shell pipeline

## tshark as a stable shell pipeline

### Advance Organizer

**Goal:** turn a one-off tshark command into a pipeline and a Python wrapper that produce byte-identical output on every run, so the extraction is repeatable.

**Use this when** triage has told you which stream or field carries the data, and you are about to extract it. If you are still hunting for the stream, go back to the conversation table and protocol hierarchy first.

**Refreshers:**

- ch02.it03: `tshark -T fields -e` feeds `sort | uniq -c`.
- ch00.it03: a list of integers becomes bytes, and bytes become text only after a decode you choose.

**Three new ideas:**

1. `-Y` combined with `-T fields -e` as deterministic output.
2. Separator and quoting options (`-E`).
3. A Python `subprocess` wrapper around tshark.

**Artifact:** the *shark on wire 2* capture (picoCTF 2019, Forensics, 300 pts, retired), the same file you hashed in ch06.it01. It is a header-field covert channel, the family you met there. Writeups agree the channel is the UDP source port. One writeup reports that subtracting 5000 from each source port gives a readable ASCII value. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)

**Timebox (novice):** 25 minutes.

| Minutes | Step |
| --- | --- |
| 0–3 | Verify the hash |
| 3–10 | Shell pipeline |
| 10–18 | Python wrapper |
| 18–22 | Two-run comparison |
| 22–25 | Write the verdict |

**Stop and re-triage if** the two runs' hashes differ. Pin the tshark options, then check locale, the tshark version, and any field-order assumption. If that does not fix it within 5 minutes, return to triage, because you may have the wrong stream.

> [!note] Authoring note on "observed output"  
> This unit was written without a shell. Where a result comes from a public writeup, it is cited. Everything else is stated as a property for you to confirm on your own terminal, because I will not invent tool output. If your terminal disagrees with this page, yours wins. Record the difference in your lab log.

**Lab:** `debian:12` or `kalilinux/kali-rolling`, package `tshark` from apt. Record the exact version with `tshark --version | head -1` and keep it with your pinned lab notes. The options below exist in both the 3.x and 4.x series. [Inference]

### Entry Prediction

> [!question] Entry Prediction  
> You run `tshark -n -r capture.pcap -Y udp -T fields -e udp.dstport | sort | uniq -c | sort -rn` on your Kali VM and get a table. A teammate runs the identical command on the identical file on a Debian laptop and gets the same counts but **in a different row order for tied counts**. Which part of the pipeline is the likely cause, and what is one fix?

> [!check]- Answer & Why  
> `sort` is the culprit. Its tie-breaking and ordering follow the **locale** (`LC_ALL` / `LANG`). Two machines with different locales can order the same bytes differently. tshark itself is reading the same file, so the data is not the problem. The fix is to set `LC_ALL=C` for the whole pipeline, which makes sort byte-order. Other, subtler causes exist: a different tshark version may dissect a frame differently, and without `-n` name resolution can vary by machine. Repeatability is about every input to the pipeline, not only the pcap.

### Conceptual Why + Worked Example

#### Why these steps work

A tshark run is a pure function only if you fix its inputs. Three habits close the gaps:

| Habit | What it removes |
| --- | --- |
| `-r file` on a hashed, read-only pcap | The capture changing under you |
| `-n` | Dependence on DNS and `/etc/services` |
| `-Y` + `-T fields -e` + `-E ...` | Dependence on the human-readable summary format, which changes between versions |
| `LC_ALL=C` | Locale-dependent sort and number formatting |

`-Y` is the display filter. It keeps only matching packets, so your script processes exactly the rows you decided on. `-T fields -e name` prints only the named fields, one packet per line, in the order you wrote the `-e` options. The `-E` flags fix the layout:

| Option | Meaning |
| --- | --- |
| `-E header=n` | No header line, so the first row is data |
| `-E separator=/t` | Tab between columns |
| `-E quote=n` | No quote characters around values |
| `-E occurrence=f` | Take the first occurrence if a field appears more than once in a packet, so the column count stays constant |

#### Tool decision

| Trigger in the artifact | Choice | Rejected, and why |
| --- | --- | --- |
| One field of a UDP header carries the data | tshark `-T fields` | Scapy: slower to write, and no per-packet logic is needed yet. Wireshark GUI: not repeatable. |
| You will need per-packet branching later | Scapy (next unit, ch07.it02) | Not needed here |

```mermaid
flowchart LR
  A["capture.pcap (hashed, read-only)"] --> B["tshark -n -r -Y ... -T fields -e ..."]
  B --> C["rows: one value per line"]
  C --> D["decode: int - 5000 -> byte -> ASCII"]
  D --> E["verify: picoCTF{...} format"]
  E --> F["run twice, compare hashes"]
  F -->|"differ"| G["stop: re-triage"]
```

#### Worked example: shark on wire 2, step by step

**Step 0. Verify the evidence.** Run `sha256sum -c SHA256SUM` against the hash file you wrote in ch06.it01. If it fails, you have a different file, and nothing below applies.

**Step 1. Recognition: why dst port 22?** SSH normally runs over TCP, so UDP aimed at port 22 is a protocol mismatch. That is the outlier. Count to confirm it rather than trusting a writeup:

```bash
export LC_ALL=C
tshark -n -r capture.pcap -Y udp -T fields -e udp.dstport -E header=n | sort | uniq -c | sort -rn
```

Look for a destination port that stands out against the others. One writeup found the UDP length and destination port identical across the suspicious packets, leaving the source port as the field that varied. That is the "anomaly signature" from ch06.it01: a value that should be constant, or meaningless, carries data. [github](https://zomry1.github.io/shark-on-wire-2)

**Step 2. Check the endpoints against two public writeups.** One writeup reports the first and last suspicious frames as 1104 and 1303, containing "start" and "end", with source port 5000. That makes those two packets delimiters. This is `[Unverified]` against your copy, so confirm it: [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)

```bash
tshark -n -r capture.pcap -Y 'udp.dstport == 22 && udp.srcport == 5000' -T fields -e frame.number
```

You should see two frame numbers. If you see another count, your hit count is your ground truth.

**Step 3. Extract, excluding the delimiters** (source port 5000 minus 5000 is 0, which is not a flag character):

```bash
#!/usr/bin/env bash
# extract_sow2.sh: flag hidden in UDP source ports
set -euo pipefail
export LC_ALL=C
PCAP="${1:?usage: extract_sow2.sh file.pcap}"
tshark -n -r "$PCAP" \
  -Y 'udp.dstport == 22 && udp.srcport != 5000' \
  -T fields -e udp.srcport \
  -E header=n -E separator=/t -E quote=n -E occurrence=f \
| awk '{ printf "%c", $1 - 5000 } END { printf "\n" }'
```

Why `set -o pipefail`? Without it, a failing `tshark` on the left of the pipe is hidden by the success of `awk` on the right. Rows are in **capture order**, which is the order the sender transmitted them in.

**Step 4. Python wrapper.** This is the same extraction, but with checks around it:

```python
#!/usr/bin/env python3
import os, re, subprocess, sys

pcap = sys.argv[1]
cmd = [
    "tshark", "-n", "-r", pcap,
    "-Y", "udp.dstport == 22 && udp.srcport != 5000",
    "-T", "fields", "-e", "udp.srcport",
    "-E", "header=n", "-E", "separator=/t",
    "-E", "quote=n", "-E", "occurrence=f",
]
env = {**os.environ, "LC_ALL": "C"}
res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=True)

rows = res.stdout.splitlines()
if not rows:
    sys.exit("0 rows: the filter matched nothing")
text = bytes(int(r) - 5000 for r in rows).decode("ascii")
if not re.fullmatch(r"picoCTF\{.*\}", text):
    sys.exit("decoded, but not in flag format")
print(text)
```

- `check=True` turns a nonzero tshark exit into an exception.
- `capture_output=True` keeps tshark's stderr warnings off the data path.
- `bytes(...)` raises `ValueError` if any number falls outside 0–255.
- `.decode("ascii")` raises if any byte is above 127. Both are loud failures, which is what you want.

**Step 5. Two-run comparison:**

```bash
for i in 1 2; do ./extract_sow2.sh capture.pcap | sha256sum; done
python3 sow2_extract.py capture.pcap | sha256sum
```

All three hashes should match. If you see the same decoded string with a different hash, check for a trailing-newline difference: `print` adds one, as does `awk`'s `END`. I am deliberately not printing the flag. You must see it on your own terminal, and the verification is the format match plus the hash agreement.

### Faded Example

Now the same method on a different retired capture, *shark on wire 1* (picoCTF 2019, 150 pts). One writeup solves it by finding that the flag is split across UDP packets whose payload is a single byte, which it selects with `udp.length == 9`, since the UDP header is 8 bytes. Another writeup warns that the challenge contains decoy flags in other streams. Fill in the three blanks. [github](https://robinva-uit.github.io/posts/SharkOnWire1)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/shark-on-a-wire-1)

```bash
# base: debian:12, tshark from apt, xxd from apt
tshark -n -r capture.pcap \
  -Y '__A__' \
  -T fields -e __B__ -E header=n -E occurrence=f \
| tr -d ':\n' | __C__
```

Hint for B: the payload of a UDP packet that no protocol dissector claims is shown by tshark as generic "data". Check that the field exists on your version with `tshark -G fields | grep -c data.data`.

> [!question] Faded step  
> Supply **A**, **B**, and **C**. Then say what you would add if the output contained two different flag-like strings.

> [!check]- Answer & Why  
> **A:** `udp.length == 9`. The UDP header is 8 bytes, so a 1-byte payload gives 9.  
> **B:** `data.data`. It prints the payload as hex. Some versions put colons between bytes, which is why the pipeline runs `tr -d ':\n'`.  
> **C:** `xxd -r -p` converts a hex string back to bytes. In Python, `bytes.fromhex(...)` does the same thing.  
> Then check the result against `picoCTF\{.*\}`.  
> If two flag-like strings appear, add `-e udp.stream` as a second column and count the values with `sort | uniq -c`. It is `[Unverified]` whether other streams also have 9-byte-length packets. If more than one stream appears, your `-Y` needs a stream selector (`&& udp.stream == N`) so decoy packets do not mix in. A second stream in the count tells you the filter was too wide, not that the tool failed.

### Boundary Conditions & Failure Modes

**The failed path.** *Wrong hypothesis:* "A successful run means the pipeline is repeatable." You ran `extract_sow2.sh` once, got a flag, and called it done.

*Killing evidence:* point the same script at the *shark on wire 1* capture. Whatever the shell prints, run `echo $?` immediately. If no packet has destination port 22, tshark exits 0 with zero rows, `awk` prints an empty line, and the pipeline reports success while carrying no data. If some packets match, you get garbled text. Either way, "it ran" proved nothing. I have not run this exact combination, so run it and record both the exit code and the output.

*Misconception corrected:* a shell one-liner is a script, and a script needs inputs, outputs, and checks. The Python wrapper adds the checks: non-empty rows, a decode that can fail, and a format match.

| Situation | Symptom | Response |
| --- | --- | --- |
| Filter matches nothing | Exit 0, empty output | Check the hit count before decoding |
| Field name invalid on this version | tshark prints an error and exits nonzero (confirm yours) | `tshark -G fields` to look it up |
| Field absent in some packets | An empty column in tab output | `int("")` raises, so the failure is loud |
| Field appears twice in a packet | Extra values joined by commas | `-E occurrence=f` |
| Filter depends on later packets (e.g. analysis flags) | Missing or inconsistent rows | Use two-pass mode (`-2`) |
| Text value contains the separator | Columns shift | Use `-E quote=d` for text fields |
| Names resolved differently | Output varies between machines | Always `-n` |

**Source disagreement as a failure mode.** The writeups disagree on the sender: one gives the source address as 10.0.0.6, while another gives it as 10.0.0.66. One is probably a typo. Filtering on `udp.dstport == 22`, which all of them agree on, avoids depending on it. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)[github](https://robinva-uit.github.io/posts/SharkOnWire2)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timed: 6 minutes, no notes)  
> From memory, write the single `tshark` command that prints the source ports of the suspected carrier packets in *shark on wire 2*, excluding the delimiter packets, with output that cannot vary by locale, name resolution, or header line. Then write the one-line check that proves two runs agree.

> [!check]- Answer & Why
>
> 
>
```bash
export LC_ALL=C
tshark -n -r capture.pcap -Y 'udp.dstport == 22 && udp.srcport != 5000' \
  -T fields -e udp.srcport -E header=n -E separator=/t -E quote=n -E occurrence=f
```
>
> Check: `for i in 1 2; do <command> | sha256sum; done`, then compare. The `-n`, `LC_ALL=C`, `header=n`, and `quote=n` each remove one source of variation. The hash comparison tests the property you actually care about, rather than assuming it.

> [!question] Transfer case  
> A teammate writes `-Y 'ip.src == 10.0.0.6 && udp.dstport == 22 && udp.srcport != 5000'`, copying the address from the first writeup. The script prints an empty string and exits 0. List the first two things you check, and rewrite the filter.

> [!check]- Answer & Why
>
> 1. **Hit count first.** Count rows without the decode: `... | wc -l`. Zero rows means the filter, not the decoder, is wrong.
> 2. **Count the real sources.** Run `tshark -n -r capture.pcap -Y 'udp.dstport == 22' -T fields -e ip.src | sort | uniq -c` and compare against both addresses the writeups give.
>
> Then drop `ip.src` from the filter and keep `udp.dstport == 22 && udp.srcport != 5000`. The destination port is the property every writeup agrees on. Re-verify with the format match and the two-run hash. Pinning to a value you copied from someone else's notes, instead of one you counted yourself, is the same error as the empty-output failure above.

### Retention Anchors

**Decision triggers**

- Know which field carries the data, and need it repeatably → tshark `-Y` + `-T fields -e`.
- Need branching per packet → Scapy (ch07.it02), not a longer shell pipeline.

**Invariants**

- Same pinned tshark version + same hashed pcap + `-n` + `LC_ALL=C` → byte-identical output.
- Every pipeline has an input check (hash), a data check (row count), and an output check (format).

**Error traps**

- "It printed something" ≠ "it works." Exit 0 with zero rows is a success to the shell.
- A piped failure is invisible without `set -o pipefail`.
- Copying a literal (an IP, a frame number) from a writeup without counting it yourself.
- Forgetting that `print` and `awk END` add a newline when comparing hashes.

**Spiral links:** ch02.it03 (field extraction and stack counting) is the engine. ch06.it01 (header-field covert channels) is the artifact family.

## Scapy parsing with layer guards

## Scapy parsing with layer guards

### Advance Organizer

**Goal:** Write a Python loop that reads a capture file packet by packet and pulls one field (here, the UDP source port) without crashing on packets that have no UDP layer.

**Prerequisites (refresher only):**

- *ch07.it01:* `tshark` can be wrapped as a stable shell pipeline. Its `-Y` filter and `-T fields -e` output give the same lines every run.
- *ch01.it02:* a frame is nested header bytes: Ethernet, then IP, then TCP or UDP, then application data. Each layer sits inside the one before it.

**When to use this:** The `tshark` pipeline gets you part of the way, but you need a decision `tshark` fields can't express, such as "if this layer is present, decode these bytes, otherwise skip." Python with Scapy lets you write that decision as code. Scapy is a Python library that turns raw packet bytes into objects, one object per layer.

**Timebox:** 30 minutes for a novice, including installing the package and running it on the ch06.it01 pcap.

**Stop and re-triage if:** the script raises `IndexError` on the third packet (or any early one). Don't debug anything else first. Add the guard from this unit.

**Where this was run, and what is and isn't verified:**

- I ran every command output below in a cloud sandbox: **Ubuntu 24.04**, Python 3.13, `scapy 2.8.0` installed with `pip install --break-system-packages scapy`.
- That is *not* your Debian/Kali lab. On your lab image, install `sudo apt install python3-scapy`, then run `apt-cache policy python3-scapy` and write the version into your lab notes. [Inference] The calls used here (`PcapReader`, `UDP in pkt`, `pkt[UDP]`) are long-standing Scapy basics, so they should behave the same on the Debian package, but confirm by running them.
- I do not have the ch06.it01 pcap. Every place below that says **record yours** is a result you must produce on that file, because I won't invent output for an artifact I haven't read.
- The worked example uses a **five-packet teaching fixture I built with Scapy** (`demo.pcap`). It is synthetic, not a retired challenge pcap, and is labelled that way wherever it appears. Its job is to guarantee a mix of UDP and non-UDP packets.

---

> [!question] Entry Prediction  
> The loop below is the obvious first draft. The file has five packets: a DNS query over UDP, an ARP request, an ICMP echo (ping) with data, a TCP SYN, and a second DNS query over UDP.
>
> 
>
```python
from scapy.all import PcapReader, UDP
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        print(i, pkt[UDP].sport)
```
>
> What gets printed, and at which packet does it stop?

> [!check]- Answer & Why  
> Packet 1 prints `1 40001`. Packet 2 (the ARP request) raises `IndexError: Layer [UDP] not found` and the script dies. Packets 3 to 5 never run, even though packet 5 is UDP.
>
> The reason is that `pkt[UDP]` is not a lookup that returns "nothing." It means "give me the UDP layer of this packet, and raise `IndexError` if there is none." ARP, ICMP and TCP packets have no UDP layer. The wrong hypothesis "every packet has a UDP layer" holds only for packets 1 and 5, so the script survives exactly until the first packet that breaks it.

---

### Conceptual Why + Worked Example

#### Why the steps work

Three ideas, in the order you need them.

**1. A packet is a stack of layer objects.** When Scapy reads a frame, it builds `Ether`, then `IP`, then `UDP` or `TCP` or `ICMP`, and so on, stopping where the bytes stop making sense. `pkt[UDP]` reaches into that stack for one layer. If the stack has no such layer, there is nothing to return.

**2. Test for presence, then access.** `UDP in pkt` asks "is there a UDP layer?" and answers `True` or `False`. It does not raise. So the pattern is: test, then use.

| Question | Syntax | If the layer is missing |
| --- | --- | --- |
| Is it there? | `UDP in pkt` | `False` |
| Is it there? (method form) | `pkt.haslayer(UDP)` | `0` (falsy) |
| Give it to me, quietly | `pkt.getlayer(UDP)` | `None` |
| Give it to me, strictly | `pkt[UDP]` | raises `IndexError` |

I observed all of those results: for the ARP packet, `haslayer` gave `0`, `in` gave `False`, and `getlayer` gave `None`.

**3. Streaming versus loading.** `rdpcap("file.pcap")` reads the *whole* file and builds a Python object for every packet before returning. I confirmed it returns a `PacketList`, a list of all packets held in memory at once. `PcapReader("file.pcap")` hands you one packet at a time as you loop, and drops each one when you move on. The decision: use `PcapReader` by default, because a capture you haven't opened yet could be any size. Use `rdpcap` only when you know the file is small *and* you need random access (`pkts[1]`) or several passes. I did not measure memory in this unit. The claim that a huge file can exhaust RAM follows from how `rdpcap` is built, not from a test I ran.

#### Why guard instead of `try/except` everywhere

You could wrap every access in `try: ... except Exception: pass`. I ran that version on the fixture and it prints the same two lines as the guarded loop. The difference is what it hides:

- A bare `except` catches *every* error, not only "layer missing." A typo like `pkt[UDP].sprot` would be silently skipped for every packet, and you would see an empty result that looks like "no UDP traffic."
- The guard states your intent in one line ("only handle packets that have UDP"). A reader can see which packets you chose to skip.

The rule: guard what you expect to be missing, and let anything else crash loudly. A crash is information. A swallowed error is missing data you won't know to look for.

#### Worked example: the guarded loop on the synthetic fixture

```mermaid
flowchart TD
    A[PcapReader yields next packet] --> B{UDP in pkt?}
    B -- no --> C[skip, move to next packet]
    B -- yes --> D[read pkt UDP .sport]
    D --> E[print packet number and port]
    C --> A
    E --> A
```

**Step 1: Open the file as a stream.** `with PcapReader("demo.pcap") as r:` opens it and closes it automatically when the block ends. Rationale: the `with` block releases the file even if your code crashes partway.

**Step 2: Count as you go.** `enumerate(r, 1)` gives packet numbers starting at 1, matching the Frame numbers Wireshark and `tshark` show. Rationale: the numbers let you cross-check against `tshark` later.

**Step 3: Guard before access.** `if UDP not in pkt: continue` skips non-UDP packets. Rationale: the access on the next line is now safe by construction.

**Step 4: Keep two counters.** `total` counts all packets, `udp` counts the ones you handled. Rationale: if `total` is much bigger than `udp`, you know how many packets you skipped. A guard that silently skips everything would otherwise look like success.

```python
# good.py  -- base: Ubuntu 24.04 sandbox, scapy 2.8.0 (pip). On Debian 12/Kali: python3-scapy, record your version.
from scapy.all import PcapReader, UDP
total = udp = 0
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        total += 1
        if UDP not in pkt:
            continue
        udp += 1
        print(i, pkt[UDP].sport)
print("total", total, "udp", udp)
```

**Observed output (synthetic fixture):**

```
1 40001
5 40002
total 5 udp 2
```

Packets 2, 3 and 4 (ARP, ICMP, TCP) were skipped, and the counters say so: 5 total, 2 handled.

**Alternatives rejected:**

| Alternative | Why rejected |
| --- | --- |
| `rdpcap` + `for pkt in pkts` | Loads everything first. Fine here (5 packets), but you can't know the size of an unseen capture. |
| `try/except IndexError` per packet | Works, but hides typos and states no intent. Acceptable only if you also count what you swallowed. |
| `try/except Exception: pass` | Silently hides real bugs. Rejected. |
| Only `tshark -Y udp -T fields -e udp.srcport` | Correct and fast for one field, but you can't branch into custom decoding. The next unit, ch07.it03, builds on having the packets as Python objects. |

**Your run on the real artifact:** repeat on the ch06.it01 pcap. Record `total`, `udp`, and the first three printed ports. For a cross-check, `tshark -r <file> -Y udp -T fields -e udp.srcport | wc -l` should equal your `udp` count. I did not run `tshark` in the sandbox (not installed), so that agreement is for you to confirm. If the counts differ, find out why before trusting either number.

---

### Faded Example

Same fixture, a slightly bigger job. Fill in the three blanks (`___`) so the loop prints the source port *and* destination port for each UDP packet, then reports how many packets it skipped.

```python
from scapy.all import PcapReader, UDP
skipped = 0
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        if ___ :              # blank 1: the guard
            skipped += 1
            ___               # blank 2: move on to the next packet
        print(i, pkt[UDP].sport, ___)   # blank 3: the destination port
print("skipped", skipped)
```

> [!question] Fill the blanks  
> What goes in each blank, and what should the fixture print?

> [!check]- Answer & Why
>
> - **Blank 1:** `UDP not in pkt`. The guard is written as the *negative* case so the skip branch comes first and the rest of the loop stays unindented.
> - **Blank 2:** `continue`. Without it, execution falls through to the `print` line, which raises the same `IndexError` you started with. The counter would increment and then the script would crash anyway. This is the most common slip.
> - **Blank 3:** `pkt[UDP].dport`. `sport` is the sender's port and `dport` the receiver's.
>
> On the fixture the loop handles packets 1 and 5 and skips three, so the last line is `skipped 3`. This follows from the observed `total 5 udp 2` above (5 minus 2). I did not run this exact variant, so check that your own output ends with `skipped 3`. If it doesn't, you have a bug in the guard or the counter placement.

---

### Boundary Conditions & Failure Modes

**1. The layer exists in the capture but not in Scapy's view of it (truncation).** Some captures cut each packet to a fixed number of bytes (the *snaplen*, so captured length is smaller than original length). I simulated this by cutting the bytes of fixture packet 1 (71 bytes, a UDP DNS query) at different lengths and re-parsing:

| Bytes kept | Layers Scapy built | `UDP in pkt` |
| --- | --- | --- |
| 71 (full) | Ether, IP, UDP, DNS | `True` |
| 40 | Ether, IP, Raw | `False` |
| 36 | Ether, IP, Raw | `False` |
| 30 | Ether, Raw | `False` |

At 40 bytes the UDP header (8 bytes) is only partly present, so Scapy gave up on UDP and treated the leftover as raw bytes. `pkt[UDP]` then raised `IndexError`, exactly like the ARP case. **Implication:** "no UDP layer" can mean "this is not a UDP packet" *or* "this is a UDP packet that was cut short." The `total`/`udp` counters won't tell you which. If the guard skips more than you expect, compare against `tshark` and check captured vs original length.

**2. A guarded layer can still have a missing deeper layer.** `UDP in pkt` being true does not mean `DNS in pkt` is true. Each deeper field needs its own guard (the 40-byte row shows UDP and DNS vanishing together). Guard at the level you access.

**3. `rdpcap` on an unseen big file.** Do not use it as the default. It builds every packet up front, so a large capture can make the script slow or kill it. Use `PcapReader`. (Not measured here; this follows from the design.)

**4. Counting only what you handled.** A loop with a guard and no skip counter can print nothing and look like "no UDP found." Always print `total` and the handled count.

**Stop and re-triage if:** the script raises `IndexError` on packet 2 or 3, or `udp` is 0 on a capture you believe has UDP. In your lab the trigger is the third packet. Add the guard first, then compare counts with `tshark -Y udp`.

---

### Exit Check (Unassisted Problem & Transfer)

Close this unit and work from memory. **Timebox: 5 minutes** for part 1, 5 for part 2.

> [!question] Part 1: Unassisted problem  
> On the ch06.it01 pcap, write a Python script from scratch that:
>
> 1. reads the file as a stream (not loading it all),
> 2. prints the packet number and UDP destination port for every UDP packet,
> 3. prints `total` and `udp` counts at the end,
> 4. does not raise `IndexError` on any packet.
>
> Run it and record your two counts.

> [!check]- Answer & Why
>
> 
>
```python
from scapy.all import PcapReader, UDP
total = udp = 0
with PcapReader("ch06_it01.pcap") as r:   # use your real file name
    for i, pkt in enumerate(r, 1):
        total += 1
        if UDP not in pkt:
            continue
        udp += 1
        print(i, pkt[UDP].dport)
print("total", total, "udp", udp)
```
>
> Check yourself on four points. It uses `PcapReader`, not `rdpcap`. The guard comes *before* the access. `continue` prevents the fall-through. Both counters are printed. If `udp` differs from the line count of `tshark -r <file> -Y udp | wc -l`, investigate the truncation case in the boundary section before trusting either number. Your counts are yours to record; I can't supply them without the file.

> [!question] Part 2: Transfer to a new case  
> A ping (ICMP echo) can carry data. Using the same pattern, write a loop that prints the packet number and raw payload bytes of every ICMP packet that has a payload, skipping everything else. Which two things must you check before you touch the payload? (Hint: import `ICMP` and `Raw` from `scapy.all`; `Raw` is the layer Scapy uses for leftover bytes.)

> [!check]- Answer & Why
>
> 
>
```python
from scapy.all import PcapReader, ICMP, Raw
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        if ICMP not in pkt or Raw not in pkt:
            continue
        print(i, bytes(pkt[Raw].load))
```
>
> You must check *both* layers: ICMP (is this a ping at all) and Raw (does it carry data). An ICMP packet with no payload has no `Raw` layer, so `pkt[Raw]` would raise `IndexError` there. This is the same failure with a different layer. [Inference] On the fixture this should print exactly one line, for packet 3, because the other packets are not ICMP. I built that packet with an 8-byte payload but did not run this exact loop, so confirm it prints one line. The principle carries to the DNS and header-field channels you saw earlier: guard each layer you will read.

---

### Retention Anchors

**Decision triggers**

- You see `IndexError: Layer [X] not found` → the packet has no layer X. Add `if X not in pkt: continue` *before* the access, and don't reach for `try/except`.
- A capture of unknown size → `PcapReader`. `rdpcap` is for small files you need to index or loop over repeatedly.
- Your guard skips more than expected → suspect truncated packets (captured length below original length) and compare with `tshark`.

**Invariants**

- `UDP in pkt` returns `True`/`False` and never raises. `pkt[UDP]` raises when the layer is missing.
- Every deeper layer needs its own guard. UDP present does not imply DNS present.
- Print `total` and the handled count. Two numbers catch a guard that silently skips everything.

**Common error traps**

- Writing the guard but forgetting `continue`, so the crash happens on the very next line.
- `except Exception: pass` hiding a typo as "no data."
- Trusting your own output without a second number from `tshark -Y ... | wc -l`.
- Treating the synthetic fixture's output as if it were your lab pcap's. Record your own.

**Next:** ch07.it03 takes these packet objects and reassembles a stream in code.

## Reassembling a stream in code

## Reassembling a stream in code

### Advance Organizer

**Goal.** Write a Python script that rebuilds the bytes of one TCP stream, one direction at a time. Prove it is correct by showing that its SHA-256 hash equals the hash of what `tshark` reports for the same stream.

**Prerequisites (one line each).**

- **ch07.it02:** Scapy exposes each protocol layer as `pkt[TCP]`, and you guard with `IP in pkt` before touching a layer that may be absent.
- **ch03.it01:** A stream is one 4-tuple (two IP:port pairs) that opens with SYN, SYN-ACK, ACK.
- **ch03.it02:** TCP numbers every byte so the receiver can rebuild the stream, and `tshark -z follow,tcp,...` shows that rebuild.

**Use this when** triage is done, you know which stream matters, and you want extraction you can re-run. It does not apply to UDP, which has no sequence numbers.

**Three new ideas:** (1) order by sequence number, not capture order; (2) drop retransmissions and duplicates; (3) separate the two directions.

**Timebox:** 40 minutes for a novice.  
**Stop and re-triage if** the hashes still differ after two fixes. Stop editing code, then in Wireshark filter `tcp.stream eq N && tcp.analysis.flags` and read the flagged packets.

> [!note] Lab and provenance (read before running anything)  
> **Environment:** pinned Debian 12 or Kali capture lab, packages `tshark` and `python3-scapy`. Record your versions with `dpkg-query -W tshark python3-scapy`. Debian 12 normally ships tshark 4.0.x and Scapy 2.5.x [Inference from distro packaging; confirm yours].  
> **Artifact:** the retired picoCTF 2021 challenge "Wireshark doo dooo do doo...", file `shark1.pcapng`, the same pinned file as ch06.it04. Public writeups agree that the interesting stream is tcp.stream 5 and the capture file is shark1.pcapng.  
> **Output labels:** I could not execute commands while authoring this unit (no network, no pcap). So `[Public writeup]` marks a fact from archived writeups, and `[Record yours]` means you run it and write down what you see. Nothing below is an invented tool output. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Wireshark%20doo%20dooo%20do%20doo)

---

> [!question] Entry Prediction  
> You write `b"".join(payloads)` over stream 5's packets in capture order, print the result, and it looks like readable text. Is the script correct? Name one situation where the printed text would still look fine but the bytes would be wrong.

> [!check]- Answer & Why  
> **Not yet proven.** "It prints text" tests only the first few bytes, and a stream that is mostly right still looks right. A retransmission (the sender re-sends bytes it thinks were lost) puts a second copy of some bytes in the capture, so naive concatenation duplicates them. An out-of-order arrival puts bytes in the wrong place. Both corrupt the middle of a stream while the beginning stays readable. Only a byte-for-byte comparison against an independent reference catches this.

---

### Conceptual Why + Worked Example

#### Why each idea is needed

TCP gives every byte a **sequence number** (a counter, one per byte, in each direction). The receiver uses it to rebuild the stream. A capture records packets in the order they hit the wire at your sensor, not in stream order.

| Idea | Problem it fixes | What the code does |
| --- | --- | --- |
| Order by sequence number | Packets can arrive out of order | Sort segments by byte offset |
| Drop retransmissions/duplicates | The same bytes appear twice | Skip any segment whose bytes are already covered |
| Separate directions | Client and server each have their own counter | Keep one list of segments per sender |

**Raw vs relative.** The number inside the packet is the *raw* sequence number, which is absolute and starts at a random Initial Sequence Number (ISN). Wireshark's relative numbers are display-time arithmetic, with the SYN shown as 0 and the first data byte as 1. Our script computes the same thing: `offset = raw - (ISN + 1)`, modulo $2^{32}$ because the counter wraps.

#### Hand-computed toy (not from a capture)

One direction, ISN = 1000, so offset 0 is raw 1001. The true message is `ABCDEFGHIJ`.

| Capture order | Raw seq | Data | Offset |
| --- | --- | --- | --- |
| 1 | 1001 | `ABC` | 0 |
| 2 | 1007 | `GHI` | 6 (arrived early) |
| 3 | 1004 | `DEF` | 3 |
| 4 | 1001 | `ABC` | 0 (retransmission) |
| 5 | 1010 | `J` | 9 |

Capture-order concatenation gives `ABCGHIDEFABCJ` (13 bytes). Sorting by offset and skipping bytes already covered gives `ABCDEFGHIJ` (10 bytes).

```mermaid
flowchart TD
  A[All packets in pcap] --> B{Same 4-tuple as chosen stream?}
  B -- no --> X[Ignore]
  B -- yes --> C[Group by sender ip:port]
  C --> D[Convert raw seq to offset: raw minus ISN plus 1]
  D --> E[Sort segments by offset]
  E --> F{Bytes already covered by next-expected offset?}
  F -- yes --> G[Skip: retransmission or duplicate]
  F -- no --> H[Trim overlap, append, advance next-expected]
  H --> I[SHA-256 of rebuilt bytes]
  G --> E
  J[tshark follow,tcp,raw output] --> K[SHA-256 per direction]
  I --> L{Hashes equal?}
  K --> L
  L -- yes --> M[Script trusted for this stream]
  L -- no --> N[Inspect tcp.analysis.flags in packet list]
```

---

#### Worked example: stream 5 of `shark1.pcapng`

**Step 1: hash the evidence and identify both directions.** *Why:* hash-then-analyse means the pcap is never modified. The 4-tuple tells you which two endpoints the script must keep.

```bash
# Image: Debian 12 / Kali (pinned lab) | tshark: see dpkg-query | read-only
sha256sum shark1.pcapng     # compare with your ch06.it04 notes
tshark -r shark1.pcapng -Y "tcp.stream eq 5" \
  -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport | sort | uniq -c
# Observed: [Record yours] two lines, one per direction
```

**Step 2: look at the oracle before you parse it.** An **oracle** is an independent reference answer. Here it is tshark's own reassembly. *Why:* the script's parser depends on tshark's output layout, which varies by version, so inspect it first.

```bash
# Image: Debian 12 / Kali | tshark (your version)
tshark -r shark1.pcapng -q -z follow,tcp,raw,5 | head -n 8
# Expected shape [Inference, confirm]: Follow/Filter/Node 0/Node 1 header lines,
# then hex lines; lines for Node 1 -> Node 0 start with a TAB.
# Observed: [Record yours]
```

**Step 3: confirm raw vs relative sequence numbers.**

```bash
# Image: Debian 12 / Kali | tshark (your version)
tshark -r shark1.pcapng -Y "tcp.stream eq 5 && tcp.flags.syn==1" \
  -T fields -e tcp.seq -e tcp.seq_raw
# By Wireshark's definition tcp.seq is 0 on a SYN while tcp.seq_raw is the large absolute ISN.
# Observed: [Record yours]
```

**Step 4: write `reasm.py`.** The helpers come first.

```python
# Image: Debian 12 / Kali | python3 + python3-scapy (see dpkg-query) | tshark on PATH
import subprocess, hashlib
from scapy.all import PcapReader, IP, TCP

CAP, STREAM = "shark1.pcapng", 5

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

def h(b):
    return hashlib.sha256(b).hexdigest()

def endpoints(pcap, stream):
    first = run(["tshark", "-r", pcap, "-Y", f"tcp.stream eq {stream}", "-T", "fields",
                 "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport",
                 "-E", "separator=,"]).splitlines()[0]
    a, ap, b, bp = first.split(",")
    return {(a, int(ap)), (b, int(bp))}

def oracle(pcap, stream):
    nodes, data = {}, {}
    for line in run(["tshark", "-r", pcap, "-q", "-z", f"follow,tcp,raw,{stream}"]).splitlines():
        if line.startswith("Node "):
            n, ep = line[5:].split(": ", 1)
            nodes[int(n)] = ep.strip()
        elif line.startswith(("=", "Follow:", "Filter:")) or not line.strip():
            continue
        else:
            who = nodes[1 if line.startswith("\t") else 0]
            data[who] = data.get(who, b"") + bytes.fromhex(line.strip())
    return data
```

*Why:* `endpoints()` reuses the stream index from triage, so you do not hand-copy a 4-tuple. `oracle()` turns tshark's hex lines back into bytes, split by the TAB marker into the two directions.

Now the core function, which implements all three new ideas.

```python
def reassemble(segs, isn):
    if not segs:
        return b""
    start = isn + 1 if isn is not None else min(s for s, _ in segs)
    segs = sorted(((s - start) % 2**32, d) for s, d in segs)   # idea 1: order by offset
    out, nxt = b"", 0
    for off, d in segs:
        if off + len(d) <= nxt:          # idea 2: all bytes already covered
            continue
        if off < nxt:                    # partial overlap: keep only the new tail
            d, off = d[nxt - off:], nxt
        if off > nxt:                    # a hole: bytes never captured
            print("GAP before offset", off, "expected", nxt)
            break
        out += d
        nxt = off + len(d)
    return out
```

And the main block.

```python
ends, segs, isn = endpoints(CAP, STREAM), {}, {}
for pkt in PcapReader(CAP):
    if IP not in pkt or TCP not in pkt:
        continue
    ip, tcp = pkt[IP], pkt[TCP]
    if {(ip.src, tcp.sport), (ip.dst, tcp.dport)} != ends:
        continue
    who = f"{ip.src}:{tcp.sport}"                            # idea 3: one list per sender
    if int(tcp.flags) & 0x02:                                 # SYN or SYN-ACK carries the ISN
        isn[who] = tcp.seq
    n = ip.len - ip.ihl * 4 - tcp.dataofs * 4                 # payload length per IP header
    if n > 0:
        segs.setdefault(who, []).append((tcp.seq, bytes(tcp.payload)[:n]))

for who, want in oracle(CAP, STREAM).items():
    naive = b"".join(d for _, d in segs.get(who, []))
    mine = reassemble(segs.get(who, []), isn.get(who))
    print(who, "tshark", len(want), h(want)[:12])
    for label, got in (("naive", naive), ("mine", mine)):
        print(who, label, len(got), h(got)[:12], "MATCH" if h(got) == h(want) else "DIFFER")
```

*Why `ip.len` instead of the whole payload:* short Ethernet frames are padded, and padding would otherwise be appended as fake data. Using the IP header's length keeps only real TCP bytes. This is the captured-vs-original-length lesson applied.

**Step 5: run it and read it.**

```bash
# Image: Debian 12 / Kali | same packages | Observed: [Record yours]
python3 reasm.py
# Expected shape: per direction one "tshark" line, one "naive" line, one "mine" line.
# Pass condition: "mine" says MATCH in BOTH directions, with the same length as tshark.
```

Then do a first-bytes check: `print(mine[:30])` on the client direction. Public writeups report that stream 5 is a plain HTTP request, a `GET /` with a `Host:` header, followed by a ROT13-looking line `[Public writeup]`. Decoding is done as in ch06.it04 and is not repeated here. A MATCH on the hash is the proof, and readable bytes are only the sanity check.

#### Decision record

| Option | Rejected because |
| --- | --- |
| Trust the script because it prints text | Cannot detect duplicated or misplaced middle bytes |
| `tshark -T fields -e tcp.payload`, then concatenate | Prints one value per *packet*, so retransmissions are still included |
| Compare only lengths | Two different byte strings can have equal length |
| **Hash both sides, tshark as oracle** | Independent implementation, one-line verdict per direction |

**Why script it at all if tshark already follows streams?** The script is repeatable and extendable. The oracle is how you know your own tool is right.

#### Failed path

**Wrong hypothesis:** "Concatenating payloads in capture order reproduces the stream."  
**Killing evidence:** a `DIFFER` on the `naive` line while `mine` says MATCH, plus packets flagged `tcp.analysis.retransmission` or `tcp.analysis.out_of_order` in the packet list. The toy above shows the mechanism by hand: 13 bytes instead of 10.  
**Be careful:** stream 5 is tiny, so `naive` may match there. A match on a clean stream is the absence of a test, not support for the hypothesis. Find a stream where the hypothesis can fail:

```bash
# Image: Debian 12 / Kali | tshark (your version)
tshark -r shark1.pcapng \
  -Y "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.out_of_order" \
  -T fields -e tcp.stream | sort -n | uniq -c
# Observed: [Record yours]. [Unverified] whether this capture has any hits.
# If it has none, the hand-computed toy is your kill evidence for this unit.
```

If there are hits, set `STREAM` to one of them and rerun. This is the case that corrects the misconception.

---

### Faded Example

You reuse the script on a stream that the command above flagged. Fill the three blanks.

```python
def compare(truth, segs, isn):
    for who, want in truth.items():
        mine = reassemble(segs.get(who, []), isn.get(who))
        same = h(mine) ____(1)____ h(want)
        print(who, len(mine), len(want), "MATCH" if same else "DIFFER")
        if not same:
            print("Wireshark filter: tcp.stream eq", STREAM, "and ____(2)____")

# Inside reassemble(), the partial-overlap branch:
#     d, off = d[____(3)____:], nxt
```

> [!question] Fill blanks (1), (2), (3)  
> Also say what you do if the hashes still differ after your second fix.

> [!check]- Answer & Why
>
> 1. `==`. Equal digests mean equal bytes.
> 2. `tcp.analysis.flags`. It shows every packet Wireshark marked as retransmission, duplicate, out-of-order, or lost-segment, which is exactly where a reassembler and tshark could disagree.
> 3. `nxt - off`. The first `nxt - off` bytes of this segment were already delivered, so slice them away.
>
> **After two failed fixes:** stop editing code (the timebox rule). Read the flagged packets, compare their sequence numbers with your offsets, and look for a GAP message or a direction mix-up. Guessing further is what burns the 40 minutes.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | Response |
| --- | --- | --- |
| SYN not in capture (capture started mid-stream) | No ISN, so the fallback `min(seq)` can be wrong if a retransmission or early segment is missing | Treat a MATCH as strong but note the assumption |
| Counter wraps past $2^{32}$ | Sorting raw numbers puts late bytes first | The modulo in `offset` fixes this when the ISN is known |
| Lost segment or capture drop | Script prints `GAP` and stops, output is truncated | tshark shows the same hole, so the hashes can still agree |
| Snaplen truncation | `bytes(tcp.payload)` is shorter than `n` | Compare `len(d)` with `n` and stop on mismatch |
| Capture taken on the sending host with segmentation offload | `ip.len` may read 0, so `n` is wrong | Use `tcp.len` from tshark as the length source [commonly reported capture-on-host artifact] |
| Overlapping segments with *different* content | Which copy wins is a reassembly policy, and implementations differ | [Inference] expect a DIFFER; inspect the overlapping packets by hand |
| TLS or other encrypted payload | You rebuild ciphertext correctly, which is still unreadable | Decrypt first (key log), then reassemble |
| IPv6, VLAN-tagged, or tunnelled traffic | The `IP in pkt` guard skips it | Extend the guard; the oracle comparison will reveal the missing bytes |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (10 minutes, from memory)  
> **Part A.** Close this page. Write `reassemble(segs, isn)` from memory: sort by offset, skip covered segments, trim overlaps. Then run it by hand on this toy. ISN is 5000. Capture-order segments as (raw seq, data): `(5001,"XY")`, `(5005,"Z!")`, `(5003,"12")`, `(5002,"Y1")`, `(5003,"12")`. Give the naive result and the correct result.
>
> **Part B (transfer).** A teammate runs your script on `udp.stream 19` from a DNS-tunnelling capture and gets an empty result. Why, and what is the correct reconstruction rule there?

> [!check]- Answer & Why  
> **A.** Offsets are 0, 4, 2, 1, 2.
>
> - Naive, in capture order: `XYZ!12Y112` (10 bytes).
> - Correct: sorted order is (0,`XY`), (1,`Y1`), (2,`12`), (2,`12`), (4,`Z!`).
>   - `XY` is appended, so next-expected is 2.
>   - `Y1` at offset 1 overlaps by one byte, so only `1` is kept.
>   - `12` at offset 2 overlaps by one byte, so only `2` is kept.
>   - The second `12` is wholly covered and is skipped.
>   - `Z!` at offset 4 is appended.
>   - Result: `XY12Z!` (6 bytes).
>
> **B.** UDP has no sequence numbers, so there is no byte offset to sort by, no retransmission semantics, and no `TCP in pkt` match, hence an empty result. The rule for a UDP pseudo-stream is reconstruction in packet order (capture timestamp), taking the bytes from the relevant field of each datagram. This is the same logic as the ICMP and DNS channels earlier in the course.

---

### Retention Anchors

**Decision triggers**

- A script's text output "looks right" → not done. Hash it against tshark.
- Hash mismatch → check `tcp.analysis.flags` on that stream *before* editing code.
- Two failed fixes → stop and re-triage (40-minute timebox).

**Invariants**

- Offset = raw seq − (ISN + 1), modulo $2^{32}$; offset 0 equals Wireshark's relative seq 1.
- One list of segments per sender. Never mix the two directions.
- A segment is skipped only if all its bytes are below next-expected.
- Raw sequence numbers inside a packet are absolute. Relative ones exist only at display time.

**Error traps**

- Concatenating in capture order (the killed hypothesis).
- Using `tshark -e tcp.payload` as an "oracle". It still contains retransmissions.
- Treating a clean stream's naive MATCH as proof the method works.
- Taking payload from the whole TCP layer instead of trimming by `ip.len`, which lets Ethernet padding in as fake data.
- Not reading the oracle's raw layout (`| head`) before parsing it.

## Repeatable extractor structure: inputs, outputs, assertions

## Repeatable extractor structure: inputs, outputs, assertions

### Advance Organizer

**Goal.** Turn your hand-run extraction into a script with a fixed shape. It takes a pcap path, writes one artifact file, and prints the artifact's sha256. On anything unexpected it stops with a nonzero exit code and an error message.

**You already have the parts.**

- *ch07.it03:* you put TCP segments in sequence-number order, dropped retransmissions, and joined the bytes.
- *ch04.it02:* you carved a file out of a stream and proved it was the right file by its magic bytes (the first bytes that identify a format).

**Three new ideas** (each defined where it first appears):

1. **CLI contract:** a promise about what goes in, what comes out, and what each exit code means.
2. **Assertion:** one line of code that checks something you believe and crashes loudly if it is false.
3. **Test on two captures:** a script proven on one pcap has only shown that it works on that pcap.

**When to use this.** Any time you would run the same extraction a second time, on another capture or on the same one after a hint changes.

**Timebox (novice): 30 minutes.** 10 to wrap your ch07.it03 code, 10 for the assertions, 10 for the second capture.

**Stop and re-triage if** the script only works on one pcap after 30 minutes. Either generalise it, or write the assumption into the docstring and move on.

**Lab setup.** Run the script on Debian or Kali, with `sudo apt install python3-scapy`. Scapy is free and is the only third-party package. Record `python3 --version` and `python3 -c "import scapy; print(scapy.__version__)"` in your lab notes. Before you open any capture, run `sha256sum` on it and treat it as read-only evidence. The script only reads the pcap.

---

> [!question] Entry Prediction  
> Your ch07.it03 script has `STREAM = 3` typed in. It printed the right artifact on capture A. You run it, unchanged, on capture B, which is another TCP capture with a different packet order. What can happen? Rank the outcomes from worst to best before you open the answer.
>
> > [!check]- Answer & Why  
> > **Worst:** the script exits 0, writes a file, and prints a hash, but the file is the wrong stream. On B, "stream 3" is whichever connection happened to open fourth, so the bytes are real but belong to another conversation. Nothing looks broken, and you can submit or report a wrong result.  
> > **Middle:** it crashes with an `IndexError`. That is annoying but honest.  
> > **Best:** it refuses with a message saying what it expected and what it saw.  
> > A crash costs you minutes. A quietly wrong extraction costs you the whole analysis, because you trust it. Everything below pushes failures from the worst slot toward the best.

---

### Conceptual Why + Worked Example

#### Why three parts

| Part | What it does | What breaks without it |
| --- | --- | --- |
| **Contract** (inputs, outputs, exit codes) | Fixes the interface, so a later script or a teammate can call it without reading the code | You re-read your own code to remember what it prints |
| **Derive, don't type** | The script finds the flow from the data (the direction carrying the most unique bytes) | Hard-coded values encode the first pcap's accidents |
| **Assertions** | Check that the bytes are the *kind* of thing you expected (magic bytes, or a printable ratio for text) | A wrong stream becomes a wrong artifact with a clean-looking hash |

Exit codes here: **0** means success. **2** means the capture is not what the script assumes (missing file, no TCP data, two similar flows, a gap in the stream). **3** means bytes came out but failed an assertion. Keeping 2 and 3 apart tells you at a glance whether to re-triage the capture or fix the extractor.

#### The pipeline as a picture

```mermaid
flowchart TD
  A["PCAP path + --kind + --framing"] --> B["delete stale OUT file"]
  B --> C{"file exists and TCP payload present?"}
  C -- no --> X2["exit 2: INPUT ERROR"]
  C -- yes --> D{"one dominant flow?"}
  D -- no --> X2
  D -- yes --> E{"stream gap-free after ordering?"}
  E -- no --> X2
  E -- yes --> F{"framing OK and magic bytes or printable ratio OK?"}
  F -- no --> X3["exit 3: ASSERTION FAILED"]
  F -- yes --> G["write OUT, print sha256, exit 0"]
```

Every diamond is a place where the script can say "I don't believe this". The artifact is written only after the last diamond passes.

#### Verification status (read this first)

| Claim | Status |
| --- | --- |
| Ordering, dedupe, gap detection, HTTP framing, magic and printable assertions, and the missing-file exit | **Run by the author** on Ubuntu 24.04.5 (Debian family), Python 3.12.3, standard library only. Output shown below is observed. |
| Scapy ingestion (`read_flows`) and anything run on a real pcap | **Not run by the author.** The authoring sandbox had no scapy and no network. Your first run on your pinned capture is the test. |

[Inference] Because the observed parts use no third-party code, a Kali run should behave the same.

#### The worked script

Save as `extract.py`. Base image: Debian or Kali, `python3` plus `python3-scapy`.

```python
#!/usr/bin/env python3
"""extract.py - pcap in; artifact file + sha256 out; loud failure on anything unexpected.

Usage:   extract.py PCAP OUT --kind {png,jpg,gif,zip,pdf,gz,text} [--framing {raw,http}]
Exit:    0 ok | 2 bad input (no file, no TCP payload, ambiguous flow, gap in stream)
         3 artifact failed an assertion (framing, magic bytes, printable ratio)
Assumes: TCP over IPv4/IPv6, payload visible to scapy as the Raw layer, no chunked/gzip bodies.
"""
import argparse, hashlib, os, sys
from collections import defaultdict

MAGIC = {"png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff", "gif": b"GIF8",
         "zip": b"PK\x03\x04", "pdf": b"%PDF-", "gz": b"\x1f\x8b"}
PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
MIN_PRINTABLE = 0.95      # fraction of printable bytes a "text" artifact must reach
AMBIGUITY = 0.5           # runner-up flow >= 50% of the biggest flow -> refuse to guess

class InputError(Exception): pass          # the capture is not what the script assumes
class AssertionFailure(Exception): pass    # the bytes came out, but they are not the artifact

def read_flows(pcap):
    """{(src, sport, dst, dport): [(tcp_seq, payload_bytes), ...]} in capture order."""
    try:
        from scapy.all import PcapReader, IP, IPv6, TCP, Raw
    except ImportError:
        raise InputError("scapy is not installed (pip install scapy)")
    flows = defaultdict(list)
    with PcapReader(pcap) as rd:
        for pkt in rd:
            if not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
                continue                                   # UDP, ICMP, bare ACKs, undissected junk
            ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
            if ip is None:
                continue
            t = pkt[TCP]
            flows[(ip.src, t.sport, ip.dst, t.dport)].append((int(t.seq), bytes(pkt[Raw].load)))
    return flows

def flow_bytes(segs):
    """Unique payload bytes in one direction (retransmissions counted once)."""
    uniq = {}
    for seq, p in segs:
        uniq[seq] = max(uniq.get(seq, 0), len(p))
    return sum(uniq.values())

def pick_flow(flows):
    """Derive the flow from the data: the direction carrying the most unique bytes."""
    if not flows:
        raise InputError("no TCP payload in this capture (wrong channel? UDP/ICMP-only?)")
    ranked = sorted(((flow_bytes(s), k) for k, s in flows.items()), reverse=True)
    if len(ranked) > 1 and ranked[1][0] >= AMBIGUITY * ranked[0][0]:
        top = "; ".join(f"{k[0]}:{k[1]}->{k[2]}:{k[3]} = {n} B" for n, k in ranked[:3])
        raise InputError(f"ambiguous: two similarly large flows ({top})")
    return ranked[0][1]

def order_segments(segs):
    """Sequence-number order, retransmissions dropped, a gap is an error, not a shrug."""
    segs = [(s, p) for s, p in segs if p]
    if not segs:
        raise InputError("flow has no payload bytes")
    base = segs[0][0]

    def rel(seq):                                          # 32-bit wrap-safe offset from first seen
        d = (seq - base) & 0xFFFFFFFF
        return d - (1 << 32) if d >= (1 << 31) else d

    items = sorted(((rel(s), p) for s, p in segs), key=lambda t: t[0])
    start = expected = items[0][0]
    out = bytearray()
    for off, p in items:
        if off > expected:
            raise InputError(f"gap: {off - expected} bytes missing at stream offset {expected - start}")
        skip = expected - off                              # overlap with bytes we already have
        if skip >= len(p):
            continue                                       # pure duplicate / retransmission
        out += p[skip:]
        expected = off + len(p)
    return bytes(out)

def strip_http(stream):
    i = stream.find(b"\r\n\r\n")
    if not stream.startswith(b"HTTP/") or i < 0:
        raise AssertionFailure("framing=http but the stream does not start with a complete HTTP response header")
    head, body = stream[:i].lower(), stream[i + 4:]
    if b"transfer-encoding: chunked" in head or b"content-encoding:" in head:
        raise AssertionFailure("chunked or content-encoded body: not handled, extend the script first")
    n = None
    for line in head.split(b"\r\n"):
        if line.startswith(b"content-length:"):
            try:
                n = int(line.split(b":", 1)[1])
            except ValueError:
                raise AssertionFailure("unparseable Content-Length")
    if n is None:
        raise AssertionFailure("no Content-Length header")
    if len(body) < n:
        raise AssertionFailure(f"body truncated: have {len(body)} of {n} bytes")
    return body[:n]

def check_magic(data, kind):
    m = MAGIC[kind]
    if not data.startswith(m):
        raise AssertionFailure(f"expected {kind} magic {m.hex(' ')}, got first bytes {data[:8].hex(' ') or '(empty)'}")

def check_printable(data):
    if not data:
        raise AssertionFailure("empty artifact")
    r = sum(b in PRINTABLE for b in data) / len(data)
    if r < MIN_PRINTABLE:
        raise AssertionFailure(f"printable ratio {r:.2f} is below {MIN_PRINTABLE}")

def check_artifact(data, kind):
    check_printable(data) if kind == "text" else check_magic(data, kind)

def main(argv=None):
    ap = argparse.ArgumentParser(description="pcap in; artifact + sha256 out; fail loudly.")
    ap.add_argument("pcap"); ap.add_argument("out")
    ap.add_argument("--kind", required=True, choices=[*MAGIC, "text"])
    ap.add_argument("--framing", choices=["raw", "http"], default="raw")
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        os.remove(a.out)                    # a failing run must not leave a stale artifact behind
    try:
        if not os.path.isfile(a.pcap):
            raise InputError(f"no such file: {a.pcap}")
        flows = read_flows(a.pcap)
        key = pick_flow(flows)
        stream = order_segments(flows[key])
        data = strip_http(stream) if a.framing == "http" else stream
        check_artifact(data, a.kind)
    except InputError as e:
        print(f"INPUT ERROR: {e}", file=sys.stderr); return 2
    except AssertionFailure as e:
        print(f"ASSERTION FAILED: {e}", file=sys.stderr); return 3
    with open(a.out, "wb") as f:
        f.write(data)
    print(f"flow {key[0]}:{key[1]} -> {key[2]}:{key[3]}, {len(data)} bytes", file=sys.stderr)
    print(f"{hashlib.sha256(data).hexdigest()}  {a.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

#### Annotated decisions

| Decision | Artifact that triggers it | Alternative rejected | Why |
| --- | --- | --- | --- |
| Pick the flow by unique bytes, not by index | Stream numbers depend on packet order, which differs per capture | `STREAM = 3` | Indexes encode one capture's accident; byte counts encode what the capture is about |
| Refuse when the runner-up flow is at least half the biggest | Two big flows means "the interesting stream" is a judgment call | Pick the biggest anyway | A silent guess is the worst outcome from the Entry Prediction |
| A gap raises an error | Missing sequence range (lost packet, or snaplen truncation) | Join what is there | Joined bytes with a hole inside produce a corrupt artifact whose hash looks fine |
| Magic bytes for files, printable ratio for text | Files have a fixed header; text has no header | Check length only | A wrong stream can have any length |
| Delete OUT first, write it last | A stale file from an earlier run can be mistaken for the new result | Overwrite at the end | A failing run must leave nothing to hash |
| Raise on chunked or gzip bodies instead of handling them | Handling them is a separate task | Best-effort decode | Unsupported input should stop the script; a half-handled body would not |

---

#### Observed: the assertion layer, run by the author

Base image: Ubuntu 24.04.5, Python 3.12.3, standard library only. The inputs are small byte strings built in the REPL to exercise the checks, not bytes from a capture.

```python
>>> order_segments([(1005, b"WORLD"), (1000, b"HELLO"), (1005, b"WORLD"), (1010, b"!")])
b'HELLOWORLD!'
>>> order_segments([(0, b"abcd"), (10, b"xy")])
InputError: gap: 6 bytes missing at stream offset 4
>>> order_segments([(0xFFFFFFFE, b"ab"), (0, b"cd")])     # sequence number wraps past 2**32
b'abcd'
>>> check_artifact(b"HTTP/1.1 200 OK\r\n", "png")         # a wrong stream, asked to be a PNG
AssertionFailure: expected png magic 89 50 4e 47 0d 0a 1a 0a, got first bytes 48 54 54 50 2f 31 2e 31
>>> check_artifact(bytes(range(256)), "text")
AssertionFailure: printable ratio 0.38 is below 0.95
```

```
$ echo old > out.bin; python3 extract.py nope.pcap out.bin --kind png; echo ''exit=$?"; ls out.bin
INPUT ERROR: no such file: nope.pcap
exit=2
ls: cannot access 'out.bin': No such file or directory
```

The last block shows two contract promises: exit 2, and the stale `out.bin` is gone.

#### The failed path: "it printed the right thing once, so it is done"

**Wrong hypothesis:** "My ch07.it03 extraction printed the right artifact on my pinned capture, so the script is finished."

**Evidence that kills it:** run the same script, with its hard-coded stream number, on a second capture. Without assertions, the output above (`48 54 54 50 2f 31 2e 31`, which is the ASCII text `HTTP/1.1`) would have been written to `out.png` and hashed. It would be a real stream, just the wrong one, and the hash would look as confident as a correct one.

**Misconception corrected:** working once shows the code ran, not that it is correct. The second capture is where hidden assumptions fail, and assertions make them fail loudly instead of silently.

---

#### Run it on your pinned capture, then on two others

1. **Pinned capture A (your ch04.it02 retired-challenge pcap).** Pick `--kind` from the magic bytes you verified there. Use `--framing http` if the file came out of an HTTP response, otherwise `--framing raw`.

   

   ```
   python3 extract.py capture_a.pcap carved.bin --kind png --framing http; echo "exit=$?"
   ```

   The expected shape is one stderr line naming the flow, then `<64 hex digits> carved.bin` on stdout, then `exit=0`. Compare the hash with the one in your ch04.it02 notes. I do not print a value here because it comes from your lab and I did not observe it.
2. **Two public captures as a second test.** The Wireshark sample-captures page lists a chargen capture over TCP and another over UDP (`chargen-tcp.pcap`, `chargen-udp.pcap`). Chargen is a service that sends rotating lines of printable ASCII (RFC 864). Hash each file before use. [wireshark](https://wiki.wireshark.org/SampleCaptures)
   - `chargen-udp.pcap` with `--kind text` should exit 2 with `no TCP payload`. This follows from the code, since no packet has a TCP layer, so the flow table stays empty. [Unverified] on the actual file.
   - `chargen-tcp.pcap` with `--kind text` should pass the printable-ratio check if it has one dominant flow. With `--kind png` it should exit 3 with printable ASCII where the PNG header should be. [Unverified]: I have not checked how many connections the file holds, and many similar flows would give exit 2 (ambiguous) instead.

If any of these exits 0 on a wrong artifact, you have found a missing assertion. Fix it before moving on.

---

### Faded Example

Complete `main`. The wrapper is there but three steps are blank.

```python
def main(argv=None):
    a = parse(argv)
    if os.path.exists(a.out):
        ____1____
    try:
        flows = read_flows(a.pcap)
        key = pick_flow(flows)
        data = order_segments(flows[key])
        ____2____
        ____3____
    except InputError:
        return 2
    except AssertionFailure:
        return 3
```

> [!question] Fill in the three blanks, and say why step 3 must come after step 2.
>
> > [!check]- Answer & Why
> >
> > 1. `os.remove(a.out)`. A previous run's artifact must not survive a failing run, or you could hash an old file and believe it is the new result.
> > 2. `check_artifact(data, a.kind)`. This is the assertion: magic bytes for files, printable ratio for text.
> > 3. Open `a.out` for writing, write `data`, then print `sha256(data)`. Writing and hashing only after the check means a file on disk always passed its checks. If step 3 came first, a wrong artifact would already be on disk, with a hash printed, before the check could object.
> >
> > The two `except` branches keep "the capture isn't what I assumed" (2) separate from "the bytes aren't the artifact" (3). Those need different fixes: re-triage the capture, or fix the extractor.

---

### Boundary Conditions & Failure Modes

| Situation | What the script does | What you do |
| --- | --- | --- |
| Chunked or gzip HTTP body | `strip_http` raises exit 3 | Extend the script, then re-run both captures |
| Two similarly large flows | Refuses, exit 2, lists the top three | Narrow the capture or document which flow you choose |
| Lost packets or snaplen truncation (ch03: captured length less than original length) | Gap error (exit 2) or truncated-body error (exit 3) | Re-triage the capture; do not patch around the hole |
| HTTP keep-alive (several responses in one stream) | Takes the first response only | Document it, or extend |
| Encrypted payload (TLS) | Fails the magic or printable check | Decrypt first (earlier unit), then run |
| A dissector claims the payload, so `Raw` is missing | Flow table is empty, exit 2 "no TCP payload" | Check with `tshark -V` whether the bytes exist; loosen `read_flows` knowingly |
| **A wrong stream that is also printable text** | **Passes** `--kind text` | See below |

**The honest limit of assertions.** A shape check tells you the bytes look like the right kind of thing, not that they are the right thing. HTTP headers are printable ASCII and will pass `--kind text`. For a flag or decoded string, add the check you already know: validate the candidate against the flag format before submitting.

**Re-triage trigger (restated).** The script works on one pcap only, after your 30 minutes? Generalise it, or add a line to the docstring's `Assumes:` header. Do not hand it to anyone without that line.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] **Problem A (predict from the code, then run).** For each command, predict the exit code and the kind of message, before you run anything.
>
> 1. `extract.py chargen-udp.pcap o.bin --kind text`
> 2. `extract.py chargen-tcp.pcap o.bin --kind png`
> 3. `extract.py capture_a.pcap o.bin --kind png --framing http` on your pinned ch04.it02 capture
>
> Then run all three and record where reality differed from your prediction.
>
> > [!check]- Answer & Why
> >
> > 1. **Exit 2**, `no TCP payload`. No packet has a TCP layer, so `read_flows` returns nothing and `pick_flow` raises.
> > 2. **Exit 3** (printable ASCII instead of `89 50 4e 47 ...`) if one flow dominates, or **exit 2** if several similar flows trigger the ambiguity refusal. [Unverified] which of the two the file gives. It must not exit 0: no PNG header can come out of printable chargen text.
> > 3. **Exit 0** with a hash matching your ch04.it02 notes, if your assumptions about that file hold. If it exits 2 or 3, read the message. It names the assumption that failed (chunked body, two big flows, gap).
> >
> > The invariant you are testing is that the script never exits 0 with a wrong artifact. Where your prediction was wrong, one of your beliefs about the capture was wrong, and that is useful to know.

> [!question] **Problem B (transfer).** A server sends a gzip-compressed file with the header `Content-Encoding: gzip`. Your script is run with `--kind gz --framing http`. What happens, and what is the smallest *honest* change to support it?
>
> > [!check]- Answer & Why  
> > It exits 3: `strip_http` sees `content-encoding:` and refuses. That is correct behaviour, because the body is compressed transport for another file, and the `1f 8b` magic would describe the wrapper rather than the artifact you want.  
> > Smallest honest change: when `Content-Encoding: gzip` is present, `Content-Length` still counts the *compressed* bytes, so slice first, then decompress with Python's `gzip` module. Then run the magic check for the *inner* artifact's kind on the decompressed bytes. Re-run both captures afterwards, so the new path is tested on something other than the file you wrote it for.

---

### Retention Anchors

**Decision triggers**

- You are about to run an extraction a second time: write the CLI (pcap in, artifact and hash out).
- A number in your script came from looking at one capture: replace it with something derived from the data, or write it into `Assumes:`.
- Bytes are about to be written to disk: put an assertion before the write.

**Invariants**

- Exit 0 means the artifact passed its checks. Anything else leaves no output file.
- Exit 2 means re-triage the capture. Exit 3 means fix the extractor or the expected kind.
- Two captures before you call a script done: one that should pass, one that should fail.

**Error traps**

- "It printed the right thing once, so it's done." A second capture kills this.
- "Hard-coded stream numbers are fine." They encode one capture's accident.
- "The printable ratio passed, so it's the flag." It only passes shape. Check the flag format as well.
- "A mismatch is a nuisance I should patch." A refusal is information. Read it first.

**Timebox.** 30 minutes. Re-triage if the script only works on one pcap.

**Spiral links.** ch07.it03 supplied `order_segments`; ch04.it02 supplied the magic-byte check and the HTTP header/body split. Next unit (ch07.it05) has you rebuild this extractor from a blank file.

## Timed drill: rebuild an extractor from a blank file

## Timed drill: rebuild an extractor from a blank file

### Advance Organizer

**Goal:** Close every old script. From an empty file, type an extractor for a channel you already solved, run it on the archived capture, and confirm its output hash against a known value. Budget 20 minutes.

**Prerequisite refresher (ch07.it04):** A repeatable extractor takes a pcap in, writes an artifact and its hash out, and uses assertions (`assert` lines that crash loudly when data isn't what you expect) so it can't fail silently.

**Spiral links:** ch07.it01 (tshark as a shell pipeline) is your fallback. ch07.it02 (Scapy layer guards) and ch00.it03 (producing bytes in Python) are what you type.

**Introduced here:**

- **Unaided script production under a clock:** writing code from nothing, with no old file open, while the timer runs.
- **Self-check against a known hash:** comparing your output's SHA-256 (a fixed-length fingerprint of the bytes) to a value you trust, so "looks right" is never the test.

**Tooling note:** Everything here is free (Debian/Kali, `tshark`, Python, Scapy). Record your versions first with `tshark --version | head -1` and `python3 -c "import scapy; print(scapy.__version__)"`. This unit was written without access to your pinned lab. Lab outputs are marked **[Unverified here]**, meaning they come from public write-ups and you confirm them. The SHA-256 values were computed during authoring (Ubuntu 24.04.5, Python 3.12.3, `hashlib`).

---

> [!question] Entry Prediction  
> You solved "shark on wire 2" last week and still have the script. You open a new empty file and start the clock. Predict where you will stall, and whether "I understand the algorithm" will save you.

> [!check]- Answer & Why  
> You will stall at recall points, not at the idea. The usual ones are the import line, whether to use `rdpcap` or `PcapReader`, how to test that a packet has a UDP layer, and what to do with the marker packets. Knowing that "the source port encodes a letter" is knowledge. Typing `pkt[UDP].sport` correctly without a template is a separate skill, and only practice builds it. Where you stall is the useful output of the drill, so write it down.

---

### Conceptual Why + Worked Example

**The artifact:** picoCTF 2019 "shark on wire 2" (Forensics, retired). Public write-ups agree on the shape of the channel:

- The UDP packets of interest go to destination port 22 with identical payload content, apart from a first and last packet carrying "start" and "end". [github](https://zomry1.github.io/shark-on-wire-2)
- The source port is the carrier: each value is 5000 plus an ASCII code, and the 5000 marker packets are skipped. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)
- One write-up lists the decoded decimals 112 105 99 111 67 84 70 123 … 125, which spell the flag `picoCTF{p1LLf3r3d_data_v1a_st3g0}`. [github](https://zomry1.github.io/shark-on-wire-2)

Read endpoints off your own capture. The write-ups disagree on the source address (10.0.0.66 versus 10.0.0.6), and a typo like that would break a hard-coded filter.

**The decision (recognition before recall):**

| Observation | Conclusion | Alternative rejected, and why |
| --- | --- | --- |
| UDP to port 22, but SSH uses TCP | Deliberately odd, so a made-up flow | Real SSH: it would be TCP |
| Payloads are constant filler, with "start" and "end" at the edges | The payload carries no data, so look at headers | `udp contains "pico"`: it only produced false positives |
| Source port varies while the destination stays fixed | The source port is the carrier (header field as data carrier) | Length or checksum: length is constant, checksum can't be edited freely [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2) |

```mermaid
flowchart LR
  A["capture.pcap (read-only, hashed first)"] --> B["keep UDP with dport 22"]
  B --> C["skip sport == 5000 markers"]
  C --> D["byte = sport - 5000, in capture order"]
  D --> E["assert flag format"]
  E --> F["write artifact + SHA-256"]
  F --> G{"hash equals known value?"}
  G -- "no" --> H["fallback: tshark pipeline, note blocked step"]
```

**Example: the reference script.** This is what you must later reproduce from a blank file.

```python
#!/usr/bin/env python3
import sys, hashlib
from scapy.all import PcapReader, UDP

BASE = 5000  # marker packets use sport == BASE; data = BASE + ord(char)

def extract(path):
    out = bytearray()
    with PcapReader(path) as reader:          # streams, does not load everything
        for pkt in reader:
            if UDP not in pkt:                # layer guard
                continue
            if pkt[UDP].dport != 22 or pkt[UDP].sport == BASE:
                continue                      # not the channel / start-end marker
            value = pkt[UDP].sport - BASE
            assert 0 < value < 128, f"sport {pkt[UDP].sport} is not ASCII-range"
            out.append(value)
    return bytes(out)

if __name__ == "__main__":
    data = extract(sys.argv[1])
    assert data.startswith(b"picoCTF{") and data.endswith(b"}"), data
    open("out.bin", "wb").write(data)         # no trailing newline
    print(data.decode())
    print(hashlib.sha256(data).hexdigest())
```

Why each line exists:

- The guard stops a non-UDP frame from crashing the loop.
- The `sport == BASE` skip stops the markers from becoming NUL bytes (value 0), which would corrupt the artifact.
- The range assertion turns a stray packet into a loud failure.
- Capture order is the right order here because UDP has no sequence numbers. That is an assumption, and the hash check tests it.

---

### The self-check

**Output (computed during authoring, from the decimal list above):**

```python
# Ubuntu 24.04.5, Python 3.12.3, hashlib
# 33 bytes: picoCTF{p1LLf3r3d_data_v1a_st3g0}
# no trailing newline: 09094b9cb3ab9d1ed575ee7b7a977980d8fadf430ed19943ad330c4e10fbd772
# with trailing LF:    5a347a5a37e71287e7875b48573d946ca1a57f4a9b04f8f14d9e3ef0c7cfdcbf
```

One extra newline changes the whole hash. The reference script's `out.bin` should match the first value. **[Unverified here]** is the run against the real pcap, which you perform. Hash `capture.pcap` itself before analysing, as in earlier chapters.

**Fallback pipeline (ch07.it01), [Unverified here]:**

```bash
tshark -r capture.pcap -Y 'udp.dstport == 22 && udp.srcport != 5000' \
  -T fields -e udp.srcport | awk '{printf "%c", $1-5000}' | sha256sum
```

`awk` adds no newline, so this should print the no-newline hash.

---

### Faded Example

Fill the three blanks, then compare with the answer.

```python
for pkt in reader:
    if ______ not in pkt:                      # (1) layer guard
        continue
    if pkt[UDP].dport != 22 or ______:         # (2) skip the markers
        continue
    out.append(______)                         # (3) decode one byte
```

> [!question]  
> What fills (1), (2), and (3)? For each, say what breaks if you leave it wrong.

> [!check]- Answer & Why  
> (1) `UDP`. Without the guard, a frame with no UDP layer raises an error mid-capture.  
> (2) `pkt[UDP].sport == BASE`. Without it, the start and end packets decode to value 0 and put NUL bytes in the artifact, so the flag looks right on screen but the hash fails.  
> (3) `pkt[UDP].sport - BASE`. The `% 1000` shortcut seen in one write-up works here only because every data port is 5000 + a value under 128. It is a coincidence of this capture, not a rule.

---

### Boundary Conditions & Failure Modes

**Key Points**

- **Marker packets:** an unskipped marker gives hash mismatch with correct-looking text.
- **Newline drift:** `print` adds a newline and `write` does not. Hash the bytes you saved, not the text you displayed.
- **Hard-coded values copied from a write-up** (IP addresses, frame numbers) break on the capture in front of you.
- **Order assumption:** this channel uses capture order. A channel with sequence numbers (TCP reassembly) does not.
- **Stray packets:** more packets to port 22 than expected means the range assertion fires. Treat that as information, not an inconvenience.
- **The wrong hypothesis this unit kills:** "I can reuse yesterday's script, so I can write it." The evidence against it is your own blank-file run, where syntax recall fails at some line and the timer shows it. It corrects the belief that understanding the algorithm equals being able to produce it.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (20 min).** New empty file, nothing else open. Rebuild the "shark on wire 2" extractor. It takes the pcap path as its argument, applies a layer guard, skips the markers, asserts the flag format, writes `out.bin`, and prints the SHA-256. Compare against the known hash above.  
> **Stop and re-triage if:** no output by minute 10. Switch to the tshark pipeline and record in one line which Scapy step blocked you (import, reader, layer test, filter, decode, or output).

> [!check]- Answer & Why  
> Success means your hash equals `09094b9c…d772`. A mismatch points to a cause:
>
> - A NUL byte means the marker skip is missing.
> - The `5a347a5a…` hash means a stray newline.
> - Wrong characters mean the subtraction or the order is wrong.
>
> If you hit minute 10 and used the fallback, that is a valid result. Your one-line blocker note is what tells you what to rehearse tomorrow.

> [!question]  
> **Transfer (separate 10-minute run).** Apply the same skeleton to picoCTF 2019 "shark on wire 1", which is a different channel. Per the write-up, the flag is spread over UDP packets with a one-byte payload, which Wireshark shows as UDP length 9. The guard stays, the filter changes, and the decode changes. First produce a reference hash with a tshark pipeline, then make the script match it. Re-triage if no output by minute 5. [github](https://robinva-uit.github.io/posts/SharkOnWire1)

> [!check]- Answer & Why  
> Keep the same structure: `PcapReader`, UDP guard, an assertion on the expected format, and the hash output. Change the filter to `pkt[UDP].len == 9` and the decode to `out += bytes(pkt[UDP].payload)`. This is **[Unverified here]**, so confirm the packet count on your capture.
>
> There is no known hash to copy this time. The write-up warns that the suffix of the flag may vary between versions, so the tshark pipeline's output is your reference. A suggested pipeline is `tshark -r capture.pcap -Y 'udp.length == 9' -T fields -e data.data | xxd -r -p | sha256sum` **[Unverified here]**. The lesson is that a self-check hash can come from an independent method on your own capture, not only from a published value. [github](https://robinva-uit.github.io/posts/SharkOnWire1)

---

### Retention Anchors

**Decision triggers**

- Constant payloads plus a varying header value: extract the header field.
- Hash mismatch with correct-looking text: suspect markers, newline, or order, in that sequence.
- Minute 10 with no output: tshark fallback, plus a one-line note of the blocked step.

**Invariants**

- Pcap in, artifact and hash out.
- Hash the bytes you saved.
- Read endpoints from your own capture.

**Error traps**

- Reading yesterday's script instead of typing it.
- Trusting `% 1000` as a general rule.
- Treating "it printed a flag" as verification.

**Next Steps**

- Re-run the blank-file drill on a fresh day without opening any notes, and compare your blocker note against today's.
- Next unit: ch08.it01, "Signature-to-technique decision table" in Capstone: Cold Captures Under the Clock.

## Chapter 7 Synthesis: Scripting the Extraction So It Is Repeatable

This chapter is one idea in five forms: **an extraction is only finished when someone else can rerun it on a different capture and get a result they can verify.** Each unit adds one thing the previous one lacked: a stable pipeline, per-packet logic, stream order, a CLI with refusals, and speed under time pressure.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Know which field carries the data<br/>ch02.it03 engine"] --> B["tshark -Y + -T fields -e<br/>pinned version, -n, LC_ALL=C"]
    B --> C{"Need branching<br/>per packet?"}
    C -- "No" --> D["Shell pipeline with set -o pipefail"]
    C -- "Yes" --> E["Scapy with layer guards<br/>if X not in pkt: continue"]
    E --> F["Print total and handled counts"]
    F --> G["Second number: tshark -Y ... | wc -l"]
    G -- "counts disagree" --> H["Suspect truncated packets"]
    E --> I["Packet objects feed stream reassembly<br/>ch07.it03"]
    I --> J["Offset = raw seq - ISN+1 mod 2^32<br/>one list per sender"]
    J --> K["Hash output vs tshark oracle"]
    K -- "mismatch" --> L["Check tcp.analysis.flags<br/>BEFORE editing code"]
    K -- "match" --> M["Extractor CLI: pcap in, artifact + hash out"]
    D --> M
    M --> N["Assertions before the write<br/>input hash, row count, format, magic bytes"]
    N -- "pass" --> O["Exit 0: artifact written"]
    N -- "capture problem" --> P["Exit 2: re-triage the capture"]
    N -- "extractor problem" --> Q["Exit 3: fix extractor or expected kind"]
    O --> R["Second capture test: one pass, one fail"]
    R --> S["Timed blank-file drill<br/>ch07.it05"]
    S --> T["Capstone ch08.it01"]
```

How to read it: the counts and hashes (input check, row count, output check, tshark `wc -l`, oracle hash) are the repeated verification layer. The exit codes are how the verification turns into a decision someone else can act on.

### Side-by-Side Discrimination Table

| Confusable pair | Choose A when… | Choose B when… | What goes wrong if you mix them up |
| --- | --- | --- | --- |
| **tshark `-T fields`** vs **Scapy** | You know the field and the job is "filter, extract, count" | You need an `if` per packet or state across packets | A long shell pipeline becomes unreadable and untestable; or Scapy is used where one `tshark` line would be byte-stable |
| **`UDP in pkt`** vs **`pkt[UDP]`** | Checking whether a layer exists (returns `True`/`False`, never raises) | Reading fields *after* the guard has passed | `pkt[UDP]` on a packet without UDP raises `IndexError: Layer [X] not found` |
| **Layer guard + `continue`** vs **`try/except`** | You want a skipped packet to be a counted, deliberate decision | Almost never for this error | `except Exception: pass` hides typos as "no data"; a guard without `continue` crashes on the next line |
| **`PcapReader`** vs **`rdpcap`** | Unknown or large capture (streams packets one at a time) | Small file you must index or loop over repeatedly | `rdpcap` on a big file loads everything into memory |
| **Raw seq** vs **relative seq** | Doing arithmetic in code: raw numbers are what is inside the packet | Reading Wireshark's display | Relative numbers exist only at display time; mixing them gives offsets that are off by ISN + 1 |
| **Reassembled stream** vs **`tshark -e tcp.payload`** | You want the bytes the application received | Never as an oracle: it still contains retransmissions | A "matching" hash against a contaminated oracle proves nothing |
| **Capture order** vs **sequence-offset order** | Never for reassembly | Always: order by offset, one list per sender | Concatenating in capture order was the killed hypothesis |
| **TCP-layer payload** vs **payload trimmed by `ip.len`** | Never when the frame may be padded | Always for short packets | Ethernet padding enters the artifact as fake data |
| **Exit 2** vs **exit 3** | The *capture* is the problem (wrong kind of traffic, truncation, gaps): re-triage it | The *extractor or expected kind* is the problem: fix the code or the assumption | Patching code when the capture was the issue, or the reverse |
| **"Printable ratio passed"** vs **"flag format matched"** | Shape check only | The real content check | A passing shape check is mistaken for verification |
| **Header-field extraction** vs **payload extraction** | Payloads are constant but a header value varies | Payload bytes themselves differ | Reading the wrong place returns identical junk |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The silent cron job.** A teammate's nightly script is `tshark -r cap.pcap -n -Y "dns" -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head > out.txt`. One night the capture file was missing, and the next morning `out.txt` was empty. The shell said the job succeeded. (a) Explain why. (b) List the three checks the pipeline needs. (c) Later they compare `out.txt`'s hash to one made with `awk`, and it differs even though the lines look identical. What do you check first?

> [!check]- Answer & Why  
> **(a)** In a pipeline, the shell reports the exit status of the *last* command only. `head` succeeded on empty input, so the failure of `tshark` is invisible. "Exit 0 with zero rows" is a success to the shell. The fix is `set -o pipefail`, plus checking the data.
>
> **(b)** An **input check** (hash the pcap and compare it to the expected value, which would have caught the missing file), a **data check** (row count above zero, or equal to an expected count), and an **output check** (the format is what you expect).
>
> **(c)** Trailing newline. `print` and `awk END` add a newline, so two tools can produce different bytes from the same lines. Also confirm the same pinned tshark version, `-n`, and `LC_ALL=C`, since those are what make output byte-identical.

> [!question]  
> **Problem 2: The guard that skips everything.** Your Scapy script crashes with `IndexError: Layer [DNS] not found`. You add `if UDP not in pkt: continue` above the line `pkt[DNS].qd.qname`. It stops crashing, but now prints `total: 12000, handled: 0`. Meanwhile `tshark -Y dns | wc -l` prints 340. (a) Why did the crash persist or shift, and what was the first guard missing? (b) What should you suspect for the zero? (c) Why is it a good thing that you printed two numbers?

> [!check]- Answer & Why  
> **(a)** UDP present does not imply DNS present. Every deeper layer needs its own guard, so you also need `if DNS not in pkt: continue` before the `pkt[DNS]` access. Don't use `try/except` for this.
>
> **(b)** Truncated packets (captured length below original length), a wrong guard condition, or a typo in the layer name. Compare with the `tshark` count: 340 matching packets exist, so your script is skipping packets it should handle. Checking captured length against original length is the first thing to try.
>
> **(c)** The two numbers (`total` and handled) show immediately that the guard skips everything, and `tshark ... | wc -l` gives an independent second number. Without them, an empty output looks like "this capture has no DNS."

> [!question]  
> **Problem 3: Wraparound and the bad oracle.** A TCP sender's ISN is `4294967000`. One data segment carries a raw sequence number of `100`. (a) What is its offset into the stream? (b) Your reassembled output hash does not match your oracle's, which you built from `tshark -e tcp.payload` concatenated in order. The stream has retransmissions. Which of your two outputs is more likely wrong, and what do you check *before* editing code?

> [!check]- Answer & Why  
> **(a)** Offset = raw seq − (ISN + 1), modulo 2³². ISN + 1 = 4294967001, so 100 − 4294967001 = −4294966901, and adding 2³² (4294967296) gives **395**. The sequence number wrapped past 2³², which is why the modulo matters. Offset 0 corresponds to Wireshark's relative seq 1.
>
> **(b)** The **oracle** is the suspect: `tshark -e tcp.payload` still includes retransmitted segments, so it is not a clean reference. Before editing code, check `tcp.analysis.flags` on that stream to see retransmissions, out-of-order segments, or gaps. Remember also the rule of thumb: after two failed fixes, stop and re-triage rather than keep patching.

> [!question]  
> **Problem 4: The drill that "worked yesterday."** In a timed blank-file drill, every payload is the same constant byte string, but the IP ID field varies. Last time `id % 1000` produced the right ASCII. This time the output looks like readable text but the hash does not match the expected one. At minute 10 you still have nothing saved. (a) What is the extraction target? (b) In what order do you debug the mismatch? (c) What do you do at minute 10? (d) What do you hash?

> [!check]- Answer & Why  
> **(a)** The header field, not the payload: constant payloads plus a varying header value means extract the header field.
>
> **(b)** Markers, then newline, then order, in that sequence. Correct-looking text with a wrong hash usually means start/end markers were included or dropped, a trailing newline differs, or segments were ordered wrongly. And `% 1000` is not a general rule: it fit one capture. Derive the decoding from the data, or write it into `Assumes:`.
>
> **(c)** Switch to the tshark fallback and write a one-line note of the blocked step.
>
> **(d)** Hash the bytes you saved to disk, not the text you printed (printing adds a newline). "It printed a flag" is not verification. Read endpoints from your own capture rather than copying them from notes.

### Novel Transfer Challenge

> [!question]  
> A teammate hands you three captures from three different machines, and says the data is hidden in **ICMP echo requests**: each one carries a few bytes in its data field and a 16-bit sequence number in the ICMP header. You have never seen this protocol used this way in this course. One capture has duplicated packets, one was captured with a small snap length so packets are cut short, and one is clean. You must deliver a script a colleague can run on all three, plus a hash for each result.
>
> Design the extractor: (1) tool choice, (2) how you order and de-duplicate the data, (3) what you assert before writing a file, (4) which exit codes do what and which capture triggers which, and (5) how you decide the script is done.

> [!check]- Answer & Why  
> **(1) Tool choice.** You know the field (ICMP data plus the sequence number), but you need per-packet logic (order, de-duplicate, trim), so use **Scapy with layer guards**, reading with `PcapReader` since the sizes are unknown: `if ICMP not in pkt: continue`, then guard the data layer too. Use `tshark -Y icmp.type==8 | wc -l` as an independent second count, and print `total` and handled.
>
> **(2) Order and de-duplication.** This is the stream-reassembly idea transferred. There is no TCP ISN here, so the ordering key is the ICMP sequence number, which is *derived from the data*, not copied from one capture. Keep **one list per sender** (do not mix different sources), order by sequence number, skip a packet only if its sequence number was already taken (the analog of "skip only if all bytes were already seen"), and handle the 16-bit wraparound with the same modulo thinking (2¹⁶ instead of 2³²). Trim data by the IP length so Ethernet padding does not become fake data.
>
> **(3) Assertions before the write.** Input check (hash the pcap), data check (packet count above zero and matching the second tshark count), gap check (the sequence has no holes after de-duplication), a check that captured length equals original length for the packets you use, and an output check (printable ratio **and** the expected flag or magic-byte format, because the ratio alone only proves shape).
>
> **(4) Exit codes.** Exit 0 only if everything passed, and nothing is written otherwise. The **snap-length capture** should trigger **exit 2**: the capture is the problem (the data was never recorded), so re-triage it and ask for a new capture rather than patching code. A failing format or expected-kind check that traces to the extractor's own assumption is **exit 3**. The duplicated capture should *pass*, because de-duplication is the extractor's job; the clean one passes trivially, which proves nothing alone.
>
> **(5) Done means:** run on at least two captures, one that should pass (the duplicated one is the interesting one) and one that should fail (the snap-length one), and see both behave as designed. Then hash the saved bytes, not the printed text. If the script only works on one pcap, re-triage rather than keep tuning. A clean capture matching on the first try is not proof the method works.

### Retention Cues for This Chapter

- Every artifact needs three checks: input hash, row or packet count, output format.
- A refusal (exit 2 or 3) is information: read it before changing anything.
- Next: re-run the blank-file drill on a fresh day without notes and compare your blocker note, then move on to ch08.it01 (Signature-to-technique decision table).


# Capstone: Cold Captures Under the Clock

## Signature-to-technique decision table

## Signature-to-technique decision table

This unit gives you the empty table and the ordering rule. You fill the table from your own triage logs from chapters 1 to 6. Quick refresher on the three drills this builds on: ch04.it04 had you export, carve and verify an object, ch05.it04 had you decrypt and extract, and ch06.it05 had you spot a hidden channel and decode it.

**Authoring note:** commands below were not executed while this unit was written, so no tool output is shown. Where an "observed output" belongs, you paste your own from the Debian/Kali capture lab. A pasted number is evidence; a number I wrote would only be a guess.

### Advance Organizer

You now own five groups of tools: triage tables (ch01 to 03), object export (ch04), TLS handling (ch05), covert-channel decoding (ch06), and scripting (ch07). In a timed capture, the question is not "do I know the tools?" but "which tool do I run first?" A **signature** is a short, observable fact about a capture, such as "the protocol table lists HTTP" or "the capture contains almost only TLS". A **technique** is the procedure you run when you see it.

This unit teaches three things:

- **Artifact signature to technique mapping:** each signature points to one first test.
- **Cheapest-test-first ordering:** run the test that is fastest and rules out the most branches.
- **Branch exits to other chapters:** each test result sends you to a chapter or keeps you in triage.

> [!question] Entry Prediction  
> A capture's protocol hierarchy (`-z io,phs`) lists `eth`, `ip`, `udp`, `data` and nothing else. You have techniques for HTTP export, TLS decryption, ICMP payloads and DNS tunnels. Which do you try first, and why would "go in chapter order" waste time here?
>
> > [!check]- Answer & Why  
> > None of the four yet. The table shows no HTTP, TLS, ICMP or DNS, so three of the four techniques have nothing to act on. The signature "raw UDP carrying unlabelled `data`" points to ch06 header or payload channels. The next test is cheap: a count of source ports and payload lengths. Chapter order would have you run HTTP export (zero objects) and TLS handling (zero handshakes) first. Both fail instantly, but you pay the time to set them up and read the empty results.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** You are handed an unseen file. Three seconds of work gives you the protocol table. Compare two captures:

- Capture X lists `http` with several hundred frames.
- Capture Y lists `tls` and almost nothing readable.

You would not treat them the same. X has readable requests, so you look for files. Y hides content, so you look at who talked to whom and how big the exchanges were. The protocol table already decided your next step.

**Representational stage.** This is the skeleton you fill in from your own ch01 to ch06 logs. The right-hand columns are blank on purpose.

| Signature (seen in triage) | First test (cheapest that discriminates) | Result A → go to | Result B → go to |
| --- | --- | --- | --- |
| Cleartext app protocol (HTTP, FTP, SMTP, Telnet) | Count objects: `tshark -r F -q --export-objects http,/tmp/o` then `ls /tmp/o` | Files appear → ch04 carve and verify | Zero files → look at control-channel text (ch04 FTP/Telnet), else re-triage |
| TLS only, no readable app data | Is a key available (keylog file or RSA key)? Check the challenge files first | Key present → ch05 decrypt, then re-run triage on the plaintext | No key → ch05 metadata-only: sizes, timing, SNI |
| Odd UDP or ICMP (rare protocol, odd lengths) | Look at the field that varies: `data.len`, `udp.srcport`, `ip.ttl` | Payload varies → ch06 payload decode | Header value varies → ch06 header-field channel |
| High-count DNS | Query-name lengths and unique subdomains per parent domain | Long, unique, one parent → ch06 DNS decode | Short, repetitive names → ordinary traffic; return to conversation table |
| None of the above | Re-run the three-table triage (ch01.it03) and check the rare conversation | A rare stream shows up → follow that stream (ch03) | Still nothing → timebox exit, see below |

Fill your own "result" cells with the actual counts you saw on your practice captures. Rebuilding the table from your logs is what makes it stick; re-reading mine does not.

**Abstract invariant.** Cost of a test is its time plus the effort to read the result. Value of a test is how many branches it eliminates. Run the test with the best value per unit cost first. A test that is cheap but eliminates nothing, such as scrolling the packet list, loses to a slightly dearer test that eliminates three branches.

```mermaid
flowchart TD
  A[Protocol table -z io,phs] --> B{Dominant signature?}
  B -->|http / ftp / smtp / telnet| C[Export objects]
  B -->|tls only| D{Key available?}
  B -->|udp / icmp odd| E[Check varying field]
  B -->|dns high count| F[Check label length + uniqueness]
  B -->|nothing stands out| G[Conversation table, rare stream]
  C -->|files| C1[ch04 carve + verify]
  C -->|zero| G
  D -->|yes| D1[ch05 decrypt, re-triage]
  D -->|no| D2[ch05 metadata only]
  E -->|payload varies| E1[ch06 payload decode]
  E -->|header varies| E2[ch06 header channel]
  F -->|long unique labels| F1[ch06 DNS decode]
  F -->|short repeated| G
```

### First-Principles Mechanism & Misconceptions

**Why the first test works.** Every signature is a statement about what the capture contains. Protocol hierarchy, conversation counts and field existence tests (ch01 to 03) read that directly, in seconds and without scrolling. Each first test in the table checks one precondition of a technique. Export-objects needs HTTP bodies, decryption needs a key, a header channel needs a header value that varies, and a DNS tunnel needs unusual names. If the precondition is false, the technique cannot work, so the test saves you the whole attempt.

**Boundary conditions.** A signature suggests a technique; it does not prove one. HTTP present does not guarantee the flag is in an exported file. It may be in a header (ch06) or a cookie value. TLS present does not rule out cleartext elsewhere in the same capture. This is why "none of the above" stays in the table.

**Failed path (one wrong hypothesis).**

- **Hypothesis:** "The technique list is a checklist run top to bottom, so I run ch04, then ch05, then ch06."
- **Killing evidence:** On a capture with no HTTP, `--export-objects http` writes zero files. The retired picoCTF 2019 challenge *shark on wire 2* is the type of case where the answer sits in UDP header values rather than payloads. [Unverified: confirm the exact encoding against the archived challenge before relying on it.] Running ch04 and ch05 first would produce only empty results.
- **Repair:** Use the protocol table to skip branches. Zero hits in a cheap test means the branch is closed, not "try it harder".

> [!question] Predict → Refute → Repair  
> A classmate says: "I memorised the table, so I do not need to build it from my own logs." Predict what happens at minute three of a cold capture, then say what the memory-only table lacks.
>
> > [!check]- Answer & Why  
> > A table read once is stored but not retrievable under pressure. At minute three they see an unfamiliar protocol mix and cannot decide which row applies, because they never practised matching *their own* outputs to a row. Rebuilding the table from your own ch01 to ch06 logs forces you to produce the matching, which is what you need under the clock. Repair: rebuild it from blank, then compare it with your earlier version.

**Timebox and stop trigger.** Allow 20 minutes for the whole path, of which the decision itself takes about 5. Stop and re-triage if two branches both look plausible. Run the cheaper discriminating test between them first. For example, if you see both HTTP and odd UDP, count export objects (seconds) before reading UDP payloads (minutes).

### Contrasting Cases

| Case | Signature | First test | What the result sends you to |
| --- | --- | --- | --- |
| A. Wireshark sample capture with HTTP (for example `http.cap` from the Wireshark SampleCaptures wiki) | `http` in the protocol table | `--export-objects http` | Files exist → ch04 carve and verify |
| B. TLS sample with key (for example the "SSL with decryption keys" RSA snakeoil capture from the same wiki) | `tls` only | Is a key supplied? | Key supplied → ch05 decrypt, then re-triage |
| C. Odd UDP (retired picoCTF 2019 *shark on wire 1* / *2* are the usual examples) | Few protocols, unlabelled `data` | Check source ports, lengths | Varying field → ch06 channel |
| D. DNS tunnel sample (for example the DNS remote-shell capture on the wiki) | High DNS count, long names | Label length, unique subdomains | Long, unique, one parent → ch06 decode |
| **Non-example** | High DNS count from ordinary web browsing | Label length, unique subdomains | Names short and repeated → *not* a tunnel; return to the conversation table |

[Unverified: exact file names on the Wireshark wiki and the exact encodings in the picoCTF challenges. Confirm each before assigning them as drills.]

The non-example matters. "High DNS count" is a weak signature alone. Count plus long unique labels under one parent domain is the real one. That is why the DNS row's first test is label length, not "decode the queries".

**Commands for each first test (Debian/Kali, `tshark` from the Wireshark package, record your version with `tshark --version`):**

```bash
# Triage (seconds): protocol table
tshark -r F -q -z io,phs
# Cleartext: object count
mkdir -p /tmp/o && tshark -r F -q --export-objects http,/tmp/o && ls /tmp/o | wc -l
# TLS: server names seen (no key needed)
tshark -r F -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name | sort | uniq -c
# ICMP / odd payload sizes
tshark -r F -Y icmp -T fields -e data.len | sort | uniq -c
# DNS: label-length spread (longest first)
tshark -r F -Y dns.flags.response==0 -T fields -e dns.qry.name | awk '{print length($0)}' | sort -n | uniq -c | tail
```

Observed output: paste yours here, one per command. Expected shape: counts that show which branch is open, not a specific number.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the cheapest-test-first rule in one sentence, including what "cheap" and "valuable" mean.
>
> > [!check]- Answer & Why  
> > Run first the test with the lowest time-plus-reading cost that eliminates the most branches. Cost is the time to run it and understand the result; value is the number of branches it rules in or out. This is better than chapter order because one cheap test can close several chapters at once.

> [!question] Discrimination  
> A capture lists `tls` and `dns`. DNS count is high but the names are short and repeat. No key file came with it. Which signature row applies, and what is your next test?
>
> > [!check]- Answer & Why  
> > TLS only, with no key, is the row; the DNS count is the weak signature, and short repeated names are ordinary traffic, as in the non-example. The first test is whether a key exists (none, so ch05 metadata only). Next test: SNI names plus per-flow sizes and timing.

> [!question] Novel transfer  
> You see HTTP, but `--export-objects` returns zero files, and a few ICMP echo packets have varying payload sizes. Name your next two tests in order and your re-triage trigger.
>
> > [!check]- Answer & Why  
> > Zero exported files closes the "files in HTTP" branch (cheap, done). The next cheapest test is the ICMP `data.len` count, then the HTTP header fields. Trigger: two plausible branches (header carrier versus ICMP payload) → run the cheaper test, which is the length count, before reading payload bytes.

> [!question] Spiral link (ch01.it03)  
> Which of the three triage tables is your fallback for the "none of the above" row, and what are you looking for in it?
>
> > [!check]- Answer & Why  
> > The conversation table (with endpoints as a cross-check): you look for a rare stream by bytes, duration or direction asymmetry, then follow it. That is how an unfamiliar capture gets reclassified.

> [!question] Timed production (20 min)  
> From a blank page and without notes, write your own signature-to-technique table with a first test and two result branches per row. Then write, from memory, the single display filter or one-line pipeline that discriminates two rows of your choice. Check afterwards that your filter returns the hit count you expect on one of your practice captures.
>
> > [!check]- Answer & Why  
> > Compare against your logs, not against mine. The requirement is that each row has a *test*, not just a technique name, and that your filter's hit count matches the branch you claimed. A mismatch means the signature, not the tool, was misread.

### Retention Anchors

- **Primitives:** signature (observable fact) → first test (cheapest discriminating check) → exit (chapter or re-triage).
- **Causal edges:** a cheap test with zero hits closes a branch; two plausible branches mean run the cheaper test first; no signature means rerun the three triage tables.
- **Refuted misconceptions:** the technique list is a decision tree, not a top-to-bottom checklist; a table you only re-read is storage, and only one you rebuild from your own logs holds up under the clock.

## Cold drill A: stream-based extraction

## Cold drill A: stream-based extraction

### Advance Organizer

**Goal.** Handed a capture you have never opened, you do three things in order:

1. State within 5 minutes what the traffic is and which stream matters.
2. Extract the payload and validate it.
3. Turn that extraction into a script anyone can rerun and get the same hash.

**Prerequisites, one line each.**

- *Signature-to-technique decision table (ch08.it01):* a visible artifact (a protocol row, a size pattern, a header) points to the cheapest technique that can test it.
- *Repeatable extractor structure (ch07.it04):* inputs are named, outputs are written to disk, and assertions fail loudly when an assumption breaks.

**When this applies.** The interesting data travels in plaintext over TCP (HTTP here). Encrypted or covert channels are the next unit; do not reach for them yet.

**Two new ideas.**

- **Five-minute verdict.** One written sentence of the form "this is X, look at Y", committed before you extract anything.
- **Extraction then script.** The manual extraction proves you understand the capture. The script proves you can repeat it. Both are the goal.

**Environment label.** I verified every output below on **Ubuntu 24.04.5**, with TShark 4.2.2, `file` 5.45 and Python 3.12.3. That is not your pinned Debian/Kali lab image. On Kali, run `apt install tshark` and compare `tshark --version`. Counts and hashes should match; version strings may not.

**Artifacts (real, public, hashed).** These are Wireshark's own regression-test captures from `test/captures/` in the Wireshark source repository. They are real pcaps, but they are *not* CTF challenges and contain no flag. The cold capture you drill on at the end is a retired Malware-Traffic-Analysis.net or Gym pcap. I could not reach that site from my sandbox, so I do not claim anything about its contents.

```bash
# Debian/Kali: apt install -y tshark git   (verified on Ubuntu 24.04.5)
git clone --depth 1 --filter=blob:none --sparse https://github.com/wireshark/wireshark.git
cd wireshark && git sparse-checkout set test/captures
# Observed (commit b7bfda3dc0bde7fbad9a978c36a9a53eae4033da):
#   elf_coverage_http.pcap.gz  sha256 3bb39eefd5c3bc1bfb48284deccd29cd03b121f356f45daf71e74c1d13da4061
#   elf_coverage_http.pcap     sha256 eedc9f88912ae09f5db26f0b0c644c977ded171bfb8121cfb567bafa31d086b6
#   mp4_coverage_http.pcap     sha256 67a92410657140d31948c77bf54cc915178b59d68082065e85e3f9dc2a719ae6
gunzip -k elf_coverage_http.pcap.gz        # hash BEFORE analysis; treat as read-only evidence
```

**Timebox and trigger (novice).**

| Phase | Time | Stop and re-triage if |
| --- | --- | --- |
| Verdict | 5 min | no written verdict at minute 5 |
| Extraction | 25 min | a hypothesis has no *new* evidence after 10 min |
| Script | 20 min | the script cannot reproduce your manual hash by minute 15 |

```mermaid
flowchart LR
  A[Hash pcap] --> B[Triage: phs + conv<br/>5 min]
  B --> C{Written verdict:<br/>what + where}
  C --> D[Extract + validate<br/>25 min]
  D -->|validation fails| E[Kill hypothesis<br/>pick next stream]
  E --> D
  D -->|hash matches| F[Script it<br/>20 min]
  F -->|script hash = manual hash| G[Done]
```

> [!question] Entry Prediction  
> You run `tshark -r elf_coverage_http.pcap -q -z io,phs` and the hierarchy ends with `http` frames:18, then `elf` frames:4. The conversation table lists 9 TCP streams. Before reading on, predict: (1) how many ELF binaries do you think were downloaded, (2) how many *distinct* files, and (3) what could make the `elf` row of 4 wrong?
>
> > [!check]- Answer & Why  
> > The hierarchy says 4, but all **9** responses are ELF files, and only **8** are distinct. Wireshark labels a frame `elf` only when its dissector is triggered. Here that depends on the `Content-Type` header, and streams 4 to 8 sent no `Content-Type` at all. A missing label does not mean missing content. Two of the nine files (`a.out` and `noct`) are byte-identical. The worked example below shows each of these in tool output.

### Conceptual Why + Worked Example

**Why the steps work.**

- A *stream* is one TCP conversation. Wireshark numbers them `tcp.stream 0, 1, 2, …`.
- The conversation table ranks streams by bytes and direction, which is the cheapest way to spot where payload moves.
- HTTP gives exact framing. The headers end at a blank line (`CRLF CRLF`) and `Content-Length` says how many body bytes follow. So you do not need to carve; you can cut the body and check its length.
- Validation (`file`, magic bytes, hash) is what separates "I extracted something" from "I extracted the right thing".

**Minute 0–5: the verdict.**

```bash
$ tshark -r elf_coverage_http.pcap -q -z io,phs
eth      frames:18 bytes:27861
  ip     frames:18 bytes:27861
    tcp  frames:18 bytes:27861
      http  frames:18 bytes:27861
        elf  frames:4 bytes:16131
```

```bash
$ tshark -r elf_coverage_http.pcap -q -z conv,tcp      # whitespace collapsed; first 2 of 9 rows
192.0.2.2:40001 <-> 192.0.2.1:80   1 3040 bytes   1 100 bytes   2 3140 bytes   0.000000000   1.0000
192.0.2.2:40002 <-> 192.0.2.1:80   1 3829 bytes   1 101 bytes   2 3930 bytes   2.000000000   1.0000
# Remaining 7 rows are the same shape: 1 frame each way, ~100 bytes up, 222-5723 bytes down.
```

```bash
$ tshark -r elf_coverage_http.pcap -Y http.request -T fields -e tcp.stream -e http.request.method -e http.request.uri -E separator=/t
0  GET  /a.out        3  GET  /o.o         6  GET  /strdup
1  GET  /lib.so       4  GET  /noct        7  GET  /ehloop
2  GET  /core         5  GET  /main        8  GET  /valueguard
# (three columns shown per line to save space; tshark prints one per line)
```

> **Verdict (written by minute 5):** "Plaintext HTTP: nine one-request downloads from 192.0.2.2 to 192.0.2.1:80, tiny requests and large responses, file names suggesting executables. Look at *all nine* response bodies, not only what the dissector tagged."

**Decision table: trigger, choice, rejected alternatives.**

| Artifact that triggers it | Technique chosen | Rejected, and why |
| --- | --- | --- |
| `http` leaf, every stream asymmetric (≈100 B up, KB down), paths in requests | `--export-objects http` | Follow 9 streams by hand: 9 commands, slow. GUI scrolling: speed comes from filters, not scrolling. Carving: HTTP already gives exact boundaries. |

**Minute 5–30: extract and validate.**

```bash
$ mkdir out && tshark -r elf_coverage_http.pcap -q --export-objects http,out
$ file out/*
out/a.out:      ELF 32-bit LSB executable, Intel 80386, version 1 (GNU/Linux), dynamically linked, ...
out/core:       ELF 64-bit MSB core file, IBM S/390, version 1 (GNU/Linux), ...
out/ehloop:     ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), no program header, stripped
out/lib.so:     ELF 32-bit MSB shared object, PowerPC or cisco 4500, ...
out/main:       ELF 64-bit LSB shared object, x86-64, ...
out/noct:       ELF 32-bit LSB executable, Intel 80386, ...
out/o.o:        ELF 32-bit LSB relocatable, ARM, ...
out/strdup:     ELF 32-bit LSB executable, Intel 80386, ...
out/valueguard: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), no program header, no section header
$ sha256sum out/a.out out/noct | cut -c1-16
536e3bb0d08740ae  out/a.out
536e3bb0d08740ae  out/noct
```

**The failed path.**

- *Wrong hypothesis:* "The `elf` row in the protocol hierarchy (4 frames) lists the binaries."
- *Killing evidence:* `file` and the first four bytes (`7f454c46`) match on all 9 objects, including streams 4 to 8, which had no `Content-Type`.
- *Misconception it corrects:* a dissector's label is a hint derived from a header, not proof of what the bytes are. Validate the bytes.
- *Side finding:* nine objects but eight distinct hashes. Always hash before counting.

### Faded Example

Now the same method on a second real capture, `mp4_coverage_http.pcap`. Streams 0 to 9 each fetch one file. The conversation table shows streams 0 to 9 with `Content-Length` values of 2059, 224, 160, 52, 104, 240, 56, 48, 56, 16. The request paths are `/movie.mp4`, `/seg.m4s`, `/a.mp4`, `/b.mp4`, `/ctts.mp4`, `/deep.mp4`, `/huge.mp4`, `/small.mp4`, `/zero.mp4`, `/junk.mp4`.

> [!question] Faded Example  
> Fill the blanks.
>
> 1. The first plausible stream is stream 0 (`movie.mp4`, the largest). Verdict sentence: "Plaintext HTTP, ___ one-request downloads, all declared `video/mp4` or `audio/mp4`, so ___."
> 2. Extract everything with `tshark -r mp4_coverage_http.pcap -q ___ http,o3`, then validate with `___ o3/*`.
> 3. Two objects do not validate as media. Which two, and what do their first 16 bytes show?
> 4. What does this do to the hypothesis "the first plausible stream, or any stream the server calls `video/mp4`, is a valid MP4"?
>
> > [!check]- Answer & Why
> >
> > 1. **10** downloads; "look at the object bodies and check that each really is what its `Content-Type` claims".
> > 2. `--export-objects`, and `file`.
> > 3. `o3/junk.mp4: data` and `o3/seg.m4s: data` (observed). Their first bytes: `junk.mp4` starts `00 00 00 10 6a 75 6e 6b …` (a 16-byte box typed `junk`), and `seg.m4s` starts `00 00 00 18 73 74 79 70 6d 73 64 68 …` (box type `styp`, brand `msdh`). Neither has the `ftyp` box that `file` looks for in an MP4.
> > 4. It is killed. `junk.mp4` was sent as `video/mp4` yet fails validation, so the server's `Content-Type` is a claim, not evidence. Note also that `movie.mp4` itself validates (`ISO Media, MP4 Base Media v1`) and its first bytes are `00 00 00 20 66 74 79 70 69 73 6f 6d`: the magic `ftyp` sits at **offset 4**, not offset 0.

### Minute 30–50: script it

**The decision.** I use `tshark -z follow,tcp,raw,N` and cut the body myself, rather than wrapping `--export-objects`. This keeps the stream index, so I can assert on headers and length. The cost is that it does not decompress; the Boundary section shows where that bites.

```python
#!/usr/bin/env python3
"""extract.py PCAP STREAM OUTDIR [--magic HEX] [--expect SHA256]
Pull the HTTP response body of one TCP stream out of a pcap. Prints: path, size, sha256."""
import argparse, hashlib, subprocess, sys
from pathlib import Path

def server_bytes(pcap, stream):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-q", "-z", f"follow,tcp,raw,{stream}"],
        capture_output=True, text=True, check=True).stdout
    # raw follow: node-1 (server) lines start with a TAB; node-0 lines do not
    hexed = "".join(l.strip() for l in out.splitlines() if l.startswith("\t"))
    return bytes.fromhex(hexed)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("stream", type=int); ap.add_argument("outdir")
    ap.add_argument("--magic", default=None, help="expected first bytes of body, hex")
    ap.add_argument("--expect", default=None, help="expected sha256 of body")
    a = ap.parse_args()

    raw = server_bytes(a.pcap, a.stream)
    assert raw, f"stream {a.stream}: no server-to-client bytes"
    head, sep, body = raw.partition(b"\r\n\r\n")
    assert sep, "no CRLF CRLF: header/body boundary not found"
    lines = head.decode("latin-1").split("\r\n")
    status = lines[0].split(" ", 2)[1]
    hdr = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
    assert status == "200", f"status {status}, not 200"
    assert "transfer-encoding" not in hdr, "chunked: de-chunk first"
    assert "content-encoding" not in hdr, f"encoded body: {hdr['content-encoding']}"
    assert int(hdr["content-length"]) == len(body), \
        f"Content-Length {hdr['content-length']} != body {len(body)}"
    if a.magic:
        assert body.startswith(bytes.fromhex(a.magic)), f"magic mismatch: {body[:4].hex()}"
    digest = hashlib.sha256(body).hexdigest()
    if a.expect:
        assert digest == a.expect, f"sha256 {digest} != expected"
    p = Path(a.outdir); p.mkdir(parents=True, exist_ok=True)
    f = p / f"stream_{a.stream}.bin"; f.write_bytes(body)
    print(f"{f} {len(body)} {digest}")

if __name__ == "__main__":
    try: main()
    except (AssertionError, KeyError, subprocess.CalledProcessError) as e:
        sys.exit(f"FAIL: {type(e).__name__}: {e}")
```

**Test on two captures, plus deliberate failures (all observed).**

```bash
$ python3 extract.py elf_coverage_http.pcap 7 art --magic 7f454c46
art/stream_7.bin 213 b6ddd6c370fd6c31a14fb4f97998f0e34e43204699e8d0890cdea1951bd355b7
$ sha256sum out/ehloop | cut -c1-64          # the manual export from earlier
b6ddd6c370fd6c31a14fb4f97998f0e34e43204699e8d0890cdea1951bd355b7     # script == manual: self-check passes
$ python3 extract.py elf_coverage_http.pcap 5 art --magic 7f454c46     # 5628 bytes, hash 74dc998e... == out/main
$ python3 extract.py mp4_coverage_http.pcap 0 art3
art3/stream_0.bin 2059 604aa867d61812dfafe42ddcabe2974e85582f7b27d5119f0e236980e67c8468   # == o3/movie.mp4
$ python3 extract.py elf_coverage_http.pcap 7 art --magic 4d5a         # wrong magic on purpose
FAIL: AssertionError: magic mismatch: 7f454c46                         # exit code 1
```

Notice that `--magic` only compares the **start** of the body. On the MP4, `--magic 000000` passes, but that proves almost nothing, because the real signature (`ftyp`) is at offset 4. The script is correct as far as it goes, and weak exactly there. The Exit Check asks you to fix that.

### Boundary Conditions & Failure Modes

**Content-Encoding (observed).** `http-brotli.pcapng` (sha256 `dc3957f2…b055`) has one response with `Content-Type: text/plain`, `Content-Encoding: br`, `Content-Length: 52`.

```bash
$ python3 extract.py http-brotli.pcapng 0 art2
FAIL: AssertionError: encoded body: br
$ tshark -r http-brotli.pcapng -q --export-objects http,o2 && file o2/test.txt
o2/test.txt: ASCII text          # 66 bytes after decoding; the 52 on the wire was compressed
```

When a body is compressed, the script refuses on purpose and tshark's exporter is the right tool. Choose per artifact, not by habit.

**Other limits.**

- *Chunked bodies* (`Transfer-Encoding`): the script refuses; de-chunk first.
- *Several requests on one stream* (keep-alive): the script cuts at the first `CRLF CRLF`. By its logic the `Content-Length` assertion should fail loudly rather than write a wrong file, but I did not observe this case.
- *Truncated capture* (captured length < original length): the length assertion catches it.
- *Server lies about type:* observed above with `junk.mp4` (`video/mp4` that validates as nothing).
- *Re-triage trigger:* if two hypotheses have each produced no new evidence for 10 minutes, stop extracting and re-read the conversation table.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check, Part 1: transfer  
> You extract stream 9 of `mp4_coverage_http.pcap` (`/junk.mp4`, `Content-Length: 16`). `file` says `data`, and the first bytes are `00 00 00 10 6a 75 6e 6b`. A teammate says "it came from the server as video/mp4, so submit it." Do you accept? Then: add a `--magic-offset N` option to `extract.py` and state the command that proves `movie.mp4` is an MP4 using it.
>
> > [!check]- Answer & Why  
> > No. The only evidence for "MP4" is the server's header, and the bytes contradict it: no `ftyp` box, and `file` cannot classify it. A validated candidate needs bytes, not a label. Go back and pick the next stream. For the script, slice before comparing: `body[a.offset : a.offset + len(m)].startswith(m)` with `m = bytes.fromhex(a.magic)`. Then `python3 extract.py mp4_coverage_http.pcap 0 art3 --magic 66747970 --magic-offset 4` passes on `movie.mp4` (`66747970` is ASCII `ftyp`) and fails on stream 9.

> [!question] Exit Check, Part 2: unassisted cold drill (timed 50 minutes)
>
> 1. Choose a *retired* exercise pcap from Malware-Traffic-Analysis.net or a retired Gym challenge you have **not** opened. Record its sha256 before opening it, and mark it read-only.
> 2. Start the clock. Write one verdict sentence ("this is X, look at Y") by minute 5, using only `-z io,phs` and `-z conv,tcp`.
> 3. By minute 30, extract and validate a payload with a command you write from memory (no notes).
> 4. By minute 50, have a script that takes the pcap and prints the artifact's path and hash, and that matches your manual hash.
>
> > [!check]- Answer & Why  
> > I cannot give an answer key: this is an unseen capture, and I will not invent one. A pass has four visible marks. (a) The verdict is timestamped before any extraction. (b) The extracted artifact validates by magic bytes, `file`, or a format parse, not by its `Content-Type`. (c) At least one hypothesis was explicitly killed by evidence, not abandoned. (d) The script reproduces the manual hash on a second capture or a second stream. If the traffic turns out not to be plaintext HTTP or FTP (for example TLS or DNS-heavy), note that as your verdict and mark it for the next unit; do not force it into this method.

### Retention Anchors

**Decision triggers.**

- Asymmetric streams (tiny requests, large responses) plus `http` in the hierarchy: reach for `--export-objects http` first.
- Missing or odd `Content-Type`, or `Content-Encoding` present: expect the dissector's labels to under-report, and script with the exporter rather than raw follow.
- A response you cannot validate: kill that hypothesis and move on; never submit it.

**Invariants.**

- Hash the pcap before you touch it.
- Write the verdict before you extract.
- Never trust a label you did not confirm against bytes.
- The script is done only when it matches your manual hash.

**Error traps.**

- Counting objects instead of distinct hashes (here: 9 vs 8).
- Taking the first or largest stream as the answer.
- A magic check at offset 0 when the signature lives at offset 4.
- Treating the manual extraction as the finish line.

## Cold drill B: encrypted or covert channel

## Cold drill B: encrypted or covert channel

### Advance Organizer

**Goal.** On an unseen capture, decide within 5 minutes which of three exits applies: decrypt, report metadata only, or hunt a covert channel. Then extract the payload and script the extraction so it returns the same artifact and hash every run.

**Refreshers.**

- ch08.it01: a decision table maps what a capture shows (its signature) to a technique.
- ch07.it04: a repeatable extractor has defined inputs and outputs, and asserts its own assumptions.

**New in this unit (2 concepts).**

- *Channel-type decision*: pick the exit by running the cheapest test first.
- *Scripted recovery*: pcap in, artifact and SHA-256 out, with assertions that fire when a guess is wrong.

**When it applies.** Triage (protocol hierarchy, conversation table) has left you with a stream that is encrypted or odd.

| Phase | Novice timebox | Stop and re-triage if |
| --- | --- | --- |
| Verdict | 0–5 min | No one-sentence verdict at minute 5: commit to the cheapest untested exit |
| Extraction | 5–35 min | **Minute 15: no candidate channel.** Go back to field stack-counting and the protocol hierarchy |
| Script | 35–55 min | Hash does not match on a second run: fix ordering or dedup before adding features |

**Artifacts used (public and archived).**

| Exit | Artifact | What the public record says |
| --- | --- | --- |
| Decrypt (RSA key) | `snakeoil2_070531.tgz` on the Wireshark SampleCaptures wiki | Archive holding a README, a capture and a private key (`rsasnakeoil2.README/.cap/.key`). It is a 2006 SSL 3.0 example of RSA-key decryption. |
| Decrypt (key log) | `dump.pcapng` + `premaster.txt` on the Wireshark TLS wiki | A TLSv1.2 capture that needs the accompanying premaster file to decrypt. |
| Covert / odd stream | `dns-remoteshell.pcap`, Wireshark SampleCaptures | Used in a Honeynet coding exam as a DNS anomaly to detect. A 2025 SharkFest deck lists 131 frames and three conversations from 192.168.1.3 to 192.168.1.2, on ports 53, 23 and 80. |
| Covert (label decoding specimens) | Published query excerpts, not downloadable pcaps | dnscat2 queries with hex labels and dns2tcp queries with base64-style labels [Wireshark-users: Re: [Wireshark-users] Decrypt SSL Windows sample trace +6](https://lists.wireshark.org/archives/wireshark-users/200805/msg00107.html) |

**Provenance note.** The authoring sandbox had no network and no tshark. Anything marked *quoted* comes from the cited source. Anything marked *authoring sandbox* I ran myself (Python 3.12.3, Ubuntu 24.04, not your lab image). Anything marked `[Unverified]` is the shape you should expect, and you must record your own output in your lab log. The "Unseen Gym pcap" is the exam artifact; nothing below touches it.

> [!question] Entry Prediction  
> Triage shows the biggest stream is TLS on 443. A teammate says "encrypted, move on." Name three reasons the problem may still be solvable, and the first 60-second check for each.
>
> > [!check]- Answer & Why
> >
> > 1. **Key material is supplied.** Check: list the folder beside the pcap for a `.key`, `keys.log` or `premaster` file. This costs 5 seconds, so it goes first.
> > 2. **Encryption is not the channel.** The same capture may hold another protocol carrying hidden data. Check: stack-count fields and read the protocol hierarchy for rare protocols.
> > 3. **Metadata alone is the answer.** Check: read ClientHello/Certificate fields, sizes and timing. This gives a legitimate "cannot decrypt, here is what is visible" verdict.
> >
> > "Encrypted means no solution here" is wrong because encryption only blocks the *content* of one stream. It does not stop key files, covert channels, or metadata from being the intended solution.

### Conceptual Why + Worked Example

**Why this order.** The exits are tested cheapest first, because a wrong guess costs minutes, not seconds:

1. Is key material present, and can it work on this session? (`ls`, plus the server's cipher suite.)
2. Is there a protocol anomaly? (Stack counting, label alphabets, odd header or data fields.)
3. If neither, write the metadata-only report.

An RSA private key only works when the server chose a non-(EC)DHE cipher suite and the version is SSLv3 or TLS 1.0–1.2, never TLS 1.3. A key log works even with Diffie-Hellman. So a supplied key does not guarantee decryption. You test the suite before spending time on configuration. [wireshark](https://wiki.wireshark.org/TLS)

```mermaid
flowchart TD
  A["Triage done: top stream is TLS or looks odd"] --> B{"Key file or key log supplied?"}
  B -- yes --> C{"Key log, or RSA key plus non-ECDHE suite plus TLS 1.2 or older?"}
  C -- yes --> D["Decrypt, verify by hit count, export objects"]
  C -- no --> E["Key cannot help: metadata report, then hunt other protocols"]
  B -- no --> F{"Anomaly: odd labels, echo data, varying header value?"}
  F -- yes --> G["Covert hunt: fingerprint alphabet, decode, script"]
  F -- no --> H["Metadata-only report: SNI, cert subject, sizes, timing"]
```

**Worked example A: the key is supplied (`rsasnakeoil2`).**

*Step 1: unpack and hash first.* The capture is evidence, so hash it before touching it.

```bash
# Pinned Debian/Kali lab · tar, coreutils, file · versions: record yours · output: record yours
tar xzf snakeoil2_070531.tgz
sha256sum rsasnakeoil2.cap rsasnakeoil2.key | tee evidence.sha256
file rsasnakeoil2.*
```

*Quoted:* a 2008 Cygwin session reported the cap as a little-endian tcpdump file, version 2.4, Ethernet link type, snaplen 65535, and the key as ASCII text. Your `file` text may differ by version, so record yours. A `.key` beside the pcap is the signature that triggers exit 1. [wireshark](https://lists.wireshark.org/archives/wireshark-users/200805/msg00107.html)

*Step 2: confirm the key can work before configuring anything.*

```bash
# Pinned Debian/Kali lab · tshark · version: record `tshark --version` · output: record yours
tshark -r rsasnakeoil2.cap -q -z conv,tcp
tshark -r rsasnakeoil2.cap -Y 'tls.handshake.type == 2' \
       -T fields -e tls.handshake.version -e tls.handshake.ciphersuite
```

Read the suite name in the second command. `[Inference]` Because the sample is documented as RSA-key-decryptable, expect a suite whose name starts `TLS_RSA_`. Users of this sample configure the server as 127.0.0.1 on port 443, so expect that conversation in the table. [marwan](https://wireshark.marwan.ma/lists/wireshark-users/201209/msg00027.html)

*Step 3: decrypt and verify by hit count.*

```bash
# Pinned Debian/Kali lab · tshark ≥ 3.0 · output: record your two counts
tshark -r rsasnakeoil2.cap -Y http | wc -l      # before: expect 0
tshark -r rsasnakeoil2.cap -o 'uat:rsa_keys:"rsasnakeoil2.key",""' -Y http | wc -l   # after: expect > 0
```

The `uat:rsa_keys` option takes the key path and a password, empty here. Loading this capture with the key should reveal decrypted HTTP. Decryption is only proven if the count goes from zero to non-zero. A silent "no change" means it failed. [apnic](https://blog.apnic.net/2024/10/14/how-to-inspect-tls-encrypted-traffic/)[wireshark](https://ask.wireshark.org/questions/49141/how-to-show-ssl-decrypted-packet-content)

*Step 4: export and validate the artifact.*

```bash
# Pinned Debian/Kali lab · tshark, file, coreutils · output: record yours
mkdir -p out
tshark -r rsasnakeoil2.cap -o 'uat:rsa_keys:"rsasnakeoil2.key",""' -q --export-objects http,out
file out/* ; sha256sum out/*
```

**Alternatives rejected.** Metadata-only was rejected because a key was supplied. The covert hunt was rejected because the first-rank signature was the key file, and it costs more to test.

**Wrong hypothesis, killed.** *"Encrypted means no solution here."* The evidence that kills it is the `.key` file in the archive. The correction is that encrypted content plus supplied key material is an extraction task.

**Worked example B: no key, odd streams (`dns-remoteshell.pcap`).** Run triage as in ch08 and let the artifact choose the branch.

```bash
# Pinned Debian/Kali lab · tshark, capinfos · output: record yours (131 frames expected per the SharkFest deck)
sha256sum dns-remoteshell.pcap
capinfos dns-remoteshell.pcap
tshark -r dns-remoteshell.pcap -q -z io,phs
tshark -r dns-remoteshell.pcap -q -z conv,tcp
tshark -r dns-remoteshell.pcap -q -z conv,udp
```

Per the deck, expect three conversations, with server ports 53, 23 and 80. A port number is a claim, not evidence. `[Unverified]` I did not open this pcap, so decide from your own output, using the first-bytes check on each stream: [wireshark](https://sharkfest.wireshark.org/retrospective/sfeu/presentations25eu/15.pdf)

| What `phs` / `conv` / first bytes show | Verdict | Next |
| --- | --- | --- |
| UDP/53, DNS queries with long, high-entropy labels under one parent | DNS-label channel | Run `recover.py` below |
| TCP/53 with readable command text in `-z follow,tcp,ascii,N` | Shell on a DNS port, not DNS | Follow the stream; no decoding |
| TCP/23 | Telnet: plaintext keystrokes | Follow the stream |
| Something that matches none of these | Re-triage | Stack-count fields |

This table also refutes "covert channels are always in DNS": DNS is one fingerprint among several.

### Scripted recovery

The script below is the repeatable form of the DNS-label branch: pcap in, artifact and hash out.

```python
#!/usr/bin/env python3
"""recover.py  pcap in -> artifact + SHA-256 out   (DNS-label covert channel)
usage: recover.py CAPTURE.pcap --parent example.tld --out artifact.bin [--expect-sha256 HEX]
"""
import argparse, base64, hashlib, re, subprocess, sys

HEX = re.compile(r"^[0-9a-f]+$", re.I)
B32 = re.compile(r"^[a-z2-7]+=*$", re.I)
B64 = re.compile(r"^[A-Za-z0-9+/_-]+=*$")

def fingerprint(s):
    if len(s) % 2 == 0 and HEX.match(s): return "hex"
    if B32.match(s) and (s == s.lower() or s == s.upper()): return "base32"  # mixed case => not base32
    if B64.match(s):                     return "base64"
    return "unknown"

def decode(s, kind):
    if kind == "hex":    return bytes.fromhex(s)
    if kind == "base32": return base64.b32decode(s.upper() + "=" * (-len(s) % 8))
    if kind == "base64":
        s = s.replace("-", "+").replace("_", "/")
        return base64.b64decode(s + "=" * (-len(s) % 4))
    raise ValueError(f"no decoder for {kind!r}")

def strip_parent(qname, parent):
    q, p = qname.rstrip("."), parent.strip(".")
    assert q.lower().endswith("." + p.lower()), f"outside parent domain: {qname}"
    return q[: -(len(p) + 1)].replace(".", "")      # keep case: base64 is case-sensitive

def tshark_queries(pcap, parent):
    cmd = ["tshark", "-r", pcap, "-Y",
           f'dns.flags.response == 0 && dns.qry.name contains "{parent}"',
           "-T", "fields", "-e", "frame.number", "-e", "dns.qry.name", "-E", "separator=/t"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return [(int(n), q) for n, q in (l.split("\t") for l in out.splitlines() if l)]

def recover(rows, parent):
    chunks, last = [], None
    for _, q in rows:                  # capture order; DNS has no sequence field
        if q == last: continue         # drop immediate retransmission
        last = q
        chunks.append(strip_parent(q, parent))
    assert chunks, "no queries under that parent domain: wrong parent or wrong channel"
    blob = "".join(chunks)
    kind = fingerprint(blob)
    assert kind != "unknown", "alphabet fits no known encoding: re-triage"
    return kind, decode(blob, kind)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("--parent", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--expect-sha256")
    a = ap.parse_args()
    kind, data = recover(tshark_queries(a.pcap, a.parent), a.parent)
    open(a.out, "wb").write(data)
    h = hashlib.sha256(data).hexdigest()
    print(f"encoding={kind} bytes={len(data)} sha256={h}")
    if a.expect_sha256: sys.exit(0 if h == a.expect_sha256.lower() else 1)
```

**Authoring check (sandbox, decode core only).**

- Two published dnscat2 query names, with one duplicated to simulate a retransmission, produced `encoding=hex`, 34 bytes, sha256 `0c428d3afef59672e7fc70f64da169634c2dc947d2fa9a62f635aad08a61724e`. The decoded text inside includes `command session`.
- The decode of `bHMgLWxhCg==` printed `ls -la\n`. A published CTF writeup identifies that query as base64 for `ls -la`. [github](https://gist.github.com/jdelamare/82efd12003efdfdc2d81221f7fa6a1fa)
- A query outside the parent domain raised the intended assertion.
- **A real bug the first run exposed:** mixed-case, letters-only base64 also fits the base32 character set. The single-case rule in `fingerprint` fixes it. Treat fingerprints as hints and confirm by decoding.
- `tshark_queries` was *not* run, because the sandbox had no tshark. `[Unverified]` Run it on your lab image against two captures: one with the channel (hash matches your manual result) and one without (the "no queries" assertion must fire).

### Faded Example

Real specimen: a published DNS2TCP capture excerpt contains a query of this form: [infoblox](https://www.infoblox.com/blog/?p=3455)

`hn8AAAACCFNTSC0yLjAtT3BlblNTSF82LjYuMXAxIFVidW50dS0ydWJ1bnR1Mg0.K.dns2tcp.tunnel.srt.blox`

Fill in the blanks.

1. Parent domain: ______
2. Payload after joining the labels: ______ (how many characters?)
3. Alphabet fingerprint: ______
4. Decode it. Where do you stop, and why?

> [!question] Complete steps 1–4, then open the key.
>
> > [!check]- Answer & Why
> >
> > 1. `dns2tcp.tunnel.srt.blox`. Everything left of it is payload.
> > 2. Drop the dot and join: `hn8AAAACC…Mg0` plus `K`, which is 64 characters. DNS labels cap at 63 bytes, which is why the payload is split after 63 characters.
> > 3. Mixed upper and lower case with digits fits base64 only (base32 and hex are single-case). *Authoring sandbox:* `fingerprint` returned `base64`.
> > 4. The decode gave 7 bytes of tunnel framing, then `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2` and CR LF. Stop at a recognisable protocol banner. It shows the hidden channel is an SSH session carried in DNS TXT queries, so the next layer is not text to keep decoding.

### Boundary Conditions & Failure Modes

- **RSA key but ECDHE suite, or TLS 1.3.** The hit count stays 0. Ask for a key log, or switch to the metadata report. Do not keep editing options.
- **Key does not match the server certificate.** Maintainers note that a key that does not match the certificate is the usual reason decryption fails. Compare the key to the certificate before blaming the tool. [seclists](https://seclists.org/wireshark/2012/Sep/80)
- **Lowercasing base64.** It destroys the data, so `strip_parent` preserves case.
- **Dedup too aggressive.** The script drops only *consecutive* identical names. A tunnel that legitimately repeats a chunk will give a wrong hash, so check against the manual result.
- **Layers remain.** A correct decode may still be framing plus another protocol, as in the SSH banner above.
- **Port number as proof.** Check the first bytes before naming the protocol.
- **Metadata-only is a valid ending.** If both tests fail, write the report instead of burning the clock.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timed)  
> With no notes, write in 5 minutes: (a) the three triage commands, (b) a display filter for DNS queries under `example.tld`, (c) the decrypt command and the before/after check for an RSA key. Then, with notes closed, rebuild `recover.py` in 20 minutes from a blank file and make it print a hash.
>
> > [!check]- Answer & Why  
> > (a) `capinfos FILE`, `tshark -r FILE -q -z io,phs`, `tshark -r FILE -q -z conv,tcp` (plus `conv,udp`). They give the container, the protocols and the biggest or oddest stream.  
> > (b) `dns.flags.response == 0 && dns.qry.name contains "example.tld"`. The `contains` operator works on an application field, which BPF cannot see.  
> > (c) `tshark -r FILE -o 'uat:rsa_keys:"KEY",""' -Y http | wc -l`, compared with the same command without `-o`. A non-zero jump is the proof. The script must contain a hash print and at least two assertions (parent domain present, alphabet known).

> [!question] Transfer  
> You get a capture and the server's RSA private key. The ServerHello says TLS 1.3. Which exit do you take?
>
> > [!check]- Answer & Why  
> > The key cannot decrypt this. The wiki says RSA-key decryption does not work with TLS 1.3. Ask for a key log, which works regardless of key exchange. If none exists, write the metadata-only report (SNI, certificate subject, sizes, timing) and run the covert-channel tests on the other protocols in the capture. [wireshark](https://wiki.wireshark.org/TLS)

### Retention Anchors

- **Decision triggers.** Key file beside the pcap → check the cipher suite and version, then decrypt. Long, high-entropy labels under one parent → DNS-label decode. A conversation on port 53, 23 or 80 → first-bytes check before naming it.
- **Invariants.** Hash the pcap first. Cheapest test first. A verdict sentence by minute 5. Minute-15 checkpoint or re-triage. Verify decryption by a hit count change.
- **Error traps.**
  - "Encrypted means no solution here."
  - "Covert means DNS."
  - Trusting an alphabet fingerprint without decoding.
  - Lowercasing base64.
  - Stopping at framing bytes instead of a banner or magic number.

**Spiral links.** This drill reuses ch05.it04 (decrypt and extract), ch06.it05 (spot the channel and decode it) and ch07.it05 (rebuild an extractor from a blank file).

**Next Steps.** Run the unassisted problem on a second public capture before the Gym pcap, and record your verdict time. The next unit is ch08.it04, the post-mortem unit in this capstone.

## Post-mortem: failed paths and the filter sheet rebuilt from memory

## Post-mortem: failed paths and the filter sheet rebuilt from memory

### Advance Organizer

**Where you are:** the last unit of the capstone (Chapter 8, Unit 38 of 38). In `ch08.it02` and `ch08.it03` you ran cold drills: an unfamiliar capture, a five-minute verdict, then extraction. Every drill left a trail of paths you abandoned.

**What you already have:** the triage sequence (`capinfos`, `-z io,phs`, `-z conv,tcp`), display filters, `-z follow,tcp,ascii,N`, `--export-objects`, the TLS and covert-channel decision tables, and a scripted extractor. Treat the pcaps as read-only evidence and hash them first, as before.

**Problem this unit solves:** a competition rewards speed, and speed comes from commands you can produce without looking. Two practices build that, and this unit introduces both.

| New term | Plain meaning |
| --- | --- |
| **Failed-path log** | One row per abandoned path: the **hypothesis** you held, the **killing evidence** that disproved it, and the **correction** you now apply. |
| **Spaced re-production** | Writing your filters and scripts from a blank file, later, without notes, then running them to see whether they work. |

**Artifact:** your own drill logs from `ch08.it02` and `ch08.it03`, plus the retired captures you used in them. For the fresh run you also need one capture you have never opened. Any file from the Wireshark SampleCaptures wiki (`wiki.wireshark.org/SampleCaptures`) qualifies.

**Timebox (novice):** 30 minutes. **Stop and re-triage if:** more than 3 sheet entries fail on the fresh run. Do not patch them from notes. Schedule the owning units for production re-drills before your next attempt.

> [!question] Entry Prediction  
> You have 12 commands you want to own. Plan A: reread your notes for 20 minutes. Plan B: close the notes, write all 12 into a blank file from memory, then run them on a capture you haven't studied. Next week, which plan leaves more commands that work unaided, and why?
>
> > [!check]- Answer & Why  
> > Plan B. Rereading builds recognition: the command looks familiar when you see it. A competition demands recall: producing the command from the artifact in front of you. Recognition feels like knowing and predicts nothing about recall. This is the testing effect (Roediger & Karpicke, 2006). Retrieval attempts strengthen memory more than restudying, and a failed attempt also tells you which entries are weak. Plan A hides its own failures.

### Concrete-to-Abstract Model

**Concrete case.** Two weeks ago you opened a capture, saw the largest TCP stream, and spent minutes inside it. It was not the payload. You switched to another stream and found the real one. The wrong path cost you time once. Unrecorded, it costs time again on the next capture, because you will follow the same instinct.

**Representation.** The log turns that one lost detour into a rule for next time. The loop below shows where the log and the blank-file rebuild sit in the capstone.

```mermaid
flowchart TD
  A[Cold drill ends] --> B[Log each abandoned path: hypothesis, killing evidence, correction]
  B --> C[Blank file: write triage, filter, extract, and script entries from memory, notes closed]
  C --> D[Fresh run on an unseen capture, judged by tool output, hash, or format parse]
  D --> E{More than 3 entries fail?}
  E -- No --> F[Keep sheet, retest next spaced interval]
  E -- Yes --> G[Stop. Schedule production re-drills for the owning units]
  G --> C
```

**Invariant (the abstraction):** *a skill counts as owned only when an unaided run on new input produces output that a tool, not your notes, confirms.*

Each log row links three things: the **trigger** (the artifact signature you saw), the **rejected alternative**, and the **reason**. The sheet stores the trigger-to-command map. The log stores why you stopped believing the wrong map.

### Worked → Faded Practice + Misconception Repair

**Worked example (full rationale).** This is the log row shape, built on the most common wrong turn in the capstone drills. The row below is a **template, not recorded output**. I did not run a capture for this unit, and inventing tool output would break the real-artifacts-only rule. Fill the bracketed fields from your own `ch08.it02` capture.

| Field | Entry |
| --- | --- |
| Capture and SHA-256 | `[your retired capture]` / `[sha256sum result]` |
| Hypothesis | "The stream with the most bytes is the payload." |
| Killing evidence | `[the first bytes of that stream from follow,tcp,ascii,N: printable text? file magic?]`. They did not match any expected format, or `file` on the exported object printed `data`. |
| Correction | Rank streams by bytes, duration, **and direction asymmetry**. Run the first-bytes check before committing. |
| Alternatives rejected | Reading all streams in order (too slow). Trusting byte count alone (one signal, easy to fool). |
| Stop trigger | If the first-bytes check fails on the top two ranked streams, re-run the protocol hierarchy and look for the rare protocol. |

**Why each field exists:** the hypothesis names what you believed. The killing evidence must be something a tool printed, so you cannot rewrite history. The correction is the only part you will reread later, so it must be an action. The stop trigger makes the correction time-bound.

**Command skeleton for this row.** It is a structure to type from memory, not a script to paste:

```bash
# Base image: your pinned Debian/Kali capture lab (course lab image)
# Packages: tshark, wireshark-common (capinfos). Record versions with: dpkg -l tshark wireshark-common
# Observed output: yours. Paste it into your log row; none is reproduced here.
sha256sum cap.pcap
tshark -r cap.pcap -q -z conv,tcp
tshark -r cap.pcap -q -z follow,tcp,ascii,N      # N = tcp.stream index; judge by first bytes
```

**Faded step.** Complete the next row yourself.

> [!question]  
> Row 2 hypothesis: "This capture is TLS, so there is nothing readable here; skip it." Write the killing evidence and the correction.
>
> > [!check]- Answer & Why  
> > **Killing evidence:** the handshake and metadata are visible without decryption. ClientHello gives the SNI (the server name the client asked for), the Certificate record gives the certificate subject, and packet sizes and timing form a per-flow pattern, including beacon-like regular intervals. **Correction:** read identity and size and timing first. Then, if you hold an `SSLKEYLOGFILE` or an RSA private key, decrypt with `-o tls.keylog_file:...` (RSA key decryption works only for non-PFS cipher suites). **Verify it worked** by seeing application fields such as `http.request.method`. "Encrypted" means the payload is hidden, not the whole stream.

**Misconception repair.**

| Wrong hypothesis | Evidence that kills it | Corrected model |
| --- | --- | --- |
| "Rereading my notes refreshes the skill." | Entries that looked familiar fail on a fresh unaided run. | Only retrieval on new input tests ownership. |
| "Failures are only a cost." | A logged failed path becomes a stop trigger that shortens the next triage. | A failure with its killing evidence is a reusable shortcut. |

**Rebuild procedure (timeboxed 30 min).**

| Step | Time | Action |
| --- | --- | --- |
| 1 | 5 min | Pull every failed path from your two drill logs into the three-column format. |
| 2 | 10 min | Notes closed, blank file: write one trigger-to-command line per technique (triage, filter, follow, export, decrypt, covert channel, scripted extractor). |
| 3 | 10 min | Run each line on the unseen capture. Judge by tool output, hit count, file parse, or hash, never by comparing to notes. |
| 4 | 5 min | Score pass or fail. If more than 3 fail, stop and schedule the re-drills. |

> [!check]- Why not copy commands from notes into the sheet?  
> Copying tests reading, not recall. A failure you cannot see cannot be logged, and the sheet then overstates what you can do under the clock.

### Exit Check (Production & Transfer)

> [!question]  
> **(a)** Your fresh run fails 5 of 12 sheet entries, and 3 of those 5 are DNS-channel entries. State what you do next and explain, in causal terms, why patching the 5 from your notes is the wrong move.  
> **(b)** Transfer: an unseen capture shows many ICMP echo requests. Write the log row's *trigger* and *first test*, with the filter you would run, and name one alternative you reject.
>
> > [!check]- Answer & Why  
> > **(a)** More than 3 entries failed, so the written stop trigger fires: stop and schedule production re-drills for the owning units, here the DNS covert-channel unit. Patching from notes restores recognition without recall. The entry would pass today because you just read it and fail again under the clock, leaving the real gap hidden. Three failures in one domain also say the gap is conceptual (label fingerprints, decode stopping rules), not typing.  
> > **(b)** **Trigger:** the artifact signature is echo traffic whose size or data field varies where a normal ping payload is a constant pattern. **First test (cheapest):** extract the data field: `tshark -r cap.pcap -Y 'icmp.type==8' -T fields -e data.data | sort | uniq -c | sort -rn | head`. A varying value where the protocol expects a constant marks a data carrier. **Rejected alternative:** reading every packet in the GUI, which is slow and gives no stack count. After the test, reconstruct in packet order and validate the decoded format before submitting.

### Retention Anchors

**Core primitives**

- Log row: *hypothesis → killing evidence → correction*, plus the rejected alternative and a stop trigger.
- Sheet entry: *artifact signature → command*, written from a blank file with notes closed.
- Judge by a tool's output, a hit count, a format parse, or a hash, never by your notes.

**Causal edges**

- Retrieval on new input exposes weak entries, so the failures are information.
- A logged killing evidence becomes a stop trigger, so the same wrong path costs less next time.
- Recognition without recall passes a notes check and fails under the clock.

**Boundary conditions**

- More than 3 failed entries means stop and re-drill the owning units. Do not patch.
- Killing evidence must come from tool output. A feeling that "it didn't look right" is not evidence.
- Outputs are yours: nothing here is a recorded result, and your log supplies the real values.
- Retired captures and public sample archives only. No active-competition material.

This is the final unit of the curriculum. Your next step is the spaced re-run of your sheet on a new capture.

## Chapter 8 Synthesis: Capstone: Cold Captures Under the Clock

This chapter taught one habit in four forms: **observe a signature, run the cheapest discriminating test, then exit to a chapter or re-triage**. The signature table, the stream drill, the encrypted/covert drill and the post-mortem all apply that loop. The post-mortem checks whether it survives when you rebuild it from a blank file.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Cold capture arrives"] --> B["Hash the pcap first"]
    B --> C["Run the three triage tables"]
    C --> D{"Signature observed?"}
    D -- "No signature" --> C
    D -- "Yes" --> E["Signature to technique decision table"]
    E --> F{"Two plausible branches?"}
    F -- "Yes" --> G["Run the cheaper test first"]
    F -- "No" --> H["Run the first test"]
    G --> I{"Zero hits?"}
    H --> I
    I -- "Zero hits" --> J["Branch closed"]
    J --> E
    I -- "Hits" --> K{"Which family?"}
    K -- "Asymmetric streams plus http" --> L["Drill A: export objects, verify bytes, hash"]
    K -- "Key file, long labels, odd port" --> M["Drill B: decrypt or decode, verify by hit count"]
    L --> N["Verdict sentence written before extraction"]
    M --> N
    N --> O{"Minute-15 checkpoint passed?"}
    O -- "No" --> C
    O -- "Yes" --> P["Validate: script hash equals manual hash"]
    P --> Q["Post-mortem log: hypothesis, killing evidence, correction"]
    Q --> R["Rebuild filter sheet from blank file"]
    R --> S{"More than 3 failed entries?"}
    S -- "Yes" --> T["Re-drill the owning units, do not patch"]
    S -- "No" --> U["Spaced re-run on a new capture"]
    Q -. "killing evidence becomes a stop trigger" .-> E
```

Read the map as a loop. The post-mortem feeds stop triggers back into the decision table, so the same wrong path costs less on the next capture.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **Decision tree vs. checklist** | A signature points to a branch, so you test that branch and exit or close it. | Never. The technique list is not a top-to-bottom checklist. | You burn the clock on techniques the signature never pointed to. |
| **`--export-objects http` vs. raw follow-stream** | Streams are asymmetric (tiny requests, large responses) and `http` is in the hierarchy. | Exporting yields nothing and you need to inspect bytes directly. | Raw follow misses `Content-Encoding` handling, so you chase corrupted bytes. |
| **Dissector label vs. bytes** | Never trust a label alone. | Confirm every label against a magic number or banner. | Missing or odd `Content-Type` makes the label under-report, and you discard a real artifact. |
| **Object count vs. distinct hash count** | Hash count answers "how many different things were sent?" | Object count only says how many transfers occurred (here: 9 vs. 8). | You report duplicates as separate artifacts. |
| **Magic check at offset 0 vs. at the true offset** | The format's signature starts at byte 0. | The signature lives later (for example offset 4). | A false negative makes you kill a correct hypothesis. |
| **Decrypt vs. decode** | A key file sits beside the pcap and the cipher suite and version allow it. | Long, high-entropy labels sit under one parent. | Decrypting a non-TLS channel or decoding an encrypted one gives zero hits. |
| **"Encrypted" vs. "no solution here"** | Encrypted traffic with a key file is a decryption task. | Encrypted traffic with no key material points you to metadata and re-triage. | "Encrypted means no solution" abandons a solvable capture. |
| **"Covert" vs. "DNS"** | Port 53 plus high-entropy labels suggests DNS-label decode. | A conversation on port 53, 23 or 80 needs a first-bytes check before you name it. | Assuming covert means DNS makes you mislabel a conversation on another protocol. |
| **Alphabet fingerprint vs. actual decode** | Use the alphabet as a hint for which decoder to try. | Decode a sample and confirm with a banner or magic number. | Lowercasing base64 corrupts it, and a fingerprint without a decode is a guess. |
| **Reading notes vs. rebuilding from memory** | Reading is fine for first exposure. | Rebuild the sheet from a blank file with notes closed. | Recognition without recall passes a notes check and fails under the clock. |
| **Killing evidence vs. a feeling** | Evidence is tool output: a hit count, a format parse, or a hash. | "It didn't look right" is not evidence. | The log gets no usable stop trigger. |
| **Patching vs. re-drilling** | 3 or fewer failed entries: fix them in the sheet. | More than 3 failed entries: re-drill the owning units. | Patching a broad knowledge gap leaves the gap in place. |

### Interleaved Practice Set

Treat every scenario as a cold capture. Write your verdict sentence before you check the answer.

> [!question]  
> **Problem 1: key file, but does it work?** A retired capture arrives with a `.key` file beside it. You have hashed the pcap. The handshake shows an ephemeral key-exchange cipher suite, and a static RSA private key is the only key material provided. A teammate says, "Key file means we decrypt and win." What is your first test, and how do you know whether decryption worked?

> [!check]- Answer & Why  
> Check the cipher suite and TLS version before you decrypt. The key file is only a signature that decryption might apply, not proof. With an ephemeral key exchange, a static RSA private key generally cannot decrypt the session, so the cheap test closes this branch. If that happens, return to the triage tables and look at metadata, other protocols and other streams instead of declaring "encrypted means no solution." If the suite does allow decryption, verify by a **hit count change**: the number of application-layer hits (for example `http` packets) should change after you apply the key. Do not judge by whether the packet list looks different.

> [!question]  
> **Problem 2: nine objects, one missing file.** A capture shows tiny requests and large responses, and `http` is in the hierarchy. `--export-objects http` yields 9 objects. Your script that checks for a file signature at offset 0 finds nothing for one object, and one response has no `Content-Type` and has `Content-Encoding` present. You must report how many distinct files exist and whether the odd object is real. What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Write the verdict sentence** (asymmetric streams plus http, so an HTTP transfer of files) before extracting.
> 2. **Hash each exported object** and count **distinct hashes**, not objects. The chapter's example gap is 9 objects vs. 8 distinct.
> 3. **Do not trust the missing label.** Missing `Content-Type` and present `Content-Encoding` mean the dissector under-reports, so confirm against bytes.
> 4. **Re-run the signature check at the right offset.** A zero hit at offset 0 only kills the hypothesis if the format's signature starts at offset 0. Some formats carry theirs at offset 4.
> 5. **Finish only when your script's hash matches your manual hash.** The manual extraction is not the finish line.
>
> A response you still cannot validate gets killed as a hypothesis, never submitted.

> [!question]  
> **Problem 3: long labels on port 53, or just port 53?** You see many queries to subdomains of one parent domain. The labels are long and high-entropy, and the alphabet looks like base64. A second stream on port 80 does not begin with an HTTP request line. Which two tests do you run, which is cheaper, and what are two traps to avoid?

> [!check]- Answer & Why  
> There are two plausible branches: DNS-label decode for the port 53 labels, and a first-bytes check for the odd port 80 stream. Run the **cheaper test first**, which is the first-bytes check: read the first bytes of the stream and look for a banner or magic number. Then decode a **sample** of the DNS labels and confirm the result by a magic number or a readable string. Traps:
>
> - **Trusting the alphabet fingerprint without decoding.** It tells you which decoder to try, nothing more.
> - **Lowercasing base64** before decoding, which corrupts the data.
>
> Also avoid "covert means DNS" and stopping at framing bytes. Keep going until you reach a banner or magic number. By minute 5 you should have a one-sentence verdict, and if there is no progress by minute 15, re-triage.

> [!question]  
> **Problem 4: reading your own post-mortem.** Your log has 5 entries. Entry 3 says: *hypothesis: exfil over DNS; killing evidence: "it didn't look right"; correction: moved on.* Entry 5 says you could not recall the command for exporting HTTP objects when you rebuilt your filter sheet from a blank file, though it was in your notes. What is wrong with each, and what do you do next?

> [!check]- Answer & Why
>
> - **Entry 3:** "It didn't look right" is a feeling, not killing evidence. Killing evidence must come from tool output, such as a hit count of zero, a failed format parse, or a hash mismatch. With no evidence there is no stop trigger, so the same wrong path will cost the same time again. Replace it with the actual tool output from your re-run.
> - **Entry 5:** You had recognition (it is in your notes) but not recall (you could not write it from a blank file). That is the weakness the rebuild is designed to expose. Treat the failure as information, not embarrassment.
> - **Next step:** if more than 3 entries failed in this log, **stop patching and re-drill the owning units**. If 3 or fewer, correct the entries and re-run the sheet on a new capture. Either way, only your own log supplies real values. Nothing here is a recorded result.

### Novel Transfer Challenge

> [!question]  
> **Scenario (retired capture, no active-competition material).** You are handed a pcap and a small text file labelled `keys.log` (no other documentation). You hash the pcap. A single long-lived TCP conversation runs on **port 23**. Its first bytes are not a telnet banner but look like the start of an encrypted session. After you decrypt it, you see an HTTP-style exchange: tiny requests, large responses, a missing `Content-Type`, `Content-Encoding` present, and **three** objects exported, of which two have identical hashes. A teammate says, "Port 23, so telnet, so plain text, so nothing to find."
>
> Write the sequence you would follow, state when each of your two time checkpoints falls, name three traps this scenario sets, and say how you would know you were done.

> [!check]- Answer & Why  
> **Sequence**
>
> 1. **Hash the pcap first**, then run the three triage tables.
> 2. **Check the port against the first bytes.** A conversation on port 53, 23 or 80 needs a first-bytes check before you name it, so port 23 does not mean telnet. Record the observed first bytes as your signature.
> 3. **Key file beside the pcap:** check the cipher suite and version, then try decrypting with `keys.log`. Verify by a **hit count change** (for example more `http` packets than before). If the hit count does not change, the branch closes and you re-triage.
> 4. **Write your verdict sentence by minute 5** (for example, "TLS-wrapped HTTP file transfer on a non-standard port").
> 5. **Minute-15 checkpoint:** if you have no confirmed artifact, re-triage rather than keep pushing one idea.
> 6. **After decryption**, treat it as Drill A. Asymmetric streams plus `http` means reach for `--export-objects http`. Missing `Content-Type` and present `Content-Encoding` mean labels will under-report, so script with the exporter instead of raw follow, and confirm each object against its magic number at the correct offset.
> 7. **Hash every exported object** and count **distinct hashes: 2, not 3**.
> 8. **Done** only when your script's hash matches your manual hash.
>
> **Traps in this scenario**
>
> - "Port 23, so telnet" (labelling by port instead of first bytes).
> - Reporting 3 artifacts instead of 2 distinct ones.
> - Trusting the missing or odd `Content-Type` label instead of confirming against bytes.
>
> **After the capture:** log a *hypothesis → killing evidence → correction* row for any path you abandoned, with tool output as the killing evidence. Then rebuild your filter sheet from a blank file with notes closed. Your next step is the spaced re-run of your sheet on a new capture. Record your own verdict time and results, because this scenario supplies none.

