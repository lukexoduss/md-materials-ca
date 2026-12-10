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
