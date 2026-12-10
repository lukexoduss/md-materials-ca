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
