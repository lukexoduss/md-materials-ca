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
