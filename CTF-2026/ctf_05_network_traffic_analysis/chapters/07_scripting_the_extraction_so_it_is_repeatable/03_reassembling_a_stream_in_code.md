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
