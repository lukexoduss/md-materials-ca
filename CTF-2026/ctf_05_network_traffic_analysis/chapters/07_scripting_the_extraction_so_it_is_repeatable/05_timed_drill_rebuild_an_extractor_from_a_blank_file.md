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
