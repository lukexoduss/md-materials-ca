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
