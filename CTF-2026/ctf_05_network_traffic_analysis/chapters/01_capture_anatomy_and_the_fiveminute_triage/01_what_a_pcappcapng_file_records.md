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
