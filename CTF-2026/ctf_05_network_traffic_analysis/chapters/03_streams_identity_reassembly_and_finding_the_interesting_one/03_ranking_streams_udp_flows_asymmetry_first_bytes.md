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
