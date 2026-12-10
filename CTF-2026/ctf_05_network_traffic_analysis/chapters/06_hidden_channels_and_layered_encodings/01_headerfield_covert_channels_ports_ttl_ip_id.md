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
