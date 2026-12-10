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
