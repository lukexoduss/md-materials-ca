## TCP stream identity and handshake flags

> **[Unverified] Authoring status.** I did not run any command in this unit, so there is no tool output pasted verbatim at authoring. The spec asks for that, and it is a gap the unit owner must close.
>
> - The only numbers shown below come from published solutions to the textbook version of this trace, and each is cited.
> - Every "Observed output" slot is blank for you to fill from your own run.
> - **Artifact identity.** The spec names `tcp-ethereal-file1.trace`. The sources I found name the textbook capture `tcp-ethereal-trace-1`. They also list the Wireshark wiki attachment as `tcp-wireshark-file1.trace`, a large POST request spread over many TCP segments. That attachment was once reported damaged on the wiki (2007).
> - [Inference] These are the same capture family. [Unverified] They may not be byte-identical. Step 2 below tests this. [wireshark](https://lists.wireshark.org/archives/wireshark-bugs/201509/msg00174.html)[wireshark](https://lists.wireshark.org/archives/wireshark-dev/200711/msg00258.html)

**Timebox (novice): 30 minutes.**  
**Stop and re-triage if:**

- Your sequence arithmetic fails **twice**. Stop calculating and check whether the capture is incomplete. A later unit teaches how to detect lost or repeated segments, and for now the action is to stop and ask rather than keep calculating.
- Your file fails the identity check in Step 2.

---

### Advance Organizer

You already know a capture is a pile of **packets** and that a **stream** is the conversation those packets belong to. This unit makes "conversation" precise.

- **Problem it solves:** in a capture of thousands of packets, you must say "the interesting traffic is *this one connection*" and then isolate it. That needs a reliable name for a connection, and a way to read when it started, ended, or broke.
- **Where it sits:** Chapter 3 is about finding the interesting stream. This unit gives you the identity (a stream index) and the vocabulary (flags and sequence numbers). Next unit (ch03.it02) uses them to rebuild the data.
- **Prerequisite refresher (ch02.it01):** a display filter is a boolean test on named fields (`tcp.port == 80`), and a packet is one frame while a stream is the ordered conversation across many frames.

**New terms, defined as we go:** *4-tuple*, *`tcp.stream`*, *SYN*, *SYN-ACK*, *ACK*, *FIN*, *RST*, *sequence number*, *relative vs raw*.

---

> [!question] Entry Prediction  
> A client sends 565 bytes of data to a server in its first data packet. Its second data packet starts right after. Before reading further, commit to a guess: if the first packet's sequence number is 1, what will the second packet's sequence number be, and why? (If you think it is 2, say what you think the number counts.)
>
> > [!check]- Answer & Why  
> > It is **566**. A sequence number labels the position of a packet's first *byte* in the stream, so the next packet starts at `1 + 565`. A guess of 2 means you were counting packets, which is the misconception refuted below. The next section shows the real trace behaving this way.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a phone call

Picture a phone call.

- Dialing is the **SYN**: "I want to talk."
- The other side picking up and saying "I'm here, and I heard you want to talk" is the **SYN-ACK**.
- Your "great, go ahead" is the **ACK**.
- Hanging up politely is **FIN**.
- Slamming the phone down is **RST** (reset).

To say *which* call a sentence belongs to, you need the two phone numbers. In TCP, a "phone number" is an IP address plus a port.

#### Representational: one real trace

The capture is a client uploading a roughly 150 KB text file with an HTTP POST. The textbook lab describes it exactly that way. [liu](https://www.ida.liu.se/~TDDE35/labs/2020/TCP/default.html)

- The client is `192.168.1.102` on port `1161`.
- The server is `128.119.245.12` on port `80`. (Temple University lab solutions) [temple](https://cis.temple.edu/~tug29203/18spring-3329/reading/Lab_7_Solutions.pdf)

These are the values Wireshark shows, with sequence numbers in **relative** form:

| Direction | Role | Flags | seq | len | ack | Source |
| --- | --- | --- | --- | --- | --- | --- |
| C → S | open | SYN | 0 | 0 | – | SYN has relative seq 0 (Studocu solution copy) |
| S → C | accept | SYN, ACK | 0 | 0 | 1 | SYN-ACK has seq 0 and ack 1 |
| C → S | data 1 (HTTP POST) | PSH, ACK | 1 | 565 | 1 | Ethereal mailing-list post (2005) |
| C → S | data 2 | PSH, ACK | 566 | 1460 | 1 | same post |
| C → S | data 3 | ACK | 2026 | 1460 | 1 | same post |
| S → C | acknowledge | ACK | 1 | 0 | 2026 | same post [www.studocu.com +2](https://www.studocu.com/en-us/document/northeastern-university/computer-and-telecommunication-networks/lab-7-solutions-tcp-syn-analysis-for-computer-networking-6th-ed/122639063) |

[Inference] Frames 1–3 are SYN, SYN-ACK, and the client's final ACK. The solutions say the first six data segments start at seq 1, 566, 2026, 3486, 4946, 6406, and the first data segment is frame 4. They do not list the frame numbers of the handshake itself. [utk](https://web.eecs.utk.edu/~jysun/files1/Solution-Wireshark-TCP)[temple](https://cis.temple.edu/~tug29203/18spring-3329/reading/Lab_7_Solutions.pdf)

```mermaid
sequenceDiagram
    participant C as Client 192.168.1.102 port 1161
    participant S as Server 128.119.245.12 port 80
    C->>S: SYN seq=0
    S->>C: SYN-ACK seq=0 ack=1
    C->>S: ACK seq=1 ack=1
    C->>S: data seq=1 len=565
    C->>S: data seq=566 len=1460
    S->>C: ACK ack=566
```

(The final client ACK is the [Inference] above. The `ack=566` in the last arrow is from the mailing-list post.)

#### Abstract: the invariants

1. **Connection identity.** A TCP conversation is named by its **4-tuple** (source IP, source port, destination IP, destination port). A dissector (the code that decodes protocol fields) assigns each conversation an index in **`tcp.stream`**. Filter on that index, not on hand-typed addresses.
2. **Flags are the lifecycle.** SYN means "open", SYN+ACK means "accepted", FIN means "I'm done sending", and RST means "abort now".
3. **Sequence numbers count bytes.** `next_seq = seq + len`. SYN and FIN each consume **one** sequence number, which is why the first data byte after the handshake is seq 1, not 0.
4. **Relative vs raw.** On the wire, the starting number (the initial sequence number, ISN) is a large unpredictable value. Wireshark subtracts it so the SYN reads 0. Wireshark shows relative numbers by default, so a question that asks for the actual wire values needs the raw ones. [liu](https://www.ida.liu.se/~TDTS04/labs/2019/TCP/default.html)

---

### First-Principles Mechanism & Misconceptions

#### The worked example: from artifact to stream

**Lab setup.**

- **Base image:** the pinned Debian/Kali capture lab. Either works.
- **Packages:** `tshark` and `capinfos` (I believe `capinfos` ships in `wireshark-common`; [Unverified]). Record your version with `tshark --version | head -1`.
- **Observed output:** none from me. Paste yours beside each step.

**Step 1: hash first (treat the pcap as read-only evidence).**

```bash
PCAP=tcp-ethereal-file1.trace   # name as given in the unit spec; use your download's actual name
sha256sum "$PCAP'' && capinfos ''$PCAP"
```

*Observed output:* `<paste>`

**Step 2: identity check.** The published solution says the last ACK in the textbook trace is frame 202 and acknowledges 164091 bytes. Test that: [studocu](https://www.studocu.com/en-us/document/northeastern-university/computer-and-telecommunication-networks/lab-7-solutions-tcp-syn-analysis-for-computer-networking-6th-ed/122639063)

```bash
tshark -r "$PCAP" -Y 'frame.number==202' -T fields -e tcp.ack
```

*Expected if it is the same capture:* `164091` [Inference]. *Observed output:* `<paste>`.  
If it does not match, you have a different file. Stop and re-triage.

**Step 3: let the dissector tell you the stream index.**

```bash
tshark -r "$PCAP" -Y 'tcp.flags.syn==1' -T fields \
  -e frame.number -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
  -e tcp.flags.syn -e tcp.flags.ack -e tcp.seq -e tcp.ack -e tcp.seq_raw \
  -E header=y -E separator=/t
```

*Observed output:* `<paste>`. Note the `tcp.stream` value and the raw ISN of the SYN.

- **Why `tcp.flags.syn==1` finds two rows:** both the SYN and the SYN-ACK have the SYN bit set. The client's final ACK does not, so it is not listed.
- **Alternatives rejected:**
  - Typing `ip.addr==… && tcp.port==…`. It cannot separate two connections that reuse the same addresses and ports.
  - A BPF capture filter. BPF sees header bytes and not `tcp.stream`, because the stream index is computed by the dissector.
- **Field check:** if a `-e` field is rejected, run `tshark -G fields | grep -w tcp.seq_raw`. Field availability varies by tshark version [Unverified].

**Step 4: view the whole stream with a reusable script.**

```bash
#!/usr/bin/env bash
# usage: ./streamflags.sh FILE.pcap STREAM_INDEX
tshark -r "$1'' -Y ''tcp.stream==$2" -T fields \
  -e frame.number -e tcp.flags.syn -e tcp.flags.ack -e tcp.flags.fin -e tcp.flags.reset \
  -e tcp.seq -e tcp.len -e tcp.ack -E header=y -E separator=/t
```

*Observed output:* `<paste>`. Compare it with the table above.

**Step 5: do the arithmetic.** For the first data row, take `seq + len`. It should equal the next client row's `seq` (the table says 1 + 565 = 566). The table's ACK of 566 means "everything before byte 566 has arrived."

#### Faded example

> [!question] Faded step A  
> From the table, data 2 has seq 566 and len 1460. What is data 3's seq, and what does the server's `ack 2026` tell you about data 2?
>
> > [!check]- Answer & Why  
> > `566 + 1460 = 2026`, which matches data 3's seq. An ack of 2026 means "I have every byte up to 2025," so data 1 and data 2 (bytes 1–2025) are both acknowledged. Acks name the *next byte wanted*, not a packet.

> [!question] Faded step B  
> Data 3 is seq 2026 with len 1460, and data 4 is seq 3486. Predict data 5's seq if it is also len 1460, and say which published value should confirm it.
>
> > [!check]- Answer & Why  
> > `3486 + 1460 = 4946`. The published first-six-segment list gives 4946 for the fifth segment. If your own run disagrees, count that as your first of two allowed arithmetic failures. [utk](https://web.eecs.utk.edu/~jysun/files1/Solution-Wireshark-TCP)

#### Misconception 1 (the failed path): "one connection equals one 4-tuple forever"

> [!question] Predict  
> A capture runs for hours and a client opens many connections to the same server. Will every packet with the same 4-tuple belong to one stream index?
>
> > [!check]- Answer & Why  
> > No. Predict → Refute → Repair:
> >
> > - **Refute.** In one reported long capture, every stream flagged with a reused port had an earlier stream with the same client-side port number. A single 4-tuple therefore appeared in more than one stream. The same post explains the cause: older Windows cycled its ephemeral ports through 1025–5000 and wrapped around. [Unverified] I did not obtain that pcap, so this rests on the forum text only.
> > - **Repair.** The dissector's rule, flagging a new SYN on an existing 4-tuple when its sequence number differs from the first connection's ISN, is why you key on **SYN plus a different ISN**, not on the tuple. This is why the decision above prefers `tcp.stream` to manual matching.
> >
> > [Inference] A repeated SYN with the *same* ISN looks like a repeat of one attempt, not a new connection. In the reused-port forum example, all rows sit in stream 0, so I did not conclude each SYN there starts a new stream. [is it a bad thing to see many tcp port numbers reused +3](https://ask.wireshark.org/questions/17955/is-it-a-bad-thing-to-see-many-tcp-port-numbers-reused)

**Reuse detector (run on any capture).** Distinct ISNs on one tuple are the signature:

```bash
tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields \
  -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.seq_raw \
| sort -u | cut -f1-4 | sort | uniq -c | awk '$1>1'
```

*Observed output:* `<paste>`. Any row is a tuple used by two different ISNs, so two connections. [Inference] On this capture you will see nothing, because the lab describes one upload. Verify that yourself.

#### Misconception 2: "sequence numbers count packets"

The refutation is already on your screen. If the number counted packets, data 2 would be 2. In the real trace it is **566**, because data 1 carried 565 bytes. The 2005 mailing-list reply states it directly: sequence and ack numbers refer to bytes in the stream. [wireshark](https://lists.wireshark.org/archives/ethereal-users/200509/msg00210.html)

**Boundary conditions:**

- SYN and FIN use one sequence number even with no data, so "+1" follows a SYN.
- An ACK-only packet (len 0) does not advance the sender's sequence.

---

### Contrasting Cases

| Case | Artifact | Flags and sequence pattern | Reading |
| --- | --- | --- | --- |
| **A. Normal open** | Textbook upload trace (above) | SYN (seq 0) → SYN-ACK (seq 0, ack 1) → data from seq 1 | Connection established and carrying data |
| **B. Reset after handshake** | Forum capture: client 10.83.12.253:54321 to 10.92.54.95:447, a SYN then a SYN-ACK, then an RST at seq 1 with window 0 and length 0 | SYN, SYN-ACK, RST | Opened, then aborted by the client side. No data exchanged |
| **C. Reused 4-tuple** | Long-running capture (forum, above) | Second SYN on an old tuple with a new ISN | New connection that shares an old name |
| **Non-example** | Any ACK-only packet mid-stream | ACK set, SYN clear | **Not** a handshake. ACK appears on almost every packet after the open [wireshark](https://ask.wireshark.org/questions/34307/revisions/)[wireshark](https://ask-test.wireshark.org/question/34307/tcp-port-numbers-reused) |

**What this teaches:**

- Case B shows how to read a failed open without a FIN.
- Case C shows why the index, not the tuple, is the unit.
- The non-example shows why `tcp.flags.syn==1` alone matches two packets, and why `&& tcp.flags.ack==0` isolates the true opener.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> A segment has `seq=3486` and `len=1460`. What `seq` should the same sender's next segment carry? What does SYN do to the numbering?
>
> > [!check]- Answer & Why  
> > 4946, since `next = seq + len`. SYN consumes one sequence number, so the first data byte follows it at seq 1 in relative terms.

> [!question] 2. Discrimination  
> You see a row with `syn=1, ack=1`. Is that the opener? Write the filter that matches only openers.
>
> > [!check]- Answer & Why  
> > No, it is the SYN-ACK (the server's reply). The opener filter is `tcp.flags.syn==1 && tcp.flags.ack==0`. It excludes the reply because that has ACK set.

> [!question] 3. Novel transfer  
> Your detector prints one tuple twice, with ISNs `1000` and `7000`. Another tuple prints once but you see two SYN frames with the same ISN. Which is port reuse, and which is not (or is uncertain)?
>
> > [!check]- Answer & Why  
> > The first is port reuse: two connections share a tuple but have different ISNs. The second has identical ISNs, so it looks like a repeat of one attempt. A later unit teaches how to tell that apart from capture problems. Do not call it reuse without the ISN difference.

> [!question] 4. Spiral link (ch01.it02: one frame as nested header bytes)  
> In a frame's byte layout, which part of the TCP header holds the 4-byte `seq`, and where do the SYN/ACK/FIN/RST bits live?
>
> > [!check]- Answer & Why  
> > In the TCP header, bytes 4–7 hold `seq` and bytes 8–11 hold `ack`. The flag bits are in byte 13 (FIN=0x01, SYN=0x02, RST=0x04, ACK=0x10), per the standard TCP header layout. Your `tcp.flags.*` columns are Wireshark reading those bits. `tshark -x` on one frame is the ground truth.

> [!question] 5. Timed drill (2 minutes, from memory, no notes)  
> Write the filter that shows only stream `N`'s flag and sequence columns, and the one-liner that finds tuples with more than one ISN.
>
> > [!check]- Answer & Why  
> > Stream view: `tshark -r F -Y 'tcp.stream==N' -T fields -e frame.number -e tcp.flags.syn -e tcp.flags.ack -e tcp.seq -e tcp.len -e tcp.ack`.  
> > Reuse: SYN-only filter with the tuple and `tcp.seq_raw` columns piped through `sort -u | cut -f1-4 | sort | uniq -c | awk '$1>1'`.  
> > Score yourself on whether you chose `tcp.stream` over a typed tuple.

---

### Retention Anchors

- **Primitives:** a stream is named by a 4-tuple, and the dissector indexes it as `tcp.stream`. Flags show the lifecycle (SYN, SYN-ACK, ACK, FIN, RST). Sequence numbers are byte positions, and relative values are the raw ones minus the ISN.
- **Causal edges:**
  - Each segment's number is the previous `seq + len`.
  - SYN and FIN each consume one number.
  - An `ack` is the next byte wanted.
  - A new SYN with a different ISN on an old tuple means a new connection.
- **Refuted misconceptions:**
  - One tuple forever (killed by a reused tuple with a new ISN).
  - Sequence numbers count packets (killed by 1 → 566 after a 565-byte segment).
- **Decision to remember:** pull `tcp.stream` from the dissector rather than matching tuples by hand, because it survives port reuse.
