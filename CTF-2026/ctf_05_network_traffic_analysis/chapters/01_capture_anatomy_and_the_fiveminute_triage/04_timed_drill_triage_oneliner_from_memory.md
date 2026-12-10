## Timed drill: triage one-liner from memory

### Advance Organizer

**Goal.** Given a capture you have never seen, type the triage commands from memory, read three tables, and write one falsifiable sentence saying what the traffic is and where to look. Total time is 5 minutes.

**Prerequisites (one-line refreshers).**

- *ch01.it03:* the three tables are protocol hierarchy (which protocols), conversations (which pairs of hosts and ports talk, and how much), and endpoints (which single addresses appear).
- *ch00.it04:* a timebox is a clock you set before you start. When it expires you stop and change approach instead of continuing.

**When this applies.** Any first contact with a pcap, before you open a GUI or scroll packets.

**Two new ideas.**

1. **Triage command sequence recalled unaided.** You can type the whole sequence without looking at notes.
2. **Written one-sentence verdict.** One sentence says what it is and where to look, and names the evidence that would prove it wrong.

> [!note] Evidence rule  
> This unit was written without a capture or shell, so it contains no pasted tool output, because I will not invent any. Every "observed" slot below is for **your** run. The published answers PDFs are the check, and you open them only after submitting your verdict.

---

> [!question] Entry Prediction  
> A teammate says: "I know every one of these commands, so I'll skip the drill and do it live in the competition." On your first timed run on an unseen capture, what is most likely to go wrong, and what would the clock show at 5:00?
>
> > [!check]- Answer & Why  
> > Most likely no verdict is written at 5:00. Knowing what a command does is recognition, which is easy. Typing it correctly from nothing is recall, which is harder. The typical failures are a missing flag (forgetting `-q` makes `tshark` print every packet before the table, burying it), a wrong table name, or the wrong order. A second failure is wandering into one interesting-looking row and never writing a sentence. The first timed run shows you which flag is missing. That is why the drill exists, and it is why "I remember the commands" is a hypothesis to test, not a fact.

---

### Conceptual Why + Worked Example

**Why this sequence works.** Each step answers a question that costs seconds and narrows the next one. File facts tell you how much capture there is and whether it was truncated. The protocol table tells you what kinds of traffic exist. The conversation table tells you which pair of hosts and ports carries the weight. The endpoint table tells you which single address is the center. You never read a packet to get a verdict. That is the **fast and falsifiable** rule: a triage verdict is a bet you can lose cheaply, not a complete report.

**The pinned captures** (retired exercises, written up publicly, by Malware-Traffic-Analysis.net). Download only the pcap zip link, not the answers file:

- **D1:** `2014-12-08-traffic-analysis-exercise.pcap.zip`. The zip is 1,297,244 bytes. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2014/12/08/index.html)
- **D2:** `2014-12-04-traffic-analysis-exercise.pcap.zip`. The zip is 2,820,942 bytes. [malware-traffic-analysis](https://malware-traffic-analysis.net/2014/12/04/index.html)
- **D3:** `2014-11-08-traffic-analysis-exercise.pcap.zip`. The zip is 5,005,627 bytes. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2014/11/08/index2.html)

If you already used one of these in ch01.it03, swap in `2015-03-31-traffic-analysis-exercise.pcap.zip`. The site says its zips use a password listed on its "about" page. I did not hash these files, so I do not paste a SHA-256. Your first hash becomes your pin. [malware-traffic-analysis](https://malware-traffic-analysis.net/2015/03/31/page2.html)

**The clock.**

```mermaid
flowchart TD
  A["0:00 hash, make read-only"] --> B["0:20 capinfos: size, duration, snaplen"]
  B --> C["0:40 tcpdump peek: 5 packets"]
  C --> D["1:00 protocol hierarchy"]
  D --> E["1:45 conversations: tcp then udp"]
  E --> F["3:30 endpoints: ip"]
  F --> G["4:15 write ONE sentence"]
  G --> H{"Sentence written by 5:00?"}
  H -- yes --> I["Compare with published write-up"]
  H -- no --> J["STOP: log what was missing, repeat in 24h"]
```

---

### Worked Example (D1, every step with its reason)

```bash
# Base image: kali-rolling (Debian-based). Packages: tshark, wireshark-common (provides capinfos), tcpdump.
# First, run `tshark --version | head -1` and write the line in your log.
F=2014-12-08-traffic-analysis-exercise.pcap   # [Inference] name is the zip name minus ".zip"; check with ls
sha256sum "$F'' && chmod 444 ''$F"
```

*Why:* hash first, then analyse. A **hash** is a fixed-length fingerprint of the file's bytes. Making the file read-only means your work cannot alter the evidence. **Observed:** the hash, which you record as your pin.

```bash
capinfos "$F"
```

*Read only:* file type, encapsulation (the link-layer type), packet size limit, number of packets, capture duration, and first and last packet time. *Decision:* a packet size limit smaller than typical frames means snaplen truncation, so payloads may be cut off. *Rejected:* `tshark -V` on frame 1, which is detail you cannot use yet.

```bash
tcpdump -nn -r "$F" -c 5
```

`-nn` skips turning addresses and ports into names, so nothing waits on DNS. `-r` reads from the file and `-c 5` stops after five packets. *Why:* this is a 20-second sanity peek at timestamps and address families. You do not scroll further.

```bash
tshark -r "$F" -q -z io,phs
tshark -r "$F" -q -z conv,tcp
tshark -r "$F" -q -z conv,udp
tshark -r "$F" -q -z endpoints,ip
```

`-q` suppresses the per-packet printout. `-z` asks for a statistics table. Read columns by their role: frames, bytes per direction, relative start and duration. [Inference] Exact header spelling varies by version, so note yours.

**Decision table (heuristics, not laws):**

| You see | Reading | Verdict slot |
| --- | --- | --- |
| A protocol that is a tiny share of frames but present | Rare protocol: candidate hidden channel | Name the protocol |
| One conversation with far more bytes than the rest | Bulk transfer: candidate payload | Name its two address:port pairs |
| A long duration with very few bytes | Periodic check-in or idle channel | Name it and its duration |
| Many short conversations to many addresses | Scanning or browsing noise | Say "no single stream yet" |

---

### Verdict template and misconception

> **"This is a [N-frame, duration] capture dominated by [protocol]; the interesting conversation is [addrA:portA ↔ addrB:portB] because [one number from a table]; I would abandon this if [specific table row] shows [observation]."**

The last clause is the **falsifiable** part. A verdict that cannot be wrong cannot be checked.

**Wrong hypothesis (named):** "Triage must be exhaustive." **Evidence that kills it:** the clock. In 5 minutes you cannot account for every row, and you do not need to. You need a bet that the next unit's tools can confirm or reject.

---

### Faded Example

Run D2 with part of the work done for you.

```bash
# Base image: kali-rolling. Packages: tshark, wireshark-common, tcpdump.
F=2014-12-04-traffic-analysis-exercise.pcap
sha256sum "$F'' && chmod 444 ''$F"       # step 1 (done)
capinfos "$F"                          # step 2 (done)
# step 3: ______ (type the protocol-hierarchy command)
# step 4: ______ (type the TCP conversation table command)
# step 5: ______ (type the endpoint table command, IPv4)
```

> [!question] Fill in  
> Write steps 3 to 5 from memory. Then state in one sentence what you must read from each table's output.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > tshark -r "$F" -q -z io,phs        # 3: which protocols exist
> > tshark -r "$F" -q -z conv,tcp      # 4: which pair carries the bytes
> > tshark -r "$F" -q -z endpoints,ip  # 5: which address is the center
> > ```
> >
> > From each table you read: the protocol rows by frame share, the conversation rows by bytes and duration, and the endpoint rows by which address appears most. `-q` is the flag people drop. Without it, the table is buried in a packet list, and that is exactly the lost-minute failure the drill is meant to expose. Record any step where you hesitated in your missing-items log.

---

### Boundary Conditions & Failure Modes

- **Encrypted traffic (TLS).** The payload is unreadable, but the three tables still work, because they use addresses, ports, sizes and times.
- **Snaplen truncation.** If `capinfos` shows a small packet size limit, byte totals can understate the original traffic. Say so in the verdict.
- **Mixed noise.** If several conversations look similar, the honest verdict is "no single stream yet; candidates are X and Y", not a guess.
- **Re-triage trigger:** if no verdict is written by minute 5, stop. Write down what you did not have ready (a flag, a table name, the order). Repeat the drill after 24 hours without reading your notes first. That is re-production, not re-reading.
- **Realistic novice timebox:** the first attempt will likely overrun. The overrun log is the product.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> On **D3** (2014-11-08), with 5 minutes on a visible clock and no notes, run the full sequence, write the one-sentence verdict, and only then open the published answers PDF. That exercise's questions ask for the infected host's IP, MAC address and name, plus the domain and address that delivered the malware. Score yourself: does your "where to look" name the right host?  
> [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2014/11/08/index2.html)
>
> > [!check]- Answer & Why  
> > A pass means a sentence by 5:00 whose named conversation or host agrees with the published answers, and whose falsifier clause names a table row. A miss on the host is data, not failure: record which table you misread. If the sentence was late, the log of missing commands decides what you drill again in 24 hours.

> [!question] Transfer  
> On D1 you named an outlier from bytes. On D3, suppose the biggest conversation turns out to be ordinary bulk traffic and a *rare protocol* row looks more suspicious. Which table do you re-read first, and what does your verdict now say?
>
> > [!check]- Answer & Why  
> > Re-read the protocol hierarchy, then find the conversation or endpoint belonging to that protocol. Your verdict now says "interesting conversation is the rare-protocol one, because the bytes-leader looked ordinary". The point is that the heuristic order (rare protocol, bytes, duration) is a guide, not a rule, and your falsifier clause lets you switch.

---

### Retention Anchors

- **Decision trigger:** unseen pcap, clock running → hash, `capinfos`, protocol hierarchy, conversations, endpoints, sentence.
- **Invariant:** the sentence names an address and port pair and a falsifier. A verdict with neither is not finished.
- **Invariant:** the pcap is evidence. Hash it first and keep it read-only.
- **Error traps:** forgetting `-q`; reading answers before submitting; chasing one row past minute 3; skipping the UDP table.
- **Spiral link:** this is ch01.it03's three-table triage, now under a clock and without notes.
