## DNS tunnelling and exfiltration

### Advance Organizer

**Where you are:** Chapter 6 (Hidden Channels and Layered Encodings), unit 27 of 38.

**Two refreshers:**

- From ch06.it01: a covert channel hides data in a header field that should be constant (port, TTL, IP ID).
- From ch02.it03: `sort | uniq -c | sort -rn` turns thousands of lines into a ranked list where the rare value stands out.

**The problem:** DNS is allowed through almost every firewall. A program that cannot make a normal connection out can still ask a DNS question, and the question itself carries data.

**Terms for this unit:**

- **Label:** one dot-separated piece of a name. In `cGljb0NU.reddshrimpandherring.com`, `cGljb0NU` is a label.
- **Parent domain:** the registered name at the right-hand end (here `reddshrimpandherring.com`). Everything to its left is a subdomain.
- **Carrier domain:** the parent domain an attacker controls, used only to move data.
- **High-entropy label:** a label that looks random rather than like a word. This is a rule of thumb, not a calculation.

**Artifacts:**

- **Primary:** the retired picoCTF 2021 challenge "Wireshark twoo twooo two twoo…". The challenge ships `shark2.pcapng`, and its hint says to look for suspicious traffic. [github](https://robinva-uit.github.io/posts/WTTT)
- **Tool samples (not CTFs):** `iodine.pcap` and `dnscat2.pcap`, which are listed in a public malicious-DNS dataset on GitHub (dmachard/datasets-malicious-dns). [github](https://dmachard.github.io/posts/0047-dns-tunneling-overview)

**Timebox:** 25 minutes for a novice (5 triage, 5 grouping, 5 isolating, 5 decoding, 5 scripting).

**Evidence status:** the authoring sandbox had no network and no copy of `shark2.pcapng`.

- I ran only the decodes marked "Observed".
- Anything marked **[Unverified]** is expected output taken from public write-ups. Your own run is the evidence.
- Record `sha256sum shark2.pcapng` before analysing. I have no pinned hash to give you **[Unverified]**.

> [!question] Entry Prediction  
> A host makes many DNS queries. Some names repeat again and again. One parent domain shows up with a *different* first label every time. Which ranks the suspect better: (a) total queries per parent domain, or (b) distinct names per parent domain? Give the mechanism, not a guess.

> [!check]- Answer & Why  
> (b). Normal names repeat because the same site is looked up repeatedly, and resolvers cache the answer. A channel has to send a *different* chunk each time. If it reused a name, a resolver could answer from cache and the chunk would never reach the attacker's server, so the channel needs a fresh name per chunk. Many unique names under one parent is therefore the footprint of data movement. Query count mostly measures how popular a name is.

### Concrete-to-Abstract Model

**Concrete case.** The public write-ups quote these real labels from `shark2.pcapng`:

| Part | Example | Role |
| --- | --- | --- |
| Payload label | `cGljb0NU` | one chunk of data |
| Carrier (parent) domain | `reddshrimpandherring.com` | where the chunks are sent |

One write-up reports that the label before the carrier domain was `cGljb0NU`, that it decodes to "picoCT", and that the later DNS packets from 18.217.1.57 held the remaining flag parts. Another write-up flags a label ending in `fQ==` as suspicious. [github](https://robinva-uit.github.io/posts/WTTT)[qiita](https://qiita.com/orangehouse/items/733d1efa6017a5a0e35b)

```bash
# Base image: Debian-family. Verified on an Ubuntu 24.04.5 sandbox
# (coreutils base64; Python 3.12.3 stdlib). Kali's versions behave the same.
printf 'cGljb0NU' | base64 -d; echo
printf 'fQ==' | base64 -d; echo
python3 -c "import base64; print(base64.b64decode('ky0+eTqU'))"
```

Observed output:

```text
picoCT
}
b'\x93->y:\x94'
```

- `picoCT` is the start of the flag format and `}` is its end, so the chunks are readable ASCII.
- `ky0+eTqU` is another label quoted from a write-up. That write-up found it in `udp.stream eq 19` under the same `reddshrimpandherring.com` name. It decodes to non-printable bytes. [squarespace](https://marlin-bird-w9ns.squarespace.com/portfolio/wireshark-packets)
- A third write-up says many of the labels decoded to gibberish, and that only some of the DNS records went to a different destination IP. [ctftime](https://ctftime.org/writeup/27381)
- **[Inference]:** the gibberish queries are noise, and the real chunks are the ones sent to 18.217.1.57.

Note that all three labels are only 8 characters. "Long label" would have missed this channel, while "unique label per parent" catches it.

```mermaid
flowchart LR
  H["Host: each chunk becomes a new name, CHUNK.carrier.example"] -->|"query"| R["Resolver (cache)"]
  R -->|"cache miss, so the query is forwarded"| A["Authoritative server for carrier.example (attacker)"]
  A -->|"reply: A, TXT or NULL record data"| R
  R -->|"reply"| H
  H -.->|"shark2.pcapng variant: query sent straight to the carrier server"| A
```

**Invariant:** upstream data lives in the query name, and downstream data lives in the record of the reply (TXT or NULL). Both leave a footprint of many unique names under one parent. A TXT record can hold up to about 64K of bytes, and NULL is slightly more efficient but marked experimental. [torproject](https://trac.torproject.org/projects/tor/wiki/doc/DnsPluggableTransport/Survey)

### Worked → Faded Practice + Misconception Repair

**Wrong hypothesis:** "The domain with the most queries is the channel."

**Worked example.** All commands: Base image Kali Linux rolling, package `tshark` (record `tshark --version | head -n1`). Authoring status: not executed, no output claimed.

**Step 1: hash and triage (about 1 minute).**

```bash
sha256sum shark2.pcapng
tshark -r shark2.pcapng -q -z io,phs
```

*Decision:* read-only hash first, then the protocol hierarchy.  
*Rejected:* opening the capture and scrolling.  
*Why:* you need the share of DNS before choosing a hypothesis. One write-up reports lots of HTTP too, with repeated GETs for a "flag" file that return fake flags. Treat that as bait until proven otherwise. [github](https://robinva-uit.github.io/posts/WTTT)

**Step 2: who receives the DNS queries (about 2 minutes).**

```bash
tshark -r shark2.pcapng -Y 'dns.flags.response == 0' -T fields -e ip.dst \
| sort | uniq -c | sort -rn
```

*Expected shape* **[Unverified]**: a write-up reports that most DNS traffic runs between the victim host and 8.8.8.8, with one other address left over. That leftover address is what you are hunting.  
*Why:* a rare destination is a stronger signal than any single name. [squarespace](https://marlin-bird-w9ns.squarespace.com/portfolio/wireshark-packets)

**Step 3: rank parent domains twice (about 3 minutes).**

```bash
tshark -r shark2.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
| awk -F. '{print $(NF-1)''.''$NF}' | sort | uniq -c | sort -rn | head      # queries
tshark -r shark2.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
| sort -u | awk -F. '{print $(NF-1)''.''$NF}' | sort | uniq -c | sort -rn | head   # distinct names
```

*Decision:* run both columns and **write both rankings in your notebook**. I could not retrieve per-domain counts, so this is the evidence that confirms or kills the hypothesis. A domain that tops the distinct-names list with distinct names close to its query count is your carrier.  
*Boundary:* the last-two-labels trick fails for suffixes like `co.uk`.

**Step 4: isolate the carrier (about 2 minutes).**

```bash
tshark -r shark2.pcapng -Y 'dns.flags.response == 0 && ip.dst == 18.217.1.57 && dns.qry.name contains "reddshrimpandherring"' | wc -l
```

*Why:* the filter keeps only queries (responses repeat the name), the rare destination, and the carrier name. The hit count tells you whether the filter worked, as in earlier units.

> [!question] Faded step 5 (about 5 minutes)  
> Print only the first label of each carrier query, in capture order, and decode the joined string. Write the pipeline first. Then say how you will know the decode worked.

> [!check]- Answer & Why
>
> 
>
```bash
# decode_labels.py (Python 3 stdlib)
import sys, base64
blob = "".join(l.strip() for l in sys.stdin if l.strip())
sys.stdout.buffer.write(base64.b64decode(blob) + b"\n")
```
>
> 
>
> ```bash
> tshark -r shark2.pcapng \
>   -Y 'dns.flags.response == 0 && ip.dst == 18.217.1.57 && dns.qry.name contains "reddshrimpandherring"' \
>   -T fields -e dns.qry.name | cut -d. -f1 | python3 decode_labels.py \
| grep -aoE 'picoCTF\{[^}]+\}'
> ```
>
> tshark prints packets in capture order, which is the order the chunks were sent. Join first and decode once, because only the last chunk carries `=` padding. Success means printable ASCII in the flag format, which is your validation-before-submit step. If `base64 -d` rejects the input, or you see repeated fragments, run the pipeline again with `uniq` after `cut` and compare. The difference is your evidence of duplicates; proper duplicate handling comes in a later unit. A public write-up lists the decoded flag, so compare yours with it only after you have extracted yours **[Unverified]**.

**Stop and re-triage if** the decode returns binary garbage. Check these in order:

1. You may have the wrong subset. The `ky0+eTqU` decode shows gibberish exists under the *same* name, so redo Step 2.
2. The payload may be compressed or encrypted. Look at the first bytes with `file` and magic bytes.

**Misconception repair.**

- *"Most queries means channel."* The write-ups place the bulk of DNS toward the public resolver and the carrier on a rare path, so popularity is the wrong axis. Your Step 3 table is the test.
- *"DNS is only name resolution."* Names are free-form text up to the length limits (63 bytes per label, 253 characters in total), and replies can hold arbitrary record data. Anything the protocol lets a client ask or a server answer can carry bytes.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does "many unique subdomains under one parent" survive a tool that uses very short labels, while "long labels" does not? When would the unique-subdomain signal fail?

> [!check]- Answer & Why  
> Uniqueness follows from how the channel works: each chunk needs a fresh name, so the number of distinct names tracks the amount of data. Length is just a tuning choice. The labels you decoded are 8 characters, so a length rule would have skipped them. It fails when benign services legitimately generate unique labels (some CDN and tracking names do), so confirm by decoding or checking the destination, and when a channel reuses names heavily (a polling heartbeat).

> [!question] Novel application, timed 3 minutes, from memory  
> You get `iodine.pcap` (a tool sample, not a CTF) and no hints. Write (1) the command that finds which record types are being queried, and (2) what you expect, and why a plain label decode may give garbage here.

> [!check]- Answer & Why
>
> 
>
```bash
tshark -r iodine.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.type | sort | uniq -c | sort -rn
```
>
> iodine uses NULL or PRIVATE records by default for bandwidth, falling back to TXT, SRV, MX, CNAME or A. Expect a rare type, NULL (type 10) or TXT (type 16), instead of mostly A queries. Confirm the field names exist with `tshark -G fields | grep -P '\tdns\.(txt|null)\t'`. iodine tunnels network-layer data and supports password authentication and compression. A plain decode may therefore give binary garbage, and that is the same re-triage trigger as above, not a method failure. By contrast, dnscat2 rotates through MX, TXT and CNAME queries by default. Both type behaviours are documented, but I did not run either sample capture **[Unverified]**. [Cat Scratch Server: Getting Your Paws on DNScat2 & Other Suspicious DNS Activity +2](https://medium.com/adarma-tech-blog/cat-scratch-server-getting-your-paws-on-dnscat2-other-suspicious-dns-activity-757f1065a1f0)

> [!question] Timed production (3 minutes, no notes)  
> Write the display filter that keeps only DNS queries to the rare destination under a carrier you named, and the one-line pipeline that prints distinct names per parent domain.

> [!check]- Answer & Why  
> `dns.flags.response == 0 && ip.dst == <rare IP> && dns.qry.name contains "<carrier>"`, and the Step 3 second pipeline (`sort -u | awk ... | sort | uniq -c | sort -rn`). You are checking that the filter is composed from fields you know and that you verify it by hit count before decoding.

### Retention Anchors

- **Primitives:** label, parent (carrier) domain, query type (A, TXT = 16, NULL = 10), `dns.flags.response == 0`, `dns.qry.name`.
- **Causal edges:**
  - Caching forces unique names per chunk, so many distinct subdomains under one parent signals a channel.
  - The rare destination or rare record type narrows the stream.
  - A readable decode of the isolated subset confirms it.
- **Boundaries:**
  - Short labels exist (8 characters here).
  - Gibberish labels can sit under the carrier name too, so isolate by destination first.
  - Tool tunnels such as iodine may compress or authenticate their payload.
- **Failed path:** "most queries = channel." Kill it with your own two-column table.
- **Next:** ch06.it04, peeling encodings by recognition.
