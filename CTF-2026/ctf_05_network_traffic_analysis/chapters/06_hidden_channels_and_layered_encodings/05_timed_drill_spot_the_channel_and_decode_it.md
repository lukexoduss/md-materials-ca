## Timed drill: spot the channel and decode it

> [!warning] Provenance and verification status  
> [Unverified] I could not download the pcaps or run `tshark` while writing this (the sandbox had no network and no `tshark`, and ran Ubuntu 24.04, not your Debian/Kali lab).  
> What I did check locally was the decoding half: `tr`, `base32` (GNU coreutils 9.4), `xxd` (2023-10-25) and `mawk` 1.3.4, run on strings copied from the public writeups.  
> Anything marked **writeup-reported** comes from the cited public page, and I cannot verify it. I also cannot verify the `tshark` version those authors used. Run `tshark --version` in your lab and record it.  
> I cannot verify any pcap SHA-256. Run `sha256sum` on first download and write it in your lab notes before you open the file.

### Advance Organizer

**Goal.** Given a capture you have never seen, you will do three things from memory within 15 minutes:

- name the *channel type*, meaning where the hidden data rides in the packets;
- write the display filter that isolates it;
- decode it to a validated candidate flag.

**When it applies.** Use it when the question is "what is hiding in this capture?" and no stream obviously carries a file or a login.

**Refreshers.** You have met each of these already:

- *ICMP payload channels (it02):* the data field of a ping packet can carry bytes.
- *DNS tunnelling (it03):* long, odd subdomain labels can carry encoded data.
- *Peeling encodings (it04):* you recognise hex, base32 and base64 by alphabet and length, and decode until readable text appears.
- *Header-field channels (it01):* a single header field, such as the TTL (a one-byte hop counter in the IP header), can carry one character per packet.

**Two new ideas this unit adds:**

1. **Channel-type identification from tables.** Two tables you already know how to produce (`-z io,phs` and the conversation table) are enough to choose a hypothesis.
2. **Unaided filter-and-decode pipeline.** You write the filter and the decode as one chain from memory, under a clock.

| Minute | Do | If not done by now |
| --- | --- | --- |
| 0–2 | Hash, `capinfos`, protocol hierarchy | — |
| 2–5 | Conversation table, name the rare protocol | — |
| 5–7 | Count distinct values per candidate field | **Minute 7: no anomaly named → stop and re-triage** (recount fields, ch02 style) |
| 7–13 | Extract and decode | — |
| 13–15 | Validate against the flag format | Hard stop at 15 |

> [!question] Entry Prediction  
> A capture is all ICMP echo requests between two hosts. A teammate says "it's always the payload," so you print every packet's `data.data` and decode it. Suppose the data field is identical in every packet. What do you expect to see, and what does it tell you?
>
> > [!check]- Answer & Why  
> > [Inference] You would get the same bytes repeated, or nothing readable. A covert channel needs something that *changes* between packets, because one unchanging value carries no message. So you stop decoding and ask which field varies. Counting distinct values per field (`sort | uniq -c`, which you already know) finds the carrier faster than reading packets one by one.

### Conceptual Why + Worked Example

You cannot read every packet in 15 minutes, so you let the tables point you. A rare protocol or one dominant protocol (from `-z io,phs`) says where to look. A short list of conversations says who is involved. Then you find the one field that varies, and the **alphabet and length** of the values name the encoding.

**Worked example: kashiCTF 2026, "Easy Forensics" (`capture.pcap`)**

This is a retired event whose writeup is public (vkkkv.github.io/wp/kashiCTF2026/kashictf2026-easy-forensics).

```bash
# Base: pinned Debian/Kali capture lab | tshark: record `tshark --version`
sha256sum capture.pcap                  # pin it; evidence stays read-only
chmod a-w capture.pcap
tshark -r capture.pcap -q -z io,phs
# writeup-reported: 100% of traffic is DNS
```

- **Decision.** If one protocol is 100% of the traffic, the channel is almost certainly inside it. This is a rare-protocol or dominance signal, so you skip ICMP and header-field tests for now.
- **Alternative rejected.** The sole protocol could be harmless DNS noise. The next command checks that: do the names look like real sites?

```bash
tshark -r capture.pcap -T fields -e dns.qry.name | grep '\.exfil\.internal'
# writeup-reported (first lines):
# NNQXG2DJINKE.exfil.internal
# M63ENZZV6ZLY.exfil.internal
# MZUWY5DSMF2G.exfil.internal
# S33OL5UXGX3T.exfil.internal
# NZSWC23ZPU.exfil.internal
```

- **Decision.** Many unique subdomains under one parent domain, all uppercase letters with a few digits, make this a DNS tunnel.
- **Alphabet fingerprint.** Uppercase A–Z plus digits 2–7 fits base32. The digits 0, 1, 8 and 9 never appear in base32, and none appear in these labels, which supports the guess.
- **Decode.** I checked this decode locally on the five labels above:

```bash
# Verified here on the five labels only (GNU coreutils 9.4, Ubuntu 24.04)
tshark -r capture.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
| sed 's/\.exfil\.internal$//' | tr -d '\n' | { cat; printf '======'; } | base32 -d
# Joined labels are 58 characters; 58 mod 8 = 2, so 6 "=" pad it to a multiple of 8.
# Result: kashiCTF{dns_exfiltration_is_sneaky}
```

[Inference] The `tshark` front half should behave as written, but I could not run it against the real pcap, so check its hit count yourself.

- **Stop condition.** You stop when the output matches the flag format `kashiCTF{...}`. That is the validation step before you submit.

### Extracting the table

| Evidence from phs / conversations | Channel type | First test | Wrong if… |
| --- | --- | --- | --- |
| DNS dominant, one client, long odd labels | DNS labels | `-Y 'dns.flags.response == 0' -T fields -e dns.qry.name` | Names are ordinary well-known sites (AlphaCTF 3 writeup) |
| ICMP stands out, two hosts, echo requests | ICMP data field | `-e data.data | sort | uniq -c` | One value repeats on every packet |
| ICMP present, data constant, another field varies | Header field (e.g. TTL) | `-e ip.ttl | sort -n | uniq -c` | Only a few normal values appear |
| None of the above | Rare leftover protocol | List its fields, count distinct values | — |

```mermaid
flowchart TD
  A["phs + conversation table: which protocol is rare or dominant?"] --> B{"DNS heavy?"}
  B -- yes --> C["list qry.name for queries only"]
  B -- no --> D{"ICMP stands out?"}
  D -- yes --> E["count distinct data.data and ip.ttl values"]
  E -- "data varies" --> F["payload: data.data then xxd -r -p"]
  E -- "ttl varies" --> G["header field: ttl as decimal characters"]
  D -- no --> H["name rare protocol, list its fields"]
  C --> I["fingerprint alphabet: hex, base32, base64"]
  F --> I
  I --> J["validate against flag format"]
  G --> J
  H --> K["minute 7 rule: recount fields"]
```

### Faded Example

**Drill 1: ACECTF 2025, "Hidden in the Traffic" (`Very_mysterious_file.pcapng`)**

This is a retired event (shreethaar.github.io/ctf-writeups/writeups/2025/acectf/hidden-in-the-traffic).

```bash
sha256sum Very_mysterious_file.pcapng
tshark -r Very_mysterious_file.pcapng -q -z io,phs
# writeup-reported: ICMP stands out
tshark -r Very_mysterious_file.pcapng -q -z conv,ip
# writeup-reported (read in the Conversations view): only 8.8.8.8 and 10.0.2.15 use ICMP
```

[Unverified] I could not run `-z conv,ip`. It is the address-pair version of `conv,tcp`. Now fill in the blanks:

```bash
tshark -r Very_mysterious_file.pcapng -Y 'icmp.type == ___' -T fields -e ___ | ___ -r -p
# then remove the repeating filler text from the decoded bytes
```

> [!question] Fill the three blanks, and name the filler-removal tool  
> Decide which ICMP type carries your data, which field name holds the payload, and which tool turns hex text into bytes. Then say how you would spot the filler without being told.
>
> > [!check]- Answer & Why
> >
> > - Type `8` (echo request), field `data.data`, tool `xxd`. Echo *replies* normally return a copy of the request's data, so including them duplicates everything.
> > - Writeup-reported: removing the string `ABCDEFGHIJKL` with `sed s/ABCDEFGHIJKL//g` leaves `ACECTF{p1n6_0f_D347h}`.
> > - [Inference] Run the decode once *without* `sed`. A string that repeats on every packet is the filler, and the flag appears around it.
> > - I tested the `sed | xxd -r -p` mechanics on a synthetic string. The real pcap is untested here.

### Boundary Conditions & Failure Modes

| Failure | Symptom | Fix |
| --- | --- | --- |
| Count both directions | Every character appears twice | `icmp.type == 8` or `dns.flags.response == 0` |
| Base32 missing padding | Text prints, then `invalid input` (reproduced locally) | Pad with `=` to a multiple of 8 characters |
| Custom alphabet (KICTF 2026 "Dead Frequency" writeup-reported: `YBNDRFG8EJKMCPQXOT1UWISZA345H769`) | Garbage bytes plus `invalid input` | `tr` that alphabet onto `A-Z2-7`, then decode. I verified the `tr` round trip on a synthetic string. |
| Wrong hypothesis: "it is always DNS or payload" | Decoding produces nothing readable | Count distinct values per field. The second drill is a header-field channel. |

Stop and re-triage at minute 7 if you have not named an anomaly. You can also stop if two decode attempts both produce garbage, which usually means the encoding guess is wrong, not the channel.

### Exit Check (Unassisted Problem & Transfer)

Do this **cold, with a 15-minute timer and this page closed.** The misconception here is "I've seen each channel once, so I'll recognise it." Only timed, cold attempts train recognition.

> [!question] Drill 2 (unassisted): PatriotCTF 2024, "Simple Exfiltration" (`exfiltration_activity_pctf_challenge.pcapng`)  
> Hash it, then write the whole sequence from memory:
>
> - triage commands;
> - the test that decides which field varies;
> - the extraction and decode pipeline;
> - your flag-format check.
>
> The flag starts `pctf{`. Write your verdict before you look.
>
> > [!check]- Answer & Why
> >
> > - **Writeup-reported:** the author found ICMP contained a pattern, then used these filters and this extraction (shreethaar.github.io/ctf-writeups/writeups/2024/PatriotCTF/simple-exfiltration):
> >
> > 
> >
> > ```bash
> > ip.addr==192.168.237.132 && ip.addr==192.168.237.1 && icmp
> > tshark -r exfiltration_activity_pctf_challenge.pcapng -Y "icmp" -T fields -e ip.ttl | awk '{ printf "%c", $1 }'
> > # alternative filter in the writeup: ip.ttl && icmp && ip.src==192.168.237.132
> > ```
> >
> > - **Flag:** `pctf{time_to_live_exfiltration}`.
> > - **Why TTL:** a sender normally uses one fixed starting TTL, so a TTL that varies from packet to packet is an anomaly. One byte (0–255) holds one printable ASCII character (32–126), and `awk '%c'` turns each decimal into its character. I tested that conversion on synthetic numbers only.
> > - **Why this kills "always DNS or payload":** the carrier here is an IP header field, not DNS and not the ICMP data field.
> > - [Inference] The writeup's first command takes all ICMP packets, including replies, which come from the *other* host. Rerun it restricted to `ip.src==192.168.237.132` and compare the two outputs. Keep the one that is readable text.

> [!question] Transfer: a channel type that is not in the table  
> AlphaCTF 3 "exfiltration" (Medium writeup by bouss3id.abdelkader). The DNS queries are for well-known sites, and the ICMP payloads look encrypted. Which kind of evidence would you look at next, and what first command would you try?
>
> > [!check]- Answer & Why
> >
> > - **Writeup-reported:** the author ruled out DNS and ICMP, then extracted bytes from the ARP sender MAC address:
> >
> > 
> >
> > ```bash
> > tshark -r chall.pcapng -Y arp -T fields -e arp.src.hw_mac | cut -d ":" -f4-6 | tr -d ":" | tr -d "\n"
> > ```
> >
> > - **Why bytes 4–6:** a MAC address is six bytes. The first three are normally a fixed vendor prefix, so the varying part carries the data.
> > - **Lesson:** the table is not exhaustive. When both obvious rows are dead, return to the protocol hierarchy and ask which remaining protocol has a field that varies.
> > - [Unverified] The next step is probably a hex decode with `xxd -r -p`. My copy of the writeup stops before that step.

### Retention Anchors

**Decision triggers**

- One protocol at ~100% → look inside it.
- ICMP between two hosts → count distinct `data.data` and `ip.ttl` values.
- Many unique subdomains under one parent domain → DNS labels, then fingerprint the alphabet.

**Invariants**

- Always filter to one direction.
- A covert channel needs a value that varies.
- Validate against the flag format before submitting.
- Hash first and keep the pcap read-only.

**Error traps**

- Decoding before you have counted distinct values.
- Forgetting base32 padding.
- Assuming a standard alphabet.
- Staying past minute 7 without naming an anomaly.
- Re-reading this page instead of attempting the drill cold.
