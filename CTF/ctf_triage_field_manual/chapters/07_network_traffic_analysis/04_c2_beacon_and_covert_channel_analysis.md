## C2 Beacon and Covert Channel Analysis

### Overview

This category covers identifying command-and-control (C2) traffic and covert exfiltration channels in a capture — traffic engineered to blend in with normal network activity, communicate periodically with an external host, or smuggle data through a channel not designed to carry it (DNS queries, ICMP payloads, HTTP headers). Unlike credential extraction or file reconstruction, the signal here is behavioral and statistical rather than a single decodable artifact.

### File/Artifact Identification

**Key Points**

- C2/covert channel traffic rarely announces itself with a recognizable file signature; it is identified by *pattern* — timing regularity, payload size consistency, destination rarity, or protocol misuse.
- The IO Graph and conversation statistics are the primary diagnostic tools here, not string search.

| Signal                                                                                                                    | Indicates                      | Identification Method                                                        |
| ------------------------------------------------------------------------------------------------------------------------- | ------------------------------ | ---------------------------------------------------------------------------- |
| Fixed-interval connections to the same external IP                                                                        | Beaconing C2                   | IO Graph with time-bucketed intervals, or `tshark` timestamp diffing         |
| Constant or near-constant packet size on repeated connections                                                             | Heartbeat/keepalive beacon     | Conversation stats, packet length column                                     |
| High-entropy payload in a protocol that shouldn't carry it (ICMP data field, DNS TXT records, unusual HTTP header values) | Covert exfiltration channel    | Payload entropy check, manual field inspection                               |
| DNS queries with abnormally long or high-entropy subdomain labels                                                         | DNS tunneling                  | `tshark -Y dns` field dump, visual inspection or entropy scoring             |
| Traffic to a rare/single-use destination IP compared to the rest of the capture                                           | Suspicious outbound connection | Conversation list sorted by packet/byte count, look for statistical outliers |
| User-Agent string that is unusual, missing, or hardcoded/generic (e.g., default library UA)                               | Malware HTTP-based C2          | `tshark -Y http.request` field dump on `http.user_agent`                     |

### Decision Tree: Covert Channel Diagnosis Path

If protocol hierarchy from initial triage already flagged an unusual protocol/port combination → start there directly rather than re-running full statistics.

If traffic looks like normal HTTP/HTTPS/DNS but volume or timing seems off → build an IO Graph filtered to the suspect host pair and look for interval regularity.

If interval regularity is confirmed (beaconing) → extract payload from each beacon packet and check whether size/content varies meaningfully or is constant (keepalive vs. data-carrying beacon).

If the suspect protocol is DNS → extract all query names, check subdomain length/entropy, and attempt Base32/Base64 decode on the label segments.

If the suspect protocol is ICMP → check payload length consistency and whether payload bytes decode as text/Base64/hex once concatenated across packets.

If none of the standard covert channels match but a single conversation stands out as a byte-count/packet-count outlier → treat it as the primary suspect regardless of protocol label and follow that stream directly.

```mermaid
flowchart TD
    A[Suspect C2/covert channel] --> B{Protocol hierarchy flagged unusual port/protocol?}
    B -- Yes --> C[Investigate that protocol directly]
    B -- No --> D[Build IO Graph on candidate host pair]
    D --> E{Fixed-interval pattern?}
    E -- Yes --> F[Beaconing confirmed]
    F --> G{Payload size/content varies across beacons?}
    G -- Constant --> H[Keepalive/heartbeat only]
    G -- Varies --> I[Data-carrying beacon: extract and concatenate payloads]
    E -- No --> J{Protocol is DNS?}
    J -- Yes --> K[Extract query names, check entropy/length]
    K --> L[Attempt Base32/Base64 decode of labels]
    J -- No --> M{Protocol is ICMP?}
    M -- Yes --> N[Check payload length + concatenate + decode]
    M -- No --> O[Sort conversations by byte/packet count outlier]
    O --> P[Follow outlier stream directly]
```

### Ordered Investigative Questions

1. **Does the initial protocol hierarchy already point to an anomaly** (non-standard port, unexpected protocol volume)? Always check this before building new statistics from scratch.
2. **Is there a host pair with suspiciously regular timing between connections?** Regularity is the single strongest beaconing indicator — legitimate user traffic is rarely this consistent.
3. **Do beacon packets carry a constant payload (keepalive) or variable payload (data exfil/C2 commands)?** This determines whether you need to extract and decode content or simply document the beacon behavior.
4. **If DNS is the suspect channel, are query labels unusually long, high-entropy, or numerous for a single apparent domain?** Legitimate DNS traffic doesn't typically show hundreds of unique subdomains to the same base domain in a short window.
5. **If ICMP is the suspect channel, are payload lengths consistent with standard ping (default 32/56 bytes) or do they carry extra/unusual data?** Standard ping payloads are a fixed, well-known size; deviation is a strong signal.
6. **Once payload fragments are identified, do they concatenate into something decodable** (Base64, hex, or a recognizable file) when ordered by timestamp or sequence?

### Tool-and-Command Cheatsheet

```bash
# Conversation statistics sorted by relative activity (find outliers)
tshark -r capture.pcap -q -z conv,tcp
tshark -r capture.pcap -q -z conv,udp
tshark -r capture.pcap -q -z conv,ip

# IO Graph equivalent via CLI: packet counts bucketed by time interval
tshark -r capture.pcap -q -z io,stat,10          # 10-second buckets, adjust as needed

# Extract timestamps for a specific host pair to check interval regularity
tshark -r capture.pcap -Y "ip.addr==1.2.3.4" -T fields -e frame.time_relative > timestamps.txt
python3 -c "
import sys
times = [float(l) for l in open('timestamps.txt')]
diffs = [round(times[i+1]-times[i], 2) for i in range(len(times)-1)]
print(diffs)
"

# DNS query name extraction and entropy check
tshark -r capture.pcap -Y dns -T fields -e dns.qry.name | sort -u > dns_queries.txt
python3 -c "
import math, collections
def entropy(s):
    p = [n/len(s) for n in collections.Counter(s).values()]
    return -sum(x*math.log2(x) for x in p)
for line in open('dns_queries.txt'):
    label = line.strip().split('.')[0]
    if len(label) > 20:
        print(round(entropy(label),2), label)
"

# Attempt decode on suspicious DNS labels
echo "<suspicious_label>" | base32 -d 2>/dev/null
echo "<suspicious_label>" | base64 -d 2>/dev/null

# ICMP payload extraction and concatenation
tshark -r capture.pcap -Y icmp -T fields -e data.data > icmp_payloads.txt
python3 -c "
data = ''.join(l.strip() for l in open('icmp_payloads.txt'))
print(bytes.fromhex(data))
"

# User-Agent inspection for HTTP-based C2
tshark -r capture.pcap -Y "http.request" -T fields -e http.user_agent | sort | uniq -c | sort -rn

# Filter to a specific suspicious host pair for manual review
tshark -r capture.pcap -Y "ip.addr==1.2.3.4 && ip.addr==5.6.7.8"
```

### Beacon Interval Statistics

For a set of $n$ observed inter-connection intervals $t_1, t_2, \dots, t_{n-1}$, beaconing is suggested when the coefficient of variation is low:

$$
CV = \frac{\sigma}{\mu}
$$

where $\mu$ is the mean interval and $\sigma$ is the standard deviation. [Inference] A low $CV$ (conventionally well under 0.1–0.2 in malware-traffic-analysis literature) indicates mechanical regularity inconsistent with human-driven traffic, though jittered beacons deliberately randomize intervals to evade this exact check, so a high $CV$ does not rule out C2 activity — treat this as one signal among several rather than a definitive test.

### Red Herrings and Misdiagnosis Traps

- Legitimate background protocols (NTP sync, DHCP renewal, TCP keepalives, OS telemetry) also show regular intervals — regularity alone is suggestive, not conclusive; corroborate with destination rarity or payload anomaly before committing to a "this is C2" conclusion.
- DNS labels that look high-entropy may simply be legitimate CDN or cloud-provider hostnames (which are often algorithmically generated) — cross-check the base domain against known-benign infrastructure before assuming tunneling.
- ICMP "unusual" payload size can result from certain OS ping implementations that pad payloads differently than the Linux/Windows default — verify against the *specific* capture's normal baseline rather than a universal assumed default.
- A single large outlier conversation is sometimes just a legitimate large file download (software update, media stream) unrelated to the challenge's actual objective — check payload content type before committing significant time to decoding it as covert.
- Challenge authors sometimes plant multiple decoy "suspicious-looking" channels (e.g., odd but harmless UDP chatter) alongside the real one — prioritize by which channel's payload actually decodes to something meaningful, not by which looks most suspicious superficially.

### Getting Unstuck Checklist

- If timing analysis shows no clear regularity, check for jitter — sort intervals and look at their distribution rather than raw sequence; deliberately randomized beacons still often cluster within a bounded range.
- If DNS entropy scoring flags nothing, lower the length threshold and check total unique-subdomain *count* to the same base domain instead — tunneling channels sometimes use short but extremely numerous labels rather than long ones.
- If ICMP concatenation produces garbage, check packet order — captured order may not match transmission order if there's any retransmission or out-of-order delivery; try sorting by ICMP sequence number field explicitly.
- If no single host pair stands out statistically, broaden the conversation stats to `conv,ip` (network-layer aggregate) rather than TCP/UDP separately — some covert traffic mixes protocols to the same destination.
- Cross-reference any suspect external IP against threat intel context clues in the challenge itself (filenames, README, other files in the bundle) rather than assuming the PCAP is the only source of truth.
- If a beacon's payload is clearly encrypted/high-entropy with no visible structure, check whether an earlier packet in the same stream contains a key-exchange or handshake that a script could replay/decrypt, rather than trying to brute-force the payload directly.

### Related Topics

- Network Traffic Analysis — PCAP Triage and Protocol Identification
- Network Traffic Analysis — Stream and Object Reconstruction from Captures
- Cryptography — Entropy Analysis for Encoding vs. Encryption Detection
- OSINT — Reverse IP and Infrastructure Attribution
- Machine/System Exploitation — Post-Exploitation Traffic Patterns