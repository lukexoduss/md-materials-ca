## Metadata-only analysis when no key exists

### Advance Organizer

**Where you are.** Chapter 5 so far covered decrypting TLS when you hold a key: `SSLKEYLOGFILE`, or an RSA private key on a non-PFS handshake. This unit covers the opposite case. The capture contains **no key and no way to get one**, and you still owe your team a verdict.

**Two refreshers.**

- ch05.it01: a TLS handshake exposes, in the clear, who the client asked for (SNI) and, in TLS 1.2 and earlier, the server's certificate.
- ch01.it03: three tables (protocol hierarchy, conversations, endpoints) tell you what a capture is before you read any packet.

**Problem solved.** Encrypted payload is unreadable, but *how often*, *how much*, and *who claims to be there* are still visible. You will turn those into a verdict you can defend. The verdict is always a **hypothesis with numbers**, never a claim about content.

**Three new ideas (budget: 3)**

1. **Certificate fields as identity evidence.** The certificate is the server's claim about who it is, and its issuer is who vouched for that claim.
2. **Per-flow size pattern.** The bytes sent each way, compared across many connections to the same server.
3. **Inter-arrival regularity.** The gap $g_i = t_{i+1} - t_i$ between the start of one connection and the start of the next. A regular gap pattern is called beacon-like.

**Artifact.** Malware-Traffic-Analysis.net, 2026-10-01 "Natureforce" exercise pcap. The page lists a SOC alert for CNCmachineRMS RAT C2 traffic to an address on port 443. The page prints it as 195.63.128[.]106:443. A search snippet showed a different third octet, so copy the address from the page and confirm it in your own conversation table. The alert is a claim to test. It is not a fact. The site's zip files are password-protected, and the password is on the site's "about" page. Do not open the answers PDF until your verdict is written. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2026/10/01/index.html)[malware-traffic-analysis](https://www.malware-traffic-analysis.net/2026/10/01/index.html)

> [!warning] Provenance of this unit  
> The authoring session had no network and no copy of the pcap. So no number from the capture appears below. Every command is runnable, and its output is described by **shape** with `<…>` slots. You fill the slots on your own run. Do not treat any shape as observed output.

> [!question] Entry Prediction  
> Two TLS flows go to two servers. You may see only one summary number per flow before deciding. One is **total bytes transferred**. The other is **the gaps between connection starts**. Which separates "a person browsing" from "a script checking in on a timer" better? Commit to an answer, and say which flow type each number would fool you on.

> [!check]- Answer & Why  
> **Gaps** separate them better. Browsing is driven by human actions, so its gaps are irregular. A timer produces evenly spaced starts. Total bytes can fool you both ways. A one-minute check-in that sends tiny messages accumulates little. A single page load can be large and look "busy". Gaps still fail alone, because a legitimate timer looks the same (see the misconception below). So you pair gaps with the per-connection size pattern.

### Concrete-to-Abstract Model

**Concrete.** Think of two mail carriers. One walks a route when residents call, so arrival times vary. The other arrives every 60 s by clock, carrying a similar-sized envelope each time. You never open the envelopes (encryption). You can still log arrival times, envelope sizes, and the return address printed on the sender's label (the certificate).

**Representational.** The schematic below encodes only the timing idea. It is not data from the pcap.

<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 640 175" aria-labelledby="ttl1">  
<title id="ttl1">(svg_diagram) Schematic: connection start times on a time axis. Browsing ticks are irregular; a periodic channel has equal gaps.</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<line x1="40" y1="60" x2="620" y2="60" /><line x1="40" y1="135" x2="620" y2="135" />  
<g stroke-width="3"><line x1="60" y1="45" x2="60" y2="75" /><line x1="78" y1="45" x2="78" y2="75" /><line x1="84" y1="45" x2="84" y2="75" /><line x1="215" y1="45" x2="215" y2="75" /><line x1="228" y1="45" x2="228" y2="75" /><line x1="400" y1="45" x2="400" y2="75" /><line x1="530" y1="45" x2="530" y2="75" /><line x1="540" y1="45" x2="540" y2="75" /></g>  
<g stroke-width="3"><line x1="60" y1="120" x2="60" y2="150" /><line x1="150" y1="120" x2="150" y2="150" /><line x1="240" y1="120" x2="240" y2="150" /><line x1="330" y1="120" x2="330" y2="150" /><line x1="420" y1="120" x2="420" y2="150" /><line x1="510" y1="120" x2="510" y2="150" /><line x1="600" y1="120" x2="600" y2="150" /></g>  
</g>  
<g fill="currentColor" font-family="sans-serif" font-size="13">  
<text x="40" y="25">Browsing: gaps g1, g2, g3 … all different</text>  
<text x="40" y="105">Periodic channel: g1 ≈ g2 ≈ g3 … (one narrow band)</text>  
<text x="40" y="170">time → (schematic only, not data from the pcap)</text>  
</g>  
</svg>

**Abstract invariant.** Encryption hides *content*. It does not hide *when*, *how much*, or *who the server claims to be*. Each of these is evidence for a hypothesis about **behavior**, and none of them is evidence about **intent or content**.

```mermaid
flowchart TD
  A[Server and port from alert or conv table] --> B{Frames matching tls above 0?}
  B -- no --> C[Not TLS: run first-bytes check, re-triage]
  B -- yes --> D[View 1: per-connection bytes, both directions]
  D --> E[View 2: gaps between connection starts]
  E --> F[View 3: SNI plus certificate fields]
  F --> G{Pattern in at least one view?}
  G -- no, after 3 views --> H[Mark stream unresolved, move on]
  G -- yes --> I[Write hypothesis with numbers, claim no content]
```

### Worked -> Faded Practice + Misconception Repair

**Timebox: 15 min total for a novice.** Re-triage trigger: if no pattern emerges from the 3 views, mark the stream **unresolved** and move on. Do not start decrypting.

**Step 0 (2 min). Preserve the evidence.** You hash first and keep the file read-only so your numbers stay reproducible.

```bash
# Base: Kali rolling / Debian (pinned capture lab) | pkg: unzip, coreutils
# Record your version: tshark --version | head -1
unzip 2026-10-01-traffic-analysis-exercise.pcap.zip   # prompts for the password from the site's "about" page
sha256sum *.pcap | tee evidence.sha256
chmod a-w *.pcap
# Output shape: <64-hex-digest>  <name>.pcap
```

**Step 1 (2 min). Check it really is TLS.** An alert that says "port 443" only tells you the port. A custom protocol can also use 443.

```bash
P=$(ls *.pcap); S=195.63.128.106   # copy S from the page; confirm in the conv table
tshark -r "$P'' -Y ''ip.addr==$S && tcp.port==443" | wc -l   # frames on the flow
tshark -r "$P'' -Y ''ip.addr==$S && tls"            | wc -l   # frames dissected as TLS
# Output shape: two integers <N_all> and <N_tls>
```

Decision: if `N_tls` is 0 or far below `N_all`, this is not a clean TLS flow. Stop, do the first-bytes check from ch03, and re-triage. If the numbers are close, continue.

**Step 2 (6 min). Three views, scripted so it is repeatable.**

```bash
# beacon_view.sh — read-only. pkg: tshark, gawk/mawk (both fine), coreutils
#!/usr/bin/env bash
set -eu
pcap=$1; ip=$2
echo "== VIEW 1: conversations with $ip (size pattern) =="
tshark -r "$pcap'' -q -z ''conv,tcp,ip.addr==$ip"
echo "== VIEW 2: gaps between new connections, seconds, rounded (count gap) =="
tshark -r "$pcap'' -Y ''ip.dst==$ip && tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e frame.time_epoch \
| awk 'NR>1{printf "%d\n", ($1-prev)+0.5} {prev=$1}' | sort -n | uniq -c | sort -rn | head
echo "== VIEW 2b: fallback, gaps between client data packets (one long connection) =="
tshark -r "$pcap'' -Y ''ip.dst==$ip && tcp.len>0" -T fields -e frame.time_epoch \
| awk 'NR>1{printf "%d\n", ($1-prev)+0.5} {prev=$1}' | sort -n | uniq -c | sort -rn | head
echo "== VIEW 3a: SNI requested =="
tshark -r "$pcap'' -Y ''ip.addr==$ip && tls.handshake.type==1" \
  -T fields -e tls.handshake.extensions_server_name | sort | uniq -c
echo "== VIEW 3b: certificate fields (TLS 1.2 or earlier only) =="
tshark -r "$pcap'' -Y ''ip.addr==$ip && tls.handshake.type==11" -V \
| grep -E 'id-at-|utcTime|generalTime|dNSName' | sort | uniq -c | head -n 20
```

Run it with `bash beacon_view.sh "$P'' ''$S"`. The output shape is:

- **View 1:** one row per TCP stream, with frames and bytes each way plus start time and duration. Column layout varies by tshark version, so read the header line.
- **View 2:** rows of `<count> <gap_seconds>`.
- **View 3:** `<count> <SNI>`, then subject, issuer and validity lines. The grep patterns match tshark's `-V` text. [Unverified] on your version, so confirm once by reading `-V` output for one packet.

| What you read | Reading | Why |
| --- | --- | --- |
| Many short streams, near-equal bytes each way (View 1) | Scripted, repeated exchange | A person's pages vary in size. A fixed routine does not |
| One gap value holds most of the count (View 2) | Timer-driven | Humans do not click on a clock |
| Gaps spread in a band, not a point | Possibly a timer with jitter | Some tools add random delay on purpose |
| No cert lines, SNI still present | Likely TLS 1.3 | TLS 1.3 encrypts the certificate. The ClientHello stays readable |

**Alternatives rejected, and why.**

- Follow-stream ASCII shows only ciphertext.
- Object export finds no HTTP objects inside TLS.
- Decryption needs a key. A pcap does not contain one.
- The alert's label is a vendor's claim, so you test it and do not copy it.

**Step 3 (faded).**

> [!question]  
> Your View 3 shows SNI = `A`, but the certificate's DNS-name list (`dNSName`) does not contain `A`. Which of these are justified? (i) "The server is malicious." (ii) "The server presented a certificate not issued for the name the client asked for, which is worth recording." (iii) "Cannot tell from this alone whether it is a misconfiguration, a default certificate, or deliberate."

> [!check]- Answer & Why  
> (ii) and (iii) are justified. (i) is not. A mismatch is an observation about identity evidence. Misconfigured servers and shared-hosting default certificates produce it, so it does not establish intent. Record it as one line of evidence and move on to the next view.

**Wrong hypothesis to kill: "a regular interval proves malware."** Reproduce a benign timer in the lab to see that the same regularity appears without malware:

```bash
# Base: Kali rolling / Debian | pkg: tcpdump, curl (record: curl --version | head -1)
IP=$(getent ahostsv4 www.debian.org | awk 'NR==1{print $1}')
sudo timeout 300 tcpdump -i any -w /tmp/benign_periodic.pcap "tcp port 443 and host $IP" &
sleep 2
for i in $(seq 1 8); do
  curl -4 -s -o /dev/null --resolve www.debian.org:443:$IP https://www.debian.org/
  sleep 30
done
sudo kill %1 2>/dev/null; wait; sudo chmod a+r /tmp/benign_periodic.pcap
bash beacon_view.sh /tmp/benign_periodic.pcap "$IP"
# Output shape: View 2 count concentrated at one gap near 30 to 31.
# [Inference]: gap is 30 s plus curl runtime. If the server negotiates TLS 1.3, View 3b is empty.
```

Same regularity, no malware. Legitimate software update checks and monitoring agents behave the same way. **Regularity is a reason to look closer. It is not a verdict.**

**Second misconception: "a valid certificate means safe traffic."** A certificate says which name the server claims and which issuer vouched for it. Issuers such as Let's Encrypt hand out valid certificates to anyone who controls a domain, so a C2 server can have one. The certificate says nothing about what the client and server exchange.

**Step 4 (3 min). Write the verdict.**

> Hypothesis: the flow to `<ip>:443` looks like `<browsing | a periodic channel>`.  
> Evidence: `<N>` connections over `<T>` s; gaps cluster at `<g ± spread>`; bytes out about `<A>`, in about `<B>` per connection (`<spread>`); SNI `<name>`; certificate subject `<…>`, issuer `<…>`, valid `<from–to>` or "not visible (TLS 1.3)".  
> Not claimed: content, malware family, intent.

Only now open the answers PDF and compare.

### Exit Check (Production & Transfer)

> [!question]  
> **(a) Causal.** Explain why gaps and per-connection sizes can be read from an encrypted flow, while "what was sent" cannot. Name what each needs from the packets.  
> **(b) Transfer.** You rerun the benign loop with `sleep $((20 + RANDOM % 21))` (a random 20 to 40 s). Predict what View 2 looks like, and say what you would change so the "regular" signal is still visible.  
> **(c) Transfer.** A new capture negotiates TLS 1.3 for every flow. Which of the three views still work, and which hypothesis wording does that force?

> [!check]- Answer & Why  
> **(a)** Gaps need only packet timestamps and the SYN flag. Sizes need only frame lengths. Both are outside the encrypted record. Content lives inside it, so without a key you cannot read it.  
> **(b)** Gaps now fall across about 20 to 40 s. Each rounded value appears about once, so the stack count looks flat and "irregular". Bin the gaps (for example to 10 s) and the band is visible. This is also why jitter does not make the hypothesis unsupportable. It only means you must look for a band and not for a single value.  
> **(c)** Views 1 and 2 work, and View 3a (SNI) works because the ClientHello is plaintext. View 3b (certificate) is empty, because TLS 1.3 encrypts the certificate. You must word the hypothesis as "identity evidence not visible", not "no certificate".

### Retention Anchors

**Core primitives**

- Gap $g_i = t_{i+1} - t_i$ between connection starts, stack-counted after rounding.
- Per-connection bytes each direction, from the conversation table.
- SNI (requested name), certificate subject/issuer/validity/DNS names (claimed identity).

**Causal edges**

- Encryption hides content, so only timing, size and identity claims remain evidence.
- Timer-driven software produces narrow gap bands, so a narrow band is a reason to look closer.
- A legitimate timer produces the same band, so regularity alone never proves malware.
- A valid certificate proves the name and issuer, not the payload.

**Boundary conditions**

- TLS 1.3 hides the certificate. SNI stays visible unless the client hides it.
- Jitter widens the band. SYN retransmissions create spurious short gaps near 1 s.
- Zero `tls` hits on port 443 means it is not TLS, so re-triage.
- No pattern after 3 views means mark it unresolved and move on at 15 minutes.

**Chapter-end timed drill (preview, ch05.it04):** from memory, write the display filter that isolates the flow's ClientHellos and the loop that prints rounded connection gaps, against a clock.
