## Timed drill: find the stream, follow it, decode it

> [!warning] Verification status (read first)  
> The authoring sandbox had no `tshark`, no network and no copy of the capture, so **I did not run the tshark commands below.** Wherever an `Observed` line holds a value, it is quoted from a named public write-up. Wherever it says `RECORD`, you paste your own output; that is the point of a drill. Two things I did run: the decode arithmetic (the numbers in the Exit Check decode to the flag) and `bytes.fromhex("636f6e6e")`, which gives `b'conn'`. Write-ups disagree on shark on wire 1's stream index ("fifth", "sixth", `udp.stream eq 6`), so your own run has to confirm the index.

### Advance Organizer

**Goal.** From a cold capture, write down in 6 minutes what it is and which stream is the candidate. Then pull that stream's bytes and script the pull so you can repeat it.

**Refresher.** In ch03.it03 you ranked streams by bytes, duration and direction asymmetry, ran the first-bytes check, and treated UDP flows as pseudo-streams via `udp.stream`.

**Two new ideas (budget 2):**

- **Triage-to-extraction handoff.** Before you extract anything, you write an *evidence card*. It holds one stream index, the filter that picked it, that filter's hit count, and the stream's first bytes. The card is what makes the extraction a test of a hypothesis rather than a guess.
- **Unaided follow command.** You type `tshark -r FILE -q -z follow,udp,ascii,N` from memory (`tcp` for TCP).

**Artifact.** picoCTF 2019 "shark on wire 1" (Forensics, 150 pts), file `capture.pcap`, retired. One write-up reports 2317 packets, so check your `capinfos` count against that. Get it from the picoCTF practice gym, then run `sha256sum capture.pcap | tee evidence.sha256` and `chmod a-w capture.pcap`. I will not print a hash I have not computed, so your hash goes in your log. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/shark-on-a-wire-1)

**Timebox: 12 minutes.**

| Minutes | Do |
| --- | --- |
| 0–2 | hash, `capinfos`, `io,phs` |
| 2–4 | `conv,udp` and `conv,tcp` |
| 4–6 | state a hypothesis, test it with a filter hit count |
| **6** | **Checkpoint: the evidence card must exist.** |
| 6–9 | follow, then pull bytes |
| 9–12 | script it and validate |

**Stop and re-triage if:** at minute 6 you have no stream candidate. Go back to the ch01 triage tables and rerun the one-liner; do not keep scrolling.

> [!question] Entry Prediction  
> You have a cold UDP-heavy capture. You run `tshark -r capture.pcap -q -z follow,udp,ascii,0`, because "stream 0 is a fair sample." Separately, you run `-Y 'udp contains "picoCTF"'` and get zero hits. Does either result tell you the flag is absent?
>
> > [!check]- Answer & Why  
> > No to both.
> >
> > - **Stream 0 is one stream.** It samples nothing. The write-ups put the flag in a later stream (the fifth stream shows a repeated "pico" and the sixth gives the flag), with a decoy next to it (a fake flag in the 7th stream).
> > - **`contains` tests one frame at a time.** Write-ups report the flag sent one character per packet, so no single frame ever holds the string `picoCTF`. [Inference from those reports; your hit count in step 3 settles it.]
> >
> > The misconception here is that sampling a stream, or grepping one frame, can rule a payload out. Only a count over the right unit can: bytes of one stream, not text of one frame. [shark on wire 1 +2](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/shark-on-wire-1)

### Conceptual Why + Worked Example

**Why the handoff works.** `udp.stream` is a label the tool assigns to each flow in order of first appearance. A label is only an address, and it tells you nothing about content. So the sequence is: ranking or filtering produces a *hypothesis*, a hit count *tests* it, and follow *reads* the stream. The evidence card is the record that joins those steps. It is also what you inspect at minute 6.

```mermaid
flowchart TD
A["Cold pcap: hash, capinfos, io,phs, conv"] --> B{"Minute 6: candidate index written?"}
B -- no --> R["STOP: re-triage with ch01 tables"]
R --> A
B -- yes --> C["Hypothesis test: filter + hit count"]
C --> D["Evidence card: index, filter, count, first bytes"]
D --> E["Follow: -z follow,udp,ascii,N"]
E --> F{"Readable?"}
F -- yes --> G["Script: -T fields -e data.data + decode"]
F -- no --> H["Wrong stream or channel not in payload: check neighbors and header fields"]
H --> C
G --> V{"Reads sensibly and matches flag format?"}
V -- "no (decoy)" --> H
V -- yes --> S["Submit"]
```

**Worked example: shark on wire 1.** Every command block uses the pinned Debian/Kali lab image from ch01, with `tshark` from the `tshark` package (first log line: `tshark --version | head -1`).

**Step 0. Evidence hygiene and size.**

```bash
# Env: pinned Debian/Kali lab. Pkg: wireshark-common (capinfos), tshark
sha256sum capture.pcap | tee evidence.sha256
capinfos capture.pcap
# Observed: RECORD hash. Packet count reported by one write-up: 2317
```

*Why:* the hash comes first, so the file is evidence before it is analysed. A packet count that differs from 2317 means you have a different file or version.

**Step 1. What is it?**

```bash
tshark -r capture.pcap -q -z io,phs
# Observed: RECORD. Two write-ups report using this, then narrowing to UDP.
```

*Trigger:* UDP dominating the hierarchy. *Rejected:* scrolling the packet list, which is the slow way to learn the same thing.

**Step 2. Which flows exist?**

```bash
tshark -r capture.pcap -q -z conv,udp
# Observed: RECORD each flow's 4-tuple, bytes, duration
```

*Rejected:* ranking by bytes alone. A flow that sends one byte per packet never looks big. Note the direction asymmetry: the flag bytes are reported as coming from one sender, 10.0.0.2. [github](https://onealmond.github.io/ctf/picoctf-2019/shark-on-wire1.html)

**Step 3. State a hypothesis, then test it with a count.**

Hypothesis: *some flows send exactly one payload byte per packet.* A UDP header is 8 bytes, so `udp.length == 9` means a 1-byte payload. That is the filter one write-up used (`udp.length == 9`). [github](https://robinva-uit.github.io/posts/SharkOnWire1)

```bash
tshark -r capture.pcap -Y 'udp.length == 9' -T fields -e udp.stream | sort -n | uniq -c
# Observed: RECORD (count, stream index) pairs.
# Reported indices, which the write-ups count differently: 5, 6, 7. Your output decides.
```

*Why this and not "largest stream":* the ranking now justifies a hypothesis you can falsify. If one index dominates, it goes on the card. If two do, you have a decoy; do not pick by size.

**Step 4. Fill the evidence card and follow.**

```bash
tshark -r capture.pcap -q -z follow,udp,ascii,N     # N = your index from step 3
# Observed: RECORD. Reported by write-ups: text in picoCTF{...} format
```

The card (copy it into your log):

```
FILE: capture.pcap  SHA256: <first 12 hex>
WHAT IT IS: <one sentence>
CANDIDATE: udp.stream eq N
WHY: <filter> -> <hit count>
FIRST BYTES: <hex> = <ascii>      (hint: 0x70)
REJECTED: stream 0, because <evidence>
```

### Faded Example

Steps 5–7 are yours to finish. Step 4 gave you a readable stream; now make it repeatable.

> [!question] Faded step  
> (a) Write the `tshark` command that prints, for only your stream, each packet's payload bytes as one hex string per line, with no packet summaries.  
> (b) Write a one-line shell pipeline *or* a short Python script that turns those hex lines into the raw bytes.  
> (c) State the two checks that decide the candidate is the real answer, not the decoy.
>
> > [!check]- Answer & Why  
> > **(a)**
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -Y 'udp.stream eq N' -T fields -e data.data
> > ```
> >
> > `-T fields -e` prints only the named field. `data.data` is the payload that no other protocol claimed. It is empty if some protocol dissected the payload, so see Boundary Conditions.
> >
> > **(b)**
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -Y 'udp.stream eq N' -T fields -e data.data | xxd -r -p; echo
> > ```
> >
> > (Package `xxd`.) Or in Python:
> >
> > 
> >
> > ```python
> > import subprocess, sys
> > pcap, idx = sys.argv[1], sys.argv[2]
> > out = subprocess.run(
> >     ["tshark", "-r", pcap, "-Y", f"udp.stream eq {idx}", "-T", "fields", "-e", "data.data"],
> >     capture_output=True, text=True, check=True).stdout
> > print(b"".join(bytes.fromhex(l.strip()) for l in out.splitlines() if l.strip()))
> > ```
> >
> > This is unexecuted against the real file; the hex-line parsing is plain `bytes.fromhex`. The step is order-sensitive: UDP has no sequence numbers, so you get capture order.
> >
> > **(c)** (1) The string matches `^picoCTF\{[^}]+\}$`, and (2) it *reads* as a deliberate flag. The decoy passes check 1: one write-up reports a format-valid fake that spells `N0t_a_fLag`. Run the same extraction on the neighbor indices and compare.
> >
> > The real flag, reported identically by five write-ups, is `picoCTF{StaT31355_636f6e6e}`. The tail `636f6e6e` is hex for `conn` (0x63 c, 0x6f o, 0x6e n, 0x6e n). One write-up warns the suffix may vary between versions, so submit what your own extraction gives. [github](https://onealmond.github.io/ctf/picoctf-2019/shark-on-wire1.html)[github](https://robinva-uit.github.io/posts/SharkOnWire1)

### Boundary Conditions & Failure Modes

| Failure | Evidence | Move |
| --- | --- | --- |
| `data.data` prints nothing | Some dissector claimed the payload | `tshark -r capture.pcap -V -Y 'frame.number==K'`, or `-x` for the bytes |
| Follow shows only noise | Wrong stream, or the data is not in the payload | Test neighbor indices. Then inspect header fields (Exit Check 2). |
| Index from a write-up does not match | Write-ups count "fifth"/"sixth" inconsistently | Never reuse an index across files or sources. Re-derive it. |
| Truncated capture | Captured length < original length (snaplen) | Reassembly is incomplete. State that limit in your verdict. |
| Two format-valid candidates | One is a decoy | Read both. Compare sender and destination. |
| No candidate at minute 6 | Evidence card empty | Re-triage using the ch01 tables. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] 1. Closed-book, 90 seconds  
> Without looking: write the tshark command that follows UDP stream 6 as ASCII with no packet lines, the filter for 1-byte UDP payloads, and the pipeline that counts which streams contain them.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -q -z follow,udp,ascii,6
> > tshark -r capture.pcap -Y 'udp.length == 9' -T fields -e udp.stream | sort -n | uniq -c
> > ```
> >
> > `-q` suppresses per-packet output, `-z follow,PROTO,MODE,N` selects the stream, and `udp.length == 9` is 8 header bytes plus 1 payload byte. `sort -n | uniq -c` stacks by stream so a rare or lone index stands out. If you needed the index looked up, the filter step is your gap.

> [!question] 2. Unassisted: a different hidden channel  
> picoCTF 2019 "shark on wire 2" (retired). Stream follows show only the words `start` and `end` and some red herrings. Using the same triage-then-test loop, write the filter and the script. Hint: the payload is not where the data is. *Steganography* means hiding data in a place not meant to carry it.
>
> > [!check]- Answer & Why  
> > Filter: `udp.port == 22`, as in the filter one write-up used. The `start` and `end` payloads are markers, so the data must be in headers. Destination port, length and checksum are constant or not easily forged, which leaves the **source port**.
> >
> > Write-ups agree each source port is in the 5000s and decodes as ASCII after subtracting 5000, skipping the 5000 markers. The two write-ups' scripts differ (`% 1000` vs `- 5000`) but agree on the range 5000–5127.
> >
> > 
> >
> > ```bash
> > tshark -r capture.pcap -Y 'udp.dstport == 22' -T fields -e udp.srcport
> > ```
> >
> > 
> >
> > ```python
> > ports = [int(x) for x in open("ports.txt").read().split()]
> > vals = [p - 5000 for p in ports if p != 5000]
> > assert all(32 <= v < 127 for v in vals)
> > print("".join(map(chr, vals)))
> > ```
> >
> > The numbers one write-up lists decode, when I ran them, to `picoCTF{p1LLf3r3d_data_v1a_st3g0}`. That agrees with the published flag. The `assert` is the validation: the decode is only believable if every value is printable ASCII. [johantannh.github.io +2](https://johantannh.github.io/picoctf2019-writeup/forensics)

> [!question] 3. Transfer: the two unseen Gym pcaps  
> Run the full 12-minute loop on Gym pcap A, then pcap B (each pinned and hashed). Fill one scoreboard row per file.
>
| File | sha256 (12 hex) | Verdict sentence | Index + filter + hit count | Minute-6 card? | Extracted | Total min |
| --- | --- | --- | --- | --- | --- | --- |
>
> > [!check]- Answer & Why  
> > Pass criteria: a one-sentence verdict by minute 6; one index backed by a filter *and a count* (not a guess); an extraction script that reruns from a clean shell and reproduces the same bytes. If you missed minute 6, mark the row "re-triage" and redo it; that response is the skill being trained. Your recorded answers are the key, because I cannot hold these files' contents here.

### Retention Anchors

**Decision triggers**

- Cold pcap → hash, `capinfos`, `io,phs`, `conv`, in that order.
- Many tiny same-size packets in one flow → test a one-byte-per-packet channel with `udp.length == N`.
- Payload reads as noise or markers → check header fields and neighbor streams before concluding "nothing".
- Minute 6 with no candidate → stop and re-triage.

**Invariants**

- Evidence card before extraction: index, filter, count, first bytes.
- A stream index is only an address, valid for one file in one tool run.
- UDP has no sequence numbers. Capture order is all you get, so say so.

**Error traps**

- Following stream 0 "as a sample."
- Searching a single frame for a string that is spread across many frames.
- Submitting the first format-valid string. Decoys pass the format check.
- Copying an index or hash from a write-up instead of re-deriving it.

Next: HTTP in captures (ch04.it01).
