## Reassembly and following a stream

### Advance Organizer

**Goal:** Pull one TCP stream's bytes out of a capture in both directions, explain why a message that spans several packets only reads correctly after reassembly, and turn the steps into a script you can rerun.

**Prerequisites (one-line refreshers):**

- *ch03.it01:* a TCP stream is one conversation, identified by its 4-tuple (source IP, source port, destination IP, destination port). `tcp.stream eq N` selects it, and SYN, SYN-ACK, ACK open it.
- *ch02.it03:* `tshark -T fields -e ... | sort | uniq -c` counts values, and a rare value is a signal.

**New terms, defined once:**

- **Segment:** the chunk of application data one TCP packet carries. TCP cuts a long message into segments because each packet has a size limit (about 1,460 data bytes on typical Ethernet).
- **Reassembly:** putting the segments back in order, by sequence number, into the original byte sequence.
- **Retransmission:** the sender sends the same bytes again because it did not see an acknowledgement in time. The capture then holds duplicate copies.
- **Out-of-order:** a segment with a higher sequence number arrived before one with a lower number.

**Use this procedure when** triage (`-z io,phs`, `-z conv,tcp`) points at one stream and you need its contents.

**Authoring honesty note.** The authoring environment had no network and no copy of the pcap, so I could not run the commands below. I have not pasted any tool output, because pasting output I did not observe would be fabrication. Facts I recall but did not observe are tagged `[Unverified]`. Where the unit says "record", you paste your own observed output into your lab notes. That record is the artifact.

**Artifact:** the retired picoCTF challenge **"Wireshark doo dooo do doo..."** (forensics, picoGym archive). The writeups I recall name the file `shark1.pcapng` `[Unverified]`.

**Environment:** Kali (`kali-rolling`) or Debian 12 from the pinned capture lab, with packages `tshark`, `xxd` and `python3`. Record `tshark --version` in your notes. Everything used here is free.

**Timebox:** 20 minutes for a novice. **Stop and re-triage if** the followed text is garbled. Check the direction, then ask whether the bytes are compressed or encrypted (they look random, not like text), before you edit your filter.

---

> [!question] Entry Prediction  
> A stream carries a 3,000-byte message. A teammate runs `tshark -r cap.pcapng -Y 'frame contains "secret phrase"'` and gets zero hits, so they conclude the phrase is not in the capture. Give **two different reasons** this conclusion could be wrong.
>
> > [!check]- Answer & Why
> >
> > 1. **Segment boundary:** 3,000 bytes cannot fit in one packet, so TCP sends at least 3 segments. If the phrase straddles a boundary, half of it is in one frame and half in the next. `frame contains` tests one frame at a time, so neither frame contains the whole phrase.
> > 2. **Transformed bytes:** the text may be stored in a different form (shifted letters, Base64, compressed), so the search string never appears literally. The hit count is zero even though the information is there.
> >
> > The false belief behind both is "one packet is one message". A packet is a transport unit chosen by TCP. A message is whatever the application sent.

---

### Conceptual Why + Worked Example

#### Why reassembly works

TCP numbers every **byte**, not every packet (the sequence numbers you met in ch03.it01). A segment says "my first data byte is number $s$, and I carry $L$ bytes". The next in-order segment must start at $s + L$. A reader can therefore rebuild the stream by sorting segments by $s$ and skipping any whose bytes it already has.

```mermaid
flowchart LR
  A["Frame 12<br/>seq 1, len 1460<br/>'...The flag is cv'"] --> R
  B["Frame 14<br/>seq 1461, len 1460<br/>'pbPGS{...'"] --> R
  C["Frame 15<br/>seq 1461, len 1460<br/>retransmission (same bytes)"] -. "dropped: bytes already held" .-> R
  R["Reassembly:<br/>sort by seq, drop duplicates"] --> S["Stream bytes, one direction:<br/>'...The flag is cvpbPGS{...'"]
```

The frame numbers, lengths and text in the diagram are **illustrative, not captured**. The point is the mechanism: a phrase split between frames 12 and 14 exists only in the reassembled stream. This is why per-packet grep is rejected here: it breaks exactly when a string crosses a segment boundary.

`tshark -z follow,tcp,<mode>,N` performs this reassembly and prints stream `N`. For `<mode>` we use:

- `ascii`, to read the stream. Non-printable bytes are shown as dots, so it **loses data**.
- `raw`, to extract the stream. It prints exact bytes as hex digits, which `xxd -r -p` or `bytes.fromhex` turns back into the original file or text.

#### Worked example, step by step

**Step 1: Hash the evidence (read-only rule).**

```bash
sha256sum shark1.pcapng | tee shark1.sha256
```

Rationale: you must be able to prove later that the evidence did not change. Record the observed hash. I did not observe one, so none is printed here.

**Step 2: Triage to find the stream (not by trusting a remembered index).**

```bash
tshark -r shark1.pcapng -q -z io,phs
tshark -r shark1.pcapng -q -z conv,tcp
```

Rationale: the protocol hierarchy says what the traffic is, and the conversation table gives each stream's index and byte counts. The writeups I recall put the interesting stream near index 5 `[Unverified]`. Your table decides. Pick the stream that is an outlier by the ch02 heuristics (rare, or carrying data when its neighbours are empty), and write your one-sentence verdict.

**Step 3: Read it.** Substitute your stream number for `N`.

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,N | less
```

Rationale: `-q` suppresses the per-packet listing so only the follow report prints. The header shows `Node 0` and `Node 1`, the two endpoints. Data from `Node 1` is printed tab-indented, so you can tell directions apart `[Unverified: format recalled from the tshark manual; confirm on your version]`.

**Step 4: Decide what you are looking at.** The writeups I recall describe a sentence whose letters look like gibberish but have English word shapes (short words like "vf") `[Unverified]`. Your decision rule:

- If the text is readable, go to validation.
- If it looks like English with the letters swapped, suspect a letter-shift cipher. You can test that cheaply, as in Step 5.
- If it is random-looking bytes, stop. That is the re-triage trigger (compressed or encrypted).

**Step 5: Script the extraction (repeatable).**

```bash
cat > follow_extract.sh <<'EOF'
#!/usr/bin/env bash
# usage: ./follow_extract.sh CAPTURE STREAM_INDEX
set -euo pipefail
pcap=$1; n=$2
tshark -r "$pcap'' -q -z ''follow,tcp,raw,$n" > "s$n.follow.txt"
python3 - "$n" <<'PY'
import sys
n = sys.argv[1]
node0 = node1 = ""
for line in open(f"s{n}.follow.txt"):
    if line.startswith(("=", "Follow", "Filter", "Node")):
        continue                      # report header/footer, not data
    if line.startswith("\t"):
        node1 += line.strip()         # tab-indented = Node 1's bytes
    else:
        node0 += line.strip()         # unindented = Node 0's bytes
open(f"s{n}.node0.bin", "wb").write(bytes.fromhex(node0))
open(f"s{n}.node1.bin", "wb").write(bytes.fromhex(node1))
print("node0 bytes:", len(node0)//2, " node1 bytes:", len(node1)//2)
PY
EOF
chmod +x follow_extract.sh && ./follow_extract.sh shark1.pcapng N
cat sN.node0.bin sN.node1.bin   # replace N with your stream number
```

Rationale: the script writes two binary files, one per direction. We never edit the hex by hand, and binary output means no printable-only loss. The script depends on the header and tab conventions from Step 3. If your tshark version differs, fix the parser and record the change.

**Step 6: Undo a letter shift and validate.**

```bash
python3 -c "import codecs,sys; print(codecs.decode(sys.stdin.read(),'rot13'))" < sN.node1.bin
```

ROT13 replaces each letter with the one 13 places later, so applying it twice returns the original. This is the challenge's own twist, not a new concept to master. It also explains the failed path: in ROT13, `picoCTF` becomes `cvpbPGS`, so `frame contains "picoCTF"` returns nothing **even on the correct stream**. `[Inference]` from the cipher definition. Confirm with your own hit counts. Then check the candidate against the flag format `picoCTF{...}` before you submit.

---

### Faded Example

Same technique, new question: **how do you prove the follow output is complete when the stream had retransmissions?**

Retransmissions have their own filter flags (`tcp.analysis.retransmission`, `tcp.analysis.out_of_order`). Fill the blanks, with `P` as the sender's port and `N` as your stream number.

```bash
# 1. How many data-carrying packets in this direction were flagged?
tshark -r shark1.pcapng -Y 'tcp.stream eq N && tcp.srcport == P && ____1____' | wc -l

# 2. Sum the data bytes of the NON-duplicated segments:
tshark -r shark1.pcapng -Y 'tcp.stream eq N && tcp.srcport == P && tcp.len > 0 && ____2____' \
  -T fields -e tcp.len | awk '{s+=$1} END {print s}'

# 3. Compare with the byte count your script printed for that direction.
```

> [!question] Fill blanks 1 and 2, and say what a mismatch would mean.
>
> > [!check]- Answer & Why  
> > **Blank 1:** `tcp.analysis.retransmission` (or `tcp.analysis.flags` for any anomaly). It counts how many packets are duplicate copies, so you know whether reassembly had to drop anything.  
> > **Blank 2:** `!tcp.analysis.retransmission`. Dropping the duplicates from the sum leaves each original byte counted once, which is exactly what reassembly produces.  
> > **If the numbers match,** every byte was reassembled once and none was invented. **If they differ,** suspect a gap (capture missed packets, or snaplen truncation from ch01) or an anomaly flag you did not exclude, such as `out_of_order`, which still carries needed data. Check both before trusting the stream. Whether follow skips retransmitted copies is `[Inference]` from how the dissector works. This test is how you check it on your capture.

---

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Next move |
| --- | --- | --- |
| Follow text is dots and symbols | You used `ascii` on binary data, or the data is compressed or encrypted | Redo with `raw`. If it is still random-looking, **stop and re-triage** (timebox rule) |
| Only one side's bytes appear | You read the wrong node, or the other side sent nothing | Print both node files, and check `Node 0/1` against the SYN direction |
| Byte count lower than the sum of `tcp.len` | Gap in the capture (lost or truncated packets) | Compare captured vs original length (ch01 snaplen) |
| Wrong stream | You trusted a remembered index | Return to `-z conv,tcp` and choose by evidence |
| Zero hits on a known format string | Text transformed (shifted, encoded) | Search a transformed needle (`cvpbPGS`), or decode first |

**Failed path to practice (misconception test).** Pick a multi-segment stream (the largest in your conversation table). List its segments with `tshark -r shark1.pcapng -Y 'tcp.stream eq N && tcp.len>0' -T fields -e frame.number -e tcp.len`. Choose two adjacent characters that straddle the first segment boundary. Run `frame contains` on that pair, then search the followed output. If the stream fits in one segment per direction, this demonstration cannot work on it. Use another stream, and record which one you used.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timed, 5 min, no notes)  
> Given `cap.pcapng` and the knowledge that stream `7` holds the evidence, write from memory: (a) the command that prints stream 7 as readable text, (b) the command that extracts both directions as exact bytes into a file, and (c) the check that proves your extraction is complete.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r cap.pcapng -q -z follow,tcp,ascii,7`  
> > (b) `tshark -r cap.pcapng -q -z follow,tcp,raw,7`, then convert the hex to bytes (`xxd -r -p`, or `bytes.fromhex` in a script like `follow_extract.sh`).  
> > (c) Sum `tcp.len` over non-retransmitted data packets per direction and compare with your extracted byte counts.  
> > Why each: `ascii` is for reading and `raw` is for evidence, because the ASCII view silently loses non-printable bytes. The byte-count comparison is the only check that does not rely on your eyes.

> [!question] Transfer  
> On another capture, `follow,tcp,ascii` shows a short readable header and then thousands of dots and random symbols. Your timer reads 15 of 20 minutes. What do you do, and what do you not do?
>
> > [!check]- Answer & Why  
> > **Do:** switch to `raw`, extract the binary, and record that the body is not plain text, then **stop and re-triage**. Your stop trigger says garbled output means check direction, then compression or encryption, before editing filters.  
> > **Do not:** keep rewriting display filters or hand-editing hex. The bytes are probably fine and your interpretation is what is missing. Identifying binary content is covered in later units, so for now the correct output is a written note, not a guess.

---

### Retention Anchors

**Decision triggers**

- A string must span packets, or per-packet filters give zero hits → follow the stream.
- Reading → `ascii`. Evidence or binary → `raw`. Never edit evidence from the ASCII view.
- Output garbled → direction first, then encoding or encryption, then stop and re-triage.

**Invariants**

- TCP numbers bytes, so reassembly = sort by sequence number and drop duplicate bytes.
- A packet is a transport unit. A message is an application unit. They are not the same.
- Zero hits on `frame contains` means "not in a single frame in that form", not "not in the capture".

**Common error traps**

- Trusting a remembered stream index instead of the conversation table.
- Reading only one direction.
- Submitting a candidate flag without checking the `picoCTF{...}` format.
- Pasting output you did not observe into your notes. Record only what your terminal printed.

**Timed recall (end of unit):** with the pcap open and no notes, write the triage-to-follow command sequence, then the extraction script skeleton, in under 5 minutes.
