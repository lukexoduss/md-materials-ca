## Chapter 7 Synthesis: Scripting the Extraction So It Is Repeatable

This chapter is one idea in five forms: **an extraction is only finished when someone else can rerun it on a different capture and get a result they can verify.** Each unit adds one thing the previous one lacked: a stable pipeline, per-packet logic, stream order, a CLI with refusals, and speed under time pressure.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Know which field carries the data<br/>ch02.it03 engine"] --> B["tshark -Y + -T fields -e<br/>pinned version, -n, LC_ALL=C"]
    B --> C{"Need branching<br/>per packet?"}
    C -- "No" --> D["Shell pipeline with set -o pipefail"]
    C -- "Yes" --> E["Scapy with layer guards<br/>if X not in pkt: continue"]
    E --> F["Print total and handled counts"]
    F --> G["Second number: tshark -Y ... | wc -l"]
    G -- "counts disagree" --> H["Suspect truncated packets"]
    E --> I["Packet objects feed stream reassembly<br/>ch07.it03"]
    I --> J["Offset = raw seq - ISN+1 mod 2^32<br/>one list per sender"]
    J --> K["Hash output vs tshark oracle"]
    K -- "mismatch" --> L["Check tcp.analysis.flags<br/>BEFORE editing code"]
    K -- "match" --> M["Extractor CLI: pcap in, artifact + hash out"]
    D --> M
    M --> N["Assertions before the write<br/>input hash, row count, format, magic bytes"]
    N -- "pass" --> O["Exit 0: artifact written"]
    N -- "capture problem" --> P["Exit 2: re-triage the capture"]
    N -- "extractor problem" --> Q["Exit 3: fix extractor or expected kind"]
    O --> R["Second capture test: one pass, one fail"]
    R --> S["Timed blank-file drill<br/>ch07.it05"]
    S --> T["Capstone ch08.it01"]
```

How to read it: the counts and hashes (input check, row count, output check, tshark `wc -l`, oracle hash) are the repeated verification layer. The exit codes are how the verification turns into a decision someone else can act on.

### Side-by-Side Discrimination Table

| Confusable pair | Choose A when… | Choose B when… | What goes wrong if you mix them up |
| --- | --- | --- | --- |
| **tshark `-T fields`** vs **Scapy** | You know the field and the job is "filter, extract, count" | You need an `if` per packet or state across packets | A long shell pipeline becomes unreadable and untestable; or Scapy is used where one `tshark` line would be byte-stable |
| **`UDP in pkt`** vs **`pkt[UDP]`** | Checking whether a layer exists (returns `True`/`False`, never raises) | Reading fields *after* the guard has passed | `pkt[UDP]` on a packet without UDP raises `IndexError: Layer [X] not found` |
| **Layer guard + `continue`** vs **`try/except`** | You want a skipped packet to be a counted, deliberate decision | Almost never for this error | `except Exception: pass` hides typos as "no data"; a guard without `continue` crashes on the next line |
| **`PcapReader`** vs **`rdpcap`** | Unknown or large capture (streams packets one at a time) | Small file you must index or loop over repeatedly | `rdpcap` on a big file loads everything into memory |
| **Raw seq** vs **relative seq** | Doing arithmetic in code: raw numbers are what is inside the packet | Reading Wireshark's display | Relative numbers exist only at display time; mixing them gives offsets that are off by ISN + 1 |
| **Reassembled stream** vs **`tshark -e tcp.payload`** | You want the bytes the application received | Never as an oracle: it still contains retransmissions | A "matching" hash against a contaminated oracle proves nothing |
| **Capture order** vs **sequence-offset order** | Never for reassembly | Always: order by offset, one list per sender | Concatenating in capture order was the killed hypothesis |
| **TCP-layer payload** vs **payload trimmed by `ip.len`** | Never when the frame may be padded | Always for short packets | Ethernet padding enters the artifact as fake data |
| **Exit 2** vs **exit 3** | The *capture* is the problem (wrong kind of traffic, truncation, gaps): re-triage it | The *extractor or expected kind* is the problem: fix the code or the assumption | Patching code when the capture was the issue, or the reverse |
| **"Printable ratio passed"** vs **"flag format matched"** | Shape check only | The real content check | A passing shape check is mistaken for verification |
| **Header-field extraction** vs **payload extraction** | Payloads are constant but a header value varies | Payload bytes themselves differ | Reading the wrong place returns identical junk |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The silent cron job.** A teammate's nightly script is `tshark -r cap.pcap -n -Y "dns" -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head > out.txt`. One night the capture file was missing, and the next morning `out.txt` was empty. The shell said the job succeeded. (a) Explain why. (b) List the three checks the pipeline needs. (c) Later they compare `out.txt`'s hash to one made with `awk`, and it differs even though the lines look identical. What do you check first?

> [!check]- Answer & Why  
> **(a)** In a pipeline, the shell reports the exit status of the *last* command only. `head` succeeded on empty input, so the failure of `tshark` is invisible. "Exit 0 with zero rows" is a success to the shell. The fix is `set -o pipefail`, plus checking the data.
>
> **(b)** An **input check** (hash the pcap and compare it to the expected value, which would have caught the missing file), a **data check** (row count above zero, or equal to an expected count), and an **output check** (the format is what you expect).
>
> **(c)** Trailing newline. `print` and `awk END` add a newline, so two tools can produce different bytes from the same lines. Also confirm the same pinned tshark version, `-n`, and `LC_ALL=C`, since those are what make output byte-identical.

> [!question]  
> **Problem 2: The guard that skips everything.** Your Scapy script crashes with `IndexError: Layer [DNS] not found`. You add `if UDP not in pkt: continue` above the line `pkt[DNS].qd.qname`. It stops crashing, but now prints `total: 12000, handled: 0`. Meanwhile `tshark -Y dns | wc -l` prints 340. (a) Why did the crash persist or shift, and what was the first guard missing? (b) What should you suspect for the zero? (c) Why is it a good thing that you printed two numbers?

> [!check]- Answer & Why  
> **(a)** UDP present does not imply DNS present. Every deeper layer needs its own guard, so you also need `if DNS not in pkt: continue` before the `pkt[DNS]` access. Don't use `try/except` for this.
>
> **(b)** Truncated packets (captured length below original length), a wrong guard condition, or a typo in the layer name. Compare with the `tshark` count: 340 matching packets exist, so your script is skipping packets it should handle. Checking captured length against original length is the first thing to try.
>
> **(c)** The two numbers (`total` and handled) show immediately that the guard skips everything, and `tshark ... | wc -l` gives an independent second number. Without them, an empty output looks like "this capture has no DNS."

> [!question]  
> **Problem 3: Wraparound and the bad oracle.** A TCP sender's ISN is `4294967000`. One data segment carries a raw sequence number of `100`. (a) What is its offset into the stream? (b) Your reassembled output hash does not match your oracle's, which you built from `tshark -e tcp.payload` concatenated in order. The stream has retransmissions. Which of your two outputs is more likely wrong, and what do you check *before* editing code?

> [!check]- Answer & Why  
> **(a)** Offset = raw seq − (ISN + 1), modulo 2³². ISN + 1 = 4294967001, so 100 − 4294967001 = −4294966901, and adding 2³² (4294967296) gives **395**. The sequence number wrapped past 2³², which is why the modulo matters. Offset 0 corresponds to Wireshark's relative seq 1.
>
> **(b)** The **oracle** is the suspect: `tshark -e tcp.payload` still includes retransmitted segments, so it is not a clean reference. Before editing code, check `tcp.analysis.flags` on that stream to see retransmissions, out-of-order segments, or gaps. Remember also the rule of thumb: after two failed fixes, stop and re-triage rather than keep patching.

> [!question]  
> **Problem 4: The drill that "worked yesterday."** In a timed blank-file drill, every payload is the same constant byte string, but the IP ID field varies. Last time `id % 1000` produced the right ASCII. This time the output looks like readable text but the hash does not match the expected one. At minute 10 you still have nothing saved. (a) What is the extraction target? (b) In what order do you debug the mismatch? (c) What do you do at minute 10? (d) What do you hash?

> [!check]- Answer & Why  
> **(a)** The header field, not the payload: constant payloads plus a varying header value means extract the header field.
>
> **(b)** Markers, then newline, then order, in that sequence. Correct-looking text with a wrong hash usually means start/end markers were included or dropped, a trailing newline differs, or segments were ordered wrongly. And `% 1000` is not a general rule: it fit one capture. Derive the decoding from the data, or write it into `Assumes:`.
>
> **(c)** Switch to the tshark fallback and write a one-line note of the blocked step.
>
> **(d)** Hash the bytes you saved to disk, not the text you printed (printing adds a newline). "It printed a flag" is not verification. Read endpoints from your own capture rather than copying them from notes.

### Novel Transfer Challenge

> [!question]  
> A teammate hands you three captures from three different machines, and says the data is hidden in **ICMP echo requests**: each one carries a few bytes in its data field and a 16-bit sequence number in the ICMP header. You have never seen this protocol used this way in this course. One capture has duplicated packets, one was captured with a small snap length so packets are cut short, and one is clean. You must deliver a script a colleague can run on all three, plus a hash for each result.
>
> Design the extractor: (1) tool choice, (2) how you order and de-duplicate the data, (3) what you assert before writing a file, (4) which exit codes do what and which capture triggers which, and (5) how you decide the script is done.

> [!check]- Answer & Why  
> **(1) Tool choice.** You know the field (ICMP data plus the sequence number), but you need per-packet logic (order, de-duplicate, trim), so use **Scapy with layer guards**, reading with `PcapReader` since the sizes are unknown: `if ICMP not in pkt: continue`, then guard the data layer too. Use `tshark -Y icmp.type==8 | wc -l` as an independent second count, and print `total` and handled.
>
> **(2) Order and de-duplication.** This is the stream-reassembly idea transferred. There is no TCP ISN here, so the ordering key is the ICMP sequence number, which is *derived from the data*, not copied from one capture. Keep **one list per sender** (do not mix different sources), order by sequence number, skip a packet only if its sequence number was already taken (the analog of "skip only if all bytes were already seen"), and handle the 16-bit wraparound with the same modulo thinking (2¹⁶ instead of 2³²). Trim data by the IP length so Ethernet padding does not become fake data.
>
> **(3) Assertions before the write.** Input check (hash the pcap), data check (packet count above zero and matching the second tshark count), gap check (the sequence has no holes after de-duplication), a check that captured length equals original length for the packets you use, and an output check (printable ratio **and** the expected flag or magic-byte format, because the ratio alone only proves shape).
>
> **(4) Exit codes.** Exit 0 only if everything passed, and nothing is written otherwise. The **snap-length capture** should trigger **exit 2**: the capture is the problem (the data was never recorded), so re-triage it and ask for a new capture rather than patching code. A failing format or expected-kind check that traces to the extractor's own assumption is **exit 3**. The duplicated capture should *pass*, because de-duplication is the extractor's job; the clean one passes trivially, which proves nothing alone.
>
> **(5) Done means:** run on at least two captures, one that should pass (the duplicated one is the interesting one) and one that should fail (the snap-length one), and see both behave as designed. Then hash the saved bytes, not the printed text. If the script only works on one pcap, re-triage rather than keep tuning. A clean capture matching on the first try is not proof the method works.

### Retention Cues for This Chapter

- Every artifact needs three checks: input hash, row or packet count, output format.
- A refusal (exit 2 or 3) is information: read it before changing anything.
- Next: re-run the blank-file drill on a fresh day without notes and compare your blocker note, then move on to ch08.it01 (Signature-to-technique decision table).
