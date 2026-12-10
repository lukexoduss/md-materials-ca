## Field extraction and stack-counting pipelines

### Advance Organizer

**Goal.** Turn "scroll and squint" into a repeatable pipeline. You print one field for every packet, count how often each value occurs, and read the *rare* values first. Then you script the extraction so someone else can rerun it.

**When it applies.** Triage (protocol hierarchy and conversation tables) says "lots of one protocol, no obvious stream." Here that protocol is UDP. A **field** is a named slot in a decoded packet, such as `udp.dstport` (the destination port). Fields were your filter vocabulary in ch02.it01. Now you print them instead of filtering on them.

**Refreshers.**

- *Display filter grammar (ch02.it01):* `-Y` takes the same `field operator value` grammar you already know, and a bare field name tests existence.
- *Python and bytes (ch00.it03):* you convert numbers to characters explicitly (`chr`, `int`) and never trust how something prints.

**Timebox (novice).** 20 minutes total. Spend 5 counting, 5 forming a hypothesis, and 10 scripting.

**Stop and re-triage if** the counts are flat (every value about equally common, no rare value). Then the signal is probably in the payload or in packet *ordering*, not in a header field. Go back to the three-table triage and inspect a sample frame with `-V` and `-x`.

**Artifact.** picoCTF 2019 "shark on wire 2" (Forensics, 300 pts, retired). The file is `capture.pcap`. Fetch it from the picoCTF archive, run `sha256sum capture.pcap`, and record the hash *before* analysis (read-only evidence).

**Provenance.**

- Facts about this capture come from public write-ups. I have not run the pcap in this authoring pass, so I print no output I did not derive.
- Where a result is *expected* rather than observed, it is labelled.
- Base image for all blocks: your pinned Debian/Kali capture lab.
- Packages: `tshark` (record `tshark --version | head -1`), `coreutils` (`sort`, `uniq`), and `python3` (standard library only). This replaces the `scapy` that the write-ups use.

> [!question] Entry Prediction  
> A capture contains UDP *and* some non-UDP frames. You run this:
>
> 
>
```bash
tshark -r capture.pcap -T fields -e udp.dstport | sort | uniq -c | sort -n | tail -3
```
>
> What kind of lines do you expect to see, and why is this the wrong way to hunt for an odd port?
>
> > [!check]- Answer & Why  
> > `sort -n` sorts ascending, so `tail -3` shows the three **most common** buckets. That is the boring, high-volume traffic. It also likely includes a **blank bucket**, because `-e` prints an empty line for every frame that lacks the field, which here means every non-UDP frame. Both mistakes come from the same belief, that the most frequent value is the interesting one. A hidden channel is usually small. Read the low-count end (`head`), and remove blanks with a `-Y` existence test.

### Conceptual Why + Worked Example

#### Concrete: a hand-typed toy

This toy list is typed by hand and is **not** from the pcap. Its output is deterministic coreutils behavior.

```bash
export LC_ALL=C          # fixes sort order so results repeat on every machine
printf '443\n443\n53\n443\n22\n53\n' | sort | uniq -c | sort -n
```

```
      1 22
      2 53
      3 443
```

`uniq -c` collapses only *adjacent* duplicate lines. Without the first `sort`, the same input gives `2 443`, `1 53`, `1 443`, `1 22`, `1 53`, which is wrong. The second `sort -n` orders the buckets by count. The odd port, 22, lands on top.

#### Representational: the pipeline

```mermaid
flowchart LR
  A["capture.pcap (read-only)"] -->|"tshark -r -Y -T fields -e FIELD"| B["one value per line, frame order"]
  B -->|"sort: put equal values side by side"| C["grouped lines"]
  C -->|"uniq -c: collapse neighbours, prefix count"| D["one line per distinct value"]
  D -->|"sort -n: order by count"| E["rare values at top"]
  B -.->|"decode from THIS copy: order intact"| F["decoder script"]
```

The dashed arrow matters. Counting destroys packet order, so the decoder must read the unsorted stream.

#### Abstract: the rule

This technique is called **stack counting**: group identical values, count them, and inspect the low counts first. Rare means either *few packets carry this value* or *the value does not belong here*. Here is why it beats the alternatives:

- Scrolling is rejected because it does not scale.
- Sampling `head -100` is rejected because rare packets can sit anywhere. One write-up reports that the "start" marker in this capture is frame 1104 [Unverified in this lab; you check it in step 3].
- The ch01 conversation table made this channel look like noise. A UDP conversation row is keyed on address *and port* pairs, so a changing source port becomes many one-packet rows. Counting the field instead makes the pattern visible.

#### Worked example, steps 1 to 3

**Step 1: count destination ports.** `-n` stops name resolution (22 stays 22, not "ssh"). The `-Y udp.dstport` existence test removes the blank bucket.

```bash
tshark -n -r capture.pcap -Y 'udp.dstport' -T fields -e udp.dstport \
| sort | uniq -c | sort -n | head -15
```

*Expected shape (not observed here):* lines of `<count> <port>`, rarest on top. Look for ports that are rare or out of place. UDP port 22 is out of place, because SSH conventionally runs over TCP. Public write-ups agree the interesting traffic goes to UDP 22. This capture also has decoy UDP chatter (red herrings), so the top of the *common* end is not where to look.

**Step 2: count the pair (source port, destination port) inside that channel.** `-E separator=/` sets the column separator, which defaults to a tab.

```bash
tshark -n -r capture.pcap -Y 'udp.dstport == 22' -T fields \
  -e udp.srcport -e udp.dstport -E separator=/ \
| sort | uniq -c | sort -n
```

*Expected, derived from the public write-ups, not observed:*

- Every row ends in `/22`.
- Source ports sit in a narrow band starting at 5000, with `5000/22` appearing at least twice (a start and an end marker).
- Rows like `5112/22`, `5105/22`, `5099/22` and `5111/22` exist.
- Per-character ports repeat at most 3 times. Count the flag's repeated characters and the maximum is 3, for `a`, `3` and `_`. [Inference: this assumes no other traffic uses those source ports.]

**Step 3: confirm the order and the first marker** (the frame-1104 claim from the write-up):

```bash
tshark -n -r capture.pcap -Y 'udp.dstport == 22' -T fields -e frame.number -e udp.srcport | head -3
```

*Expected per one write-up:* the first row is frame 1104 with source port 5000. Confirm it yourself.

### Worked example, steps 4 and 5

**Step 4: form the hypothesis.** The source ports sit in a band starting at 5000. If the last three digits are a character code, then 5112 is `chr(112)`:

```bash
python3 -c "print([chr(p-5000) for p in (5112,5105,5099,5111,5067,5084,5070,5123)])"
```

These codes come from the decoded list in one write-up. They spell `picoCTF{`, a valid flag prefix, so the hypothesis survives. A hypothesis that decodes to a recognizable prefix on the first eight characters is worth scripting.

**Step 5: script it.** Save as `extract.sh`:

```bash
#!/usr/bin/env bash
# Base image: pinned Debian/Kali lab. Needs: tshark, python3 (stdlib).
set -euo pipefail
tshark -n -r "$1" -Y 'udp.dstport == 22' -T fields -e udp.srcport \
| python3 -c '
import sys
print("".join(chr(int(l) - 5000) for l in sys.stdin if int(l) != 5000))' \
| grep -E '^picoCTF\{[^}]+\}$'
```

Run it with `./extract.sh capture.pcap`.

*Expected, per two independent public write-ups (not run by me):* `picoCTF{p1LLf3r3d_data_v1a_st3g0}`. The `grep` is your format check, and it exits non-zero if the candidate is not flag-shaped. The `!= 5000` guard skips the start and end markers.

**Rejected alternatives:**

- `scapy` is a heavier dependency for something `tshark` already does.
- `% 1000` also works, but it hides the real structure (offset 5000).
- Doing this by hand in the GUI is not repeatable.

### Faded Example

You have decided the channel is `udp.dstport == 22`. Fill in the blanks.

| Step | Your task |
| --- | --- |
| 1 | Complete: `tshark -n -r capture.pcap -Y '___' -T fields -e udp.srcport -e udp.dstport -E separator=/ | ___ | uniq -c | ___` |
| 2 | You see a tight band of source ports starting at 5000. State one hypothesis and the first thing you test. |
| 3 | You will feed a decoder. Do you give it the counted output or the plain `tshark` output? Why? |
| 4 | You forgot `-Y` in step 1. What is the first bucket you see, and what does it mean? |

> [!question] Fill in the table, then open the key
>
> > [!check]- Answer & Why
> >
> > 1. Filter `udp.dstport == 22`, then `sort`, then `sort -n`. `uniq -c` needs equal lines adjacent, so the first `sort` is mandatory. The final `sort -n` puts rare buckets on top.
> > 2. Hypothesis: the low three digits are an ASCII code, so subtract 5000 and apply `chr`. Test the first eight values. They should spell a plausible prefix such as `picoCTF{`.
> > 3. Give it the plain, unsorted output. Sorting scrambles packet order, so the decoded text would be scrambled too.
> > 4. A blank bucket with a large count. Every non-UDP frame prints an empty line for a missing field. A blank is the absence of a value, not a port, so filter it out with a bare `-Y udp.dstport`.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Fix or trigger |
| --- | --- | --- |
| Counts are flat (no rare values) | The signal is not in this field | Re-triage: look at payload bytes (`-x`) or at packet order |
| Field absent in some frames | Blank bucket, or `int('')` crashes your script | `-Y 'field'` existence test |
| `-E header=y` in a pipeline | The header text becomes a bucket (count 1) and breaks `int()` | Use `header=y` only when reading by eye |
| Field occurs twice in a frame (e.g. a UDP header quoted inside an ICMP error) | Output like `22,5000` | `-E occurrence=f` takes the first occurrence |
| High-cardinality field (ephemeral source ports, timestamps) | Every value is rare, so rare stops being a signal | Count the low-cardinality field first, then look at the *shape*, such as a narrow band |
| Offset hard-coded (`5000`) | Wrong on any other capture | Test on the first few characters before trusting it |

**Wrong hypothesis, killed.** "The most frequent value is the interesting one." The flag-channel source ports each occur only a handful of times. Only the sorted low end shows them.

**Wrong hypothesis, second form.** "`-e` prints only packets that have the field." It prints one line per frame, blank when the field is missing. Use `-Y` to select.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted, from memory)  
> You get a fresh UDP-heavy pcap and have 20 minutes. Write one pipeline that shows the ten rarest UDP destination ports with counts and no blank bucket. Then state your re-triage trigger in one sentence.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > tshark -n -r cap.pcap -Y 'udp.dstport' -T fields -e udp.dstport | sort | uniq -c | sort -n | head -10
> > ```
> >
> > `-Y udp.dstport` removes frames with no UDP, so no blank bucket. `sort` groups, `uniq -c` counts, `sort -n` puts rare values first, and `head -10` keeps the rare end. Trigger: if the counts are flat, stop. The signal is in the payload or the ordering, so return to triage rather than spending the rest of the box on more fields.

> [!question] Transfer (novel case)  
> In the retired picoCTF 2019 "shark on wire 1", one public write-up reports flag fragments in UDP packets whose payload is **1 byte**, mixed with decoy packets. Which field would you count, which value is your lead, and what must you *not* do with the counted output?
>
> > [!check]- Answer & Why  
> > Count `udp.length`, which covers the 8-byte UDP header plus the payload. A 1-byte payload gives 9, and the write-up names `udp.length == 9`. The sorted low end should expose it [Unverified: confirm the bucket and its count in your copy]. Inspect those frames with `-V` and `-x` to see the payload. Do not decode in counted order, because counting discards packet order. Recovering the data in the right order is later material, so stop at the lead for now.

### Retention Anchors

- **Decision trigger:** "lots of one protocol, no stream stands out" means stack-count a low-cardinality field.
- **Pipeline:** `tshark -n -r F -Y 'field' -T fields -e field | sort | uniq -c | sort -n | head`.
- **Invariant:** `uniq -c` needs sorted input, and the rare end is the *top* of `sort -n` output. The "tail" in tail-of-the-distribution is not the `tail` command.
- **Invariant:** counting destroys order, so decode from the unsorted copy.
- **Error trap:** blank bucket, from `-e` without a `-Y` existence test.
- **Error trap:** the frequency assumption, "common means interesting."
- **Timebox:** 20 minutes. Flat counts mean re-triage.
