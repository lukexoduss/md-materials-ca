## Timed drill: write the filter and extractor from memory

### Advance Organizer

**Goal.** Within 10 minutes, write one display filter that isolates the packet carrying the answer. Prove it is the right filter by its hit count. Then turn it into a script you can rerun.

**Words you need.**

- A *display filter* is a rule typed after `-Y` that keeps only the packets matching it.
- A *hit count* is how many packets survive the filter. You get it by piping tshark's output into `wc -l`, which counts lines. tshark prints one line per packet.
- *Payload* is the application data a packet carries, after the Ethernet, IP and TCP headers.

**Refresher (ch02.it03).** `tshark -T fields -e <field>` prints one column per packet, and `sort | uniq -c` counts repeated values. A rare value is the signal.

**Artifacts.**

- Worked and faded examples use the retired picoCTF 2022 "Packets Primer" capture, `network-dump.flag.pcap` (download: `https://artifacts.picoctf.net/c/204/network-dump.flag.pcap`).
- The exit check uses the retired picoCTF 2022 "Eavesdrop" capture.

**Timebox.** 10 minutes per capture. **Re-triage if** 5 minutes pass and your filter returns 0 packets or every packet. Go back to stack-counting; the full rule is in the Conceptual Why section.

> [!warning] Pin at authoring  
> I could not reach the capture from this authoring environment, so nothing below is an observed run on your lab. Lines marked `[Unverified]` are expected values taken from published write-ups. Before shipping, record the following and replace the markers:
>
> - the file's `sha256sum`;
> - the output of `tshark --version` on the pinned Kali image;
> - the real output of each command.
>
> Never trust a number in this unit over a number your own lab prints.

---

> [!question] Entry Prediction  
> The flag is somewhere inside the pcap file. You run `strings network-dump.flag.pcap | grep picoCTF`. Predict the result, and give one reason it might not be what you expect.

> [!check]- Answer & Why  
> Prediction: the command may print nothing, even though the flag really is in the file.
>
> - `grep` only matches the exact bytes you typed. If the sender put a space between letters, `picoCTF` never appears as a continuous string.
> - [Inference] A published write-up of this challenge (it-sec.fail) searches for `p i c o` and then deletes the spaces with `tr -d ' '`. That only makes sense if the letters are space-separated.
> - Lesson: "the flag is in there" and "my search string matches the bytes in there" are two separate claims. A filter has to be checked against the question, not just against "it printed something".

---

### Conceptual Why + Worked Example

A display filter works on one packet at a time and decides yes or no. That makes it a fast question-asker. The weakness is that you must already know roughly what to ask. So the procedure alternates between *widening* (find which packets carry data at all) and *narrowing* (ask for the specific text). A hit count tells you whether the question matched your expectation.

**The loop the drill trains:**

```mermaid
flowchart TD
  A["Hash the pcap, treat it as read-only"] --> B["Count all packets"]
  B --> C["Write filter and PREDICT the hit count"]
  C --> D["Run filter and count hits"]
  D --> E{"Count matches prediction?"}
  E -- "yes" --> F["Extract with -T fields"]
  E -- "0 or all packets after 5 min" --> G["Re-triage: stack-count a field"]
  G --> C
  F --> H["Validate against flag format"]
```

#### Worked example: Packets Primer

**Environment:** Kali (pinned capture lab), `tshark` from the Kali package, version `[Unverified — record tshark --version]`.

**Step 1: Hash first.** This proves later that you never modified the evidence.

```bash
sha256sum network-dump.flag.pcap
# Expected: [Unverified — record 64-hex digest at authoring]
```

**Step 2: Count packets.** Small captures can be read directly, so check the size first.

```bash
tshark -r network-dump.flag.pcap | wc -l
# Expected per Tan Junwei's write-up: 9 packets (re-record)
```

*Why:* at 9 packets you could scroll. Wireshark scrolling was fine here, but the drill trains the habit that still works at 90,000.

**Step 3: Naive filter, with a prediction.** Predicted hit count if the flag were plain text: 1.

```bash
tshark -r network-dump.flag.pcap -Y 'frame contains "picoCTF"' | wc -l
# Expected: [Inference] 0, because the letters are space-separated
```

`frame contains "..."` tests the raw bytes of the whole frame. **This is the failed path:** a result of 0 kills the hypothesis that a grep for the flag prefix always works.

**Step 4: Widen.** List which packets carry any application data.

```bash
tshark -r network-dump.flag.pcap -Y 'tcp.len > 0'
# Expected: [Unverified] a short list of TCP packets with payload
```

`tcp.len` is the payload length. "Greater than 0" means the packet carries data, so empty handshake-style packets drop out.

**Step 4b: Alternatives rejected.**

| Alternative | Why rejected |
| --- | --- |
| `strings | grep picoCTF` | Same exact-match problem as Step 3 |
| Scrolling the packet list | Works at 9 packets, fails at scale |
| `frame contains "pico"` | Still an exact-match search; fails on spaced letters |

---

### Worked Example, continued: narrow, extract, validate

**Step 5: Narrow with the spaced text.** Prediction: exactly 1 packet, because the flag is one string.

```bash
tshark -r network-dump.flag.pcap -Y 'frame contains "p i c o"' | wc -l
# Expected: 1 [Unverified; write-ups place the flag in a single packet, number 4]
```

If you get 1, the question matched your expectation. If you get 0 or 9, stop and think before extracting.

**Step 6: Extract the payload as hex.**

```bash
tshark -r network-dump.flag.pcap -Y 'frame contains "p i c o"' \
  -T fields -e tcp.payload | tr -d ':' | xxd -r -p | tr -d ' '
# Expected: one line shaped like picoCTF{...} [Unverified exact text]
```

- `-e tcp.payload` prints the data bytes as a hex string.
- `tr -d ':'` removes colons, in case your tshark version separates bytes with them.
- `xxd -r -p` turns hex text back into bytes.
- `tr -d ' '` removes the spaces.

**Step 7: Script it so it is repeatable.** Python 3 standard library only.

```python
#!/usr/bin/env python3
# usage: extract.py network-dump.flag.pcap "p i c o"
import re, subprocess, sys

pcap, needle = sys.argv[1], sys.argv[2]
cmd = ["tshark", "-r", pcap, "-Y", f'frame contains "{needle}"',
       "-T", "fields", "-e", "frame.number", "-e", "tcp.payload"]
out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
hits = [l for l in out.splitlines() if l.strip()]
print(f"hit count: {len(hits)}", file=sys.stderr)
for line in hits:
    num, _, hexs = line.partition("\t")
    text = bytes.fromhex(hexs.replace(":", "")).decode("ascii", "replace")
    m = re.search(r"picoCTF\{[^}]*\}", text.replace(" ", ""))
    print(num, m.group(0) if m else "NO FLAG-SHAPED MATCH")
# Expected: hit count: 1, then one frame number and a picoCTF{...} string [Unverified]
```

*Decision recorded:* the script prints the hit count to stderr so every run re-verifies the filter, and it validates the flag format before you submit (established concept).

---

### Faded Example

Same capture, same environment. Some steps are blank. Fill each blank on paper first, then check.

> [!question] Fill the blanks
>
> 
>
```bash
# 1. Prove the evidence is unchanged later:
______ network-dump.flag.pcap

# 2. Which packets carry any data? (field: TCP payload length)
tshark -r network-dump.flag.pcap -Y '______'

# 3. Predict: how many packets hold the spaced-out flag text? ____
#    Write the hit-count command:
tshark -r network-dump.flag.pcap -Y 'frame ______ "p i c o"' | ______

# 4. Extractor: output ONE column, the payload hex:
tshark -r network-dump.flag.pcap -Y 'frame contains "p i c o"' -T ______ -e ______
```

> [!check]- Answer & Why
>
> 1. `sha256sum`. Hash first, so the evidence stays provably read-only.
> 2. `tcp.len > 0`. A comparison on a field. It keeps only packets that carry data.
> 3. Prediction: 1. Command: `frame contains` and `wc -l`. The hit count verifies the filter against the question "which packet holds this one string?"
> 4. `-T fields -e tcp.payload`. `-T fields` selects column output and `-e` names the field.
>
> The common slip is `-e data`. That is a protocol name, not a field. Fields have a protocol prefix and a dotted name.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | Next move |
| --- | --- | --- |
| Hit count is 0 | The text is encoded (Base64 or hex) or spelled differently | Widen with `tcp.len > 0`, read one payload with `-x`, then guess the encoding |
| Hit count is "all packets" | Filter too loose (for example `frame contains "a"`) | Add a longer or rarer string |
| `contains` misses upper/lower case variants | `contains` is case-sensitive | Use `matches` with `(?i)` |
| Captured length is shorter than original length | Snaplen truncated the payload, so the text isn't in the file | Check the capture header; the data may not exist |
| Flag split across several packets | Each packet shows only a fragment; per-packet filters can't join them | Streams are later-chapter material. For now, note it and move on |
| Filter returns packets but they are wrong ones | Matching string appears in unrelated traffic | Cross-check the hit count against what the question implies |

**Re-triage rule (written).** If 5 minutes pass and your filter returns 0 or all packets, stop editing the filter. Run this and read the rare values:

```bash
tshark -r network-dump.flag.pcap -T fields -e tcp.len | sort -n | uniq -c
# Expected: [Unverified] mostly small counts; a rare nonzero length is a lead
```

---

### Exit Check (Unassisted Problem & Transfer)

**Timer: 10 minutes. No notes.** Capture: retired picoCTF 2022 "Eavesdrop", a pcap of a chat between two parties.

> [!question] Problem  
> Published write-ups say the interesting item is encrypted file data that begins with the text `Salted__` (the file magic bytes OpenSSL writes at the start of a salted encrypted file).
>
> 1. Write the display filter that selects packets containing that text.
> 2. State your predicted hit count range before running it, and say what count would make you distrust the filter.
> 3. Write the extraction pipeline that writes the packet's payload bytes to `file.des3`, with no scrolling.

> [!check]- Answer & Why
>
> 1. `frame contains "Salted__"`.
> 2. Prediction: a small count, 1 or a few, since the write-up exports a single packet's bytes. A count of 0 means the text is absent or mangled. A count near the total packet count means the filter is too loose. Exact count: `[Unverified — record on your lab]`.
> 3. 
>
   ```bash
   tshark -r capture.pcap -Y 'frame contains "Salted__"' \
     -T fields -e tcp.payload | tr -d ':' | xxd -r -p > file.des3
   ```
>
>    Then validate by checking the file starts with `Salted__` before you attempt decryption.
>
> *Why this transfers:* only the search string and the destination changed. The loop is the same: predict, count, extract, validate.

---

### Retention Anchors

**Decision triggers**

- Small file, unknown content → count packets, then widen with `tcp.len > 0`.
- An exact match returns 0 → suspect spacing or encoding before suspecting an empty file.
- A filter returned packets → compare the count to your prediction before extracting.

**Invariants**

- Hash first. The pcap is read-only evidence.
- Predict the hit count before running the filter.
- Validate the candidate against the flag format before submitting.

**Error traps**

- Believing a grep for the flag prefix always works. Spacing or encoding defeats it.
- Believing "it returned packets" means "it's right".
- Using `-e data` instead of a real field name such as `tcp.payload`.
- Editing the same filter for more than 5 minutes instead of stack-counting.

**Looking ahead.** A filter sees one packet at a time, so a flag split across packets needs a way to join them. That is the next chapter's subject.
