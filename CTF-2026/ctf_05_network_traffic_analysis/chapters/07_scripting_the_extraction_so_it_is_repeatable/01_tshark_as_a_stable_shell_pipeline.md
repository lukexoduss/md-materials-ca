## tshark as a stable shell pipeline

### Advance Organizer

**Goal:** turn a one-off tshark command into a pipeline and a Python wrapper that produce byte-identical output on every run, so the extraction is repeatable.

**Use this when** triage has told you which stream or field carries the data, and you are about to extract it. If you are still hunting for the stream, go back to the conversation table and protocol hierarchy first.

**Refreshers:**

- ch02.it03: `tshark -T fields -e` feeds `sort | uniq -c`.
- ch00.it03: a list of integers becomes bytes, and bytes become text only after a decode you choose.

**Three new ideas:**

1. `-Y` combined with `-T fields -e` as deterministic output.
2. Separator and quoting options (`-E`).
3. A Python `subprocess` wrapper around tshark.

**Artifact:** the *shark on wire 2* capture (picoCTF 2019, Forensics, 300 pts, retired), the same file you hashed in ch06.it01. It is a header-field covert channel, the family you met there. Writeups agree the channel is the UDP source port. One writeup reports that subtracting 5000 from each source port gives a readable ASCII value. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)

**Timebox (novice):** 25 minutes.

| Minutes | Step |
| --- | --- |
| 0–3 | Verify the hash |
| 3–10 | Shell pipeline |
| 10–18 | Python wrapper |
| 18–22 | Two-run comparison |
| 22–25 | Write the verdict |

**Stop and re-triage if** the two runs' hashes differ. Pin the tshark options, then check locale, the tshark version, and any field-order assumption. If that does not fix it within 5 minutes, return to triage, because you may have the wrong stream.

> [!note] Authoring note on "observed output"  
> This unit was written without a shell. Where a result comes from a public writeup, it is cited. Everything else is stated as a property for you to confirm on your own terminal, because I will not invent tool output. If your terminal disagrees with this page, yours wins. Record the difference in your lab log.

**Lab:** `debian:12` or `kalilinux/kali-rolling`, package `tshark` from apt. Record the exact version with `tshark --version | head -1` and keep it with your pinned lab notes. The options below exist in both the 3.x and 4.x series. [Inference]

### Entry Prediction

> [!question] Entry Prediction  
> You run `tshark -n -r capture.pcap -Y udp -T fields -e udp.dstport | sort | uniq -c | sort -rn` on your Kali VM and get a table. A teammate runs the identical command on the identical file on a Debian laptop and gets the same counts but **in a different row order for tied counts**. Which part of the pipeline is the likely cause, and what is one fix?

> [!check]- Answer & Why  
> `sort` is the culprit. Its tie-breaking and ordering follow the **locale** (`LC_ALL` / `LANG`). Two machines with different locales can order the same bytes differently. tshark itself is reading the same file, so the data is not the problem. The fix is to set `LC_ALL=C` for the whole pipeline, which makes sort byte-order. Other, subtler causes exist: a different tshark version may dissect a frame differently, and without `-n` name resolution can vary by machine. Repeatability is about every input to the pipeline, not only the pcap.

### Conceptual Why + Worked Example

#### Why these steps work

A tshark run is a pure function only if you fix its inputs. Three habits close the gaps:

| Habit | What it removes |
| --- | --- |
| `-r file` on a hashed, read-only pcap | The capture changing under you |
| `-n` | Dependence on DNS and `/etc/services` |
| `-Y` + `-T fields -e` + `-E ...` | Dependence on the human-readable summary format, which changes between versions |
| `LC_ALL=C` | Locale-dependent sort and number formatting |

`-Y` is the display filter. It keeps only matching packets, so your script processes exactly the rows you decided on. `-T fields -e name` prints only the named fields, one packet per line, in the order you wrote the `-e` options. The `-E` flags fix the layout:

| Option | Meaning |
| --- | --- |
| `-E header=n` | No header line, so the first row is data |
| `-E separator=/t` | Tab between columns |
| `-E quote=n` | No quote characters around values |
| `-E occurrence=f` | Take the first occurrence if a field appears more than once in a packet, so the column count stays constant |

#### Tool decision

| Trigger in the artifact | Choice | Rejected, and why |
| --- | --- | --- |
| One field of a UDP header carries the data | tshark `-T fields` | Scapy: slower to write, and no per-packet logic is needed yet. Wireshark GUI: not repeatable. |
| You will need per-packet branching later | Scapy (next unit, ch07.it02) | Not needed here |

```mermaid
flowchart LR
  A["capture.pcap (hashed, read-only)"] --> B["tshark -n -r -Y ... -T fields -e ..."]
  B --> C["rows: one value per line"]
  C --> D["decode: int - 5000 -> byte -> ASCII"]
  D --> E["verify: picoCTF{...} format"]
  E --> F["run twice, compare hashes"]
  F -->|"differ"| G["stop: re-triage"]
```

#### Worked example: shark on wire 2, step by step

**Step 0. Verify the evidence.** Run `sha256sum -c SHA256SUM` against the hash file you wrote in ch06.it01. If it fails, you have a different file, and nothing below applies.

**Step 1. Recognition: why dst port 22?** SSH normally runs over TCP, so UDP aimed at port 22 is a protocol mismatch. That is the outlier. Count to confirm it rather than trusting a writeup:

```bash
export LC_ALL=C
tshark -n -r capture.pcap -Y udp -T fields -e udp.dstport -E header=n | sort | uniq -c | sort -rn
```

Look for a destination port that stands out against the others. One writeup found the UDP length and destination port identical across the suspicious packets, leaving the source port as the field that varied. That is the "anomaly signature" from ch06.it01: a value that should be constant, or meaningless, carries data. [github](https://zomry1.github.io/shark-on-wire-2)

**Step 2. Check the endpoints against two public writeups.** One writeup reports the first and last suspicious frames as 1104 and 1303, containing "start" and "end", with source port 5000. That makes those two packets delimiters. This is `[Unverified]` against your copy, so confirm it: [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)

```bash
tshark -n -r capture.pcap -Y 'udp.dstport == 22 && udp.srcport == 5000' -T fields -e frame.number
```

You should see two frame numbers. If you see another count, your hit count is your ground truth.

**Step 3. Extract, excluding the delimiters** (source port 5000 minus 5000 is 0, which is not a flag character):

```bash
#!/usr/bin/env bash
# extract_sow2.sh: flag hidden in UDP source ports
set -euo pipefail
export LC_ALL=C
PCAP="${1:?usage: extract_sow2.sh file.pcap}"
tshark -n -r "$PCAP" \
  -Y 'udp.dstport == 22 && udp.srcport != 5000' \
  -T fields -e udp.srcport \
  -E header=n -E separator=/t -E quote=n -E occurrence=f \
| awk '{ printf "%c", $1 - 5000 } END { printf "\n" }'
```

Why `set -o pipefail`? Without it, a failing `tshark` on the left of the pipe is hidden by the success of `awk` on the right. Rows are in **capture order**, which is the order the sender transmitted them in.

**Step 4. Python wrapper.** This is the same extraction, but with checks around it:

```python
#!/usr/bin/env python3
import os, re, subprocess, sys

pcap = sys.argv[1]
cmd = [
    "tshark", "-n", "-r", pcap,
    "-Y", "udp.dstport == 22 && udp.srcport != 5000",
    "-T", "fields", "-e", "udp.srcport",
    "-E", "header=n", "-E", "separator=/t",
    "-E", "quote=n", "-E", "occurrence=f",
]
env = {**os.environ, "LC_ALL": "C"}
res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=True)

rows = res.stdout.splitlines()
if not rows:
    sys.exit("0 rows: the filter matched nothing")
text = bytes(int(r) - 5000 for r in rows).decode("ascii")
if not re.fullmatch(r"picoCTF\{.*\}", text):
    sys.exit("decoded, but not in flag format")
print(text)
```

- `check=True` turns a nonzero tshark exit into an exception.
- `capture_output=True` keeps tshark's stderr warnings off the data path.
- `bytes(...)` raises `ValueError` if any number falls outside 0–255.
- `.decode("ascii")` raises if any byte is above 127. Both are loud failures, which is what you want.

**Step 5. Two-run comparison:**

```bash
for i in 1 2; do ./extract_sow2.sh capture.pcap | sha256sum; done
python3 sow2_extract.py capture.pcap | sha256sum
```

All three hashes should match. If you see the same decoded string with a different hash, check for a trailing-newline difference: `print` adds one, as does `awk`'s `END`. I am deliberately not printing the flag. You must see it on your own terminal, and the verification is the format match plus the hash agreement.

### Faded Example

Now the same method on a different retired capture, *shark on wire 1* (picoCTF 2019, 150 pts). One writeup solves it by finding that the flag is split across UDP packets whose payload is a single byte, which it selects with `udp.length == 9`, since the UDP header is 8 bytes. Another writeup warns that the challenge contains decoy flags in other streams. Fill in the three blanks. [github](https://robinva-uit.github.io/posts/SharkOnWire1)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/shark-on-a-wire-1)

```bash
# base: debian:12, tshark from apt, xxd from apt
tshark -n -r capture.pcap \
  -Y '__A__' \
  -T fields -e __B__ -E header=n -E occurrence=f \
| tr -d ':\n' | __C__
```

Hint for B: the payload of a UDP packet that no protocol dissector claims is shown by tshark as generic "data". Check that the field exists on your version with `tshark -G fields | grep -c data.data`.

> [!question] Faded step  
> Supply **A**, **B**, and **C**. Then say what you would add if the output contained two different flag-like strings.

> [!check]- Answer & Why  
> **A:** `udp.length == 9`. The UDP header is 8 bytes, so a 1-byte payload gives 9.  
> **B:** `data.data`. It prints the payload as hex. Some versions put colons between bytes, which is why the pipeline runs `tr -d ':\n'`.  
> **C:** `xxd -r -p` converts a hex string back to bytes. In Python, `bytes.fromhex(...)` does the same thing.  
> Then check the result against `picoCTF\{.*\}`.  
> If two flag-like strings appear, add `-e udp.stream` as a second column and count the values with `sort | uniq -c`. It is `[Unverified]` whether other streams also have 9-byte-length packets. If more than one stream appears, your `-Y` needs a stream selector (`&& udp.stream == N`) so decoy packets do not mix in. A second stream in the count tells you the filter was too wide, not that the tool failed.

### Boundary Conditions & Failure Modes

**The failed path.** *Wrong hypothesis:* "A successful run means the pipeline is repeatable." You ran `extract_sow2.sh` once, got a flag, and called it done.

*Killing evidence:* point the same script at the *shark on wire 1* capture. Whatever the shell prints, run `echo $?` immediately. If no packet has destination port 22, tshark exits 0 with zero rows, `awk` prints an empty line, and the pipeline reports success while carrying no data. If some packets match, you get garbled text. Either way, "it ran" proved nothing. I have not run this exact combination, so run it and record both the exit code and the output.

*Misconception corrected:* a shell one-liner is a script, and a script needs inputs, outputs, and checks. The Python wrapper adds the checks: non-empty rows, a decode that can fail, and a format match.

| Situation | Symptom | Response |
| --- | --- | --- |
| Filter matches nothing | Exit 0, empty output | Check the hit count before decoding |
| Field name invalid on this version | tshark prints an error and exits nonzero (confirm yours) | `tshark -G fields` to look it up |
| Field absent in some packets | An empty column in tab output | `int("")` raises, so the failure is loud |
| Field appears twice in a packet | Extra values joined by commas | `-E occurrence=f` |
| Filter depends on later packets (e.g. analysis flags) | Missing or inconsistent rows | Use two-pass mode (`-2`) |
| Text value contains the separator | Columns shift | Use `-E quote=d` for text fields |
| Names resolved differently | Output varies between machines | Always `-n` |

**Source disagreement as a failure mode.** The writeups disagree on the sender: one gives the source address as 10.0.0.6, while another gives it as 10.0.0.66. One is probably a typo. Filtering on `udp.dstport == 22`, which all of them agree on, avoids depending on it. [github](https://rootaccesshacker.github.io/posts/PicoCTF-Shark-On-Wire-2)[github](https://robinva-uit.github.io/posts/SharkOnWire2)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timed: 6 minutes, no notes)  
> From memory, write the single `tshark` command that prints the source ports of the suspected carrier packets in *shark on wire 2*, excluding the delimiter packets, with output that cannot vary by locale, name resolution, or header line. Then write the one-line check that proves two runs agree.

> [!check]- Answer & Why
>
> 
>
```bash
export LC_ALL=C
tshark -n -r capture.pcap -Y 'udp.dstport == 22 && udp.srcport != 5000' \
  -T fields -e udp.srcport -E header=n -E separator=/t -E quote=n -E occurrence=f
```
>
> Check: `for i in 1 2; do <command> | sha256sum; done`, then compare. The `-n`, `LC_ALL=C`, `header=n`, and `quote=n` each remove one source of variation. The hash comparison tests the property you actually care about, rather than assuming it.

> [!question] Transfer case  
> A teammate writes `-Y 'ip.src == 10.0.0.6 && udp.dstport == 22 && udp.srcport != 5000'`, copying the address from the first writeup. The script prints an empty string and exits 0. List the first two things you check, and rewrite the filter.

> [!check]- Answer & Why
>
> 1. **Hit count first.** Count rows without the decode: `... | wc -l`. Zero rows means the filter, not the decoder, is wrong.
> 2. **Count the real sources.** Run `tshark -n -r capture.pcap -Y 'udp.dstport == 22' -T fields -e ip.src | sort | uniq -c` and compare against both addresses the writeups give.
>
> Then drop `ip.src` from the filter and keep `udp.dstport == 22 && udp.srcport != 5000`. The destination port is the property every writeup agrees on. Re-verify with the format match and the two-run hash. Pinning to a value you copied from someone else's notes, instead of one you counted yourself, is the same error as the empty-output failure above.

### Retention Anchors

**Decision triggers**

- Know which field carries the data, and need it repeatably → tshark `-Y` + `-T fields -e`.
- Need branching per packet → Scapy (ch07.it02), not a longer shell pipeline.

**Invariants**

- Same pinned tshark version + same hashed pcap + `-n` + `LC_ALL=C` → byte-identical output.
- Every pipeline has an input check (hash), a data check (row count), and an output check (format).

**Error traps**

- "It printed something" ≠ "it works." Exit 0 with zero rows is a success to the shell.
- A piped failure is invisible without `set -o pipefail`.
- Copying a literal (an IP, a frame number) from a writeup without counting it yourself.
- Forgetting that `print` and `awk END` add a newline when comparing hashes.

**Spiral links:** ch02.it03 (field extraction and stack counting) is the engine. ch06.it01 (header-field covert channels) is the artifact family.
