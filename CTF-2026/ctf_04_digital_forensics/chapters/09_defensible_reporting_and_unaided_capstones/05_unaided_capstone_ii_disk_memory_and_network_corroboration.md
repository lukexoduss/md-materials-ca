## Unaided Capstone II: Disk, Memory, and Network Corroboration

### Advance Organizer

**Goal.** You get the retired public case DFIR Madness *Case 001: The Stolen Szechuan Sauce*, which has two disk images, two memory dumps and one packet capture. You answer "what left the victim network, and when?" with a UTC timeline in which:

- every row cites its artifact,
- at least one cross-source time discrepancy is resolved on measured evidence, and
- every conclusion the evidence cannot carry is written down as unsupported.

You do the capstone unaided. This unit teaches the two moves it depends on, works one slice, and then hands over.

**Refreshers (one sentence each).**

- *Capstone I (ch09.it04):* a finding is one testable sentence, the artifact that supports it, the artifact that would falsify it, and a status of observed, inferred or unsupported.
- *Memory timelines (ch08.it04):* a memory image is one snapshot, so its capture time is the upper bound for everything inside it.
- *Server access logs (ch06.it03):* a log's time zone and its bytes-sent field are claims to check, not facts.

**Two new ideas.** A *recorder* is any system that writes timestamps.

1. **Cross-source correlation:** match one real-world event that two independent recorders each saw (for example "the payload was downloaded"). You pair the two records. You do not merge two timelines by sorting them.
2. **Skew reconciliation:** estimate how far one recorder's clock sits from another's, as an interval with stated limits, using event pairs whose cause-and-effect order you know. Then apply a correction, or refuse to.

| Source | Recorder's clock | Can say | Cannot say |
| --- | --- | --- | --- |
| Packet capture (edge sensor) | Sensor clock, stored as UTC | Which IPs exchanged how many bytes, and when | Whether a file was saved, which process, or the content if encrypted |
| Disk image | Host clock, NTFS FILETIME (UTC) | A file or log record exists, with its times | What crossed the wire |
| Memory image | Host clock at capture | Processes, sockets and injected regions at one instant | Anything about the span before or after that instant |

**Environment and honesty note.** Base image is Kali rolling. Artifact is the public, retired Case 001, which the case site lists as `case001-pcap.zip`, `DC01-E01.zip`, `DC01-memory.zip`, `DESKTOP-E01.zip` and `DESKTOP-SDN1RPT-memory.zip` (the same file list appears in a public write-up). I wrote this unit without a lab VM, so **I have not run any command below and I show no tool output as observed**. Every number from the case comes from a named public write-up. Treat those numbers as leads to re-derive from the primary artifacts, because a write-up is a derived source, not evidence. [iblue](https://www.iblue.team/ctf-challenges/dfir-madness-ctf-challenges/case-001-szechuan-sauce)

**Timebox: 4 hours for a novice.**

| Block | Task |
| --- | --- |
| 0:00–0:20 | Intake: hash, record tool versions, write the question as a claim |
| 0:20–1:00 | Anchor hunt |
| **1:00** | **Re-triage trigger** |
| 1:00–2:45 | Per-source timelines in UTC |
| 2:45–3:30 | Reconcile and corroborate |
| 3:30–4:00 | Ledger and cannot-support section |

**Stop and re-triage if** at 60 minutes you have no event pair that spans two sources. Do not keep building timelines. Go to the Boundary Conditions section and pick a fallback anchor.

> [!question] Entry Prediction  
> You build a quick timeline by sorting three records together:
>
> - the packet capture shows the RDP brute-force succeeding at 02:21:47 and the payload download at 02:24:06 (both UTC),
> - a disk record shows `coreupdater.exe` created at 02:24:12,
> - a Windows logon record from the same host is displayed as 03:21:46.
>
> What does the sorted timeline claim about the order of logon and payload? Do you trust it?
>
> > [!check]- Answer & Why  
> > The sorted timeline puts the successful logon about 57 minutes **after** the payload landed. The download happened over an already-open remote session, so a logon had to come first. An impossible order is a signal that two records are in different time frames. It is not a discovery about the attacker. Merging without skew correction manufactures a false story, and the rest of this unit is the method for catching it.

### Conceptual Why + Worked Example

#### Why pairing beats merging

Each recorder timestamps with its own clock and its own zone convention. Sorting records from different recorders only works if every clock agrees, and that is exactly what you cannot assume. A pair does not assume it. A pair is two records of one event, so the difference between their stamps measures the clocks, not the world.

Packet captures are the easiest recorder to anchor on. Common capture formats such as libpcap store packet times as UTC, so the sensor is your reference clock unless something contradicts it. Disk and memory timestamps are host-clock readings, and the host's zone setting can be wrong without changing what NTFS stores. [ibm](https://publib.boulder.ibm.com/httpserv/cookbook/Major_Tools-Wireshark.html)

Treat skew as a measurable interval. Let $s_H$ be the host clock's error and treat the sensor as correct.

- If network event $A$ causes host event $B$ (a download causes a file to be created), then $h_B - n_A = (t_B - t_A) + s_H \ge s_H$. This gives an **upper bound**:

$$
s_H \le h_B - n_A
$$

- If host event $H$ causes later network event $N$ (a service install precedes a reconnect), the same algebra gives a **lower bound**:

$$
s_H \ge h_H - n_N
$$

One pair gives one side of the interval. Two opposing pairs bound the skew from both sides. Your interval is only as sound as your belief that each pair really is cause and effect.

```mermaid
flowchart TD
  N["Packet capture<br/>sensor clock, UTC epoch"] --> E1["Event: GET of payload"]
  D["Disk image<br/>host clock, FILETIME UTC"] --> E2["Event: file created"]
  M["Memory image<br/>host clock at capture"] --> E3["Event: socket and process state"]
  E1 --> P{"Event pair<br/>known causal order"}
  E2 --> P
  E3 --> P
  P --> B["Skew bound<br/>interval with stated limits"]
  B --> U["UTC-normalised ledger<br/>cited rows, status, falsifier"]
  U --> C["Cannot-support section<br/>scoped absences"]
```

#### Worked example, step W0: lab setup

```bash
# Base image: Kali rolling. Not executed by the author. Record YOUR output.
sudo apt-get install -y sleuthkit ewf-tools tshark wireshark-common volatility3 plaso
apt-cache policy sleuthkit ewf-tools tshark volatility3 plaso   # write down each "Installed:" version
sha256sum case001-pcap.zip DC01-E01.zip DC01-memory.zip         # baseline from receipt
dpkg -L volatility3 | grep bin    # the Volatility 3 entry point name varies by packaging
```

- **Free versus licensed.** The public write-ups used Magnet AXIOM (licensed) and CapLoader (licensed with a trial). The free equivalents here are Plaso and TSK for AXIOM, and tshark for CapLoader.
- **Symbol packs.** Volatility 3 normally downloads Windows symbol tables on first use. If your VM is offline, pre-stage the symbol pack.
- **Hashes.** I could not verify that the case site publishes official hashes for these files [Unverified]. Your hash is a baseline from the moment you received them.

#### Worked example, step W1: start with the cheapest discriminating artifact

**Decision.** Start with the packet capture. It needs no mounting and no symbol resolution, and its clock is the reference.

- **Rejected:** start with a full Plaso supertimeline. One published research deck on this case reports a Plaso-derived dataset of more than 1.2 million rows before filtering. That is too many rows to read before you know which hour matters. [upjs](https://s.ics.upjs.sk/~sophia_petra_krisakova/files/PP-predbezne%20vysledky2.pdf)
- **Rejected:** start with memory. It is slower to set up and it is one instant.

```bash
capinfos -a -e case001.pcap    # earliest and latest packet time; use your unzipped file's name
tshark -r case001.pcap -Y 'http.request && ip.addr==194.61.24.102' \
  -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.host -e http.request.uri
date -u -d @<epoch> +%FT%TZ    # convert each epoch yourself; do not trust a display setting
```

Reference timeline from a public pcap walkthrough by Netresec, which states it is in UTC, for your own capture to reproduce:

| UTC | Event (per the walkthrough) |
| --- | --- |
| 02:21:47 | RDP brute force against DC01 succeeds |
| 02:22:08 | First RDP session from the attacker IP, 9 seconds |
| 02:22:36 | Second RDP session, about 30 minutes |
| 02:24:06 | DC01 downloads `coreupdater.exe` from 194.61.24.102 using IE11 |
| 02:25:18 | DC01 opens a Meterpreter `reverse_tcp` flow to 203.78.103.109 |

These times, the IPs and the IE11 identification come from the Netresec timeline. [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

#### Worked example, steps W2 to W4: bound the skew

**W2. Find the host-side twin of the download.** The public write-up reports that the MFT shows the file appearing at 02:24:12 and a service install at 02:27:49. [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)

```bash
ewfmount <segment>.E01 /mnt/ewf && mmls /mnt/ewf/ewf1       # find the NTFS partition start sector
fls -r -m C: -o <start_sector> /mnt/ewf/ewf1 > dc01.body
mactime -b dc01.body -z UTC -d -y 2020-09-19..2020-09-20 | grep -i coreupdater
```

Confirm with `istat` that the creation time comes from the standard-information attribute and that the filename attribute agrees (refresher: they can disagree, and disagreement is a signal).

**W3. Compute the bounds.**

- Pair 1 is network cause, host effect: the GET at 02:24:06 and the file creation at 02:24:12 give $s_H \le +6$ s.
- Pair 2 is host cause, network effect: the service install at 02:27:49 and the 02:29:49 Meterpreter reconnect give $s_H \ge -120$ s. The reconnect time is one of the flow starts in Netresec's timeline (re-established at 02:29:49). [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)
- **Result:** $-120\ \text{s} \le s_H \le +6\ \text{s}$.
- **[Inference]** Pair 2 assumes the service start caused the reconnect. The attacker could simply have re-run the program. If so, treat the lower bound as unestablished and say so.

**W4. Apply the whole-hour test.** Compare three write-up logoff times against the pcap session ends (start plus duration):

| Pcap session end (UTC) | Write-up logoff time | Difference |
| --- | --- | --- |
| 02:22:08 + 9 s = 02:22:17 | 03:22:20 | 3603 s |
| 02:22:36 + 30 min ≈ 02:52:36 (±30 s, rounded duration) | 03:52:46 | ≈3610 s |
| 02:56:03 + 1 min 38 s = 02:57:41 | 03:57:40 | 3599 s |

Matching sessions to logoffs by order is [Inference]. The logoff times are the ones the write-up lists as user-initiated. [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)

**Decision rule (heuristic).** An offset of almost exactly 3600 s, with a spread of seconds, points to a zone or frame error. A clock that is wrong by arbitrary seconds or minutes looks like W3's tight interval instead.

Three published offsets for the same host should make you distrust any printed offset:

- AXIOM shows UTC−8. [iblue](https://www.iblue.team/ctf-challenges/dfir-madness-ctf-challenges/case-001-szechuan-sauce)
- The write-up's answer says Pacific (UTC−7). [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)
- The case note places the incident in Colorado (UTC−6). [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)

The artifact is the SYSTEM hive's time-zone key (`TimeZoneKeyName`, `Bias`, `ActiveTimeBias`). Read it yourself.

#### Worked example, steps W5 and W6: the failed path and the ledger

**W5. Failed hypothesis (record it, then kill it).**

- **H-wrong:** "The payload was already on DC01 before the attacker's logon was recorded, so there was an earlier foothold."
- **What supports it:** the naive sort, with the logon at 03:21:46 and the file at 02:24:12.
- **Killing evidence, from a second source:** the pcap shows the download as a GET from DC01 to the attacker's server (client identified as IE11) during an RDP session that had already started at 02:22:36. W4's whole-hour offset explains the apparent order. The logon times in that write-up sit in a different frame from its disk and pcap times.
- **Misconception corrected:** sources recorded under different time conventions cannot be merged without skew correction.

**W6. Seed ledger rows** (status per Capstone I):

| Claim (one sentence) | Status | Supports | Falsifier |
| --- | --- | --- | --- |
| DC01 fetched `coreupdater.exe` from 194.61.24.102 at about 02:24:06 UTC | observed (pcap) | HTTP request in `case001.pcap` | No such request in the capture window |
| A file with that name was created on DC01 within seconds after the fetch | observed (disk) after you reproduce W2 | MFT record, creation time | Creation time outside the bound |
| The file was **saved** by that download | inferred | Timing pair plus matching hash | Different hash, or a different creation path |
| The pcap shows the file was written to disk | **unsupported** | Nothing | The pcap shows bytes on the wire, not a save |

For the hash check: Netresec lists the payload's MD5 as eed41b4500e473f97c50c7385ef5e374. Export the HTTP object from the pcap with tshark `--export-objects`, `icat` the file from the image, and compare MD5s. This is a corroboration, because the pcap and the disk image are independent recorders. [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

### Faded Example

**Slice: command-and-control sessions versus the memory snapshot.** The pcap gives three DC01 flows to 203.78.103.109 (start times 02:25:18, 02:29:49 and 02:56:38, with durations of about 4 minutes, 23 minutes and 2 hours 42 minutes). Netresec's durations are rounded to the minute. Your job is to use the memory dump's capture time as an anchor. [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

```bash
vol -f citadeldc01.mem windows.info                           # find SystemTime; your entry point name may differ
vol -f citadeldc01.mem windows.netscan | grep 203.78.103.109   # state, owner PID, created time
```

- **Step 1 (given):** record SystemTime from the memory image as $T_{mem}$, in UTC.
- **Step 2 (given):** list every netscan row for 203.78.103.109 with its state, owner PID and created time.
- **Step 3 (you):** compute the three flow end times, and the gaps between flows.
- **Step 4 (you):** if netscan shows a connection as ESTABLISHED, what must be true of the pcap flows at $T_{mem}$? Write the prediction, then say what each outcome (pass or fail) means.
- **Step 5 (you):** a netscan row has state CLOSED, and its created time matches a pcap flow start within a few seconds. What status do you give "a connection to that IP began at that time," and what status do you give "process X owned it"?

> [!question] Fill in steps 3 to 5, then open the answer.
>
> > [!check]- Answer & Why  
> > **Step 3.** The flows end at about 02:29:18, 02:52:49 and 05:38:38 (each ±1 minute from rounding). The gap before the second flow is about 31 seconds, so the reconnect was quick.
> >
> > **Step 4.** If netscan says ESTABLISHED at $T_{mem}$, some pcap flow should be open at $T_{mem}$ (within your skew bound). If one is, that supports your frame for the memory image. If none is, you have a **contradiction to resolve**, not a verdict. Three suspects remain, each testable:
> >
> > - a stale netscan entry (the memory structure lingered after the close),
> > - a wrong time frame for the memory image,
> > - a gap in the sensor's coverage.
> >
> > The test is one-directional: a pass supports, and a fail only opens an investigation.
> >
> > **Step 5.** "A connection to that IP began at that time" is **observed** from two independent recorders (strongest corroboration). "Process X owned it" is **memory-only** and stays at observed-in-memory, because the pcap cannot name a process. The public write-up also reports injection into `spoolsv.exe`, so write the claim about the owning PID and check which image that PID maps to. Do not assume it is `coreupdater.exe`.

### Boundary Conditions & Failure Modes

**Re-triage fallbacks if there is no anchor at 60 minutes.**

1. Use any object whose hash appears in two sources (the payload in the pcap and on disk).
2. Compare $T_{mem}$ with the pcap's last packet time (`capinfos -e`) to see if they bracket the same period.
3. If still nothing, write "no common anchor", and downgrade every cross-source ordering to *unordered*. That is a legitimate result.

| Situation | Symptom | What to do |
| --- | --- | --- |
| Two host artifacts agree | EVTX and USN both say the same time | They share one clock. Agreement does not validate the clock. Count them as one source family. |
| Residual offset over 5 minutes | Pairs disagree by minutes, not seconds | Check zone and frame first, then suspect the clock. Do not hand-edit timestamps. |
| Memory hash differs from disk copy | In-memory image has relocations and altered sections | Do not expect a byte match. Compare the on-disk file with the pcap-carved object, and use memory for name, path and PID. |
| Netscan shows ESTABLISHED, pcap shows no open flow | Contradiction | See Faded Example, step 4. |
| Encrypted channel | The pcap shows volume and timing, not payload | Content claims are unsupported unless you recover keys or decrypted bytes. |
| Each host has its own clock | A bound measured on DC01 is applied to the Desktop | Never transfer one host's skew bound to another host. |
| A write-up mixes time frames | One report lists logons in one hour and file times in another | Cite the primary artifact, not the report. |
| Last-access timestamps | "Last access" cited as proof of reading | Read the registry's last-access-update setting. If updates are disabled, treat that timestamp as unreliable. |

**Misconception to refute: "the network capture shows what happened on the host."** The pcap shows that bytes moved between two addresses, how many, and when. It cannot show the file's path, whether it was saved, or whether it ran. Those claims need disk or memory.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (the capstone, 4 hours)  
> Question: **What did the attacker take from the victim network, and when?**
>
> Produce a ledger with:
>
> 1. a UTC-normalised timeline table, every row cited in the format image hash, path or inode, tool and version, and command;
> 2. at least one cross-source time discrepancy resolved by measurement, with the interval and the pair you used;
> 3. a **coverage statement per source** (what window it covers, what it cannot see);
> 4. a **cannot-support section** with at least four scoped entries (for example "no evidence of X in the capture window of `case001.pcap`, parsed with tshark, version Y");
> 5. at least one hypothesis you wrote down and killed with a second source.
>
> > [!check]- Answer & Why  
> > There is no single flag, so the check is a rubric. Do not match your numbers to a write-up. Write-ups are leads, and the case's own source material may carry details they omit.
> >
> > **Leads reported by public write-ups, to re-derive:**
> >
> > - The write-up says the Szechuan sauce file's last-access time is 02:32:21 UTC, and that archives named `Secret.zip` and `loot.zip` were created and later deleted.
> > - The pcap walkthrough shows DC01 holding Meterpreter flows to 203.78.103.109 across the whole window.
> >
> > **What a defensible ledger must conclude from those leads:**
> >
> > - A last-access time shows a file was opened or read at some moment. It does not show that the file left the network.
> > - Zip creation and deletion in the USN journal shows staging. It does not show the contents were transferred.
> > - The pcap supplies timing and volume to the C2 IP. It supplies content only if you can decrypt it.
> > - The exfil claim is therefore **inferred**, not observed, unless you can tie bytes to a file.
> >
> > **Unsupported-by-default entries:** which file left, in what order, whether the zip contents match the staged files, anything about channels outside the capture window, and any ordering of events closer together than your skew interval. (The write-up lists a "data accessed" time of 02:32:39 only 18 seconds after the 02:32:21 last-access time. Unless your interval is tighter than that, you cannot assert their order.)
> >
> > **Why the rubric:** a ledger that states what the evidence cannot support is the product. A ledger that overreaches is a failure even if its flag-like answer is "right." [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)[securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

> [!question] Transfer: the Desktop side  
> The write-up reports a successful logon on the Desktop at 02:28:21, labelled logon type 3 (a network logon). The pcap walkthrough shows the DC01-to-Desktop RDP connection starting at 02:35:55 (and the Desktop's own payload download at 02:39:58). Are the logon and the RDP session the same event? Use the Desktop's own evidence to decide.  
> [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)
>
> > [!check]- Answer & Why  
> > **Measure the Desktop's skew bound separately.** Use the pair "Edge download in the pcap at 02:39:58" versus the earliest Desktop-side artifact for that file (disk record or browser cache). DC01's bound does not transfer, because the Desktop is a separate recorder.
> >
> > **Then decide.**
> >
> > - If the Desktop bound is seconds to a minute or two, the 7.5-minute gap (02:35:55 minus 02:28:21 = 454 s) is too large for skew. The two records are **different events**.
> > - Check the logon type and the source IP in the logon record. Type 3 is a network logon, whereas an RDP interactive session should produce a type 10 (RemoteInteractive) logon.
> > - To corroborate the RDP claim host-side, look for a type 10 logon near 02:35:55.
> >
> > **Status.** "The attacker pivoted to the Desktop over RDP at about 02:35:55 UTC" is **observed (network)**. The host-side confirmation is **unsupported** until you find the type 10 logon. The write-up's earlier timing is a separate network logon, or an unexplained discrepancy. It is not evidence for the RDP start.

### Retention Anchors

**Decision triggers**

- A whole-hour offset (±seconds) between two sources: check zone and frame first, clock second.
- Two artifacts agree and share a clock: count them as one source family, not as corroboration.
- Netscan ESTABLISHED with no open pcap flow: record a contradiction and test the three suspects (stale entry, wrong frame, sensor gap).
- No event pair across sources at 60 minutes: use a fallback anchor, or declare "no common anchor" and mark cross-source order as unordered.

**Invariants**

- The pcap is your reference clock only because capture formats store UTC. A printed offset anywhere else is a claim until the artifact (such as the time-zone key) confirms it.
- Each host is its own recorder and needs its own skew bound.
- Skew is an interval from event pairs. It is never a single number copied from another report.
- Network shows movement, disk shows persistence, memory shows state at one instant. None substitutes for another.
- Every ledger row carries its supporting artifact and the artifact that would falsify it.

**Error traps**

- Sorting merged timelines and reading the order as history.
- Citing a write-up's timestamp as evidence instead of re-deriving it.
- Treating a last-access time as proof of copying, or a zip in the USN journal as proof of transfer.
- Assuming a memory-resident image hashes like its disk copy.
- Applying DC01's skew bound to the Desktop.
- Writing "nothing found" without naming the source, the window and the tool version.
