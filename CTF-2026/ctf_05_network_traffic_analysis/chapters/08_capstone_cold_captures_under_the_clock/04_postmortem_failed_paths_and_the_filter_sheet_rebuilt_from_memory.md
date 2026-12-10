## Post-mortem: failed paths and the filter sheet rebuilt from memory

### Advance Organizer

**Where you are:** the last unit of the capstone (Chapter 8, Unit 38 of 38). In `ch08.it02` and `ch08.it03` you ran cold drills: an unfamiliar capture, a five-minute verdict, then extraction. Every drill left a trail of paths you abandoned.

**What you already have:** the triage sequence (`capinfos`, `-z io,phs`, `-z conv,tcp`), display filters, `-z follow,tcp,ascii,N`, `--export-objects`, the TLS and covert-channel decision tables, and a scripted extractor. Treat the pcaps as read-only evidence and hash them first, as before.

**Problem this unit solves:** a competition rewards speed, and speed comes from commands you can produce without looking. Two practices build that, and this unit introduces both.

| New term | Plain meaning |
| --- | --- |
| **Failed-path log** | One row per abandoned path: the **hypothesis** you held, the **killing evidence** that disproved it, and the **correction** you now apply. |
| **Spaced re-production** | Writing your filters and scripts from a blank file, later, without notes, then running them to see whether they work. |

**Artifact:** your own drill logs from `ch08.it02` and `ch08.it03`, plus the retired captures you used in them. For the fresh run you also need one capture you have never opened. Any file from the Wireshark SampleCaptures wiki (`wiki.wireshark.org/SampleCaptures`) qualifies.

**Timebox (novice):** 30 minutes. **Stop and re-triage if:** more than 3 sheet entries fail on the fresh run. Do not patch them from notes. Schedule the owning units for production re-drills before your next attempt.

> [!question] Entry Prediction  
> You have 12 commands you want to own. Plan A: reread your notes for 20 minutes. Plan B: close the notes, write all 12 into a blank file from memory, then run them on a capture you haven't studied. Next week, which plan leaves more commands that work unaided, and why?
>
> > [!check]- Answer & Why  
> > Plan B. Rereading builds recognition: the command looks familiar when you see it. A competition demands recall: producing the command from the artifact in front of you. Recognition feels like knowing and predicts nothing about recall. This is the testing effect (Roediger & Karpicke, 2006). Retrieval attempts strengthen memory more than restudying, and a failed attempt also tells you which entries are weak. Plan A hides its own failures.

### Concrete-to-Abstract Model

**Concrete case.** Two weeks ago you opened a capture, saw the largest TCP stream, and spent minutes inside it. It was not the payload. You switched to another stream and found the real one. The wrong path cost you time once. Unrecorded, it costs time again on the next capture, because you will follow the same instinct.

**Representation.** The log turns that one lost detour into a rule for next time. The loop below shows where the log and the blank-file rebuild sit in the capstone.

```mermaid
flowchart TD
  A[Cold drill ends] --> B[Log each abandoned path: hypothesis, killing evidence, correction]
  B --> C[Blank file: write triage, filter, extract, and script entries from memory, notes closed]
  C --> D[Fresh run on an unseen capture, judged by tool output, hash, or format parse]
  D --> E{More than 3 entries fail?}
  E -- No --> F[Keep sheet, retest next spaced interval]
  E -- Yes --> G[Stop. Schedule production re-drills for the owning units]
  G --> C
```

**Invariant (the abstraction):** *a skill counts as owned only when an unaided run on new input produces output that a tool, not your notes, confirms.*

Each log row links three things: the **trigger** (the artifact signature you saw), the **rejected alternative**, and the **reason**. The sheet stores the trigger-to-command map. The log stores why you stopped believing the wrong map.

### Worked → Faded Practice + Misconception Repair

**Worked example (full rationale).** This is the log row shape, built on the most common wrong turn in the capstone drills. The row below is a **template, not recorded output**. I did not run a capture for this unit, and inventing tool output would break the real-artifacts-only rule. Fill the bracketed fields from your own `ch08.it02` capture.

| Field | Entry |
| --- | --- |
| Capture and SHA-256 | `[your retired capture]` / `[sha256sum result]` |
| Hypothesis | "The stream with the most bytes is the payload." |
| Killing evidence | `[the first bytes of that stream from follow,tcp,ascii,N: printable text? file magic?]`. They did not match any expected format, or `file` on the exported object printed `data`. |
| Correction | Rank streams by bytes, duration, **and direction asymmetry**. Run the first-bytes check before committing. |
| Alternatives rejected | Reading all streams in order (too slow). Trusting byte count alone (one signal, easy to fool). |
| Stop trigger | If the first-bytes check fails on the top two ranked streams, re-run the protocol hierarchy and look for the rare protocol. |

**Why each field exists:** the hypothesis names what you believed. The killing evidence must be something a tool printed, so you cannot rewrite history. The correction is the only part you will reread later, so it must be an action. The stop trigger makes the correction time-bound.

**Command skeleton for this row.** It is a structure to type from memory, not a script to paste:

```bash
# Base image: your pinned Debian/Kali capture lab (course lab image)
# Packages: tshark, wireshark-common (capinfos). Record versions with: dpkg -l tshark wireshark-common
# Observed output: yours. Paste it into your log row; none is reproduced here.
sha256sum cap.pcap
tshark -r cap.pcap -q -z conv,tcp
tshark -r cap.pcap -q -z follow,tcp,ascii,N      # N = tcp.stream index; judge by first bytes
```

**Faded step.** Complete the next row yourself.

> [!question]  
> Row 2 hypothesis: "This capture is TLS, so there is nothing readable here; skip it." Write the killing evidence and the correction.
>
> > [!check]- Answer & Why  
> > **Killing evidence:** the handshake and metadata are visible without decryption. ClientHello gives the SNI (the server name the client asked for), the Certificate record gives the certificate subject, and packet sizes and timing form a per-flow pattern, including beacon-like regular intervals. **Correction:** read identity and size and timing first. Then, if you hold an `SSLKEYLOGFILE` or an RSA private key, decrypt with `-o tls.keylog_file:...` (RSA key decryption works only for non-PFS cipher suites). **Verify it worked** by seeing application fields such as `http.request.method`. "Encrypted" means the payload is hidden, not the whole stream.

**Misconception repair.**

| Wrong hypothesis | Evidence that kills it | Corrected model |
| --- | --- | --- |
| "Rereading my notes refreshes the skill." | Entries that looked familiar fail on a fresh unaided run. | Only retrieval on new input tests ownership. |
| "Failures are only a cost." | A logged failed path becomes a stop trigger that shortens the next triage. | A failure with its killing evidence is a reusable shortcut. |

**Rebuild procedure (timeboxed 30 min).**

| Step | Time | Action |
| --- | --- | --- |
| 1 | 5 min | Pull every failed path from your two drill logs into the three-column format. |
| 2 | 10 min | Notes closed, blank file: write one trigger-to-command line per technique (triage, filter, follow, export, decrypt, covert channel, scripted extractor). |
| 3 | 10 min | Run each line on the unseen capture. Judge by tool output, hit count, file parse, or hash, never by comparing to notes. |
| 4 | 5 min | Score pass or fail. If more than 3 fail, stop and schedule the re-drills. |

> [!check]- Why not copy commands from notes into the sheet?  
> Copying tests reading, not recall. A failure you cannot see cannot be logged, and the sheet then overstates what you can do under the clock.

### Exit Check (Production & Transfer)

> [!question]  
> **(a)** Your fresh run fails 5 of 12 sheet entries, and 3 of those 5 are DNS-channel entries. State what you do next and explain, in causal terms, why patching the 5 from your notes is the wrong move.  
> **(b)** Transfer: an unseen capture shows many ICMP echo requests. Write the log row's *trigger* and *first test*, with the filter you would run, and name one alternative you reject.
>
> > [!check]- Answer & Why  
> > **(a)** More than 3 entries failed, so the written stop trigger fires: stop and schedule production re-drills for the owning units, here the DNS covert-channel unit. Patching from notes restores recognition without recall. The entry would pass today because you just read it and fail again under the clock, leaving the real gap hidden. Three failures in one domain also say the gap is conceptual (label fingerprints, decode stopping rules), not typing.  
> > **(b)** **Trigger:** the artifact signature is echo traffic whose size or data field varies where a normal ping payload is a constant pattern. **First test (cheapest):** extract the data field: `tshark -r cap.pcap -Y 'icmp.type==8' -T fields -e data.data | sort | uniq -c | sort -rn | head`. A varying value where the protocol expects a constant marks a data carrier. **Rejected alternative:** reading every packet in the GUI, which is slow and gives no stack count. After the test, reconstruct in packet order and validate the decoded format before submitting.

### Retention Anchors

**Core primitives**

- Log row: *hypothesis → killing evidence → correction*, plus the rejected alternative and a stop trigger.
- Sheet entry: *artifact signature → command*, written from a blank file with notes closed.
- Judge by a tool's output, a hit count, a format parse, or a hash, never by your notes.

**Causal edges**

- Retrieval on new input exposes weak entries, so the failures are information.
- A logged killing evidence becomes a stop trigger, so the same wrong path costs less next time.
- Recognition without recall passes a notes check and fails under the clock.

**Boundary conditions**

- More than 3 failed entries means stop and re-drill the owning units. Do not patch.
- Killing evidence must come from tool output. A feeling that "it didn't look right" is not evidence.
- Outputs are yours: nothing here is a recorded result, and your log supplies the real values.
- Retired captures and public sample archives only. No active-competition material.

This is the final unit of the curriculum. Your next step is the spaced re-run of your sheet on a new capture.
