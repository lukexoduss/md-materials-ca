## Memory Timelines and Their Limits

### Advance Organizer

**Where you are.** Chapter 8 of 10, Memory Forensics II. You can already list processes, read command lines, and pull files and registry hives out of a memory image (ch08.it01 showed what was typed or launched in live processes; ch08.it03 showed how to extract content and cross-check it against a disk copy). From ch03.it04 you know how a super-timeline sorts many sources into one time-ordered list and how to pivot on a time window.

**The problem this unit solves.** The question is "what did the user exfiltrate, and when?" and the only evidence is a memory dump. A disk timeline can reach back months. A memory dump is a copy of RAM (the computer's working memory) taken at one instant, so it holds only what was still alive at that instant. Reading it as a history will make you say things the evidence cannot support.

**Three new ideas** (all defined below):

- **Memory-derived time anchor:** a timestamp you read out of the dump that you can pin events to.
- **Capture time as the upper bound:** nothing in the image can have happened after the moment of capture.
- **Coverage limit of a snapshot:** the span of time the image can speak about at all, and the span where it is silent.

**Artifact for this unit:** `cridex.vmem`, a retired, publicly archived Windows XP memory image from the Volatility Foundation's public sample set. It contains the Cridex banking-trojan infection, so it is a safe, legal practice target.

> [!question] Entry Prediction  
> You have `cridex.vmem`. A colleague says: "The dump proves the user's session started sending data out at about 02:43." Before reading on, commit to an answer. (1) What single timestamp must you establish first, and why that one? (2) What is the strongest statement you could defend about when a network connection in the dump was opened?
>
> > [!check]- Answer & Why  
> > (1) The **capture time**, the moment the RAM copy was taken. It is the one timestamp that bounds every other row from above, and it is the cheapest to read. Every later judgement ("was this recent?", "is this inside coverage?") is measured against it.  
> > (2) Only an interval: *after the owning process was created, and no later than capture*. Memory structures for connections on this OS carry no creation time of their own (shown below), so a point time like "02:43" would be invented precision. If your answer was a single time, that is the habit this unit repairs.

---

### Concrete-to-Abstract Model

#### Concrete: the first three readings on Cridex

Plain-language terms first:

- **Process:** a running program. The OS keeps a small record for each one, including the time it was created.
- **Guest clock:** the clock inside the machine that was running when RAM was copied. Every time in a memory image is a reading of this clock, so it can be wrong (clock skew, from ch00.it02, is bounded but real).
- **Snapshot:** one instant, not a recording.

**Cheapest discriminating artifact first.** Of everything in the dump, the capture time costs one command and constrains every other row, so you read it first.

```bash
# Base image: Kali rolling (Debian-based). Package: volatility3 from the Kali repo (free).
# Entry point is `vol` on Kali packages; `vol3` on pip installs. Check: which vol vol3
# Record the version you ran (do not trust memory): vol --help | head -n 3
sha256sum cridex.vmem | tee cridex.sha256     # integrity witness, record it before analysis
vol -f cridex.vmem windows.info               # prints a SystemTime row among kernel details
```

**Reference value, with the status stated honestly.** The public Cridex walkthroughs for Volatility 2 report the image date/time as **2012-07-22 02:45:08 UTC**. Volatility 3 prints the same underlying value under the field name `SystemTime`. I did not re-run this in this session. [Unverified] Your own run is the observation; write down what you see, and if it differs from the reference, trust your run and note the difference.

**Process creation times** come from a different place: the process record itself.

```bash
# Same image/package as above.
vol -f cridex.vmem windows.pslist             # CreateTime column = kernel-written at process creation
vol -f cridex.vmem windows.psscan             # pool-scan view; use it if pslist misses entries (ch08 earlier units)
```

Reference rows from public Cridex walkthroughs (same caveat, [Unverified], re-run to confirm):

| Process | PID | Created (UTC, reference) |
| --- | --- | --- |
| explorer.exe | 1484 | 2012-07-22 02:42:36 |
| reader_sl.exe | 1640 | 2012-07-22 02:42:36 |
| alg.exe | 788 | 2012-07-22 02:43:01 |
| wuauclt.exe | 1136 | 2012-07-22 02:43:46 |
| wuauclt.exe | 1588 | 2012-07-22 02:44:01 |

> **Plugin-support check before you read any silence.** Network plugins are written for specific Windows generations. `windows.netscan` targets Vista and newer pool structures, and Cridex is Windows XP. [Unverified] I have not confirmed whether your Volatility 3 build parses XP connections. If it prints nothing, that is a statement about the plugin, not about the machine. The public Cridex walkthroughs used Volatility 2's `connscan` and `connections` for this image, and those are the free equivalent (Volatility 2 needs Python 2; it is not a Kali-packaged tool, so check availability before planning around it). The reference result: **PID 1484 (explorer.exe) owns connections to two remote endpoints on port 8080.** [Unverified: recalled from public walkthroughs; confirm with your own run.]

#### Representational: what the image can and cannot see

```mermaid
flowchart LR
    A["Before earliest surviving creation time<br/>SILENT: no live object, no coverage"] --> B["02:42:36<br/>explorer.exe 1484 created<br/>(kernel-written record)"]
    B --> C["Connections owned by 1484 exist<br/>NO own timestamp on XP<br/>interval only: after B, up to D"]
    C --> D["02:45:08<br/>CAPTURE TIME<br/>upper bound for every row"]
    D --> E["After capture<br/>IMPOSSIBLE to appear in this image"]
```

Read the diagram as three zones. Left of the first creation time the image is silent. Between the earliest creation time and capture, the image holds live objects whose times you can bound. Right of capture, nothing can be in the image.

#### Abstract: the invariant

For any object $o$ that is still present in the image (live, or leaving a trace such as a stale record):

$$
t_{\text{created}}(o) \;\le\; t_{\text{observable}}(o) \;\le\; T_{\text{capture}}
$$

- The **lower bound** comes from the owning process's creation time (a socket cannot be older than the process that owns it, assuming the owner attribution is right).
- The **upper bound** is always the capture time.
- **Coverage:** for a user session, the image speaks only about the window from its earliest surviving creation time to capture. With the reference values that window is $02{:}45{:}08 - 02{:}42{:}36 = 2\text{ min }32\text{ s} = 152$ s for `explorer.exe`'s life.

**Strings as time anchors, a second kind.** A string inside a process's memory may carry its own time, for example an HTTP `Date:` response header (you know headers from the HTTP unit). That time was set by the *server's* clock when the data was produced, so it bounds when the data could have entered memory: $t_{\text{server}} \lesssim t_{\text{in memory}} \le T_{\text{capture}}$. Two cautions: it says nothing about what the user did with the data, and it inherits the server clock's accuracy. Attribute any such string to a process via its virtual address (from ch08.it01) before you rely on it.

---

### Worked → Faded Practice + Misconception Repair

#### The decision, shown

| Candidate approach | Verdict | Why |
| --- | --- | --- |
| **Anchor on capture time, then bound each row** | **Chosen** | One cheap reading constrains every later claim; matches "cheapest discriminating artifact first". |
| Run the full timeliner and read every row | Rejected as a *first* step | Volume without a frame; you cannot tell which rows are inside coverage. Use it *after* the anchor, with `-r csv` and a time-window filter (the ch03.it04 skill). |
| Treat process order or PID order as history | Rejected | PIDs are reused and the list is only the survivors; order is not a log. |
| Take time from registry hive times extracted from memory | Rejected for this question | Those are disk-state write times, a different question from "what was live and when". |

#### Worked example: from artifacts to defensible claims

**Step 1. Anchor.** `windows.info` gives capture time $T$ = reference 02:45:08. Status: **observed** (it is a guest-clock reading, subject to clock skew).

**Step 2. Creation times.** `pslist` gives `explorer.exe` (1484) created 02:42:36 and `reader_sl.exe` (1640) created 02:42:36. Status: **observed**. Why trustworthy: the kernel writes `CreateTime` when it builds the process record, so user programs cannot set it casually (the same user-mode-versus-kernel writability contrast you drew for NTFS timestamps in the disk units). What can still go wrong: the guest clock itself being wrong, and a recycled record belonging to a different process.

**Step 3. Connections.** The connection structures on this OS show endpoints, state and owning PID, but no time. So the statement is: *a connection owned by PID 1484 existed in the interval [02:42:36, 02:45:08]*. Status: **inferred**, because the lower bound rests on the owner-PID attribution being correct. Falsifier: the PID's process record turning out to be stale or reused. Pool-scan results can include closed or stale entries (from the netscan unit), so "existed" is the strongest verb, not "was open at capture".

**Step 4. The exfiltration question.** "Data was sent" would need payload or byte counts. The structures give neither. Status: **unsupported**. Support would be a buffer residue in a process's memory or a packet capture (a different artifact class); falsifier would be nothing that this image can supply on its own.

**Step 5. Timeline from the five rows plus capture:**

| Time (UTC, guest clock) | Claim | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- | --- |
| ≤ 02:45:08 | Image was captured no later than this | `windows.info` SystemTime | Evidence the guest clock was changed | observed |
| 02:42:36 | `explorer.exe` 1484 created | `pslist` CreateTime | Stale or recycled record at that PID | observed |
| 02:42:36 | `reader_sl.exe` 1640 created | `pslist` CreateTime | Same | observed |
| 02:42:36 → 02:45:08 | A connection owned by 1484 existed to a remote port 8080 endpoint | Connection structure with owner PID | Owner PID shown wrong or entry stale | inferred |
| Not given | Data left the host | none in memory | A packet capture showing no such traffic | unsupported |
| Before 02:42:36 | Anything about the session | none | none | outside coverage |

#### The failed path

**Wrong hypothesis:** "Nothing about a file upload appears in memory, so no upload occurred."

**Evidence that kills it:** the snapshot is only live state, and here the user-visible session is at most 152 s wide on the reference values. A file uploaded an hour earlier, from a process that has since exited, leaves no live structure. Freed pages may leave residue, but residue is partial and unpredictable. So "found nothing" has to be written as an absence statement *with its scope*: "In `cridex.vmem` (sha256 recorded), captured at 02:45:08, no live record of X was found by plugin P; the image does not cover earlier time."

> [!question] Faded step  
> Using the reference values, state the narrowest interval you can defend for "the connection owned by PID 1484 existed", and give its status. Then say what one new fact would let you shrink the interval from the left.
>
> > [!check]- Answer & Why  
> > Interval: 02:42:36 to 02:45:08 (152 s wide). Status: inferred (it depends on the owner-PID attribution). The interval's right edge is the capture time. Its left edge is the owning process's creation time, because a socket cannot predate its owner. To shrink it from the left you need a timestamp on the connection itself, for example a creation field on a newer Windows version (the netscan structures on Vista and newer carry one) or a time-carrying string attributed to that process. Neither is available on this XP image, which is why the honest answer is an interval, not a moment.

#### Misconception repair

| Misconception | Why it fails |
| --- | --- |
| "Memory covers the whole session history." | RAM holds what is alive or not yet overwritten. Exited processes and closed connections vanish or decay. The image covers a window ending at capture, and the left edge is the earliest surviving record, not the start of the user's activity. |
| "Memory times are as reliable as filesystem times." | Both come from the guest clock, but they differ in three ways. Filesystem times persist for months and can be cross-checked by several attributes (the SI/FN contrast). Memory times are sparse (some structures, like XP connections, carry none) and are overwritten as pages are reused. And the capture-time anchor depends on how the image was taken: for a suspended-VM file like `.vmem` the machine was paused, so smearing is likely small [Inference], but you should still state the acquisition method. |

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In two or three sentences, explain why the capture time is an *upper bound* for every timestamp-derived claim from a memory image, and why that makes "nothing found" a coverage-limited result.
>
> > [!check]- Answer & Why  
> > A memory image is a copy of RAM made at one instant, so every structure in it was written by or before that instant; nothing from after capture can exist in it. Absence therefore only means "not live (or not recoverable) by capture time", and it says nothing about earlier moments the live state no longer reflects. A defensible "nothing found" names the image, the capture time, the plugin used, and the span that was not covered.

> [!question] Exit Check 2: Novel application (reasoning exercise, schematic values, not tool output)  
> You are given a different Windows 10 memory image captured at time $T$. The question is whether the user exfiltrated a file at some time last week. `windows.netscan` lists no connections to the suspect host, and the earliest process creation time in the image is 11 days before $T$ for a long-running service. You also find a user-session process created 90 minutes before $T$. Write the status for the claim "no exfiltration to that host last week", and one sentence on what the process times tell you about coverage.
>
> > [!check]- Answer & Why  
> > Status: **unsupported** (not "refuted"). The scope sentence is: "In this image (hash recorded), captured at $T$, netscan found no connection to the host; the user session visible in memory started 90 minutes before $T$, so last week is outside what it can show." The long-running service's creation time is not the user session's coverage; use the creation time of the processes relevant to the question. A claim can be strengthened only by an artifact class with a longer reach, such as a disk-side record or a log, which is where the next chapter goes.

---

### Retention Anchors

**Core primitives**

- Capture time (`windows.info` SystemTime) is read first and bounds every row from above.
- Creation times (`pslist`/`psscan` CreateTime) are kernel-written lower bounds for what a process owns.
- String-embedded times bound when data could have entered memory, subject to the other clock's accuracy.
- Claim form: one sentence, supporting artifact, falsifying artifact, status (observed / inferred / unsupported).

**Causal edges**

- A socket cannot predate its owning process, so owner creation time gives the left edge of the interval.
- Capture is one instant, so nothing later can appear, which fixes the right edge.
- Exited or freed objects leave no reliable live record, so the left edge of coverage is the earliest surviving record, not the start of the activity.

**Boundary conditions**

- All times are guest-clock readings; clock skew still applies.
- Some structures carry no time (XP connections), so intervals, not points.
- Read a plugin's OS support before reading its silence.
- Timebox: 60 minutes. Re-triage if the capture time cannot be established within about 15 minutes (check symbol/banner match from ch07.it02, then try the Volatility 2 fallback); without the anchor, no row can be bounded and you should not publish a timeline.

**Spiral links:** `timeliner` output is the memory-side sibling of the plaso pivoting in ch03.it04; Volatility 3 needs a symbol table that matches the kernel banner (ch07.it02); FILETIME values shown as UTC come from the epoch and zone rules of ch00.it02.
