## Chapter 8 Synthesis: Memory Forensics II: Exfiltration Evidence and Triage

This chapter has one habit running through all four units: **a finding is only as strong as its scope.** Every tool answers a narrow question. Your job is to say exactly what it answered, what it could not see, and what would prove you wrong.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    IMG["Memory image: record SHA-256 first"] --> INFO["windows.info SystemTime: the right edge of every row"]
    IMG --> WALK["Process walk: pslist and psscan"]
    IMG --> STR["strings hit: raw text with an offset"]

    WALK --> CMD["cmdline in PEB: how a process was launched"]
    WALK --> CON["conhost buffers"]
    CON --> HIST["History buffer: submitted lines only, bounded, no wall-clock time"]
    CON --> SCR["Screen buffer: typed lines plus output"]

    STR --> PT["Page tables"]
    PT --> MAPPED["Process plus virtual address"]
    PT --> FREE["FREE MEMORY: freed residue or unlinked owner"]
    FREE -. "check psscan for a hidden owner" .-> WALK

    WALK --> VAD["VAD regions"]
    VAD --> RWX["Private + read/write/execute: what malfind sees"]
    RWX --> TIE["Content and owner break the tie: MZ, stub, host, parent, network"]
    TIE --> DUMP["Dump and hash the region"]

    IMG --> FS["filescan hit"]
    FS --> DF["dumpfiles"]
    DF --> HZ["Hash plus zero-page count"]
    HZ --> DISK{"Disk copy available?"}
    DISK -->|yes| PD["pagediff against disk"]
    DISK -->|no| FMT["Format integrity check and a narrower claim"]

    IMG --> REG["Registry: compare key and value, last-write time, Volatile column"]

    WALK --> CT["CreateTime: left edge for what a process owns"]
    INFO --> INT["Time interval, never a made-up point"]
    CT --> INT

    CMD --> LEDGER["Ledger row: claim, supporting artifact, falsifying artifact, status, scope"]
    HIST --> LEDGER
    MAPPED --> LEDGER
    FREE --> LEDGER
    DUMP --> LEDGER
    HZ --> LEDGER
    PD --> LEDGER
    FMT --> LEDGER
    REG --> LEDGER
    INT --> LEDGER
```

**How to read the map**

- **Everything starts at the image.** Hash it, then anchor time with `windows.info` before you trust any other row.
- **The process walk feeds almost everything.** Command lines, console history, `malfind`, and creation times all depend on it, so an unlinked process weakens all of them at once.
- **Every path ends in the ledger.** A finding that cannot name its falsifier and its scope is not finished.

### Side-by-Side Discrimination Table

| Pair | Use A when... | Use B when... | Failure mode to avoid |
| --- | --- | --- | --- |
| **`cmdline` vs history buffer** | You need how a process was *launched* (stored in the `PEB`). | You need lines a person *submitted* at a console prompt (conhost). | Treating a launch string as proof someone typed it, or expecting history to hold old, evicted lines. |
| **History buffer vs screen buffer** | You want only submitted input. | You want typed lines *plus* program output. | Quoting output as if the user typed it. Output goes only to the screen buffer. |
| **Strings hit mapped to a process vs `FREE MEMORY`** | The hit maps to a (process, virtual address) pair. You can name an owner. | The page is freed or the owner is unlinked. You can only say the text existed in RAM. | Naming an owner for residue. Also forgetting the plugin maps from list-walked processes, so an unlinked process can *look* like `FREE MEMORY`. |
| **`malfind` hit vs `malfind` silence** | A private, writable and executable region is flagged. It is a lead, not a verdict. | Nothing flagged. That only says "no region matched *this plugin's* view". | "Silence means clean." `malfind` is blind to read+execute flips, unlinked processes, and non-resident pages. |
| **MZ present vs no MZ** | MZ plus a coherent DOS header suggests a PE. Judge whole PE vs stub or fragment. | No MZ tells you the region is not a PE *at the start*. | "No MZ clears it" and "MZ proves malice" are both wrong. JIT engines and injectors look alike, so content and owner decide. |
| **Dumped file vs complete file** | `dumpfiles` returned bytes, then hash and count zero pages. | You have a disk copy, so use `pagediff`. | "It returned a file, so we have it." A cached page proves the page was in RAM, not that the file was whole. |
| **Memory copy vs disk copy** | You want what was cached in RAM at capture. | You want what was stored on disk at another moment. | Assuming they should match. They are two copies at two moments, so explain differences before blaming anyone. |
| **Registry: key/value compare vs hashing a hive** | You compare a specific key and value, with last-write time and the `Volatile` column. | (Almost never.) Hashing a hive says little about one value. | Calling a mismatch "tampering" before checking logs and volatile data. |
| **Capture time vs creation time vs embedded string time** | Capture time is the hard upper bound on every row. | Creation times are lower bounds for what a process owns. String times bound when data *could* have entered memory. | Publishing a single point in time. Without the capture anchor you cannot bound any row, so you should not publish a timeline. |
| **Raw `strings` offset vs physical address** | Treat them as equal only for a flat raw image. | For anything else, map through the tool that knows the layout. | Quoting an offset as an address on a non-flat image. |

### Interleaved Practice Set

> [!question] **Problem 1: The orphan archive name**  
> You run `strings` on a flat raw image and find `C:\Users\dana\Desktop\q3_clients.zip` in a line that looks like a command. Mapping through page tables, the hit lands in `FREE MEMORY`. `windows.info` shows a capture time of 14:40 (guest clock). The history buffer from the only conhost is empty, and the plugin output for that console shows no lines.
>
> 1. What can you honestly say about who typed it?
> 2. What should you check before settling on "residue"?
> 3. Write the one-sentence claim and its status.

> [!check]- Answer & Why
>
> 1. **You cannot name a typist or an owning process.** `FREE MEMORY` means the bytes were there, but freed pages keep old bytes until reuse, so text can outlive its owner. Empty history output is a statement about *your tool's view*, not about the user.
> 2. **Check `psscan` for an unlinked or exited process that could own the page.** The mapping runs from list-walked processes, so an unlinked process can masquerade as `FREE MEMORY`. Also confirm the offset-to-address reading is valid. Offsets equal physical addresses only because this image is flat raw.
> 3. Example: *"The string `q3_clients.zip` existed in a freed page at capture time; no live process owns it."* Status: **observed** for existence, **unsupported** for who typed it or whether the archive was ever created. Falsifier: a `psscan` or `filescan` result tying it to a specific process or file. Scope: image hash, tool and version, the offset.

> [!question] **Problem 2: The tempting red flag**  
> `malfind` flags a private region with read, write, and execute flags in a long-running browser process. The first bytes are not `MZ`. A teammate says, "No MZ, so it's just the browser's JIT. Close it." Another says, "RWX in a browser? That's injected malware."
>
> 1. Which teammate is right?
> 2. What do you do next, in what order, and when do you stop and change approach?

> [!check]- Answer & Why
>
> 1. **Neither has earned the conclusion.** JIT engines and injectors produce the *same* signature, so protection flags cannot separate them. "No MZ" never clears a hit, and a flagged region never proves malice.
> 2. Dump the region and hash it, so your claim points at fixed bytes. Then look at content (any recognizable structure, stub or fragment vs whole PE) and **owner** evidence: what the host legitimately does, its parent, its command line, its network activity. If **20 minutes** of looking at the dump show no recognizable structure, stop staring at bytes and switch to owner evidence. Keep the whole unit within its **75-minute** timebox. Status stays **inferred** until content or owner evidence tips it.

> [!question] **Problem 3: The file that "came back"**  
> `filescan` finds `C:\Staging\bundle.7z`. `dumpfiles` extracts it. A colleague writes in the report: "We recovered the exfiltrated archive." You hash the output and notice about a third of its pages are zero-filled. There is no disk image for this host.
>
> 1. What is wrong with the sentence?
> 2. With no disk copy, can you call the zero pages "holes in the file"?
> 3. What is the strongest claim you *can* make?

> [!check]- Answer & Why
>
> 1. **A returned file is not a complete file.** A cached page proves that page was in RAM, not that the file was complete. Nothing yet connects this file to *exfiltration* either, since that needs a network or process link, which is a different artifact.
> 2. **No.** Counting zero pages as holes with no disk copy to prove it is an error. Zero pages could be uncached data, not missing content. Do a format integrity check on what you have and narrow the claim.
> 3. Example: *"A file named `bundle.7z` was present in the file cache at capture; N of M pages recovered, hash X."* Status: **observed** for presence and hash, **unsupported** for completeness and for exfiltration. If a disk copy later appears, `pagediff` can upgrade the completeness claim.

> [!question] **Problem 4: Pinning down "when"**  
> An investigator writes: "The upload happened at 14:10." Their evidence: a socket to an external address owned by a process whose `CreateTime` is 14:02, a console history line showing an upload command (no time on it), and `windows.info` SystemTime of 14:40. Separately, a Run key value in a registry hive from memory differs from the disk copy's value, and a teammate says "someone tampered with it."
>
> 1. What interval can you actually support?
> 2. What do you say about the 14:10 claim?
> 3. What should you check before the "tampering" claim goes in the ledger?

> [!check]- Answer & Why
>
> 1. **Between 14:02 and 14:40 (guest clock).** A socket cannot predate its owning process, so the creation time is the left edge. Capture is one instant, so nothing later can appear, which is the right edge. Clock skew still applies, because every time is a guest-clock reading.
> 2. **14:10 is unsupported.** History has no wall-clock time in the published output. Nothing here pins the point inside the interval. Rewrite it as an interval and say the point is not determined. Also remember the left edge of coverage is the earliest *surviving* record, since exited or freed objects leave no reliable live record.
> 3. **Check logs and volatility first.** Memory and disk are copies taken at different moments, so a difference needs explaining, not assuming. Compare the key and value with last-write time, and read the `Volatile` column. A mismatch alone is **not** evidence of tampering.

### Novel Transfer Challenge

> [!question] **Triage ticket: "Did Priya's laptop leak the pricing sheet?"**  
> You have one flat raw memory image from a Windows laptop (hash recorded), plus a brief from the helpdesk. Facts you gather:
>
> - `windows.info` SystemTime: 09:55 (guest clock).
> - `pslist` shows a `sync_agent.exe` created at 09:20. `psscan` shows one extra terminated entry for `zip_helper.exe`, with a CreateTime of 09:31 and an exit time before capture.
> - A strings hit for `pricing_2026.xlsx` maps to `FREE MEMORY`.
> - `filescan` finds `pricing_2026.xlsx`. `dumpfiles` returns it, but about half its pages are zero-filled. No disk image exists.
> - `malfind` returns nothing for `sync_agent.exe`.
> - A network connection from `sync_agent.exe` to an external address is present.
>
> Write **three ledger rows** (claim, supporting artifact, falsifying artifact, status, scope) that you can defend, and name the **one next step** that would most improve the weakest conclusion.

> [!check]- Answer & Why  
> **Row 1: Timing of the connection.**
>
> - *Claim:* `sync_agent.exe` held an external connection at some point between 09:20 and 09:55 (guest clock).
> - *Supporting:* the connection record, `sync_agent.exe` CreateTime 09:20, `windows.info` 09:55.
> - *Falsifying:* evidence the owner is a different process, or a skewed guest clock.
> - *Status:* observed (connection exists); the interval is inferred. *Scope:* this image hash, tool and versions. The left edge is the earliest surviving record, so earlier activity is not excluded.
>
> **Row 2: The spreadsheet in memory.**
>
> - *Claim:* `pricing_2026.xlsx` was in the file cache at capture, with about half its pages recovered.
> - *Supporting:* `filescan` hit, `dumpfiles` output, hash, zero-page count.
> - *Falsifying:* a disk copy or integrity check showing the file is complete, or a different file at that path.
> - *Status:* observed (presence and recovered pages); **unsupported** for completeness. Without a disk copy, zero pages are not proven holes. *Scope:* image hash, tools, offsets.
>
> **Row 3: Link between the file and the upload.**
>
> - *Claim:* **No supported link** between `pricing_2026.xlsx` and the external connection. The strings residue is in `FREE MEMORY` with no live owner, and the extra `psscan` entry (`zip_helper.exe`, 09:31, exited) is a *candidate* owner only.
> - *Supporting:* the `FREE MEMORY` mapping and the `psscan`-only entry. *Falsifying:* page-table evidence tying that residue to `zip_helper.exe`, or command-line or console evidence naming both.
> - *Status:* **unsupported**. The `malfind` silence for `sync_agent.exe` says only that `malfind` found no matching region, and it is blind to unlinked processes and non-resident pages. It does not clear anything.
>
> **Weakest conclusion and best next step:** the file-to-upload link. Check whether the `psscan` entry for `zip_helper.exe` can be dumped or mapped (cmdline, handles, or the residue page's owner). Evidence tying that process to both the spreadsheet and the 09:20-to-09:55 window would upgrade Row 3. If it cannot be recovered, say so in the report and keep it unsupported. Then request the disk copy so `pagediff` can resolve completeness.
