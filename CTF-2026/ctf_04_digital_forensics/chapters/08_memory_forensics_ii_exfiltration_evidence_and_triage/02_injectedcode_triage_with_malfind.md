## Injected-Code Triage with malfind

### Advance Organizer

**Where you are.** Chapter 8 of 10 (Memory Forensics II), unit 31 of 38. The chapter question is "what did the user exfiltrate, and when?" A process list says which programs were running. It does not say whether a trusted program such as `explorer.exe` was carrying someone else's code. *Injected code* is code one program writes into another running program's RAM, so its activity carries the host's name.

**Two refreshers.**

- **ch07.it03:** `pslist` walks the kernel's linked list of processes, while `psscan` scans raw RAM for process structures, so `psscan` finds processes `pslist` misses.
- **ch07.it01:** a process's address space is a set of regions (Linux shows them as `/proc/PID/maps` lines), and a memory image is a physical-RAM copy that must be translated back into those regions.

**Three new ideas (budget 3 of 4).**

1. *VAD protection flags.* A **VAD** (Virtual Address Descriptor) is Windows' kernel record for one region of a process's address space, the counterpart of one `maps` line. It stores the region's start, end, access rights, and whether a file backs it.
2. *MZ-header and shellcode heuristics.* These are quick looks at a region's first bytes.
3. *False-positive classes.* These are benign things that trip the same detector.

**Problem solved.** `malfind` prints a lead, not a verdict. You will learn to turn a lead into a claim with a supporting artifact, a falsifying artifact, and a status.

**Timebox: 75 min for a novice.** Stop and re-triage if the dumped region still shows no recognizable structure after 20 minutes. Then stop reading bytes and use the owner evidence from the table below.

> [!warning] Provenance of every output below  
> I could not run Volatility against the sample images in this authoring environment. Outputs shown are quoted from public archives: the Volatility Foundation wiki's `zeus.vmem` run (Volatility **2.4**) and the Foundation's Poison Ivy post. Where I derive something from them, it is tagged `[Inference]`. Version-specific details I could not verify are tagged `[Unverified]`. For your Kali run, record your own output and compare. Do not assume mine.

> [!question] Entry Prediction  
> `malfind` flags regions that are private (not file-backed), writable, and executable. You are an attacker who has already written code into a victim process and want `malfind` to report nothing. Which single property would you change *after* writing, and what does that tell you about the phrase "malfind found nothing"? Answer in one sentence before opening the check.

> [!check]- Answer & Why  
> Change the protection from read+write+execute to **read+execute**. The OS lets a process do this to its own memory after writing, and the code still runs. A detector keyed on "writable and executable" then no longer matches. So "nothing found" covers only regions that were still writable+executable *when the RAM was captured*. It is a scoped absence, not a clean bill. The mirror image also holds. Legitimate JIT engines (which compile code at run time) often *keep* regions writable and executable, so hits can be benign. Both directions say the same thing: the permission bits are evidence about *mechanics*, not *intent*.

### Concrete-to-Abstract Model

**Concrete: a real hit.** The Volatility Foundation's own `malfind` documentation shows a run against `zeus.vmem` (a Zeus banking-trojan sample, listed on the Foundation's Memory-Samples wiki page). It reports two regions in explorer.exe PID 1724, both PAGE_EXECUTE_READWRITE: one at 0x1600000 starting with b8 35 00 00 00 e9..., one at 0x15d0000 starting with 4d 5a. I trimmed repeated lines: [github](https://www.github.com/volatilityfoundation/volatility/wiki/Command-Reference-Mal)

```text
# Source: Volatility Foundation wiki, Command-Reference-Mal (Volatility 2.4). Not run by me.
Process: explorer.exe Pid: 1724 Address: 0x1600000
Vad Tag: VadS Protection: PAGE_EXECUTE_READWRITE
Flags: CommitCharge: 1, MemCommit: 1, PrivateMemory: 1, Protection: 6
0x01600000  b8 35 00 00 00 e9 cd d7 30 7b b8 91 00 00 00 e9   .5......0{......

Vad Tag: VadS Protection: PAGE_EXECUTE_READWRITE
Flags: CommitCharge: 38, MemCommit: 1, PrivateMemory: 1, Protection: 6
0x015d0000  4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00   MZ..............
```

**Representational: reading the fields.**

| Field | Meaning | Value here |
| --- | --- | --- |
| `Address` / `Start VPN` | Region start in the process's virtual space | `0x1600000`, `0x15d0000` |
| `Vad Tag: VadS`, `PrivateMemory: 1` | Not backed by a file on disk | private |
| `Protection` | Access rights: read, write, execute | `PAGE_EXECUTE_READWRITE` |
| `Protection: 6` | The same right in the VAD's internal numbering (the output pairs 6 with this name) | 6 |
| `CommitCharge` | Pages actually committed (1 page = 4096 bytes) | 1 and 38 (≈152 KiB) |
| Hex line | First bytes of the region | see above |

Normal program code is mapped from a file as read+execute, and normal data is read+write with no execute. A *private* region that is writable *and* executable is where something wrote code at run time. That is the only thing `malfind` asserts.

**Structural view: decide from three axes, after you have preserved the bytes.**

```mermaid
flowchart TD
  A["malfind hit: PID, address range, tag, protection"] --> B["Dump region and hash it (bytes now fixed)"]
  B --> C{"Protection: private and writable+executable?"}
  C -- "no" --> X["Not this plugin's class: record scope, move on"]
  C -- "yes" --> D{"Content: first bytes"}
  D -- "MZ and coherent DOS header" --> E["Structured PE: strong candidate"]
  D -- "plausible machine code, no MZ" --> F["Stub or fragment: class unknown"]
  D -- "zeros or data-like" --> G["Permission alone: weak"]
  E --> H{"Owner: does this process legitimately generate code?"}
  F --> H
  G --> H
  H -- "no JIT, .NET or Java loaded" --> I["Claim: injected code. Status: inferred"]
  H -- "JIT runtime loaded" --> J["False-positive class not excluded: need a second artifact"]
```

**Invariant.** A `malfind` hit is a lead that becomes a claim only when protection, content, and owner agree. Each axis has an artifact that can overturn it, as the table shows.

| Axis | Cheapest artifact | Can support | Falsifier |
| --- | --- | --- | --- |
| Protection | `malfind` header line | Region was private and writable+executable at capture | File-backed, or not executable |
| Content | First 64 bytes, then the dump | PE, stub, or fragment | All zeros, or matches a runtime's JIT pattern |
| Owner | Process name, parent, loaded modules | Whether the host legitimately writes code | A JIT or .NET runtime is loaded |

### Worked → Faded Practice + Misconception Repair

**Setup (10 min).** Download `zeus.vmem` from the Volatility Foundation's Memory-Samples wiki page, then run:

```bash
# base: Kali rolling | pkg: volatility3 from the Kali archive | observed output: none captured by me
sudo apt update && sudo apt install -y volatility3
vol --version              # record the printed version here: ________
                           # [Unverified] the entry point may be vol, vol3 or volatility3: run `which vol vol3 volatility3`
sha256sum zeus.vmem | tee zeus.vmem.sha256   # integrity witness before any analysis
vol -f zeus.vmem windows.pslist | grep -i explorer   # find the PID; the wiki run used 1724
```

*Free-equivalent note:* Volatility 2.x (also free) printed the output quoted above. Its labels differ: `Address` instead of `Start VPN`, and no `Notes` column in my recollection `[Unverified]`. If Volatility 3 cannot resolve symbols for this old Windows XP-era image, use Volatility 2 and label the output as such.

**Worked example: hit #2 (the MZ region), with the reasoning.**

1. **Write the claim as one sentence:** "A region of explorer.exe (PID 1724) contains a Portable Executable (PE) file that was written into private memory at run time." *Why first:* it tells you what would count as a falsifier.
2. **Protection axis.** `VadS`, `PrivateMemory: 1`, execute+read+write. No file backs it, so it is not a normal loaded module.
3. **Content axis.** Split `4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00` into little-endian 16-bit fields, as in CTF 01's struct reading:
   - `4d5a` is `MZ`, the PE signature.
   - `9000` is 0x0090 and `0300` is 0x0003.
   - `0000` is 0x0000, `0400` is 0x0004, `0000` is 0x0000.
   - `ffff` is 0xFFFF and `0000` is 0x0000.

   These match the usual layout of the old DOS header at the start of a PE: last-page byte count, page count, relocation count, header size in paragraphs, minimum and maximum extra paragraphs, initial stack segment. Two stray bytes do not look like that. A coherent header does. `CommitCharge: 38` also matches a whole executable (≈152 KiB), not a one-page stub.
4. **Dump and hash before judging:**

```bash
# base: Kali rolling | pkg: volatility3 | observed output: none captured by me
mkdir -p out && vol -o out -f zeus.vmem windows.malfind --pid 1724 --dump
ls -l out/                        # dump filenames embed PID and address range [Unverified: confirm in your version]
sha256sum out/*.dmp | tee out/SHA256SUMS
xxd out/<the-0x15d0000-file> | head -4   # expect 4d 5a at offset 0; record what you actually see
```

*Chosen:* dump and hash first, because the hash pins the exact bytes your claim refers to. *Rejected:* trusting the plugin's label (it states a heuristic, not a finding), and running `strings` over the whole process first (slow, noisy, and not the cheapest discriminating artifact).  
5. **Owner axis.** `explorer.exe` is the Windows shell and does not host a JIT by default `[Inference]`. Confirm with `vol -f zeus.vmem windows.dlllist --pid 1724` and look for .NET or Java runtime DLLs. Their absence lowers the false-positive risk but does not remove it, because shell extensions can load runtimes.  
6. **Status.** Protection and bytes are *observed* (in the cited run). "Injected PE" is *inferred*. "It is Zeus" is *unsupported* by this output. The family label comes from the image's published provenance. Who injected it, and when, is also unsupported, because `malfind` records neither.

> [!question] Faded step: decode hit #1 (no MZ)  
> The first region starts `b8 35 00 00 00 | e9 cd d7 30 7b`. (a) Decode both instructions: `b8` is `mov eax, imm32` and `e9` is `jmp rel32`, a jump relative to the *next* instruction. (b) Compute the jump target. The region starts at `0x01600000`, and `e9` sits at offset 5 with length 5. (c) State a status and one falsifying artifact.

> [!check]- Answer & Why  
> **(a)** `mov eax, 0x35`, then `jmp` with rel32 bytes `cd d7 30 7b`, which read little-endian as `0x7b30d7cd`.  
> **(b)** The next instruction is at offset 10, so the base is `0x1600000 + 0xA = 0x160000a`. Target = `0x160000a + 0x7b30d7cd = 0x7c90d7d7`.  
> **(c)** `[Inference]` Windows XP (32-bit) normally loads `ntdll.dll` near `0x7c900000`. A `mov eax, <number>` at the start of a function is the typical opening of an ntdll system-call stub. The code jumps to 5 bytes past `0x7c90d7d2`, which is exactly the length of the instruction it copied. So this looks like an **inline-hook trampoline**: the malware overwrote the first bytes of a system function with a jump to its own code, and saved the displaced instruction here plus a jump back. The second stub at offset 10 (`b8 91 00 00 00 e9`) fits the same pattern. **Status: inferred.** **Falsifier:** `windows.dlllist --pid 1724` shows `ntdll.dll` whose base and size do *not* contain `0x7c90d7d2`. This region has no MZ header and is still code, which is why "no MZ" never clears a hit.

**Misconception repair.**

- **"A malfind hit is a verdict."** *Failed path:* the hypothesis "every hit is malware" is killed by documented benign producers. MemProcFS's detection docs rate its equivalent private-RWX check as a medium false-positive risk, noting JIT-heavy processes make such memory common. The Quincy research paper describes malfind as suffering from a high false-positive rate. Course notes from Sam Bowne also list .NET JIT output as a known false-positive source. I am citing documentation here, not an archived image with a browser-JIT hit, because I found none. Make your own in 20 minutes: boot a clean Windows VM, open a browser and a .NET app, capture RAM, and run `malfind`. Expect hits whose bytes look like the no-MZ stub above. Then use the owner axis to separate them. [github.com +2](https://github.com/ufrisk/MemProcFS/wiki/FS_FindEvil/7fa9a2596b5d6d04cedb9d6da8be8e6bb8d81d90)
- **"Malware always has an MZ header in memory."** Hit #1 above has none and is still code. Injected PEs can also have their headers overwritten after loading. `[Inference]` Forrest Orr's Moneta research on legitimate dynamic code allocation, false positives, and stealth is one place this evasion is discussed. [cyberark](https://www.cyberark.com/resources/threat-research/masking-malicious-memory-artifacts-part-ii-insights-from-moneta)

**Negative evidence, deliberately.** A scoped absence entry reads: "No region that is private and writable+executable with non-zero first page, in PIDs walked by `pslist`, in image SHA-256 `…`, by `malfind` version `…`." Its blind spots follow from the earlier units:

- Regions flipped to read+execute (see the entry prediction).
- Processes unlinked from the list (`psscan` can see them; `malfind` walks the list in the versions I know `[Unverified]`).
- Pages swapped out to disk, which a physical-RAM copy does not contain.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: transfer to a new real image  
> In the Foundation's Poison Ivy sample, `explorer.exe` (PID 1096) had 20+ memory segments that `malfind` flagged, mostly beginning with function prologues such as PUSH EBX or PUSH EBP. One hit begins `55 8b ec 81 c4 d4 fe ff ff 56 8b 75 08 6a 00 6a`, and another begins `00 11 42 ab 71 07 4a ab 71 2b 3e ab 71 27 4c ab`. (a) Decode the first four instructions of the first hit. (b) Write the claim, one supporting artifact, one falsifying artifact, and a status. (c) What can you say about the second hit from those 16 bytes? [volatilityfoundation](https://volatilityfoundation.org/reverse-engineering-poison-ivys-injected-code-fragments/)

> [!check]- Answer & Why  
> **(a)** `55` is `push ebp`, `8b ec` is `mov ebp, esp`, and `81 c4 d4 fe ff ff` is `add esp, 0xfffffed4`, which is `sub esp, 300`. That is a standard function prologue reserving a 300-byte stack frame, so this hit is a code *fragment*, not a whole PE.  
> **(b)** Claim: "explorer.exe PID 1096 contains code that was written into it at run time." Supporting: the private RWX regions with prologue bytes. Falsifying: an owner check showing a JIT runtime loaded, or regions that turn out to be file-backed. Status: **inferred**. Twenty-plus hits from one process are one finding with many fragments, not twenty findings.  
> **(c)** Almost nothing. Those bytes do not look like a prologue and may be data. Protection says the region *could* hold code, not that it does. Status: **unsupported** until you dump it, hash it, and look at more than 16 bytes.

> [!question] Exit Check 2: production  
> You ran `malfind` over every PID in `pslist` for an image and PID 1484 produced no output. Write the one-line scoped absence entry, and name two reasons it does not prove PID 1484 is clean.

> [!check]- Answer & Why  
> Entry: "No private, writable+executable region with a non-zero first page was reported by `malfind` (version recorded) for PID 1484, among processes walked by `pslist`, in image SHA-256 `…`." It is not proof of cleanliness for two of three reasons. Code can be flipped to read+execute after writing, so it is no longer writable+executable at capture. Pages can be swapped out and absent from the RAM copy. (A third reason: if 1484 were unlinked from the list, `malfind` would not have scanned it at all.) The entry names the scope so a reader can see exactly which questions it answers.

### Retention Anchors

- **Primitives:** VAD (region record); private vs file-backed; read/write/execute flags; MZ plus DOS-header coherence; stub or fragment vs whole PE; owner (what the host legitimately does).
- **Causal edges:**
  - Runtime-written code needs a writable region.
  - A region that is writable and executable and private is the signature `malfind` can see.
  - JIT engines and injectors produce the same signature, so protection cannot separate them.
  - Content and owner break the tie.
  - Dump and hash fixes the bytes your claim refers to.
- **Boundary conditions:**
  - `malfind` is blind to regions flipped to read+execute, to unlinked processes, and to non-resident pages.
  - "No MZ" never clears a hit, and "MZ" never proves malice.
  - Family names and timing are unsupported by this plugin alone.
- **Stop-and-re-triage:** 20 minutes with no recognizable structure in the dump, then switch to owner evidence (process, parent, command line, network). 75 minutes is the whole-unit timebox.
- **Spiral links:** the VAD is the Windows counterpart of the `maps` line from ch07.it01. `malfind`'s coverage is inherited from the process walk of ch07.it03.
- **Next:** ch08.it03, Extracting Files and Registry from Memory.
