## Acquisition, Image Formats, and Volatility 3 Symbols

### Advance Organizer

**Goal.** Given a memory file you have never seen, do three things before you answer the case question:

1. Name its container format.
2. State how far "one moment in time" can be trusted.
3. Get an *info* plugin to complete under Volatility 3, or show that it cannot and switch tools.

**Refreshers.**

- **ch07.it01:** A dump is a copy of *physical* RAM. To see a process's virtual view you translate addresses through page tables, whose root is the DTB (directory table base).
- **ch00.it01:** Evidence is hashed first and handled read-only, so analysis never writes to the original.

**Three new ideas.**

1. **Image format:** how the dump is laid out in the file (raw, vmem, LiME, crash dump).
2. **Acquisition smear and capture-time anchor:** a live copy is taken over a span of time, and you record that span.
3. **Symbol table (ISF) and banner matching:** the lookup data that tells the tool where the OS keeps its structures.

**Applies when:** every memory case, as the first procedure, before any plugin that answers a question about the system.  
**Timebox (novice):** 60 min. **Stop and re-triage if** no symbol match appears by minute 20.

> [!warning] Provenance of outputs in this unit  
> I did not execute these commands while writing. Every "Observed" line is attributed to a named public source. Where I have no such source, the block says "record yours". Nothing here is an invented tool output.

---

> [!question] Entry Prediction  
> You are handed `cridex.vmem` and told "list the running processes." Before reading on, predict:  
> (1) What is your first command, and why is it not a process-listing plugin?  
> (2) If the file came from a machine that was running during capture, is it a consistent picture of one instant?

> [!check]- Answer & Why  
> (1) Your first commands are hash, format check, then an *info* plugin. A process-listing plugin has to read kernel structures, and it can only do that if it knows their layout. That knowledge comes from a symbol table matched to this exact OS build. Without a match the plugin fails, and a failure can look like "nothing found".  
> (2) Not necessarily. A live copy reads pages over a span of time while the OS keeps changing them. Whether a pause-based capture avoids that depends on the method, which is why you record it.

---

### Conceptual Why + Worked Example

#### Concept 1: Image format (what the file physically is)

**Concrete.** A dump is a photocopy of a very long shelf of numbered boxes. Some copiers add a cover sheet describing the shelf, and some add nothing.

**Representational.**

| Format | Layout on disk | Cheapest way to recognise it | Typical producer |
| --- | --- | --- | --- |
| Raw | Bytes are physical memory. File offset = physical address if no gaps were skipped | No magic number (a fixed identifying byte string); that absence is the clue | dd-style tools |
| vmem | Raw guest RAM, with a metadata sidecar (`.vmss`/`.vmsn`) | Extension plus sidecar files in the same folder | VMware suspend/snapshot |
| LiME | Repeating *32-byte header + range bytes*; header starts with magic `45 4d 69 4c` ("EMiL") | First 4 bytes | LiME kernel module (Linux, open source) |
| Windows crash dump | Header, then page data | ASCII `PAGEDUMP` (32-bit) or `PAGEDU64` (64-bit) at offset 0 | Windows crash/full-dump tools |

Volatility 3 knows the VMware sidecar convention. Public lab output shows it warning when no metadata file sits beside a `.vmem`: Volatility 3 prints a warning that no metadata file was found alongside the VMEM file. Treat that warning as information about your *evidence folder*, not as a crash. [tryhackme](https://tryhackme.com/room/volatilityessentials)

**Abstract rule.** Identify the container before the contents. Use sidecar files, then the first 16 bytes (hexdump skills from CTF 01). Record the absence of a magic as a *scoped* result: "no LiME or crash magic in bytes 0–15."

#### Concept 2: Acquisition smear and the capture-time anchor

**Concrete.** Scan a page on a slow flatbed scanner while someone keeps writing on it. The top of the scan shows the page as it was early on, and the bottom shows it later. No instant matches the whole image.

**Representational.** The OS is still running while a live copy reads pages in order:

| Moment | What the copier reads | What the OS does meanwhile |
| --- | --- | --- |
| $t_1$ | Page A: a table listing 10 items | — |
| between | — | Creates an 11th item; updates page A and writes page B |
| $t_3$ | Page B: details of the 11th item | — |

The copy holds the 10-item table *and* the 11th item's details. The two pages never coexisted in that state, so any link between them is untrustworthy.

**Abstract rule.** A live capture covers an interval $[t_{start}, t_{end}]$, not a point. A hypervisor *pause* (VMware suspend) freezes the guest. An *in-guest* tool (LiME, WinPmem) runs inside the system it is copying. The **capture-time anchor** is what you write at acquisition: tool and version, method, start and end, which clock was used, and its measured offset from UTC (clock skew as a bounded error, from earlier chapters).

> [!note] No anchor, no timing claim  
> I found no record in the sources I retrieved of how `cridex.vmem` was captured. [Unverified] Without that record, "consistent instant" is **unsupported** for this file, and you must not assume it.

#### Concept 3: Symbol tables (ISF) and banner matching

**Concrete.** Every street map has coordinates, but they only help if the map is of *your* city.

**Representational.** CTF 01 taught you that struct field offsets sit at fixed byte positions *for one compiled layout*. A different OS build moves them. An **ISF** (Intermediate Symbol Format) file is a JSON description of one build: struct sizes and field offsets, base types, enums, and named symbol addresses. The match key differs by OS:

| OS | Key Volatility 3 uses | ISF location pattern |
| --- | --- | --- |
| Windows | PDB (Microsoft debug-symbol file) name + GUID + age of the kernel found in the dump | `symbols/windows/<pdbname>/<GUID>-<age>.json.xz` |
| Linux / macOS | **Banner**: the kernel's version string found in memory (the `banners.Banners` plugin prints it) | ISF built for that exact kernel, usually with `dwarf2json` |

A public JPCERT/CC walkthrough shows the Windows pattern. It places the converted symbol file under a `ntkrnlmp.pdb` folder inside the symbols directory, then runs `windows.info` with a `-s` option pointing at the symbol directory. The official PyPI page also says to run `windows.info` first to confirm Volatility supports the sample, and it links an official Windows symbol pack. [jpcert](https://blogs.jpcert.or.jp/en/2021/09/volatility3_offline.html)[pypi](https://www.pypi.org/project/volatility3)

**Abstract rule.** Same OS family is not enough. The identifier must match the *build*. If it does not, plugins that read kernel structures cannot run.

---

#### Worked Example: `cridex.vmem`

**Artifact:** `cridex.vmem`, the Windows XP "Malware – Cridex" sample. It is distributed through the Volatility Foundation's Memory-Samples wiki page, under the "Malware - Cridex" description.  
**Environment:** Kali rolling. **Chosen:** info plugin first. **Rejected:** guessing a profile. [packtpub](https://subscription.packtpub.com/book/security/9781788625005/7/ch07lvl1sec48/downloading-test-images-for-use-with-volatility)

```mermaid
flowchart TD
  A["Dump + question"] --> B["Hash, set read-only, log it"]
  B --> C["Format check: sidecar files, first 16 bytes"]
  C --> D["Run info plugin"]
  D -->|"prints kernel base and DTB"| E["Symbols matched: record OS and build"]
  D -->|"Unsatisfied requirement ... symbols"| F["Obtain or build ISF for the exact identifier"]
  F -->|"match before minute 20"| E
  F -->|"no match at minute 20"| G["Re-triage: Volatility 2.6 in labeled Py2.7 container"]
  E --> H["Content plugins allowed; absence claims only from completed runs"]
  G --> H
```

**Step 1: Preserve** *(triggered by: new evidence file; rejected: opening it in any tool first)*

```bash
# Base: Kali rolling | Package: coreutils (preinstalled)
mkdir -p ~/ctf04/cridex && cd ~/ctf04/cridex
# Put cridex.vmem here. If it arrives zipped, unzip first and hash the extracted file.
chmod a-w cridex.vmem
sha256sum cridex.vmem | tee cridex.vmem.sha256
ls -l
```

Observed: record yours. I did not compute a hash and will not print one. The `ls -l` also shows whether `.vmss`/`.vmsn` sidecars exist.  
*Why:* Any later claim cites "image with hash H". Without H it cannot be defended (ch00.it01).

**Step 2: Format check** *(cheapest discriminating artifact; rejected: running the heavy tool to find out)*

```bash
# Base: Kali rolling | Package: xxd (vim-common)
xxd -l 16 cridex.vmem
```

Observed: record yours.  
Log it as: "bytes 0–15 contain neither `45 4d 69 4c` nor `PAGEDUMP`/`PAGEDU64`, so it is raw-style." Add the scope: "no deeper search was made."

**Step 3: Install and run the info plugin** *(triggered by: Windows suspected; rejected: guessing a profile)*

```bash
# Base: Kali rolling | Package: volatility3 from PyPI (record the version you get)
python3 -m venv ~/venv-vol3 && . ~/venv-vol3/bin/activate
pip install volatility3
pip show volatility3 | sed -n '1,2p'        # records Name and Version
vol -f ~/ctf04/cridex/cridex.vmem windows.info
```

Observed (public write-up, not mine): a TryHackMe walkthrough ran `windows.info` on `cridex.vmem` under Volatility 3 and recorded Kernel Base 0x804d7000 and DTB 0x2fe000.  
*Why this plugin first:* It succeeds only if symbols resolve, so it doubles as a support test. "Kernel Base" is where the OS kernel is loaded. The DTB is the page-table root from ch07.it01.  
*Why not guess a profile:* Volatility 2 used profiles, and its own imageinfo output is a ranked suggestion, as Step 5 shows. In Volatility 3, symbols are the mechanism, and the info plugin tells you whether they matched. [github](https://0xskar.github.io/posts/TryHackMe-Volatility)

**Step 4 (branch): No match, so supply symbols** *(triggered by: "Unsatisfied requirement … nt_symbols")*

```bash
# Option A (needs internet; official pack from the PyPI page)
mkdir -p ~/vol3-symbols && cd ~/vol3-symbols
wget https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip
unzip -q windows.zip     # [Unverified: check that a windows/ subtree appears and covers your build]
vol -s ~/vol3-symbols -vvv -f ~/ctf04/cridex/cridex.vmem windows.info
```

Option B is to convert the PDB yourself. Do not type the converter command from memory. `-vvv` makes Volatility 3 print the exact `pdbconv` command with the right GUID, which you then copy.  
*Network note:* On a Windows image, Volatility 3 may contact Microsoft's symbol server with the kernel's identifier. A university lab transcript shows verbose output of an attempted PDB download from msdl.microsoft.com. On a real case, check policy before letting that happen. Air-gapped machines need the pack or a pre-converted file.  
**Gate:** If no symbol match by minute 20, go to Step 5. [unizar](https://webdiis.unizar.es/~ricardo/cyb1-jss-25/laboratories/4-plugin-development.pdf)

**Step 5 (fallback): Volatility 2.6 in a labeled legacy container** *(triggered by: gate reached, OS too old or no ISF available)*

```bash
# Base: Docker Hub python:2.7 (LEGACY, Python 2.7, end-of-life; evidence mounted read-only)
docker run --rm -it -v "$HOME/ctf04/cridex:/evidence:ro" python:2.7 bash
# inside the container:
git clone --branch 2.6.1 https://github.com/volatilityfoundation/volatility.git /vol2
#   [Unverified: tag name; use the project's 2.6.1 release archive if the tag is absent]
cd /vol2 && python2.7 vol.py -f /evidence/cridex.vmem imageinfo
```

Observed (public write-ups): imageinfo on this file suggests WinXPSP2x86 or WinXPSP3x86, instantiated with WinXPSP2x86. Another write-up on the same file also lists a PAE address space, DTB 0x2fe000, KDBG 0x80545ae0, and an "Image Type (Service Pack)" of 3.  
*Why the profile is not trusted yet:* The suggestion says SP2 or SP3, and the service-pack field says 3. That is a ranked heuristic. Confirm it with a plugin that *completes*: [github](https://lougerard.github.io/me/posts/THM-bpvolatility)[github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

```bash
python2.7 vol.py -f /evidence/cridex.vmem --profile=WinXPSP2x86 pslist
```

Observed: a public walkthrough shows this run printing the column header Offset(V), Name, PID, PPID, Thds, Hnds, Sess, followed by rows. Reading those rows is the next unit's job. [medium](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)

**Step 6: Write findings as claim, support, falsifier, status**

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status you may assign |
| --- | --- | --- | --- |
| The file is raw-style, with no LiME or crash header | `xxd` bytes 0–15 (scope: first 16 bytes only) | `45 4d 69 4c` or `PAGEDUMP`/`PAGEDU64` at offset 0 | Observed, after your run |
| The guest is 32-bit Windows XP with PAE | Your `windows.info` or `imageinfo` output; public write-ups agree | A different architecture or NT version in your own output | Inferred until your run completes, then observed |
| The capture is one consistent instant | None retrieved | Any acquisition note showing a live in-guest method | **Unsupported** (no capture-time anchor) |

---

### Faded Example

A real public transcript from the JPCERT/CC blog (sample `test.mem`) hits the symbol failure and prints a hint:

```plaintext
Unsatisfied requirement plugins.Info.nt_symbols: Windows kernel symbols
...
The symbols can be downloaded later using pdbconv.py -p ntkrnlmp.pdb -g 15B12C74F0E177581B6B27DD4C5022C21
```

The same post shows a resulting file named 15B12C74F0E177581B6B27DD4C5022C2-1.json.xz stored under `symbol-dir/windows/ntkrnlmp.pdb/`, used by running `windows.info` with `-s symbols-dir`. [jpcert](https://blogs.jpcert.or.jp/en/2021/09/volatility3_offline.html)

Fill in the blanks:

1. The `-g` value is GUID + age run together. The GUID is ______ and the age is ______.
2. The destination file path (relative to the symbols directory) is ______.
3. The command to retry is ______.
4. The log entry for the failed first run reads ______ (claim, status, what would change it).

> [!question] Your turn  
> Complete 1–4 on paper before opening the answer.

> [!check]- Answer & Why
>
> 1. GUID = `15B12C74F0E177581B6B27DD4C5022C2` (32 hex digits), age = `1`.
> 2. `windows/ntkrnlmp.pdb/15B12C74F0E177581B6B27DD4C5022C2-1.json.xz`. The filename must carry the identifier exactly. [Inference] Volatility 3 selects by identifier, not by "closest build".
> 3. `vol -s symbols-dir -f test.mem windows.info`.
> 4. "Claim: this image's kernel build could not be identified. Status: unsupported. Support: stderr showing the unsatisfied nt_symbols requirement. Falsified by: a completed `windows.info` run with the symbol directory." The failed run is a fact about your tooling, not about the image.

---

### Boundary Conditions & Failure Modes

**Named wrong hypothesis (failed path).** *"The plugin returned nothing, so the process is absent."*

- **Killing evidence:** The stderr contains "Unsatisfied requirement … Windows kernel symbols". The plugin never ran against the kernel, so it could not have looked for anything.
- **Misconception corrected:** "Any Volatility plugin runs on any image without symbols."
- **Rule:** An absence statement needs a *completed* run, the image hash, the symbol identifier, and the search scope. "Not listed by plugin P, run X, image hash H, symbols S" is a result. An error is not.

| Situation | Why the procedure breaks | Action |
| --- | --- | --- |
| Near-miss build (wrong GUID or banner) | No exact ISF, so requirements stay unsatisfied | Get the exact identifier from `-vvv` or the banner |
| `.vmem` with no sidecar | Vol 3 warns about missing metadata (see above) | Look for `.vmss`/`.vmsn`; note it in the log |
| Old OS, missing symbols, or no Vol 3 equivalent | Not every Volatility 2 capability exists in 3 | Labeled Vol 2.6 container after the minute-20 gate |
| Live in-guest capture | Smear cannot be removed afterwards | Carry an interval, not a point, into every later claim |
| `imageinfo` suggests two profiles | It is a ranked heuristic | Confirm with a plugin that completes |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem A (unassisted)  
> A public university lab runs `vol3 -f alina1G.elf windows.info` under Volatility 3 1.0.1. The output shows an "Automagic exception" about an offset outside the buffer boundaries, then "Unsatisfied requirement plugins.Info.nt_symbols". A teammate wants to report "no suspicious process is present." (a) What is the status of that claim? (b) What do you do in the first 20 minutes?

> [!check]- Answer & Why  
> (a) **Unsupported.** The lab shows exactly this failure, and its verbose rerun attempts a symbol download from Microsoft's server. No content plugin has completed, so nothing was searched. [Inference] The "automagic exception" is the kernel scan failing partway, a symptom of the missing symbols rather than evidence about the image.  
> (b) Hash and set read-only, record the format (`.elf` is a fifth container shape, so apply the same first-bytes and sidecar method), rerun with `-vvv`, and copy the printed identifier. The lab's fix was to convert the matching PDB and place the resulting `.json.xz` under `windows/ntkrnlmp.pdb/` in the symbols directory, after which `windows.info` succeeds. If that fails by minute 20, re-triage to the Vol 2.6 container. [unizar](https://webdiis.unizar.es/~ricardo/cyb1-jss-25/laboratories/4-plugin-development.pdf)[unizar](https://webdiis.unizar.es/~ricardo/sbc-2022/malware-memory-forensics/laboratories/lab3_plugin_development.pdf)

> [!question] Problem B (transfer: Linux image)  
> You receive a LiME file from a running Linux server. A Volatility 3 log shows a Linux plugin with "Symbol table requirement not yet fulfilled: …kernel.symbol_table_name". (a) Which key do you match, and how do you find it? (b) What must the capture-time anchor contain? (c) A colleague writes "no connection existed at 14:02:00 exactly." Is that allowed?

> [!check]- Answer & Why  
> (a) A public Volatility 3 debug log shows a symbol-table requirement for a Linux plugin reported as not yet fulfilled. For Linux the key is the kernel **banner**. Run `banners.Banners`, then obtain or build an ISF for that exact kernel (`dwarf2json` against matching debug symbols). [Unverified] Community ISF collections exist, so check coverage for that build. A public gist also shows a Linux plugin failing on `kernel.layer_name` alongside `symbol_table_name` (its output lists both requirements as unsatisfied). [Inference] On Linux, address translation also depends on the symbols, so both can fail together.  
> (b) Tool and version, the in-guest method (so the system ran during copying), start and end times, the clock used, and its offset from UTC. First check that the file begins `45 4d 69 4c`.  
> (c) **Not allowed.** A live in-guest capture is a smeared interval. Allowed wording: "Not observed in this image, interval $[t_{start}, t_{end}]$, per plugin P run Y, symbols S." Even that holds only for plugins that completed. [github](https://www.github.com/volatilityfoundation/volatility/issues/862)[github](https://gist.github.com/dciftci)

---

### Retention Anchors

**Decision triggers**

- New dump → hash, `chmod a-w`, log. Then check sidecars and the first 16 bytes.
- Windows suspected → `windows.info` first. Linux suspected → `banners.Banners` first.
- "Unsatisfied requirement …" → supply or build the exact ISF. Start your 20-minute gate when this first appears.
- Gate reached → labeled Vol 2.6 container, then confirm the profile with a completed plugin.

**Invariants**

- Identify the container, then the OS build, then run content plugins.
- Every finding has one sentence, a supporting artifact, a falsifying artifact, and a status (observed / inferred / unsupported).
- A live capture is an interval. With no anchor recorded, say "unknown".

**Error traps**

- Reading a failed run as an empty result.
- Treating `imageinfo`'s suggestion as a fact.
- Assuming "same OS" means "same build" for symbols.
- Assuming a `.vmem` is consistent without knowing it was paused.
- Letting Volatility 3 fetch symbols from the internet on a real case without checking policy.

**Forward link:** ch07.it03 compares ways of enumerating processes. It assumes you now have a completed info run, a recorded symbol identifier, and a capture-time anchor (or an explicit "unknown").
