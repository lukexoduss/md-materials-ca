## Command Lines and Console History in Memory

### Advance Organizer

**Where you are.** This is Chapter 8, unit 30 of 38. Two earlier units set up the same trap. In ch07.it04, `filescan` and handle listings proved a process held a file object open, but not what the file contained. In ch06.it02, bash writes `~/.bash_history` only when the session exits, so a live session's commands exist on disk nowhere yet. Both teach that a record of *something* is not a record of *who did what*.

**The problem.** You have a RAM image and the question "what did the user run?" This unit adds three ideas:

1. **Cmdline and console buffers.** A *command line* is the text a process was launched with. Windows stores it in a per-process record called the **PEB** (Process Environment Block, the startup details the OS keeps for each process). A *console* is a text window such as `cmd.exe`'s. On Windows 7 and later, a helper process called `conhost.exe` holds that window's text. It keeps two buffers. The *command-history buffer* is the list of lines submitted at the prompt, the thing the Up-arrow recalls. The *screen buffer* is the grid of text the window shows, which includes program output.
2. **String-to-process attribution.** You turn "this text sits at file offset N" into "this text sits at virtual address V inside process P", or into "no process maps it".
3. **Residue in freed pages.** A *page* is a 4096-byte block of RAM. When the OS releases a page, its old bytes stay until something overwrites them. A string there has no owner, and that makes it residue.

> [!warning] Provenance of every output in this unit  
> This unit did not execute the commands below. Lines marked **[published]** are quoted from public write-ups of the retired MemLabs Lab 1 image, which used Volatility 2.6 (`python2 vol.py`). Volatility 3 outputs are **not** reproduced. For those commands you get the column layout (read from plugin source) and a blank Run Log line to fill from your own run. Nothing here needs hardware or a licensed tool. Both Volatility generations are free software.

| Item | Value |
| --- | --- |
| Base image | Kali rolling (Debian-based) |
| Packages | `volatility3`, `binutils` (provides `strings`), `coreutils` (`base64`, `printf`, `sha256sum`). Record versions with `apt-cache policy volatility3` and `strings --version | head -1`. Whether Kali's package carries your needed version is **[Unverified]**. |
| Artifact | MemLabs Lab 1 "Beginner's Luck" (`MemoryDump_Lab1.raw`). The MemLabs challenge repository lists it as an easy lab, and the write-ups use the Win7SP1x64 profile. |
| Timebox (novice) | 60 min total: 10 setup and hash, 10 processes and command lines, 15 console plugins, 20 string attribution, 5 ledger [github](https://www.github.com/teambi0s/MemLabs)[gitbook](https://neerajcysec.gitbook.io/notes/memory-forensics/challenges/memlabs/lab-1-beginners-luck) |

> [!question] Entry Prediction  
> You run `strings -a -td` on a memory dump and `grep` for a command someone is accused of typing. You get five hits. **Predict:** how many of the five can the `strings` output alone attribute to a process, and where else could such text live besides "the user typed it"?

> [!check]- Answer & Why  
> **Zero.** Each line of `strings` output holds only a file offset and the text. Ownership lives in page tables, which map each process's virtual addresses to physical pages, and `strings` never reads them. Besides the console history buffer, the same text could sit in a console's screen buffer (program output), in another process's `PEB` command line, in an editor or browser that displayed the command, in file-cache pages, or in freed pages. That is why this unit relies on plugin output, which keeps the owner, over raw `strings`.

### Concrete-to-Abstract Model

#### Concrete: three sources, one real console

Volatility 3 ships plugins for each source, including `windows.cmdline`, `windows.cmdscan` and `windows.consoles`. The two console plugins search for `conhost.exe` in the process list. [readthedocs](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.html)[readthedocs](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/windows/cmdscan.html)

| Source | Plugin | Parses | A row means |
| --- | --- | --- | --- |
| Launch text | `windows.cmdline` | each process's `PEB` command-line field | This process was started with these arguments. (Output columns are likely PID, Process, Args **[Unverified]**.) |
| Typed history | `windows.cmdscan` | command-history structures in `conhost.exe` | A line was submitted at a console prompt. |
| Screen text | `windows.consoles` | the console's information structure, including the screen buffer | This text appeared in the window. It can be typed input or program output. |

**Published observations on Lab 1** (Volatility 2.6, same plugin family):

- `consoles` shows the typed command as well as the I/O buffer, and `St4G3$1` appears as a command followed by a string printed to the console. Another write-up gives the prompt line as `C:\Users\SmartNet>St4G3$1`, with base64-looking text nearby. [gitbook](https://neerajcysec.gitbook.io/notes/memory-forensics/challenges/memlabs/lab-1-beginners-luck)[blogspot](https://forensic8or.blogspot.com/2020/06/memlabs-lab-1-beginners-luck-easy.html)
- In `cmdscan`, `Cmd #0` is `St4G3$1`, which is not a built-in Windows command. [ithome](https://ithelp.ithome.com.tw/articles/10392295)
- Decoding that text gives `flag{th1s_1s_th3_1st_st4g3!!}`. [github](https://thelocalh0st.github.io/posts/memlabs1)

#### Representational: from a `strings` hit to an owner

```mermaid
flowchart TD
  A["strings hit: decimal file offset N + text"] --> B["page frame = N shifted right 12 bits"]
  B --> C{"Does any process the plugin could list-walk map that frame?"}
  C -- "yes" --> D["Result: Process PID : page virtual address"]
  C -- "no" --> E["Result: FREE MEMORY, residue with no owner (check psscan before trusting this)"]
  D --> F{"Is the PID conhost.exe?"}
  F -- "yes" --> G["Candidate console text: confirm with cmdscan and consoles"]
  F -- "no" --> H["Text exists in that process only; not a typed-command record"]
```

`windows.strings` reads output from the `strings` command and indicates which process(es) each string belongs to. It expects lines of a number followed by the text, which is what `strings -td` prints. In older source trees an unmapped page is reported as `FREE MEMORY`. Check your version's wording **[Unverified for current releases]**. [Source code for +2](https://foobarv3.readthedocs.io/en/latest/_modules/volatility/plugins/windows/strings.html)

#### Abstract: the invariant

> **A string is worth exactly what the weakest structure you can prove contains it is worth.**

| Where the string is proven to sit | Status you may write | What you may *not* write |
| --- | --- | --- |
| Command-history buffer of `conhost.exe` | observed: a line was submitted at that console | that a human typed it (paste or API injection looks the same); that it ran successfully |
| Screen buffer only | observed: text appeared on that window | that anyone typed it |
| `PEB` command line of process P | observed: P's launch arguments | that P's arguments are unaltered (a process can rewrite its own copy **[Inference]**) |
| Mapped to process P, no known structure | observed: present in P's address space | anything about typing |
| `FREE MEMORY` | observed: present at offset N | owner, author, or time |

None of these outputs carries a wall-clock time in the published Lab 1 results, only entry numbers like `Cmd #0`. Treat order as the only timing **[Inference]**. For "when", all you can add is the console process's creation time from `pslist`, which is the earliest the entries could exist.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: Lab 1, `St4G3$1`

**Claim (one testable sentence):** "`St4G3$1` was submitted at a `cmd.exe` prompt, and the base64 text near it on screen is its output, not further typing."

**Step 1. Fix the image (5 min).**

```bash
# Base image: Kali rolling | Package: coreutils (sha256sum)
# Observed output: not captured here; record yours in the Run Log
sha256sum MemoryDump_Lab1.raw
```

*Decision:* hash first so every later claim names the exact bytes it came from. *Rejected:* skipping it. A re-downloaded image could differ silently.

**Step 2. Confirm symbols resolve (5 min).**

```bash
# Base image: Kali rolling | Package: volatility3 (record version)
# Observed output: not captured here; Run Log
vol -f MemoryDump_Lab1.raw windows.info
```

*Stop and re-triage if* it errors on symbols. Win7 support depends on the symbol tables your install has, which is **[Unverified]**. Switch to Step 4b. This is a tool limit, not evidence.

**Step 3. Processes and launch text (10 min).**

```bash
# Base image: Kali rolling | Package: volatility3
# Observed output: not captured here; Run Log
vol -f MemoryDump_Lab1.raw windows.pslist
vol -f MemoryDump_Lab1.raw windows.cmdline
```

Note the PIDs of `cmd.exe` and `conhost.exe`. The write-ups also flag `mspaint.exe` (PID 2424), but it is not part of this claim. *Rejected for now:* `psscan`. It costs more, and you only need it if `cmd.exe` is missing from `pslist` (an unlinked process). [github](https://thelocalh0st.github.io/posts/memlabs1)

**Step 4a. Console history (15 min).**

```bash
# Base image: Kali rolling | Package: volatility3
# Observed output: not captured here; Run Log
vol -f MemoryDump_Lab1.raw windows.cmdscan
vol -f MemoryDump_Lab1.raw windows.consoles
```

*Stop and re-triage if* either prints nothing. Write: "windows.cmdscan (version X) found no history in conhost.exe PID n on this image. Scope: this plugin and version only." That sentence is a result about your tool, not about the user.

**Step 4b. Free fallback: Volatility 2.6 (needs Python 2).**

```bash
# Base image: Kali rolling | Package: volatility 2.6 (GPL), python2
# Observed output: [published] cmdscan lists Cmd #0 = St4G3$1;
#   consoles shows  C:\Users\SmartNet>St4G3$1  then base64-looking text
python2 vol.py -f MemoryDump_Lab1.raw --profile=Win7SP1x64 cmdscan
python2 vol.py -f MemoryDump_Lab1.raw --profile=Win7SP1x64 consoles
```

**Step 5. Decode (2 min).**

```bash
# Base image: Kali rolling | Package: coreutils (base64)
# Observed output: [published], and hand-checkable
echo ZmxhZ3t0aDFzXzFzX3RoM18xc3Rfc3Q0ZzMhIX0= | base64 -d
# flag{th1s_1s_th3_1st_st4g3!!}
```

**Step 6. Attribute with `strings` (20 min).** The console structures store 16-bit characters, so you need two passes. `-e l` means 16-bit little-endian.

```bash
# Base image: Kali rolling | Package: binutils (strings), volatility3
# Observed output: not captured here; Run Log
strings -a -td MemoryDump_Lab1.raw > s8.txt
strings -a -td -e l MemoryDump_Lab1.raw > s16.txt
cat s8.txt s16.txt | grep -F 'St4G3' > hits.txt
vol -f MemoryDump_Lab1.raw windows.strings --strings-file hits.txt
```

The plugin's columns are String, Physical Address, Result. *Decision:* pre-filter with `grep` so the plugin maps a handful of lines, not gigabytes. *Rejected:* `grep` of `strings` alone, because it loses the owner. File offset equals physical address only for a flat raw image like this one. For other containers, verify first **[Unverified]**.

*Stop and re-triage if* the plugin runs longer than 10 minutes, or if a hit's Result names no process. In the second case, stop hunting for an owner and classify the hit as unattributed residue (see the ledger).

**Page arithmetic.** For offset $N$, frame $=\lfloor N/4096 \rfloor$ and in-page offset $= N \bmod 4096$. In the source trees I read, the printed virtual address is the page base, so add the in-page offset yourself **[check your version]**.

```bash
# Arithmetic drill (made-up number, not tool output)
printf '%#x\n' 74565
# 0x12345   -> frame 0x12, in-page offset 0x345
```

**Step 7. Write the ledger (5 min).**

| Claim | Supports | Would falsify | Status | Scope |
| --- | --- | --- | --- | --- |
| A line `St4G3$1` was submitted at a console prompt | `cmdscan` `Cmd #0` [published] | your own `cmdscan` run lacks it | observed (re-observe on your run) | this image, conhost PID from Step 3 |
| The base64 text is output | it appears in `consoles` beside the command | it also appears as its own `cmdscan` entry, meaning it was entered as input | inferred | same |
| The user typed it personally | nothing in these structures records the input source | n/a | unsupported | n/a |
| No other commands were run | nothing | n/a | unsupported. The only supportable line is "no further `cmdscan` entries for that conhost PID". | that plugin, that image |

**The disk comparison.** `cmd.exe` writes no history file to disk, so memory is the only witness. Say that explicitly. For Linux, `~/.bash_history` is written at exit, so an empty file with a live session proves nothing.

#### Failed path

**Wrong hypothesis:** "The base64 string is in the dump, therefore the user typed it." **Killed by:** the buffer split. `St4G3$1` is the typed command and a string was printed to the console afterward, so one console holds typed input and program output side by side. A bare `strings` hit would look identical for both. Any hit whose Result is `FREE MEMORY` kills the hypothesis a second way, because no live process owns it. [gitbook](https://neerajcysec.gitbook.io/notes/memory-forensics/challenges/memlabs/lab-1-beginners-luck)

#### Faded practice

> [!question] Faded Step 1  
> In Step 6, the Result column for one hit reads `FREE MEMORY`. Write its ledger row (claim, status, falsifier) and the next action.

> [!check]- Answer & Why  
> **Claim:** the text exists at physical offset N in a page that no process the plugin could list-walk maps. **Status:** observed. "Typed by the user" is unsupported. **Falsifier of "no owner":** run `psscan`. The plugin builds its map from processes found by list-walking, so a process unlinked from that list would also yield `FREE MEMORY`. **Next action:** if `psscan` shows no extra process, record it as unattributed residue and move on. Residue has no structure to parse, so more time buys nothing.

> [!question] Faded Step 2  
> A hit's Result is `Process <conhost PID>:<page address>`. Which artifact upgrades "present in conhost's address space" to "submitted as a command", and which result means it was only output?

> [!check]- Answer & Why  
> Upgrade: the same text appears in `cmdscan`, the command-history list. The strings mapping only says the page belongs to conhost, and conhost also holds the screen buffer. If the text appears in `consoles` but not in `cmdscan`, status stays "appeared on screen", which is consistent with output.

> [!question] Faded Step 3  
> `strings -td` reports offset 0x2F4A8. Give the page frame and the in-page offset.

> [!check]- Answer & Why  
> Frame $=$ 0x2F4A8 shifted right 12 bits $=$ 0x2F. In-page offset $=$ the low 12 bits $=$ 0x4A8. A page is 0x1000 bytes, so the last three hex digits are the position inside the page.

#### Misconception repair

| Misconception | Why it feels true | What kills it | Repair rule |
| --- | --- | --- | --- |
| Every string in a dump was typed by the user | `strings` shows the text exactly as typed | Screen buffers hold program output ([Lab 1 base64](#worked-example-lab-1-st4g31)). Other processes and freed pages hold text too. | Ask which structure holds it. If none, it is residue. |
| Memory has a full command history | the history list looks complete | Once the command count is reached, the oldest commands are cycled out. History is per console, covers only console input, and dies with its console. Commands launched from a GUI or run by a scheduled task never enter it. | Write an absence statement with scope instead of "no other commands". [readthedocs](https://volatility3.readthedocs.io/en/latest/volatility3.framework.symbols.windows.extensions.consoles.html) |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (cause)  
> In two sentences, explain why the plugin route (`cmdscan`/`consoles`, then `windows.strings`) beats `grep` of `strings` output for the question "what did the user type?"

> [!check]- Answer & Why  
> `strings` yields a file offset and text but no owner, and the same text can sit in a history buffer, a screen buffer, another process, or freed pages. The plugins parse known structures, and `windows.strings` maps pages through page tables. That is what lets you assign a status.

> [!question] Exit Check 2 (transfer)  
> On a Linux image, a suspect's terminal session was still open at capture and `~/.bash_history` is empty. (a) What could memory give you that the file cannot, and why? (b) Which conclusion must you not draw from the empty file? (c) A hit maps to no process. What do you write?

> [!check]- Answer & Why  
> (a) Bash keeps commands in its own memory and writes them to the file only at session exit, so RAM can hold commands the disk lacks. (b) You must not conclude that no commands were run. Empty at capture time says nothing about the live session, and `HISTSIZE` or `HISTCONTROL` settings can also truncate or suppress entries. (c) "Text present at offset N; no process maps that page. Status: observed. Owner, author and time: unsupported." Add the scope: tool, version, and whether the process list included unlinked processes.

### Retention Anchors

- **Primitives.**
  - `cmdline` is the launch text of a process, stored in its `PEB`.
  - The history buffer holds submitted lines. The screen buffer holds typed lines plus output.
  - A strings hit becomes a (process, virtual address) pair through page tables, or `FREE MEMORY`.
- **Causal edges.**
  - Typed lines go into the history buffer. Program output goes only to the screen buffer.
  - Freed pages keep old bytes until reuse, so text can outlive its owner.
  - The plugin maps from list-walked processes, so an unlinked process can masquerade as `FREE MEMORY`.
- **Boundary conditions.**
  - History is bounded per console, loses the oldest entries, and has no wall-clock time in the published output.
  - Empty plugin output is a statement about your tool, not about the user.
  - Raw `strings` offsets equal physical addresses only for flat raw images.
  - Every ledger row needs a supporting artifact, a falsifying artifact, a status, and a scope.
- **Run Log (fill in).** Image SHA-256: ___ · `volatility3` version: ___ · `strings` version: ___ · conhost PID: ___ · hits mapped / residue: ___ / ___
- **Next.** ch08.it02 asks a different question of process memory: injected code, using `malfind`.
