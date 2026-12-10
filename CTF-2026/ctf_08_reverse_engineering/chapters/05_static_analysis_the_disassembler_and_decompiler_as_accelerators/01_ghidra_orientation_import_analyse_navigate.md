## Ghidra Orientation: Import, Analyse, Navigate

### Advance Organizer

**Goal.** Take a binary you already traced in gdb, load it into Ghidra, and land on the same verdict branch in the Listing window. You do this by converting the gdb address, not by hunting. A match is confirmed when the instruction bytes agree.

**Prerequisite refresher.** In ch04.it04 you followed a flag check from the input buffer to the instruction that separates success from failure, and wrote it up as an annotated trace. That trace is your ground truth here, and Ghidra has to agree with it.

**Four new things:**

1. Project, import and auto-analysis.
2. Three reading windows: Listing, Symbol Tree, Defined Strings.
3. Function Graph.
4. Cross-references (xrefs): "who points at this address?"

**Use this when** you have an unfamiliar ELF and want to read it at leisure instead of single-stepping.

**Artifact.** picoCTF 2022 *Bbbbloat*, a retired Reverse Engineering challenge (300 pts, practice gym challenge 255). You run it, it asks `What's my favorite number?`, and it prints a flag line if you answer correctly. Download the file `bbbbloat` into `~/ctf/bbbbloat/` on the host.

**Timebox for a novice: 60 minutes.**

| Phase | Budget |
| --- | --- |
| Install and launch Ghidra | 20 min |
| Import and analyse | 10 min |
| Navigate and confirm | 20 min |
| Decompiler cross-check and notes | 10 min |

**Stop and re-triage if:**

- The JDK or launch is still failing at 20 minutes. Switch to Cutter or radare2 (free alternatives, labelled as such below), or use the pinned container from your course kit.
- Analysis runs past 10 minutes on a binary this small. Re-check `file`: wrong format or architecture is the usual cause.

> **Provenance of numbers.** Addresses and values marked *(public)* come from published writeups. Values marked *(derived)* are arithmetic done in this unit. This unit did not execute the binary, so it shows no invented GUI or gdb output. Where a line says **record yours**, paste your real output into your notes.

> [!question] Entry Prediction  
> Your ch04.it04 trace says a function starts at runtime address `0x555555555307`. You press `G` (Go To) in Ghidra and type exactly that. What happens, and why? Then give the address you should type instead, if the Ghidra address of the same function is `0x00101307`.

> [!check]- Answer & Why  
> Ghidra rejects or ignores it, because nothing in its project sits at `0x555555555307`. Ghidra shows a PIE ELF as if loaded at a fixed, tidy base, `0x00100000` by default. gdb shows where the kernel actually placed it this run, typically `0x555555554000` when gdb has switched ASLR off. Both views use the same file offset: `0x555555555307 − 0x555555554000 = 0x1307`, and `0x100000 + 0x1307 = 0x101307`. So you type `0x00101307`. This is the load-base arithmetic from ch02.it02 used in the other direction.

### Conceptual Why + Worked Example

#### Why these windows

Each Ghidra window answers one question that you previously answered with a gdb or shell command. Pair them so nothing is mysterious.

| Ghidra window | Question it answers | Old tool it replaces |
| --- | --- | --- |
| **Listing** (centre) | What bytes and instructions are at address A? | `x/6xb` + `x/3i` |
| **Symbol Tree** (left) | Which names did analysis find: functions, imports? | `readelf`, `info functions` |
| **Defined Strings** (Window menu) | Which text constants exist, and at what address? | `strings -n` (but with addresses) |
| **Function Graph** (Window menu) | How do the jumps inside one function connect? | stepping with `stepi` |
| **References** (`Ctrl+Shift+F`; the `XREF` lines in the Listing) | Which instructions point at this address? | nothing static; gdb only tells you who touched it this run |

Auto-analysis is Ghidra's pass that decodes instructions, guesses where functions start and end, and attaches names. That makes the Listing a **decoding result**, not the file itself. The bytes are the truth. Everything else is Ghidra's reading of them, and your gdb trace is how you check that reading.

```mermaid
flowchart LR
  A["gdb trace: runtime address of the verdict branch"] -->|"subtract runtime base from info proc mappings"| B["file offset"]
  B -->|"add Ghidra image base 0x100000"| C["Ghidra address"]
  C -->|"G key"| D["Listing"]
  D --> E{"bytes equal x/6xb from gdb?"}
  E -->|yes| F["Function Graph, then xrefs, then decompiler last"]
  E -->|no| G["re-read base, check for ?? bytes"]
```

#### Worked example: Step 0, install the pinned Ghidra

Ghidra is a GUI program, so install it on your host, not in the headless container. The pin is 11.4.2, per the course plan. Ghidra 11.4 requires at minimum JDK 21 to run. Your course notes say "JDK 17+". That was true for 11.0, which required JDK 17, but it is too old for the pinned version. Current Ghidra has moved on; the 12.1 install guide asks for Java 25. These windows work the same way in later versions *[Inference]*. [Ghidra: NSA Reverse Engineering Software +2](https://ghidradocs.com/11.4_PUBLIC/docs/WhatsNew.html)

**Safety.** The Ghidra repository's README warns that certain versions have known security vulnerabilities. 11.4.2 is older than current releases. Open only retired, public challenge binaries in it, and do so inside a disposable VM. [github](https://github.com/NationalSecurityAgency/ghidra)

```bash
# Host: Debian 12 (bookworm) desktop or VM (any OS works; the zip is multi-platform)
# Package: ghidra_11.4.2_PUBLIC_20250826.zip, GitHub release tag Ghidra_11.4.2_build (Apache-2.0)
# JDK: Temurin 21 LTS from adoptium.net/temurin/releases (named in Ghidra's install guide)
mkdir -p ~/tools && cd ~/tools
curl -LO https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.4.2_build/ghidra_11.4.2_PUBLIC_20250826.zip
echo "795a02076af16257bd6f3f4736c4fc152ce9ff1f95df35cd47e2adc086e037a6  ghidra_11.4.2_PUBLIC_20250826.zip" | sha256sum -c -
unzip ghidra_11.4.2_PUBLIC_20250826.zip
java -version
./ghidra_11.4.2_PUBLIC/ghidraRun
```

- **Expected output:** `ghidra_11.4.2_PUBLIC_20250826.zip: OK` from `sha256sum -c`, which is the tool's standard format for a match. The hash comes from the FreeBSD ports distinfo entry for this exact zip. The first line of `java -version` should begin `openjdk version "21`. [freebsd](https://lists.freebsd.org/archives/dev-commits-ports-all/2026-February/191946.html)
- **Record yours:** the full `java -version` output and the Ghidra window title.

#### Step 1: Import

Choose `File → New Project… → Non-Shared Project`, and name it `ch05`. Drag `bbbbloat` into the project window, or use `File → Import File…`.

- **Decision:** accept the loader's proposal. It should read *Executable and Linkable Format (ELF)*, with language `x86:LE:64:default` and compiler `gcc`.
- **Rejected alternative:** the *Raw Binary* format. It throws away the section table and the image base, which are exactly what Step 4 relies on.
- **Record yours:** the format and language lines on the import summary.

#### Step 2: Auto-analyse

Double-click the imported file to open the CodeBrowser (the main working window). When it asks "Analyze now?", answer Yes and leave the default analyzers ticked. Watch the progress bar at the bottom right.

- **Decision:** defaults only.
- **Rejected alternative:** ticking every optional analyzer. It is slower and makes more guesses, and you only need orientation here.
- **Stop and re-triage:** at 10 minutes.

#### Step 3: Read the image base

Open `Window → Memory Map` and read the lowest value in the Start column. Expect `0x00100000`. A public writeup shows the check living in a function Ghidra names `FUN_00101307`, which is consistent with a base of `0x100000` plus offset `0x1307` *[Inference]*. `FUN_` is the prefix Ghidra gives a function it has no name for. [ctftime](https://ctftime.org/writeup/32824)

#### Step 4: Convert the trace address

$$
A_\text{ghidra} = A_\text{gdb} - B_\text{gdb} + \texttt{0x100000}
$$

Read $B_\text{gdb}$ from the first mapping of the binary in `info proc mappings`. Don't assume it. The public numbers below show the arithmetic:

| Quantity | Value | Source |
| --- | --- | --- |
| Function label in Ghidra | `0x00101307` | public |
| Offset from image start | `0x1307` | derived: `0x101307 − 0x100000` |
| Expected gdb address (base `0x555555554000`) | `0x555555555307` | derived |
| A branch target seen in gdb | `0x555555555583` | public: a writeup quotes a `jne` to this address |
| Its offset | `0x1583` | derived |
| Expected Ghidra address | `0x00101583` | derived |
| Distance past function start | `0x27c` = 636 bytes | derived sanity check: the target falls inside the function [scrapbox](https://scrapbox.io/cist-it/Bbbbloat) |

In Ghidra, press `G`, type `00101583`, and press Enter. The Listing should jump there.

#### Step 5: Confirm with bytes, not with hope

In gdb, run `x/6xb ADDR` at the runtime address. In the Listing, read the bytes column at the converted address. All six bytes must match, and the mnemonic must be a plausible jump.

- **If the Listing shows `??` or plain data at that address:** analysis decoded it wrongly. Click the address and press `D` (Disassemble). This is the "disassembly can be wrong" lesson from ch03, now seen in a GUI.
- **Record yours:** both byte strings, side by side.

> **Failed path (named hypothesis).**  
> **H1:** "Ghidra says `0x00101307`, so `break *0x101307` in gdb stops at the function."  
> **Evidence that kills it:** after `run`, gdb typically refuses to insert the breakpoint, with a message of the form *Cannot insert breakpoint 1. Cannot access memory at address 0x101307* *[Unverified exact wording]*. `info proc mappings` shows nothing mapped there.  
> **Misconception corrected:** Ghidra's output is not the process's address space. It is a static, rebased view of the file. The file offset is the shared coordinate.  
> **H2:** "The decompiler shows a compare with a constant, so rename this function `check_flag`."  
> **Kill test:** a name is a claim, so it must predict something in your trace.
>
> - The verdict branch from your ch04 trace, once converted, must land inside this function. In the *Bbbbloat* numbers above, it does, at +636 bytes.
> - If it doesn't, the name is falsified. Don't keep it.
> - Put the evidence in an end-of-line comment (`;`) next to the branch before you rename anything (`L`).

#### Step 6: Function Graph

Click inside the function and open `Window → Function Graph`. It cuts the same instructions into boxes. A box ends wherever the path can split, and arrows are jumps. The verdict instruction sits at the end of a box with two outgoing arrows, one for jump taken and one for fall-through. Read the mnemonic (`jz`, `jne`, and so on) to know which is which. Don't rely on arrow colours.

#### Step 7: One hop of xrefs

Select the function's label at its entry and press `Ctrl+Shift+F`. Each row shows a *From* location and a reference type letter. The usual letters are `c` for call, `j` for jump, `R` for read, `W` for write, and `*` for other data references *[Unverified: hover the letter to confirm in your build]*. Record one hop and stop. If the only xref is a `*` from a function named `entry`, that is the subject of ch05.it02, so don't chase it yet.

#### Step 8: Decompiler last, as a cross-check only

Open the Decompile window only now, after the annotated trace exists. The public writeup shows the decompiler producing a signature of `undefined8 FUN_00101307(void)` and a check against `0x86187`, which is 549255, so typing 549255 prints the flag line. Notice that both the name `FUN_00101307` and the return type `undefined8` are Ghidra's guesses, not recovered source. [ctftime](https://ctftime.org/writeup/32824)

A decompiled line is accepted only when it agrees with your trace on three things: the constant, the branch polarity, and where the input lands. Verify the constant yourself: $\texttt{0x86187} = 8\cdot65536 + 24967 = 549255$.

### Faded Example

Same technique, a different anchor. You are given the *Bbbbloat* branch target from a public writeup, `0x555555555583`, with gdb base `0x555555554000`. Fill the blanks.

| Step | Your work |
| --- | --- |
| 1. File offset = target − base | `0x____` |
| 2. Ghidra address = offset + `0x100000` | `0x00______` |
| 3. Which key and window? | ______ |
| 4. What do you compare to avoid a misaligned decode? | ______ |
| 5. What should the Function Graph show for a verdict instruction? | ______ |

> [!question] Complete the five rows, then open the answer to check.

> [!check]- Answer & Why
>
> 1. `0x1583`. The base cancels the high digits, leaving the offset into the file.
> 2. `0x00101583`. The `0x100000` is Ghidra's default PIE base. Ghidra shows PIE ELFs rebased there, which is why the formula adds it.
> 3. `G` (Go To) in the Listing. Navigation by address is the cheapest anchor, because your trace already gave you the exact address.
> 4. The raw bytes from `x/6xb` at the runtime address against the Listing's bytes column. Bytes are the ground truth, and a mnemonic is only Ghidra's decoding.
> 5. Two outgoing arrows from the box that ends in that conditional jump. A verdict branch is a split, with success on one side and failure on the other.

### Boundary Conditions & Failure Modes

- **Non-PIE binary.** Ghidra uses the link-time address (for example `0x400000`), and gdb shows the same one. Skip the subtraction. Confirm with `info proc mappings`.
- **ASLR left on in gdb.** $B_\text{gdb}$ changes every run, so re-read it each run. Never carry an address between sessions.
- **Wrong language on import.** Garbage instructions or a stalled analysis usually means the format guess was wrong. Re-run `file` and re-import.
- **Libraries.** libc's code is not in your project. Calls show up as imports in the Symbol Tree, and their addresses in gdb will not convert.
- **Obfuscated or unusual code.** Analysis can mis-split functions, so your trace remains the authority.
- **Tool budget.** If Ghidra is unavailable, Cutter (free GUI) or radare2 (free CLI) offer the same listing-and-xref workflow. The address arithmetic is identical, but their default image bases and menus differ.

### Exit Check (Unassisted Problem & Transfer)

> [!question] **Part A, unassisted.** Take the binary you traced in ch04.it04.
>
> 1. Import and analyse it in Ghidra 11.4.2.
> 2. Take your trace's verdict-branch address and base from `info proc mappings`, convert it, and use `G` to land on it.
> 3. Confirm the match with bytes, then write one `;` comment naming the evidence.
>
> Do this within the 60-minute box, and record your own output.
>
> **Part B, transfer.** Two cases, both exercise values, not captured output.
>
> 1. A non-PIE ELF: gdb shows a function at `0x401136`. What do you type into `G`?
> 2. A PIE ELF run with ASLR on. `info proc mappings` shows its first mapping starting at `0x560000000000`, and Ghidra shows a verdict branch at `0x00101583`. What runtime address do you break on?

> [!check]- Answer & Why  
> **Part A.** Success means the converted address lands on a conditional jump, the six bytes agree with `x/6xb`, and the branch lies inside one function. If the bytes differ, re-read the base. If the Listing shows `??`, press `D`. Rename only if your trace-based test passes.
>
> **Part B1.** `0x00401136`, with no arithmetic. Non-PIE images aren't rebased, so gdb and Ghidra agree. Verify against the Memory Map and `info proc mappings`.
>
> **Part B2.** Offset = `0x101583 − 0x100000 = 0x1583`. Runtime address = `0x560000000000 + 0x1583 = 0x560000001583`. The offset is the same on every run, but the base moves, so you re-read it each session.

### Retention Anchors

**Decision triggers**

- Have a gdb address and need Ghidra? Convert, then `G`.
- Need to know who points at an address? `Ctrl+Shift+F`, one hop.
- Landed on `??`? Press `D`, then compare bytes.
- Tempted to rename from the decompiled look? Write the trace evidence first.
- Tool trouble past 20 minutes? Switch to Cutter or radare2.

**Invariants**

- The file offset is the shared coordinate between gdb and Ghidra.
- Ghidra's Listing is a decoding of the bytes. Bytes beat names.
- The trace is the source of truth, and the decompiler is a hypothesis to check against it.

**Error traps**

- Typing Ghidra addresses into gdb, or the reverse.
- Trusting an old base after a new run.
- Trusting the `FUN_` name or `undefined8` type as if they were source.

**Next:** ch05.it02, Finding main in a Stripped Binary.
