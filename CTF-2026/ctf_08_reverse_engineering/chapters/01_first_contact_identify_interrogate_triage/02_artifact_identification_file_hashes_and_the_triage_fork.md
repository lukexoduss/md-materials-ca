## Artifact Identification: file, hashes and the Triage Fork

### Advance Organizer

**Goal.** Given a file you have never seen, spend about 10 minutes and two commands (`file`, `sha256sum`) deciding which family of tools you will use next. Write down why you rejected the others.

**Prerequisite refresher.** In ch01.it01 you built a program with `gcc` and saw it become an ELF executable whose exit status reports pass or fail. Here the files are ones you did not build.

**Four new ideas:** magic bytes and the `file` command, stripped vs not stripped, statically vs dynamically linked, and the triage fork.

**Timebox.** 20 minutes for the five-artifact sheet. **Stop and re-triage if** you still cannot say what a `file` line means after 10 minutes. Re-read the decoder table below rather than trying more tools.

**Scope.** Nothing in this unit is run or taken apart, only identified. The annotated machine-level traces start in later units, once the vocabulary for reading them exists.

> [!question] Entry Prediction  
> You copy a compiled program to a new name: `cp prog notes.txt`. Then you run `file notes.txt` and `sha256sum prog notes.txt`.
>
> 1. Does `file` say (a) `ASCII text`, (b) `ELF 64-bit …`, or (c) an error because `.txt` is not an executable name?
> 2. Are the two hashes the same or different?
>
> Commit to both before opening the answer.

> [!check]- Answer & Why  
> (b), and the hashes are the same. `file` judges the bytes inside the file. The name is stored in the directory, not in the file, so renaming changes nothing `file` or `sha256sum` can see. The worked example shows this on real output.

### Conceptual Why + Worked Example

**Why identification works.** Most file formats begin with a short fixed signature called **magic bytes**. The `file` command reads the first bytes plus a few header fields, matches them against a rulebook, and prints a verdict. The name never enters the check.

A **hash** (`sha256sum`) is a 64-hex-digit fingerprint of every byte. The same bytes always give the same fingerprint, whatever the file is called. Record it in your notes the moment you download an artifact, so you can later tell whether you are holding the same file.

| Family | Bytes at offset 0 | Next toolchain | Evidence status |
| --- | --- | --- | --- |
| ELF (Linux native program) | `7f 45 4c 46` (".ELF") | Native-code tools, from ch01.it03 on | Observed below |
| Script | `23 21` ("#!") plus an interpreter path | Plain text: read it | Observed below |
| Python `.pyc` | 4 version-dependent bytes (observed `cb 0d 0d 0a` for CPython 3.12) | Python bytecode tools | Observed below |
| Java `.class` | `ca fe ba be` | JVM bytecode tools | Format fact, not run here |
| Windows PE | `4d 5a` ("MZ") | Static reading only | Format fact, not run here |

**Bytecode** means instructions for a software machine (Python's or Java's) instead of for the CPU. That is why it needs a different toolchain from ELF.

**Observed on:** Ubuntu 24.04.5 container, `file` 5.45, coreutils 9.4, gcc 13.3.0, Python 3.12.3. This is not the course's Debian 12 image. `[Unverified]` On Debian 12 expect `file` 5.44, so the wording of some lines may differ slightly. Check with `file --version`.

**Authoring note.** These five files are locally built stand-ins, the free equivalent, so every output below is real. Your hashes will differ from mine because a different compiler build produces different bytes. The comparisons between hashes are what matter.

**Step 1: enter a throwaway container.** The files are only read in this unit, but the habit starts now.

```bash
# host: any machine with Docker. Image: debian:12
docker run --rm -it -v "$PWD":/chal:ro debian:12 bash
# inside (network on, setup only):
apt-get update && apt-get install -y file xxd
```

Not run in the authoring sandbox. Expect a `root@<id>:/#` prompt.

**Step 2: make a stand-in ELF.**

```c
/* t.c */
#include <stdio.h>
#include <string.h>
int main(int argc,char**argv){ if(argc>1 && strcmp(argv[1],"open")==0){puts("ok");return 0;} puts("no"); return 1; }
```

```bash
gcc t.c -o t_plain      # observed output: none (silence = success)
file t_plain
```

```text
t_plain: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=d859063d6b53fa5af4d26e7c1c5d7a81a1e77a09, for GNU/Linux 3.2.0, not stripped
```

| Fragment | Meaning for you now |
| --- | --- |
| `ELF 64-bit LSB` | Linux program, 64-bit, little-endian (LSB = least significant byte first). |
| `x86-64` | The CPU family it targets. |
| `dynamically linked` | It borrows shared library code from the system when it starts (see Step 3). |
| `interpreter /lib64/ld-linux…` | The path of the program that sets up a dynamic binary at launch. It is not a Python-style interpreter. |
| `not stripped` | See Step 4. |
| `pie`, `BuildID`, `for GNU/Linux 3.2.0` | Build details. Ignore them for now. |

**Step 3: statically vs dynamically linked.** In a static build the library code is copied into the file. In a dynamic build it is borrowed at start-up. The sizes show the difference.

```bash
gcc -static t.c -o t_static
file t_static
ls -l t_plain t_static | awk '{print $5, $9}'
```

```text
t_static: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux), statically linked, BuildID[sha1]=5cb1c3dad91341b38e144fd8e68fbe73c03ef89d, for GNU/Linux 3.2.0, not stripped
16000 t_plain
785328 t_static
```

The same 3-line program is about 49 times larger when static. In a static binary the author's few lines are a small island inside a large block of library code. Later units teach how to find that island.

**Step 4: stripped vs not stripped.** Build tools can remove the human-readable function names the author's build left behind. `file` reports whether that happened.

```bash
cp t_plain t_stripped && strip t_stripped
file t_stripped | grep -o 'stripped$'
ls -l t_stripped | awk '{print $5}'
sha256sum t_plain t_stripped
```

```text
stripped
14472
0a5939151ed0d82d6020ad1edf82a076fa2267e43f99000e8c3e60f3e7fba7a5  t_plain
8454fd29dbc139c41da4ee3925cb412de1e773a94ae9d19374b24c8b9bd1d0bf  t_stripped
```

Stripping removed bytes (16000 → 14472) and changed the hash. The BuildID shown by `file` was identical for both files in my run, so it is not a substitute for the hash. You will feel the cost of "stripped" in later units. For now it is a note on your sheet.

**Step 5: kill the wrong hypothesis, "the extension tells you the type".**

```bash
cp t_plain looks_like_notes.txt
file looks_like_notes.txt | cut -c1-60
sha256sum looks_like_notes.txt
xxd t_plain | head -1
```

```text
looks_like_notes.txt: ELF 64-bit LSB pie executable, x86-64
0a5939151ed0d82d6020ad1edf82a076fa2267e43f99000e8c3e60f3e7fba7a5  looks_like_notes.txt
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
```

The `.txt` file is an ELF, and its hash equals `t_plain`'s. The evidence is the first four bytes, `7f 45 4c 46`.

**Step 6: the other two observed families.**

```bash
file t.sh t.pyc
xxd t.sh | head -1; xxd t.pyc | head -1
```

```text
t.sh: POSIX shell script, ASCII text executable
t.pyc: Byte-compiled Python module for CPython 3.12 or newer, timestamp-based, .py timestamp: Sat Dec  5 11:42:47 2026 UTC, .py size: 59 bytes
00000000: 2321 2f62 696e 2f73 680a 6563 686f 2068  #!/bin/sh.echo h
00000000: cb0d 0d0a 0000 0000 b7f8 136b 3b00 0000  ...........k;...
```

A `.pyc` is tied to a Python version, so write that version in your notes. A script is plain text, so you read it rather than analyse it.

**The fork.**

```mermaid
flowchart TD
  A["Unknown file in /chal"] --> B["sha256sum: record the fingerprint"]
  B --> C["file: read the magic bytes"]
  C --> D{"Which family?"}
  D -->|"ELF 7f 45 4c 46"| E["Native route"]
  D -->|"Python .pyc header"| F["Python bytecode route"]
  D -->|"ca fe ba be"| G["Java bytecode route"]
  D -->|"MZ"| H["Windows PE route"]
  D -->|"#! or ASCII text"| I["Plain text: read it"]
  D -->|"data, or contradicts the name"| J["Re-triage: hex head, then reconsider"]
  E --> K["Note on sheet: stripped? static or dynamic?"]
```

**The five-artifact sheet.** Each slot must be pinned and verified in the archive at build time.

| Slot | Artifact | `file` says | Next tool | Alternatives rejected, and why |
| --- | --- | --- | --- | --- |
| 1 | Candidate: picoCTF 2022 "Bbbbloat" (retired). sha256: `<pin at build>` | `[Unverified]` ELF, dynamically linked, not stripped. Check at pin time. | Native route | Reading it as text: it is binary. Running it on the host: unknown author code, and the verdict tells you nothing about intent. |
| 2 | Stand-in `t_stripped` | ELF, dynamically linked, **stripped** | Native route, noting that names are gone | Treating it as a new family: it has the same magic as slot 1. |
| 3 | Stand-in `t.pyc` | Byte-compiled Python, CPython 3.12+ | Python bytecode tools (stdlib `dis`, a decompiler) | Native tools: the bytes are not CPU instructions. |
| 4 | Slot `[pin at build]` | `[Unverified]` compiled Java class data | JVM tools (`javap` ships with a JDK) | Native tools: wrong machine. Running it unsandboxed: unknown code. |
| 5 | Slot `[pin at build]` | `[Unverified]` PE32/PE32+ executable for MS Windows | Static reading only | Running it: it is Windows code and will not start as an ordinary Linux program. A compatibility layer such as Wine is a free option, but `[Unverified]` it suffices for any given challenge. |

### Faded Example

> [!question] Complete the row for `t_stripped`  
> Facts: `file` ends in `, stripped`. Size is 14,472 bytes against `t_plain`'s 16,000. Hashes start `8454fd29…` and `0a593915…`.
>
> 1. Family: **ELF** (given).
> 2. Linking: ___
> 3. Same file as `t_plain`? ___ (name the evidence)
> 4. Next toolchain, plus one alternative rejected and why: ___
> 5. Stop-and-re-triage condition: ___

> [!check]- Answer & Why  
> 2. **Dynamically linked.** `file` prints that phrase, and the small size agrees with it.  
> 3. **No.** The hashes differ and the sizes differ. The matching BuildID is not evidence of identity, because it survived stripping unchanged.  
> 4. **Native route**, with "names removed" noted on the sheet. Rejected: Python bytecode tools, because the first bytes are `7f 45 4c 46`, not a `.pyc` header.  
> 5. If you still cannot read the `file` line after 10 minutes, stop using tools and re-read the decoder table.

### Boundary Conditions & Failure Modes

**Failed path: "just run it on the host to see what it does."**

- **Evidence against:** `file` tells you the format, not the behaviour.
- **Risk:** running it executes unknown author code with your account's rights. Sandbox policy kills this path.
- **Rule:** the container comes first, every time.

| Failure | Signal | Response |
| --- | --- | --- |
| Magic collision | `ca fe ba be` is also used by another format family, so the first four bytes alone can mislead. | Let `file` use the following bytes, and read its full line. |
| `file` says `data` | No rule matched. It may be corrupt, truncated, or tampered with. | Re-triage with `xxd | head`. Do not guess a toolchain. |
| Name and `file` disagree | Like `looks_like_notes.txt`. | Trust the bytes. |
| Hash found online | Someone has seen the file. | That says nothing about safety, so it is not permission to run it. |
| Not understood after 10 min | Timebox breached. | Stop and re-triage. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (about 6 minutes)  
> Three files arrive. All lines are real output from this unit's stand-ins, with the BuildID truncated:
>
> - `a: POSIX shell script, ASCII text executable`
> - `b: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux), statically linked, BuildID[sha1]=5cb1c3da…, not stripped`, 785,328 bytes
> - `c: ELF 64-bit LSB pie executable, x86-64, …, dynamically linked, …, stripped`, 14,472 bytes
>
> For each, give the family, the next tool, one rejected alternative, and one note for your sheet. Then say what you conclude if `sha256sum` prints the same hash for `a` and a fourth file named `a.bak`.

> [!check]- Answer & Why
>
> - **a:** plain text. Read it with `cat`. Rejected: native tools, since there is no machine code.
> - **b:** ELF, static. Native route. The large size is mostly copied library code. Rejected: Python tools, because the magic is not a `.pyc` header.
> - **c:** ELF, dynamic, stripped. Native route, noting that names are gone. Rejected: treating it as unrelated to `b`, since they share a family and differ only in notes.
> - **Same hash:** the two files are byte-identical, whatever their names. Analyse one and skip the other.

> [!question] Novel transfer (about 5 minutes)  
> A file `crackme.jar` is reported by `file` as `Zip archive data` (exact wording may vary by version). It is not on your decoder table. What is your hypothesis, how do you test it without running anything, and what would kill it?

> [!check]- Answer & Why  
> **Hypothesis:** a Java archive. These are zip containers that hold `.class` files, so the JVM route applies. **Test:** list the contents, for example `unzip -l crackme.jar`, which reads the archive without executing it. Look for `.class` entries and a `META-INF/` folder. **Kills it:** no `.class` entries means it is just a zip, so go back to identification on the extracted files. The decision pattern is the same as before: read the bytes, form a hypothesis, and test it with a safe read-only command before choosing a toolchain.

### Retention Anchors

**Decision triggers**

- New file → `sha256sum`, then `file`, then the fork. Never the extension first.
- `7f 45 4c 46` → native route. `ca fe ba be` → JVM route. `4d 5a` → Windows static route. `#!` or ASCII → just read it. `.pyc` header → Python route plus a version note.

**Invariants**

- `file` and `sha256sum` read bytes, never names.
- Same hash means same bytes. A different hash means different bytes, even for a stripped copy.

**Error traps**

- Trusting the extension. Running before a container. Treating BuildID as a hash.
- Reading "stripped" or "static" as a verdict. They are notes on your sheet, not a family.
- Pushing past 10 minutes without understanding the `file` line.

**Next Steps:** ch01.it03 (strings, ltrace and strace: Black-Box Interrogation) picks up the native route from here.
