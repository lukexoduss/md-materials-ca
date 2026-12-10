---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868448 -->
<!-- anki-hash: 6a7fe0081f -->
<!-- anki-id: 1796868448792 -->
<!-- status: approved -->
Q: [Ch01 / Build-Your-Own Target] Why can two builds of the same source with different `gcc` flags both be "the same program" even though their bytes differ?  
A: A binary is one compiled rendering of the program. Flags change the bytes, not the behaviour.  
Extra: This is why a reference you rebuild yourself can validate a technique even if the bytes don't match the target.
---
<!-- anki-mod: 1796868448 -->
<!-- anki-hash: 2947a95362 -->
<!-- anki-id: 1796868448917 -->
<!-- status: approved -->
Q: [Ch01 / Exit Status] You must compare a program's printed output with its pass/fail result. What does `> /dev/null; echo $?` give you that a plain run doesn't?  
A: It silences stdout so you read only the exit status, separating the text channel from the status channel.  
Extra: A result that "looks wrong" may be the text lying while the status tells the truth, or the reverse.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: 2f489ca55a -->
<!-- anki-id: 1796868449043 -->
<!-- status: approved -->
Q: [Ch01 / Exit Status] After `./target | head -1`, what does `echo $?` report?  
A: The status of the last command in the pipeline (`head`), not of `./target`.  
Extra: `$?` is also overwritten by every command, so read it immediately after the run you care about.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: 3dd0f7f07c -->
<!-- anki-id: 1796868449168 -->
<!-- status: approved -->
Q: [Ch01 / Exit Status vs C truthiness] In the shell, `0` means success. What does `0` mean in a C `if`, and where does this bite?  
A: `0` is false in C. `strcmp(a, b) == 0` means the strings are *equal*, even though the condition reads as a "zero" result.  
Extra: Mixing the two conventions inverts your reading of a compare. Check which world the zero lives in.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: 4420a3edda -->
<!-- anki-id: 1796868449304 -->
<!-- status: approved -->
Q: [Ch01 / First Contact] A target is silent and you don't know its input channel. What is the first check, and what comes next?  
A: Check `echo $?` first, then try argv, stdin and a file in turn.  
Extra: The exit status is observable even when nothing is printed, so it is the cheapest signal.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: beecb3d9fc -->
<!-- anki-id: 1796868449452 -->
<!-- status: approved -->
Q: [Ch01 / Newline traps] You pipe the expected password to a program with `echo secret | ./target` and it is rejected. Why might that fail, and what is the fix?  
A: `echo` appends `\n` and `fgets` keeps it, so the program compares `"secret\n"`. Use `printf` to send exactly `secret`.  
Extra: This failure is in your input, not the technique. Rule out the stray newline before doubting the approach.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: 450bf2d0e5 -->
<!-- anki-id: 1796868449596 -->
<!-- status: approved -->
Q: [Ch01 / Shell quoting] Why must a compiler flag containing `{ } $ ; |` be quoted when you build a reference target?  
A: The shell interprets those characters before `gcc` sees the argument, so the flag arrives altered or the command splits.  
Extra: Quote first. Otherwise a build "bug" is really a shell expansion.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: 82157119c5 -->
<!-- anki-id: 1796868449742 -->
<!-- status: approved -->
Q: [Ch01 / Reference builds] You want to confirm a technique works before applying it to an unknown binary. What do you do, and where?  
A: Rebuild a known target with `gcc -O0 -g` in the Debian 12 container and run the technique against it.  
Extra: `-O0 -g` keeps the code close to the source, so you know what the answer should be.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: 85f6cf7557 -->
<!-- anki-id: 1796868449870 -->
<!-- status: approved -->
Q: [Ch01 / Triage Fork] A new file arrives named `report.pdf`. Why is the extension the last thing you trust?  
A: `file` and `sha256sum` read bytes, never names, so they report what the file is, not what it is called.  
Extra: The sequence is `sha256sum`, then `file`, then the fork.
---
<!-- anki-mod: 1796868449 -->
<!-- anki-hash: cca1286e9f -->
<!-- anki-id: 1796868449998 -->
<!-- status: approved -->
Q: [Ch01 / Triage Fork] The first bytes are `7f 45 4c 46`. Which route do you take?  
A: The native route (ELF).  
Extra: Magic bytes decide the route before any tool-specific assumptions.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: 2cfc9a88bf -->
<!-- anki-id: 1796868450118 -->
<!-- status: approved -->
Q: [Ch01 / Triage Fork] The first bytes are `ca fe ba be`. Which route, and how does it differ from `7f 45 4c 46`?  
A: The JVM route, not the native route. The tools and mental model differ.  
Extra: Applying native tooling to a JVM class file is a route error, not a technique error.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: 7e771a3c9b -->
<!-- anki-id: 1796868450235 -->
<!-- status: approved -->
Q: [Ch01 / Triage Fork] The first bytes are `4d 5a`. Which route do you follow?  
A: The Windows static route.  
Extra: You are in a Linux container, so identify and read the file, and don't expect to run it.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: 621d20dc21 -->
<!-- anki-id: 1796868450367 -->
<!-- status: approved -->
Q: [Ch01 / Hashes] You have a stripped copy and the original of one binary. Do their SHA-256 hashes match, and why?  
A: No. Stripping changes the bytes, and a different hash means different bytes.  
Extra: Same hash means same bytes. A different hash tells you nothing about whether the behaviour changed.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: 95192fc39d -->
<!-- anki-id: 1796868450498 -->
<!-- status: approved -->
Q: [Ch01 / Hashes vs BuildID] Why is a BuildID not a substitute for `sha256sum` when identifying a sample?  
A: BuildID is an identifier, not a hash of the file's current bytes. Only the hash tracks the bytes you hold.  
Extra: Treating BuildID as a hash is a listed error trap.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: a52ed05111 -->
<!-- anki-id: 1796868450636 -->
<!-- status: approved -->
Q: [Ch01 / Triage notes] `file` reports "stripped" and "statically linked". Are these verdicts about what the program is?  
A: No. They are notes on your sheet that shape which tools apply, not a family classification.  
Extra: Reading them as a verdict skips the actual identification work.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: b7c5689425 -->
<!-- anki-id: 1796868450765 -->
<!-- status: approved -->
Q: [Ch01 / Time-boxing] You are ten minutes in and still don't understand the `file` line. What does the rule say?  
A: Stop pushing forward. Don't advance past a `file` line you cannot read.  
Extra: Every later step inherits a wrong route if the first identification is misunderstood.
---
<!-- anki-mod: 1796868450 -->
<!-- anki-hash: ebae11ea8d -->
<!-- anki-id: 1796868450891 -->
<!-- status: approved -->
Q: [Ch01 / Black-box tools] What does `strings` show that `ltrace` and `strace` do not, and vice versa?  
A: `strings` shows what is stored in the file. `ltrace` and `strace` show what one particular run did.  
Extra: A stored string may never be used, and a traced call proves use only for that run's input.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: f84fa8f66e -->
<!-- anki-id: 1796868451015 -->
<!-- status: approved -->
Q: [Ch01 / ltrace] `strcmp` appears among the names in `strings`. What do you run, and what do you feed it?  
A: Run `ltrace` with a deliberately wrong input and read the `strcmp` arguments.  
Extra: The expected value may appear as the second argument, because the library compare is visible at the call boundary.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: c8ce62131c -->
<!-- anki-id: 1796868451143 -->
<!-- status: approved -->
Q: [Ch01 / ltrace boundary] Why is `ltrace` useless on a statically linked binary, and what do you use instead?  
A: There is no dynamic library boundary to hook. Use `strings` and `strace`.  
Extra: `ltrace` works by intercepting calls across the shared-library boundary.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: a13f074fae -->
<!-- anki-id: 1796868451262 -->
<!-- status: approved -->
Q: [Ch01 / Anti-tracing] A program exits early only when run under a tracer, and `strace` names `ptrace`. What is the next move?  
A: Use `inject` to force the `ptrace` call to succeed.  
Extra: A trace from a program that detects tracing can't be trusted, so you defeat the detection first.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: c0948d756b -->
<!-- anki-id: 1796868451389 -->
<!-- status: approved -->
Q: [Ch01 / Tool limits] You've run `strings`, `ltrace` and `strace` and found no library compare. What do you conclude and where do you go?  
A: The check is inline, so these tools can't see it. Note it and move on to ch01.it04.  
Extra: Absence of a library compare is information about where the logic lives, not a dead end.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: 2b2413cebb -->
<!-- anki-id: 1796868451518 -->
<!-- status: approved -->
Q: [Ch01 / Candidates] The text right next to the prompt in `strings` looks like the secret. Why is it still only a hypothesis?  
A: A candidate becomes a result only when the program's own behaviour accepts it. On binary B, `ltrace` showed the adjacent text was not the compared value.  
Extra: Verify against behaviour before you write anything down as the answer.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: 8292dc51fc -->
<!-- anki-id: 1796868451641 -->
<!-- status: approved -->
Q: [Ch01 / Trace hygiene] Why do you run `ltrace` with `2>&1 >/dev/null` when the program prints output?  
A: The trace goes to stderr. The redirect sends stderr to the pipe and stdout to null, so the program's text doesn't mix into the trace.  
Extra: Order matters. `2>&1` must come before `>/dev/null`.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: d4d719d812 -->
<!-- anki-id: 1796868451769 -->
<!-- status: approved -->
Q: [Ch01 / strings -n] You run `strings -n 12` hunting a 7-character secret. What happens, and why?  
A: It is never listed, because `-n` sets the minimum run length and 7 < 12.  
Extra: Keep `-n` at or below the length of what you are hunting, such as `-n 4`.
---
<!-- anki-mod: 1796868451 -->
<!-- anki-hash: 09607ce95e -->
<!-- anki-id: 1796868451897 -->
<!-- status: approved -->
Q: [Ch01 / Sections] Why does `.rodata` carry the flag `A` while `.data` carries `WA`?  
A: `.rodata` holds read-only constants, so it is allocated but not writable. `.data` holds initialised variables, which must be writable.  
Extra: A constant you are hunting, such as a compare value, most likely sits in `.rodata`.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: 7f43d8b459 -->
<!-- anki-id: 1796868452013 -->
<!-- status: approved -->
Q: [Ch01 / Sections] Why is `.bss` marked `NOBITS` while `.data` is not?  
A: `.bss` records only a size for zero-initialised data, so it stores no bytes in the file. `.data` stores its actual initial values.  
Extra: Constants can't hide in `.bss` because there are no bytes in the file to find.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: deb9d34854 -->
<!-- anki-id: 1796868452142 -->
<!-- status: approved -->
Q: [Ch01 / Offsets] `readelf -SW` shows `.rodata` with Off `0x2000` and Addr `0x402000`. Where in the file is the constant at address `0x402050`?  
A: At file offset `0x2050`.  
Extra: File offset = `Off` + (address − `Addr`). Here 0x2000 + 0x50.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: da37769db6 -->
<!-- anki-id: 1796868452262 -->
<!-- status: approved -->
Q: [Ch01 / Sections] `strings` is silent but you suspect a constant in `.rodata`. What do you do, and why does it work?  
A: Dump the section with `objdump -s -j .rodata`. Interleaved NULs or non-printable bytes break up printable runs, so `strings` misses what a section dump shows.  
Extra: A dump shows every byte, and `strings` needs a long printable run.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: bf8361ac77 -->
<!-- anki-id: 1796868452389 -->
<!-- status: approved -->
Q: [Ch01 / Constant arrays] A `.rodata` dump shows a repeating four-byte stride and one entry reads `92 14 00 00`. What value does it encode, assuming a little-endian 4-byte integer?  
A: `0x1492` (5266).  
Extra: Read the bytes in little-endian order, least significant byte first, before decoding.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: edca9e0228 -->
<!-- anki-id: 1796868452506 -->
<!-- status: approved -->
Q: [Ch01 / strip] What does `strip` remove from an ELF binary, and what survives?  
A: It removes the `.symtab` index of names. The data and the code stay.  
Extra: A symbol table is only an index of names, so stripping makes the binary harder to read, not emptier.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: c45d90a922 -->
<!-- anki-id: 1796868452636 -->
<!-- status: approved -->
Q: [Ch01 / Refuted misconceptions] "Code and data live in separate files." What in an ELF file refutes this?  
A: Sections are labelled byte ranges of one file, located by the `Off` column within a single file size.  
Extra: `.text` and `.rodata` are different ranges of the same bytes on disk.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: 70c856b03c -->
<!-- anki-id: 1796868452757 -->
<!-- status: approved -->
Q: [Ch01 / Refuted misconceptions] A binary is stripped. Is it true that its function boundaries are gone?  
A: No. The entry point in the header and the call targets survive. Only names and sizes go.  
Extra: You can still recover where functions begin by following calls from the entry point.
---
<!-- anki-mod: 1796868452 -->
<!-- anki-hash: 31aa637663 -->
<!-- anki-id: 1796868452888 -->
<!-- status: approved -->
Q: [Ch01 / Triage decision] After 15 minutes you find no constant array in any section. What does that imply, and where do you go next?  
A: The bytes are probably built at runtime, so re-triage using ch08.it02 and the ch02 tools.  
Extra: Static data hunting only works when the data exists in the file, so change method instead of continuing to search.
