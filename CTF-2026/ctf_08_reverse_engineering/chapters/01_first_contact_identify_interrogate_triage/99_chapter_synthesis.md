## Chapter 1 Synthesis: First Contact: Identify, Interrogate, Triage

### Cross-Unit Mental Model Map

The chapter is one pipeline: **identify the bytes, interrogate behaviour cheaply, then locate where the data lives**. Each stage hands off to the next only when the previous one runs out of evidence. The build-your-own target is the reference rig that lets you check every technique against a known answer.

```mermaid
flowchart TD
    A["New file arrives<br/>(name and extension untrusted)"] --> B["sha256sum<br/>same hash = same bytes"]
    B --> C["file<br/>reads magic bytes, not names"]
    C --> D{"Triage fork"}
    D -->|"7f 45 4c 46"| E["Native ELF route"]
    D -->|"ca fe ba be"| F["JVM route"]
    D -->|"4d 5a"| G["Windows static route"]
    D -->|"#! or ASCII"| H["Just read it"]
    D -->|".pyc header"| I["Python route + version note"]
    E --> J["Run only inside the Debian 12 container"]
    J --> K["echo $? : exit status is the pass/fail channel"]
    K --> L["Find the input channel: argv, stdin, file"]
    L --> M["strings -n 4, filtered"]
    M --> N{"Dynamically linked?"}
    N -->|yes| O["ltrace with a wrong input<br/>look for strcmp / strncmp args"]
    N -->|no, static| P["strace only<br/>ltrace has no boundary to hook"]
    O --> Q{"Candidate found?"}
    P --> Q
    Q -->|"yes"| R["Hypothesis: test it<br/>accepted only when the program's own behaviour says so"]
    Q -->|"no library compare"| S["Check is inline: stop, note it"]
    S --> T["readelf -SW : list sections"]
    T --> U["objdump -s -j .rodata / .data"]
    U --> V["Stride pattern, little-endian decode"]
    V --> R
    U -->|"15 min, no array found"| W["Bytes built at runtime:<br/>re-triage to ch08.it02 / ch02 tools"]
    X["Build-your-own target<br/>gcc -O0 -g in the container"] -.->|"reference to validate each technique"| K
    X -.-> O
    X -.-> U
    O -->|"program exits early under tracer"| Y["strace shows ptrace<br/>inject can force it to succeed"]
    Y --> R
    R --> K
```

**How to read the map**

- **Stage 1 (hash, `file`, fork):** it reads bytes only, so it cannot be fooled by a name. The output is a route plus notes such as "stripped" or "static". Those notes are not verdicts.
- **Stage 2 (`strings`, `ltrace`, `strace`):** it shows what is stored and what one run did. It ends either with a candidate to test or with "no library compare", which means the check is inline.
- **Stage 3 (sections and symbols):** it answers *where in the file* a constant lives. `strip` removes the name index, not the data.
- **The exit status loop:** the exit status is the only verdict the OS gives you. Every candidate from any stage goes back through `echo $?`.

### Side-by-Side Discrimination Table

| Pair | Use A when | Use B when | Failure mode if you confuse them |
| --- | --- | --- | --- |
| `file` vs the extension | Always, as the first read of an unknown artifact | Never as evidence; it is only a label someone typed | A renamed ELF gets the wrong route, or you run an unseen binary outside the container |
| `sha256sum` vs BuildID | You need "same bytes?" (identity, sharing, integrity) | You only need a hint of which build produced the file | A BuildID match is treated as proof of identical bytes; a stripped copy has different bytes and a different hash |
| `strings` vs `ltrace` | You want what is *stored* (prompts, names, candidate text) | You want what one run *compared* (`strcmp` arguments on a wrong input) | Text next to the prompt is mistaken for the secret; only `ltrace` shows the real compare |
| `ltrace` vs `strace` | The binary is dynamically linked and you want library calls | The binary is static, or you want syscalls (`ptrace`, `open`, `read`) | `ltrace` on a static binary shows nothing, which is misread as "no check exists" |
| `strings` vs `objdump -s -j .rodata` | The data is a printable run of 4+ characters | The data is non-printable or interleaved with NULs (arrays, UTF-16, integers) | `strings` is silent, so you conclude there is no data. The data was there, just not printable |
| `.text` vs `.rodata` vs `.data` vs `.bss` | Code (`AX`); read-only constants (`A`); initialised variables (`WA`); size-only zeros (`NOBITS`) | Match the flags and type to what you expect to find | Looking for a constant table in `.bss`, which has no bytes in the file at all |
| Stripped vs static | "Stripped" means names and sizes were removed; entry point and call targets survive | "Static" means libraries are linked in, so `ltrace` has no boundary to hook | Treating either word as a family or a verdict, rather than a note on your sheet |
| Shell `0` vs C `0` | In the shell, `0` is success | In a C `if`, `0` is false. `strcmp(...) == 0` means *equal* | Reading a non-zero `strcmp` result as "success", or a `0` exit as "failure" |
| `echo` vs `printf` (and `fgets`) | `echo` appends `\n`; `fgets` keeps the newline | `printf` does not append a newline | A correct candidate is rejected because of one extra byte |
| `$?` of a command vs of a pipeline | `$?` straight after one command | In a pipeline `$?` is only the *last* command's status | `prog x | head; echo $?` reports `head`'s success, not the program's |
| Hypothesis vs result | A candidate from `strings`, `ltrace` or a decode | Only the program's own accepted behaviour (exit status, output) confirms it | Declaring "solved" on a plausible string |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The wrong label.**  
> A teammate sends `invoice_viewer.png` and says "it's just an image, ignore it." You are about to open it. `sha256sum` gives you a hash, and `file` reports: *ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped*.  
> (a) What was wrong with trusting the name, and what should have happened before `file`?  
> (b) Which route do you take, and what exactly does "stripped" change about your plan?  
> (c) Name the first two interrogation commands you run, and where you run them.

> [!check]- Answer & Why  
> (a) `file` and `sha256sum` read bytes, never names, so the `.png` extension carries no evidence. The correct order is `sha256sum`, then `file`, then the fork. You record the hash first so you can later show you analysed the original bytes.  
> (b) `7f 45 4c 46` leads to the **native ELF route**. "Stripped" is only a note on your sheet. Names and sizes are gone, but the data and code remain, and the entry point and call targets survive, so you still have function boundaries. It also does not stop `strings` or `ltrace`, because dynamic symbol names for library calls are kept.  
> (c) `strings -n 4` filtered to the interesting lines, then `ltrace` with a wrong input. Both run **inside the Debian 12 container**, because an unseen binary must never run outside it. If you have not understood the `file` line within about 10 minutes, stop and re-read it rather than pushing on.

> [!question]  
> **Problem 2: A verdict from the wrong place.**  
> You rebuilt a reference checker with `gcc -O0 -g` and test the target with:  
> `./check guess 2>&1 | head -n 5; echo $?`  
> It prints `0`, and `ltrace` on the same run shows a `strcmp` call that returns a non-zero value. Your colleague says "exit 0 means success, so `guess` is right, and the `strcmp` result is non-zero so that's also success."  
> (a) Find both mistakes. (b) Give the command that separates text from status correctly. (c) What does the reference build let you do here?

> [!check]- Answer & Why  
> (a) *Mistake 1:* in a pipeline `$?` reports the **last command**, here `head`, which succeeded. The status of `./check` was lost. *Mistake 2:* this mixes up shell and C meanings. In the shell `0` means success, but in C a `strcmp` result of `0` means the strings are **equal**, so a non-zero return means "different". A non-zero `strcmp` therefore points to a *rejected* guess. A `strcmp` result of `0` and an exit status of `0` would be the combination that suggests acceptance.  
> (b) Run it alone: `./check guess > /dev/null; echo $?`. That discards the text and reads the status of the program itself. (`$?` is overwritten by every command, so read it immediately.)  
> (c) Compile a tiny known-good program the same way (`gcc -O0 -g`) with a known exit status, and check that your method reports it correctly before trusting it on the unknown binary. Same source with different flags gives different bytes but the same behaviour, so the reference validates the technique, not the bytes.

> [!question]  
> **Problem 3: The tool that sees nothing.**  
> A new binary is **statically linked** and prints a prompt such as `Enter code:`. `ltrace ./target` prints nothing useful, and `strings -n 4` shows the prompt but no plausible secret. `readelf -SW` lists `.rodata` with `Addr` `0x402000` and `Off` `0x2000`. An `objdump -s -j .rodata` dump shows the bytes `9a 14 00 00` repeated in a 4-byte stride, with a different value each time.  
> (a) Why did `ltrace` fail, and what do you use instead? (b) Why was `strings` silent about those values? (c) Decode `9a 14 00 00` as a little-endian 32-bit value. (d) If a value of interest sits at address `0x402040`, at what file offset do you read it? (e) What if you find no array in any section after 15 minutes?

> [!check]- Answer & Why  
> (a) A static binary has no dynamic-library boundary for `ltrace` to hook. Use `strace` (syscalls) and `strings`, and move to sections if no compare appears.  
> (b) Those bytes contain NULs and non-printable values. There is no long printable run, so `strings` stays silent. You dump the section instead.  
> (c) Little-endian means the least significant byte comes first, so the value is `0x0000149a`. In decimal that is 1×4096 + 4×256 + 9×16 + 10 = **5274**.  
> (d) File offset = `Off` + (address − `Addr`) = `0x2000` + (`0x402040` − `0x402000`) = `0x2000` + `0x40` = **`0x2040`**.  
> (e) The bytes are probably built at runtime. Note it on your sheet and re-triage using the later tools (ch08.it02 / ch02), instead of searching further. Remember that a decoded value is still a hypothesis until the program's own behaviour accepts it.

> [!question]  
> **Problem 4: The program that notices you.**  
> Running `./guard` directly exits with status `0` after printing an access message. Under `ltrace ./guard` it exits at once with status `1` and prints nothing. `strace ./guard` shows `ptrace(PTRACE_TRACEME, ...)` returning an error. Meanwhile a colleague hands you a "fixed" copy and says "same BuildID, so it's the same file."  
> (a) What do you conclude about the traces you have collected? (b) What do you do next, and with which tool? (c) How do you settle the colleague's claim, and what is the trap?

> [!check]- Answer & Why  
> (a) The program detects tracing, so a trace from this run is untrustworthy. The behaviour you saw under the tracer differs from the real one. The difference in exit status between traced and untraced runs is itself evidence.  
> (b) `strace` names the `ptrace` call, and you can use its `inject` option to force that call to succeed, so the program continues as if untraced. Then compare the exit statuses again.  
> (c) Compare `sha256sum` of the two files. Same hash means same bytes, and a different hash means different bytes, even for a stripped copy of the same program. The trap is treating the BuildID as a hash: it is a label embedded in the file and tells you only where the build came from. Keep the original, hashed copy untouched.

### Novel Transfer Challenge

> [!question]  
> You are given `sync_tool`, a dynamically linked, **non-stripped** ELF that runs silently, with no prompt and no output at all. You have never seen this program. Hash and `file` are done and agree it is native ELF. Write your plan for the next 30 minutes as an ordered list of steps. For each, state the observation that triggers it and the observation that would make you stop or switch strategy. Include how you decide whether any candidate you find is *correct*.

> [!check]- Answer & Why
>
> 1. **Container first.** Run only inside the Debian 12 container, because the binary is unseen. *Why:* an unknown binary might do anything.
> 2. **Check the silent channel with `echo $?`.** The program prints nothing, so the exit status is the only signal. Use `./sync_tool > /dev/null; echo $?` so the status of the program itself is read, not that of a pipeline. *Trigger:* unknown input channel plus silent output.
> 3. **Find the input channel.** Try argv, then stdin, then a file, in turn, and note whether the status changes. *Stop signal:* a different status means you have found the channel.
> 4. **`strings -n 4`, filtered.** Look for file names, option flags, and library function names such as `strcmp`, `strncmp` or `memcmp`. Do not set `-n` above the length of what you are hunting.
> 5. **`ltrace` with a wrong input.** If a library compare is present, its arguments may reveal the expected value, and `strace` shows syscalls such as `open` and `read` to confirm which file or channel is used. Redirect with `2>&1 >/dev/null` so the program's own output does not mix into the trace.
> 6. **If the program exits early under tracing,** check `strace` for `ptrace` and consider `inject`. Do not trust that trace otherwise.
> 7. **If there is no library compare after all three tools,** stop and note it: the check is inline. Move to sections: `readelf -SW`, then `objdump -s -j .rodata` (and `.data`), looking for a stride pattern, and decode in little-endian order. Use the `Off` + (address − `Addr`) rule to find file offsets.
> 8. **Time box.** If no array turns up in any section after about 15 minutes, record that the bytes are probably built at runtime and move on to the later chapters' tools.
> 9. **Validate.** Any candidate is only a hypothesis. It counts as correct when the program's own behaviour accepts it, meaning the expected exit status (`0` in the shell sense) on a clean `echo $?`, or the expected output. A candidate text must also be fed with the right newline handling, since `echo` appends `\n`, `printf` does not, and `fgets` keeps the newline.
> 10. **Reference build.** If any technique gives a surprising result, rebuild a small known program with `gcc -O0 -g` in the container and run the same method on it.
>
> *Why this works:* it combines the triage order from the identification unit, the exit-status discipline from the build unit, the tool selection from the interrogation unit, and the section and offset reasoning from the final unit. Each step has a stop condition, so no single tool, and no single "stripped" or "static" label, decides the outcome.
