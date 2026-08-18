## Dynamic Debugging and Runtime Tracing

### Overview

Dynamic debugging is the process of executing a binary under controlled observation — setting breakpoints, stepping through instructions, inspecting registers and memory in real time, and modifying execution state — to understand behavior that static analysis alone cannot resolve. Runtime tracing extends this to systematic logging of execution (syscalls, library calls, or instruction-level traces) without necessarily pausing execution at each point. Where static disassembly answers "what does this code say," dynamic debugging answers "what does this code actually do, with these specific inputs, on this specific run" — essential for anything depending on runtime-computed values, anti-debug logic, or complex state that's impractical to hand-simulate from static reading alone.

**Key Points**
- Dynamic analysis requires an execution environment matching the binary's target architecture/OS — a mismatch (trying to run an ARM binary natively on x86) requires emulation (QEMU) rather than direct execution
- Breakpoints pause execution at a chosen address/condition, allowing inspection of registers, stack, and memory at that exact moment; this is the primary technique for observing runtime-computed values static analysis couldn't determine
- GDB (with GEF, PEDA, or pwndbg extensions) is the dominant CTF debugger for Linux ELF binaries; x64dbg is the common equivalent for Windows PE binaries
- Dynamic analysis carries risk considerations static analysis doesn't: executing untrusted challenge binaries directly on a host system is inadvisable — use an isolated VM or container

### Environment and Safety Setup

**Key Points**
- Always run untrusted CTF binaries in an isolated environment (VM, container, or dedicated sandboxed analysis machine) rather than a primary host system, since challenge binaries can (rarely, but non-zero risk) contain genuinely destructive or system-probing behavior beyond the intended puzzle
- Confirm the binary actually runs in the available environment before investing debugging setup time — missing shared libraries, wrong architecture, or missing loader can cause immediate failure unrelated to the puzzle itself
- Match ASLR and any provided environment variables/arguments to what the challenge specifies, since address layout and program behavior can depend on these

**Tool-and-Command Cheatsheet**
```bash
file binary
ldd binary                            # check shared library dependencies before running
chmod +x binary
./binary                              # confirm it runs at all before adding debugger overhead
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space   # disable ASLR system-wide for reproducible addresses (use cautiously, revert after)
setarch $(uname -m) -R ./binary       # disable ASLR for a single run instead, generally preferred
```

### Decision Tree

```mermaid
flowchart TD
    A[Static analysis complete, runtime-dependent value or behavior identified] --> B{Binary runs natively on available architecture?}
    B -->|No, different arch| C[Set up QEMU user-mode emulation]
    B -->|Yes| D[Launch under GDB with GEF/pwndbg/PEDA extension]
    C --> D
    D --> E[Set breakpoint at address of interest from static analysis]
    E --> F{Need to observe a specific computed value?}
    F -->|Yes, single value| G[Run to breakpoint, inspect register/memory directly]
    F -->|No, need broader behavior pattern| H[Use syscall/library call tracing instead - strace/ltrace]
    G --> I{Value observed matches expectation from static analysis?}
    I -->|Yes| J[Use value to complete static understanding, derive solution]
    I -->|No, unexpected| K[Re-examine assumptions - step through surrounding instructions individually]
    H --> L{Trace reveals relevant syscalls/library calls - file access, network, crypto functions?}
    L -->|Yes| M[Follow up with targeted breakpoints at those specific call sites]
    L -->|No obvious signal| N{Anti-debug behavior suspected - binary behaves differently under debugger?}
    K --> I
    M --> G
    N -->|Yes| O[Pivot to Anti-Debug Techniques workflow]
    N -->|No| P[Broaden trace scope or add more breakpoints at candidate locations]
    J --> Q[Validate solution / extract flag]
```

### Ordered Investigative Questions

1. **Does the binary run at all in the available environment before any debugger is attached?** — ruling out environment/dependency issues first avoids misattributing a setup problem to the challenge's actual logic.
2. **What specific address or function, identified from static analysis, is the highest-value breakpoint location?** — dynamic debugging is most efficient when guided by static analysis's map, not used as an undirected exploration tool from scratch.
3. **Is the goal to observe a single computed value, or to understand a broader behavioral pattern across many calls?** — this determines whether a targeted breakpoint-and-inspect approach or a broader tracing approach (`strace`/`ltrace`) is more efficient.
4. **Does the program's behavior change when run under a debugger versus standalone** (crashes differently, takes a different branch, exits early)? — this is the primary signal for anti-debug logic and requires a distinct workflow to address.
5. **What do the relevant registers/memory/stack actually contain at the breakpoint, and does this match what static analysis predicted?** — confirming or correcting the static-analysis hypothesis with ground truth is the core value dynamic analysis adds.
6. **If tracing syscalls or library calls, do any specific calls (file opens, network connections, crypto library functions) reveal the program's actual data flow or external dependencies?** — this can reveal behavior invisible or opaque in decompiled pseudo-C.
7. **Is the value/behavior of interest deterministic across multiple runs, or does it vary** (dependent on ASLR, timing, or genuine randomness)? — non-determinism affects whether a single observed value can be trusted as the "real" answer or whether the underlying pattern/algorithm (not just one instance) needs to be captured.

### Core Dynamic Debugging Workflow

**Launching and basic breakpoint usage (GDB with GEF/pwndbg)**
```bash
gdb ./binary
# Inside GDB:
break *0x00401234        # breakpoint at specific address
break check_password      # breakpoint at named function (if symbols present)
run                        # start execution
run < input.txt            # run with piped input
continue                   # resume after hitting a breakpoint
```

**Inspecting state at a breakpoint**
```
info registers              # all register values
x/20xb $rsp                 # examine 20 bytes at stack pointer, hex format
x/s $rdi                    # examine memory at RDI as a string
print $rax                  # print a specific register
x/10i $rip                  # disassemble 10 instructions from current position
```

**Stepping through execution**
```
stepi                       # step one instruction, following into calls
nexti                       # step one instruction, stepping OVER calls
step                        # source-level step (if debug info present)
next                        # source-level step over
finish                      # run until current function returns
```

**Modifying execution state on the fly**
```
set $rax = 1                # directly modify a register value
set {int}0x00404050 = 42    # directly write to a memory address
jump *0x00401300             # force execution to jump to a specific address
```

### Runtime Tracing (Broader, Less Targeted)

**System call tracing**
```bash
strace ./binary                       # trace all syscalls
strace -f ./binary                    # follow child processes too (fork/exec)
strace -e trace=open,read,write ./binary   # filter to specific syscalls
strace -o trace.log ./binary          # save to file for later review
```

**Library call tracing**
```bash
ltrace ./binary                       # trace calls to shared library functions
ltrace -e "strcmp+memcmp" ./binary    # filter to specific functions - useful for spotting comparison logic
```

**Automated instruction-level tracing (for complex/obfuscated flow)**
```bash
qltool trace ./binary                 # Qiling framework, scripted emulation-based tracing
# or GDB scripting for custom automated trace logging across many runs
```

### Example

**Example**
Static analysis of a stripped binary identified a function performing an unknown transformation on user input before comparison, but the specific comparison target value wasn't resolvable statically (it's computed from a runtime call to `time()` combined with other logic).

```bash
gdb ./check
```

```
(gdb) break *0x00401189
(gdb) run
Enter password: testinput123

Breakpoint 1, 0x0000000000401189 in check_password ()
(gdb) x/s $rdi
0x7fffffffe420: "testinput123"
(gdb) nexti
(gdb) nexti
(gdb) info registers rax
rax            0x539               1337
```

Stepping through the transformation instruction-by-instruction and inspecting `rax` after each step reveals the actual computed comparison value (`1337` / `0x539`) at runtime — a value that depended on a `time()`-based seed and was therefore not statically predictable without either running the program or fully modeling the PRNG.

```bash
strace ./check 2>&1 | grep -i time
```

**Output**
```
time(NULL)                              = 1750000000
```

Cross-referencing the `strace` output with the observed register value confirms the transformation is deterministic given the `time()` return value, closing the loop between static structural understanding and the runtime-only piece that static analysis alone couldn't supply.

### Debugger Session State Reference

The diagram below (svg_diagram) shows the relationship between a breakpoint hit, the inspectable state at that moment, and the typical next actions available.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 300">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Breakpoint Hit: Inspectable State (svg_diagram)</text>

  <g transform="translate(10,40)">
    <rect x="0" y="0" width="200" height="220" fill="#0a0a1a" stroke="#444" />
    <text x="10" y="20" font-family="monospace" font-size="11" fill="#5fc9e0">Registers</text>
    <text x="10" y="38" font-family="monospace" font-size="9" fill="#7fd97f">RAX = 0x539</text>
    <text x="10" y="52" font-family="monospace" font-size="9" fill="#7fd97f">RDI = 0x7fff...e420</text>
    <text x="10" y="66" font-family="monospace" font-size="9" fill="#7fd97f">RSP = 0x7fff...e3f0</text>
    <text x="10" y="80" font-family="monospace" font-size="9" fill="#7fd97f">RIP = 0x401189</text>
    <text x="10" y="105" font-family="monospace" font-size="11" fill="#5fc9e0">Stack (x/xg $rsp)</text>
    <text x="10" y="123" font-family="monospace" font-size="9" fill="#e0a05f">0x...e3f0: return addr</text>
    <text x="10" y="137" font-family="monospace" font-size="9" fill="#e0a05f">0x...e3f8: saved rbp</text>
    <text x="10" y="160" font-family="monospace" font-size="11" fill="#5fc9e0">Memory (x/s $rdi)</text>
    <text x="10" y="178" font-family="monospace" font-size="9" fill="#f0dcdc">"testinput123"</text>
    <text x="10" y="200" font-family="monospace" font-size="11" fill="#5fc9e0">Disasm (x/5i $rip)</text>
    <text x="10" y="216" font-family="monospace" font-size="9" fill="#cdd6e6">mov eax, [rbp-0x4]</text>
  </g>

  <g transform="translate(250,40)">
    <text x="0" y="10" font-family="monospace" font-size="11" fill="#333">Available next actions from this paused state:</text>
    <rect x="0" y="25" width="200" height="35" fill="#2b3a55" rx="3" />
    <text x="10" y="47" font-family="monospace" font-size="10" fill="#fff">stepi / nexti — advance one instruction</text>
    <rect x="0" y="70" width="200" height="35" fill="#3a5a80" rx="3" />
    <text x="10" y="92" font-family="monospace" font-size="10" fill="#fff">set $reg = value — force a value</text>
    <rect x="0" y="115" width="200" height="35" fill="#5c3a80" rx="3" />
    <text x="10" y="137" font-family="monospace" font-size="10" fill="#fff">finish — run to function return</text>
    <rect x="0" y="160" width="200" height="35" fill="#3a7050" rx="3" />
    <text x="10" y="182" font-family="monospace" font-size="10" fill="#fff">continue — resume to next breakpoint</text>
  </g>
</svg>

### Red Herrings and Misdiagnosis Traps

- **Debugging blind without a static-analysis map first** — setting breakpoints essentially at random and single-stepping through an entire unfamiliar binary from the start is dramatically slower than using static analysis (string xrefs, control flow understanding) to identify the 2-3 specific addresses worth breaking on.
- **Not accounting for anti-debug checks and misreading the resulting crash/different behavior as a bug in your own approach** — if a binary behaves correctly standalone but crashes, exits early, or produces different output specifically when run under a debugger, this is very likely deliberate anti-debug logic, not an error in the debugging setup.
- **Forgetting ASLR changes addresses between runs** — an address noted from one debugging session may not be valid in the next run if ASLR is active; either disable it consistently for the analysis session or work with offsets from a known base (module base address) rather than absolute addresses.
- **Running untrusted challenge binaries directly on a primary/host machine** — while most CTF binaries are benign by design, treating every unknown binary as safe to execute unsandboxed is an unnecessary and avoidable risk; use a VM or container as standard practice, not just for binaries that look suspicious.
- **Assuming `ltrace`/`strace` output alone is sufficient without ever using a full debugger** — tracing tools show *that* calls happened and with what arguments, but not the surrounding register/memory state or the ability to modify execution; they're a complement to breakpoint-based debugging, not a replacement for it in most non-trivial challenges.

### Getting Unstuck Checklist

- Binary won't run in the analysis environment at all → check `ldd` for missing shared libraries, confirm architecture match, and verify the binary has execute permissions before assuming a debugging-specific problem.
- Breakpoint never hits despite seemingly correct address → confirm ASLR isn't shifting the actual load address; use `setarch -R` to disable it for a single run, or calculate the breakpoint address as base-plus-offset instead of an absolute address.
- Program behaves differently (crashes, exits, wrong branch) specifically under the debugger → strongly suspect anti-debug logic; pivot to the Anti-Debug Techniques workflow rather than continuing to treat this as an unrelated bug.
- Stepped through the relevant logic but the observed value still doesn't make sense → cross-check against `strace`/`ltrace` output for the same execution window, since a value might depend on a syscall or library call whose effect isn't obvious from register-level stepping alone.
- Debugging session productive but slow due to manually re-establishing breakpoints every run → write a GDB script (`.gdbinit` or a scripted command file) to auto-set breakpoints and print relevant state on each launch, rather than repeating manual setup every iteration.
- Confirmed the runtime value/behavior needed, but it's non-deterministic across runs (e.g., time-based, genuinely random) → focus on capturing the *algorithm* relating input to the runtime-dependent value (as in the worked example) rather than treating one observed value as universally reusable.

### Related Topics

- **Reverse Engineering — Static Disassembly and Control Flow Analysis** (the prerequisite map that makes dynamic debugging targeted and efficient rather than exploratory)
- **Reverse Engineering — Anti-Debug Techniques** (the direct pivot when execution behaves differently under a debugger)
- **Reverse Engineering — Packed and Obfuscated Binaries** (dynamic analysis is often required here specifically because static analysis of packed code is limited until unpacking occurs at runtime)
- **Binary Exploitation — Stack Overflow** (breakpoint/register/stack inspection skills transfer directly to exploit development and verification)
- **Cryptography — Custom and Homebrew Cipher Analysis** (dynamic observation of a runtime-computed key or transformation, as in the worked example, frequently resolves what static reading alone could not)