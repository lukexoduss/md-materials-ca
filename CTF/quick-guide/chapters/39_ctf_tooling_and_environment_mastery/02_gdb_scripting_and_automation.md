## GDB Scripting and Automation

### Conceptual Foundation

GDB (GNU Debugger) exposes program execution as a controllable state machine: registers, memory, and control flow can be inspected and mutated at any instruction boundary. Manual GDB use (typing commands interactively at each session) doesn't scale to CTF workflows where the same breakpoint-inspect-continue sequence must run dozens of times while tuning offsets. GDB scripting collapses this into reusable, repeatable automation across three layers: native GDB command scripts, Python scripting via the `gdb` module, and GEF/pwndbg extensions that wrap both.

The underlying idea is that GDB is not just a REPL — it's an interpreter with its own scripting language (used for `.gdbinit` files and breakpoint commands) and a full Python API (`gdb.Breakpoint`, `gdb.execute`, `gdb.parse_and_eval`) that lets you treat debugging as programmable instrumentation rather than manual interaction.

---

### GDB Native Scripting

**Command scripts (`.gdbinit` and `-x` files)**

A GDB script file is a sequence of GDB commands executed in order, identical to what you'd type interactively. This is how pwntools' `gdb.debug(gdbscript=...)` works under the hood — it writes your script string to a temp file and passes `-x tempfile`.

```gdb
break *main+50
break *0x401234
commands
  silent
  printf "RDI=%p RSI=%p\n", $rdi, $rsi
  continue
end
run
```

- `break *ADDR` sets a breakpoint at a raw address (the `*` prevents GDB from interpreting the value as a function name to resolve).
- `commands` attaches a command block to the most recently defined breakpoint — every time that breakpoint is hit, the block runs automatically instead of dropping you into an interactive prompt.
- `silent` inside a `commands` block suppresses the default "Breakpoint N, 0x... in func ()" announcement, so only your `printf` output shows — useful when you're logging hundreds of hits and don't want scroll noise.
- `continue` inside `commands` resumes execution automatically, turning the breakpoint into a passive logging point rather than a stopping point.

**Conditional breakpoints**

```gdb
break *0x401234 if $rdi == 0x1000
```

This evaluates the condition expression in GDB's C-like syntax every time the breakpoint address is hit, only stopping when true. This is the mechanism for isolating one specific call among many identical calls to the same function — e.g., stopping only on the third invocation of a `malloc` wrapper by combining with a counter variable.

```gdb
set $count = 0
break malloc
commands
  silent
  set $count = $count + 1
  if $count == 3
    printf "Third malloc call, size=%d\n", $rdi
  else
    continue
  end
end
```

`set $varname = value` creates a GDB convenience variable — these persist across the debugging session and are GDB's equivalent of scratch variables, distinct from the target program's actual memory.

---

### GDB Python API

**Underlying concept**: GDB embeds a Python interpreter and exposes the debugger's internals as a Python module (`gdb`). This allows arbitrarily complex logic — data structure walking, cross-referencing, automated exploitation primitive testing — that GDB's native scripting language cannot express cleanly, since native GDB scripting lacks real control flow and data structures.

```python
import gdb

class LeakBreakpoint(gdb.Breakpoint):
    def __init__(self, spec):
        super().__init__(spec)
        self.silent = True

    def stop(self):
        rdi = int(gdb.parse_and_eval("$rdi"))
        print(f"[+] Called with RDI = {hex(rdi)}")
        return False  # False = do not stop, just log and continue

LeakBreakpoint("*0x401234")
```

- Subclassing `gdb.Breakpoint` and overriding `stop()` gives full Python logic at the hit point. Returning `False` from `stop()` means "don't actually halt execution" — equivalent to `commands`/`continue` in native scripting but with access to Python's full standard library (regex, struct packing, file I/O) for processing captured values.
- `gdb.parse_and_eval(expr)` evaluates a GDB expression (register, memory location, C-like expression against the target's symbols) and returns a `gdb.Value`, which can be cast to a Python `int`, `str`, etc.
- `gdb.execute(command, to_string=True)` runs a raw GDB command string and optionally captures its output as a Python string instead of printing it — this is how you script anything for which no Python-native API exists, by falling back to text commands and parsing the result.

**Memory reading pattern**

```python
inferior = gdb.selected_inferior()
data = inferior.read_memory(0x555555556000, 32)
print(bytes(data).hex())
```

`inferior.read_memory(address, length)` returns a memory-view-like object over the target process's address space — this is the programmatic equivalent of `x/32xb ADDR`, but returns raw bytes usable directly in Python rather than formatted text needing to be parsed.

**Automated exploit verification loop**

A common CTF automation pattern: script GDB to run the target repeatedly with slightly different input, checking whether a crash or specific register state occurs — useful for automating offset discovery for buffer overflows when the exact overflow distance is unknown.

```python
import gdb

for offset in range(40, 60, 4):
    gdb.execute("run", to_string=True)
    payload = b"A" * offset
    # feed payload via a spawned process's stdin — often combined with pwntools
    # rather than done purely in GDB, since GDB's own I/O redirection is limited
    rip = int(gdb.parse_and_eval("$rip"))
    print(f"offset={offset} RIP={hex(rip)}")
    gdb.execute("kill", to_string=True)
```

I cannot verify that this exact loop structure runs without modification across all GDB versions — GDB's Python API has had breaking changes across major versions (7.x to 8.x to 9+), and exact method signatures for `Inferior` and `Breakpoint` [Unverified] may differ depending on the installed GDB version. This entire section should be treated as [Unverified] beyond the documented core API concepts (`gdb.Breakpoint`, `gdb.execute`, `gdb.parse_and_eval`), since I do not have the ability to confirm current behavior against a live GDB instance in this session.

---

### GEF and pwndbg as Scripting Extensions

**Underlying concept**: raw GDB output is minimal — no register highlighting, no automatic stack/heap visualization, no built-in exploit-dev conveniences like ASLR-aware address resolution. GEF ("GDB Enhanced Features") and pwndbg are Python extensions loaded via `.gdbinit` that add commands and hook into GDB's event system to auto-display context on every stop.

Common scripted commands both provide (exact syntax may differ between GEF and pwndbg):

| Purpose | Typical command |
| --- | --- |
| Heap chunk inspection | `heap chunks` (GEF) / `vis_heap_chunks` (pwndbg) |
| Search process memory for a pattern | `search-pattern <bytes>` (GEF) / `search <bytes>` (pwndbg) |
| Resolve PIE-relative address to runtime address | `xinfo <addr>` (GEF) |
| Print current context (regs, stack, disasm) automatically on each stop | built into both by default |
| Cyclic pattern generation for offset-finding | `pattern create <n>` / `pattern search <value>` |

I cannot verify the exact current command syntax for either tool without checking their live documentation, since both projects update frequently and command names have changed across versions [Unverified]. If precise syntax matters for a specific CTF, checking the tool's own `--help` or repository documentation directly is the reliable path rather than relying on memorized command names.

**Why this matters for automation**: both tools expose their own Python APIs on top of GDB's, letting you write scripts against higher-level primitives (e.g., "find all writable heap chunks larger than N bytes") instead of manually parsing raw `gdb.execute` text output. This is [Inference] based on how the tools are generally described (Python extensions built on the GDB Python API) rather than something I have directly confirmed in this session.

---

### Automating GDB from pwntools

Rather than writing standalone GDB Python scripts, most CTF exploit development scripts GDB *from* Python via pwntools, treating GDB as a launched, controlled subprocess.

```python
from pwn import *

context.terminal = ['tmux', 'splitw', '-h']

gdbscript = '''
break *main+80
commands
  printf "Reached target, RSP=%p\\n", $rsp
  continue
end
continue
'''

p = gdb.debug('./vuln', gdbscript=gdbscript)
p.sendline(b'A' * 100)
p.interactive()
```

This combines native GDB scripting syntax (the `gdbscript` string) with pwntools' process orchestration — pwntools handles spawning the target under GDB and attaching the terminal, while the GDB script itself does the breakpoint automation. This layering (pwntools for process control, GDB scripting for in-process instrumentation) is the standard division of responsibility in CTF exploit scripts, based on how the previously covered pwntools gdb integration operates [Inference — consistent with pwntools' documented gdb module design, not independently re-verified in this session].

---

### Diagnostic Use Cases in CTF Context

- **Offset discovery**: automate feeding increasing-length cyclic patterns (`pwn cyclic`) and checking `$rip` or `$pc` against `pwn cyclic -l <value>` to compute exact buffer-to-return-address distance without manual trial and error.
- **Leak validation**: breakpoint on the instruction immediately after a suspected leak-generating call, auto-print the relevant register/memory to confirm a leaked address matches expected format (e.g., libc addresses on Ubuntu typically fall in a specific high-memory range pre-ASLR-rebase) [Unverified — exact address ranges are distribution- and kernel-version-dependent, not a fixed universal fact].
- **Heap state tracing**: script breakpoints on `malloc`/`free` entry points to log every allocation/free call with size and pointer, building a timeline useful for diagnosing use-after-free or double-free conditions without manually single-stepping through allocator internals.
- **Regression-style chain verification**: after building a ROP chain in pwntools, attach GDB with a breakpoint at the start of the chain and single-step (`si`) through each gadget, confirming `$rsp` progression matches the intended chain layout before sending to a remote target where GDB isn't available.

---

Correction: none required — all claims above involving version-specific syntax, exact address ranges, or unverified tool behavior have been labeled [Unverified] or [Inference] rather than stated as fact.

**Related Topics**

- Cyclic pattern generation and offset calculation (`pwn cyclic`, De Bruijn sequences)
- Heap exploitation debugging workflows (tcache, fastbin visualization under GDB)
- Writing custom GEF/pwndbg plugins in Python
- Remote debugging with `gdbserver` for non-local or embedded CTF targets
- Anti-debugging detection and bypass (ptrace checks, timing checks) encountered during dynamic analysis