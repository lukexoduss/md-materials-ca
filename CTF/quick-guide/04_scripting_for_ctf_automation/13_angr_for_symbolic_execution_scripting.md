## angr for Symbolic Execution Scripting

### What Is Symbolic Execution?

Symbolic execution is a program analysis technique where, instead of running a program with concrete input values (like `"hello"`), you run it with *symbolic* values — mathematical placeholders that represent *any possible input*. The engine tracks how those symbols are transformed through the program and accumulates *path constraints*: logical conditions that must be true for execution to follow a given path.

At the end of a path, a constraint solver (typically an SMT solver like Z3) determines whether a concrete input exists that satisfies all accumulated constraints — and if so, what that input is.

**Key Points**

- Concrete execution: `x = 5` → `x * 2 = 10` → branch taken if `10 > 8` → yes
- Symbolic execution: `x = α` → `x * 2 = 2α` → branch taken if `2α > 8` → constraint: `α > 4`
- The solver finds a witness: `α = 5` (or any value satisfying constraints)

This is the engine behind angr.

---

### Why angr for CTF?

CTF reverse engineering and binary exploitation challenges frequently use *anti-reversing* patterns:

- Complex input validation (obfuscated conditionals, multi-stage checks)
- Hash-like transformations with no obvious inverse
- Licensing key checks or serial validation routines
- Password checks buried under dozens of branching conditions

Manually reversing every branch is slow. angr lets you ask: *"What input causes the program to reach this address?"* — and the solver finds it automatically.

**angr operates on binary executables directly.** No source code required. It lifts binary code to an intermediate representation (VEX IR, via PyVEX), then executes that IR symbolically.

---

### Conceptual Architecture

```
Binary (ELF/PE/Mach-O)
        │
        ▼
   CLE Loader          ← maps binary + libs into memory
        │
        ▼
   VEX IR Lifter       ← converts machine code to IR
        │
        ▼
   SimEngine           ← symbolically executes IR blocks
        │
        ▼
   SimState            ← snapshot: registers, memory, constraints
        │
        ▼
   Simulation Manager  ← manages multiple execution paths (states)
        │
        ▼
     Claripy            ← symbolic expression + constraint layer
        │
        ▼
       Z3               ← SMT solver: finds concrete values
```

Each *branch* in the program forks the state into two child states (one per branch direction), each accumulating its own constraint set. This is **path explosion** — the central challenge of symbolic execution.

---

### Core angr Concepts

#### Projects

The `Project` is the entry point. It loads the binary.

```python
import angr

proj = angr.Project('./challenge', auto_load_libs=False)
```

- `auto_load_libs=False` — prevents angr from loading shared libraries symbolically (dramatically speeds up analysis; libraries are stubbed instead)
- The project exposes: architecture info, loader, factory

```python
print(proj.arch)          # e.g., <Arch AMD64 (LE)>
print(proj.entry)         # entry point address
print(proj.loader.main_object.min_addr)
```

#### SimState

A `SimState` is a complete snapshot of program state at a point in execution:

- Register file (symbolic or concrete values)
- Memory (symbolic or concrete)
- Filesystem, network (simulated)
- Constraint set (accumulated path conditions)

```python
state = proj.factory.entry_state()
# or
state = proj.factory.blank_state(addr=0x401234)
# or
state = proj.factory.full_init_state()  # runs initializers
```

- `entry_state()` — starts from binary entry point, sets up stack/argv
- `blank_state(addr)` — starts at arbitrary address, minimal setup
- `full_init_state()` — runs `_init` / constructors before handing control

#### Simulation Manager

The `SimulationManager` (simgr) drives execution across all live states:

```python
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401337, avoid=0x401bad)
```

- `find` — address(es) you want to reach (success condition)
- `avoid` — address(es) to prune (failure paths, e.g., "wrong password" branch)
- States that reach `find` move into `simgr.found`
- States that reach `avoid` are discarded

```python
if simgr.found:
    found_state = simgr.found[0]
    print(found_state.posix.dumps(0))  # dump stdin as concrete bytes
```

`posix.dumps(0)` — dumps file descriptor 0 (stdin) as the concrete bytes the solver determined would lead to the found state.

---

### Worked CTF Pattern: Password Checker

**Challenge type:** Binary reads a password from stdin, runs it through validation logic, prints "Correct!" or "Wrong."

**Recognition signals:**
- `strcmp`, `memcmp` calls in disassembly
- Long chains of conditional jumps checking individual bytes
- XOR/ADD transformations on input bytes before comparison
- No obvious inverse function

#### Step 1 — Identify Addresses

Open the binary in Ghidra or `objdump`, identify:

```
0x401200  →  start of main
0x401337  →  address of puts("Correct!")   ← FIND this
0x401350  →  address of puts("Wrong!")     ← AVOID this
```

```bash
objdump -d ./challenge | grep -A2 "Correct"
# or in Ghidra: search for string "Correct", find xref
```

#### Step 2 — Write the Script

```python
import angr

proj = angr.Project('./challenge', auto_load_libs=False)

# Start from entry point
initial_state = proj.factory.entry_state()

# Create simulation manager
simgr = proj.factory.simulation_manager(initial_state)

# Explore: find success, avoid failure
simgr.explore(
    find=0x401337,    # address just before "Correct!" output
    avoid=0x401350    # address just before "Wrong!" output
)

if simgr.found:
    solution_state = simgr.found[0]
    # Recover the stdin that leads to success
    password = solution_state.posix.dumps(0)
    print(f"[+] Password: {password}")
else:
    print("[-] No solution found")
```

**Why this works at a low level:**

1. angr forks states at every conditional branch
2. Each branch fork adds one constraint (`α > 8` or `α ≤ 8`)
3. States reaching `avoid` are pruned — their constraint sets are discarded
4. States reaching `find` are kept — Z3 solves their accumulated constraints
5. The solution is the concrete input satisfying every constraint simultaneously

---

### Controlling Symbolic Input

By default, `entry_state()` makes stdin fully symbolic. You can also construct explicit symbolic buffers:

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

# Create a symbolic bitvector: 20 bytes = 160 bits
flag = claripy.BVS('flag', 8 * 20)

# Pass it as stdin
initial_state = proj.factory.full_init_state(
    stdin=angr.SimFileStream(name='stdin', content=flag, has_end=False)
)

simgr = proj.factory.simulation_manager(initial_state)
simgr.explore(find=0x401337, avoid=0x401350)

if simgr.found:
    s = simgr.found[0]
    result = s.solver.eval(flag, cast_to=bytes)
    print(f"[+] Flag: {result}")
```

- `claripy.BVS('flag', 160)` — creates a symbolic bitvector named `flag`, 160 bits wide
- `s.solver.eval(flag, cast_to=bytes)` — asks Z3 for *one* satisfying concrete value, returned as bytes

#### Adding Manual Constraints

If you know something about the flag format (e.g., `CTF{...}`):

```python
# Constrain each byte to printable ASCII
for byte in flag.chop(8):  # split 160-bit BVS into 20 individual bytes
    initial_state.solver.add(byte >= 0x20)
    initial_state.solver.add(byte <= 0x7e)

# Constrain known prefix
initial_state.solver.add(flag.get_byte(0) == ord('C'))
initial_state.solver.add(flag.get_byte(1) == ord('T'))
initial_state.solver.add(flag.get_byte(2) == ord('F'))
initial_state.solver.add(flag.get_byte(3) == ord('{'))
```

- `.chop(8)` — splits a wide bitvector into a list of 8-bit (1-byte) chunks
- `.get_byte(n)` — extracts the nth byte from a bitvector
- Adding constraints prunes the solution space, helping Z3 converge faster

---

### Hooking and Stubbing

Some functions cause angr to get stuck or produce incorrect models (e.g., `printf`, `strlen`, complex libc functions). You can *hook* them with custom SimProcedures.

#### Hooking a Specific Address

```python
@proj.hook(0x401080, length=5)
def skip_annoying_check(state):
    # Called when execution hits 0x401080
    # 'length=5' tells angr to skip 5 bytes after this hook
    state.regs.eax = 1  # fake return value
```

- `length=5` — how many bytes of original code to skip after the hook executes
- Useful for skipping anti-debug checks, `ptrace` calls, or time-based checks

#### Replacing a Library Function

```python
class MyStrlen(angr.SimProcedure):
    def run(self, s):
        # s is a symbolic pointer to a string
        # Return a symbolic length — or a concrete one if known
        return self.state.solver.BVV(20, 64)  # fake: always returns 20

proj.hook_symbol('strlen', MyStrlen())
```

- `hook_symbol` — hooks by function name (resolved through the symbol table)
- `SimProcedure` — the base class for all angr function models
- angr ships with many built-in SimProcedures for common libc functions

---

### Exploration Techniques and Strategies

#### Using Find/Avoid with Multiple Addresses

```python
simgr.explore(
    find=[0x401337, 0x401340],   # either address counts as success
    avoid=[0x401350, 0x401360, 0x401370]
)
```

#### Using a Find Function (Dynamic Condition)

```python
def found_condition(state):
    # Check output buffer for "Correct"
    output = state.posix.dumps(1)  # stdout
    return b'Correct' in output

simgr.explore(find=found_condition)
```

This is more flexible but slower — every state is checked with the function after each step.

#### Stepping Manually

```python
simgr.step()          # advance all active states by one basic block
print(simgr.active)   # list of currently live states
```

Useful for debugging: inspect state contents at each step.

#### Veritesting

Veritesting merges states at join points (after if/else rejoins) to combat path explosion:

```python
simgr = proj.factory.simulation_manager(initial_state, veritesting=True)
```

[Inference] Veritesting is effective on linear validation loops but may produce incorrect results on some irregular control flows. Behavior may vary by binary.

---

### Dealing with Path Explosion

Path explosion is the primary practical obstacle. Every conditional branch doubles the state count. A 32-byte flag check with byte-by-byte comparisons can generate $2^{32}$ paths in the worst case.

**Mitigation strategies:**

#### Avoid Addresses Aggressively

Map out all "failure" basic blocks in the disassembler and list all of them in `avoid`. The more aggressively you prune, the fewer states survive.

#### Use `blank_state` to Start Mid-Function

If the password check is in a subroutine, skip the I/O setup entirely:

```python
state = proj.factory.blank_state(addr=0x401200)  # start of check function

# Manually place a symbolic buffer at the expected memory location
buf_addr = 0x6010a0  # wherever the binary stores the input
flag = claripy.BVS('flag', 8 * 20)
state.memory.store(buf_addr, flag)

# Set rdi to point to the buffer (if function takes char* arg)
state.regs.rdi = buf_addr
```

- `state.memory.store(addr, bitvector)` — writes a symbolic value into simulated memory

#### Concrete + Symbolic Hybrid

If you know part of the flag, make it concrete:

```python
known = b'CTF{' + b'\x00' * 16 + b'}'
flag_bytes = [claripy.BVV(b, 8) if b != 0 else claripy.BVS(f'b{i}', 8)
              for i, b in enumerate(known)]
flag = claripy.Concat(*flag_bytes)
```

Concrete bytes don't branch — only unknown bytes generate symbolic paths.

#### Loop Limiting

```python
simgr.explore(find=..., avoid=..., num_find=1)
```

Stop as soon as one solution is found.

---

### CTF Challenge: Worked Walkthrough Pattern (Keygen)

**Scenario:** Binary `keygen` reads a 16-character serial key from argv[1], performs arithmetic transformations, and checks a final computed value.

**Recon:**

```bash
file keygen          # ELF 64-bit, not stripped (lucky)
strings keygen | grep -i "valid\|invalid\|correct\|wrong"
objdump -d keygen | less
# Identify: 0x401196 = "Valid key!", 0x4011b2 = "Invalid key"
```

**Script:**

```python
import angr
import claripy
import sys

proj = angr.Project('./keygen', auto_load_libs=False)

# Serial is 16 printable ASCII chars passed as argv[1]
serial = claripy.BVS('serial', 8 * 16)

# Constrain to printable ASCII
state = proj.factory.entry_state(
    args=['./keygen', serial],
    add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                 angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
)

for byte in serial.chop(8):
    state.solver.add(byte >= 0x21)   # '!' 
    state.solver.add(byte <= 0x7e)   # '~'

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401196, avoid=0x4011b2)

if simgr.found:
    s = simgr.found[0]
    key = s.solver.eval(serial, cast_to=bytes)
    print(f"[+] Serial: {key.decode()}")
```

- `args=['./keygen', serial]` — passes the symbolic bitvector as argv[1]; angr handles the pointer setup
- `SYMBOL_FILL_UNCONSTRAINED_MEMORY` — uninitialized memory reads return symbolic values instead of raising errors
- `SYMBOL_FILL_UNCONSTRAINED_REGISTERS` — same for registers; prevents crashes on partially initialized states

---

### Recovering Multiple Solutions

Z3 finds *one* satisfying assignment by default. To enumerate solutions:

```python
s = simgr.found[0]
all_solutions = s.solver.eval_upto(flag, 10, cast_to=bytes)
for sol in all_solutions:
    print(sol)
```

- `eval_upto(expr, n)` — returns up to `n` distinct satisfying values
- Each call internally adds a constraint excluding the previous solution, then re-solves

---

### Common Pitfalls and Fixes

| Problem | Cause | Fix |
|---|---|---|
| `simgr.found` is empty | Wrong addresses, or path never reaches `find` | Verify addresses with GDB; try `find` as a function checking stdout |
| angr hangs | Path explosion or unsupported instruction | Add more `avoid` addresses; hook problematic functions |
| Garbage output | Unconstrained bytes in solution | Add printable ASCII constraints |
| `SimUnsatError` | Over-constrained; no solution exists | Relax constraints; check address correctness |
| Slow on loops | Symbolic loop count | Set loop limit or use `blank_state` past loop |
| Wrong arch detected | Stripped/unusual binary | Set `arch=` manually in `Project()` |

---

### Useful angr Idioms for CTF

**Dump memory at a state:**

```python
data = state.memory.load(0x6010a0, 20)        # load 20 bytes from addr
concrete = state.solver.eval(data, cast_to=bytes)
```

**Read a register:**

```python
rax_val = state.solver.eval(state.regs.rax)
```

**Check if a constraint is satisfiable:**

```python
state.solver.satisfiable()   # True/False
```

**List all constraints on a state:**

```python
for c in state.solver.constraints:
    print(c)
```

**Call a function directly (Calling Convention):**

```python
call_state = proj.factory.call_state(0x401200, claripy.BVV(0x6010a0, 64))
# Calls function at 0x401200 with one argument: pointer 0x6010a0
```

---

### Integration with Other CTF Tools

angr works best alongside:

- **Ghidra / IDA Free** — identify `find`/`avoid` addresses, understand data layout
- **GDB + pwndbg** — run binary concretely to validate angr's solution
- **pwntools** — send angr's output as exploit payload
- **Z3 (standalone)** — when the logic is extractable and angr is overkill

```python
# Combine: angr finds input, pwntools sends it
from pwn import *
import angr, claripy

# ... (angr solve) ...
password = solution_state.posix.dumps(0)

p = process('./challenge')
p.sendline(password)
p.interactive()
```

---

### When Not to Use angr

[Inference] angr is not always the right tool. Consider alternatives when:

- The binary uses heavy floating-point logic (Z3 handles floats poorly)
- The check involves external network calls or hardware interaction
- The binary is heavily obfuscated/packed (unpack first with `upx -d` or manually)
- The validation is a single `strcmp` — just use `ltrace ./challenge` instead
- The binary uses custom VM/bytecode (consider emulation with `unicorn` instead)

---

**Related Topics**

- Z3 theorem prover and SMT solving — direct constraint programming without full symbolic execution
- Unicorn Engine — lightweight CPU emulation for extracting and running code snippets
- `ltrace` / `strace` for dynamic analysis — faster than angr for simple checks
- Anti-debugging techniques — `ptrace`, timing checks, and how to hook around them with angr
- VEX IR — angr's intermediate representation; understanding it helps debug complex hooks
- Claripy bitvector arithmetic — building complex symbolic expressions manually
- `angr-management` — angr's GUI frontend for interactive exploration
- Binary diffing with angr — using CFG analysis to compare binaries
- Automated exploit generation (AEG) — extending angr toward full exploit synthesis
- `driller` — AFL + angr hybrid fuzzer that uses symbolic execution to escape fuzzing plateaus