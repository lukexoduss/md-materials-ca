## Symbolic Execution and Automated Path Exploration

### Identification: Recognizing When Symbolic Execution Is the Right Tool

**Key Points**
- Symbolic execution is a pivot strategy, not a default first move — reach for it when manual analysis has identified *where* the interesting logic is but solving it by hand (algebraically or by reading) is impractical: deeply nested branches, many valid-looking paths, or a check whose logic is correct-but-tedious (e.g., a 40-character password validated character-by-character with interdependent constraints).
- Strong signals symbolic execution will pay off: the target function has clear, enumerable branches (not heavy floating point, not extensive syscalls/IO, not heavy threading); you want an input that satisfies a condition rather than needing to understand *why* it works; brute-forcing the input space by hand is computationally infeasible but the constraint logic itself is simple per-branch.
- Weak fit signals (don't reach for it here): the binary makes extensive network/file syscalls the symbolic engine can't model well; the check involves real cryptographic hash functions (SHA-256 preimage resistance defeats the solver — you'll time out); the state space is effectively unbounded (unstructured loops with symbolic-dependent iteration counts) causing path explosion.

### Decision Tree: Symbolic Execution Workflow

```mermaid
flowchart TD
    A[Target function/check identified] --> B{Branches are enumerable, no crypto hash in path?}
    B -->|No, heavy crypto/hash present| C[Symbolic execution unlikely to help - use algorithm recovery instead]
    B -->|Yes| D[Set up angr project, load binary]
    D --> E[Identify start state: entry point or specific function]
    E --> F[Mark symbolic input: stdin, argv, memory buffer]
    F --> G[Define success/failure address or condition]
    G --> H[Run exploration: simgr.explore(find=, avoid=)]
    H --> I{Solution found within reasonable time?}
    I -->|Yes| J[Extract concrete input via state.solver.eval]
    I -->|No, timeout/path explosion| K{Why is it slow?}
    K -->|Too many paths| L[Add avoid= addresses to prune dead branches]
    K -->|Symbolic loop bound| M[Constrain loop iteration count concretely]
    K -->|Unconstrained memory reads| N[Add explicit constraints or concretize problematic values]
    L --> H
    M --> H
    N --> H
    J --> O[Verify solution against real binary execution]
```

### Investigative Questions, In Order

1. **What exactly counts as "success" and where in the binary is it reached?** You need a concrete target address (or set of addresses) — e.g., where "Correct!" is printed — before symbolic exploration has anything to search for.
2. **What input source should be marked symbolic — stdin, a command-line argument, a file, or a memory region?** This determines your initial state setup; get this wrong and the solver explores irrelevant paths or can't reach the target at all.
3. **Are there paths that are technically reachable but known to be irrelevant** (error-handling code, debug branches, unrelated menu options)? Explicitly marking these as `avoid=` addresses dramatically reduces path explosion and solve time.
4. **Does the check involve any operation the solver can't reason about efficiently** (real crypto hashes, large loops with symbolic bounds, complex floating-point)? Identify these early — they're the primary cause of timeouts, and the fix is usually to concretize or bypass rather than push through symbolically.
5. **Once a solution is found, does it actually work against the real binary?** Symbolic engines model syscalls and library behavior imperfectly — always verify the solver's output by running it against the real target before trusting it.

### Tool-and-Command Cheatsheet

**angr — Basic Setup and Exploration**
```python
import angr
import claripy

proj = angr.Project('./binary', auto_load_libs=False)

# Symbolic stdin input of known/bounded length
input_chars = [claripy.BVS(f'input_{i}', 8) for i in range(32)]
input_data = claripy.Concat(*input_chars)

state = proj.factory.entry_state(stdin=input_data)

# Constrain to printable ASCII to keep solutions realistic
for c in input_chars:
    state.solver.add(c >= 0x20, c <= 0x7e)

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=0x401300)  # success addr, failure addr

if simgr.found:
    found_state = simgr.found[0]
    solution = found_state.solver.eval(input_data, cast_to=bytes)
    print(solution)
```

**Pruning and Performance Tuning**
```python
# Avoid multiple known-dead branches at once
simgr.explore(find=0x401234, avoid=[0x401300, 0x401350, 0x4013a0])

# Use veritesting to merge similar states and reduce explosion
simgr.use_technique(angr.exploration_techniques.Veritesting())

# Limit exploration depth to catch runaway path explosion early
simgr.explore(find=0x401234, avoid=0x401300, num_find=1)
```

**Handling Symbolic Loop Bounds**
```python
# If a loop's iteration count depends on symbolic input, concretize it
# by constraining the relevant variable to a specific known value first
state.solver.add(length_var == 16)
```

**Command-Line Argument Symbolic Input**
```python
argv1 = claripy.BVS('argv1', 8 * 20)  # 20-byte symbolic argument
state = proj.factory.entry_state(args=['./binary', argv1])
```

**Quick Triage — Is This Solvable Symbolically at All?**
```bash
# Check for crypto/hash calls in the target function before committing time
objdump -d binary | grep -iE 'sha|md5|aes' 
# If present in the exact path to the success branch, symbolic execution
# will likely time out — pivot to algorithm recovery instead
```

**Alternative: Qiling Framework (for cross-architecture / firmware targets)**
```python
from qiling import Qiling
ql = Qiling(["./binary"], "/path/to/rootfs")
ql.run()
# Qiling emulates full OS environment, useful when angr's syscall modeling
# is insufficient for embedded/firmware binaries
```

### Common Red Herrings and Misdiagnosis Traps

- **Reaching for symbolic execution before confirming the branch structure is actually enumerable.** If you haven't done at least a quick pseudocode read first, you may set up angr against a function that's fundamentally unsolvable in reasonable time (e.g., it contains a real hash comparison) and waste significant setup effort.
- **Marking too much as symbolic.** Marking an entire large buffer symbolic when only a small portion actually varies (e.g., only 4 bytes matter, rest is a fixed header) balloons the search space unnecessarily — constrain everything you already know.
- **Forgetting to add `avoid=` addresses.** Without explicit avoid targets, `simgr.explore()` may spend enormous time fully exploring failure branches (error messages, retry loops) that provide no value — always identify and exclude these upfront.
- **Assuming a timeout means "no solution exists."** Far more often, a timeout means the search space is too large or a modeling issue exists (unconstrained memory, symbolic loop bounds) — diagnose *why* it's slow before concluding the approach has failed.
- **Not verifying the solver's output against the real binary.** angr's environment modeling (especially for libc calls, file I/O, and certain syscalls) is imperfect — a solution that satisfies the symbolic constraints may not actually trigger success when run for real, due to modeling discrepancies.
- **Treating symbolic execution as a substitute for understanding, when partial understanding would solve it faster.** If you already know the check is "sum of bytes must equal 1337," writing that constraint directly and solving with a SAT solver or even brute force is faster than full binary symbolic execution — don't over-engineer.

### Getting Unstuck: Pivot Checklist

- **Reduce scope: symbolically execute just the target function, not the whole binary.** Use `proj.factory.call_state()` to start execution directly at the function of interest with symbolic arguments, skipping irrelevant earlier code entirely.
- **Add more `avoid=` addresses as you discover dead-end branches during failed exploration attempts.** Each failed run teaches you more about the binary's structure — feed that back into tighter exploration constraints.
- **Switch exploration techniques.** Try `DFS` for deep-but-narrow search spaces, or explicitly bound `LoopSeer` for binaries with symbolic-dependent loop counts that cause path explosion.
- **Concretize progressively.** If full symbolic execution stalls, try constraining more variables to concrete/likely values (based on partial manual analysis) and re-run — a partially-symbolic search is often tractable when fully-symbolic isn't.
- **Fall back to manual constraint-solving with Z3 directly**, bypassing angr's binary-level modeling entirely, if you can extract the exact mathematical constraints by hand from pseudocode — this sidesteps all binary-execution-modeling overhead.
- **Check angr's logging output for the actual bottleneck** (`import logging; logging.getLogger('angr').setLevel('DEBUG')`) rather than guessing why exploration is slow.
- **If angr consistently struggles with this binary's architecture/format, try Qiling or manual emulation with Unicorn Engine instead** — different tools have different strengths for different binary types (firmware, unusual architectures, heavy OS interaction).

**Related Topics**
- Reverse Engineering — Algorithm Recovery from Compiled Logic (previous session)
- Reverse Engineering — Decompiler-Assisted Pseudocode Triage (identifying target functions/addresses)
- Binary Exploitation — Automated Exploit Generation with angr (symbolic execution applied to exploitation rather than validation)
- Cryptography — Constraint-Based Cipher Solving with Z3 (manual constraint extraction alternative)
- Reverse Engineering — Anti-Debug and Anti-Analysis Bypass (obstacles that can block a solver's execution model too)