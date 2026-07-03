## Constraint Satisfaction and SMT Solving with Z3

### Underlying Concept

A Satisfiability Modulo Theories (SMT) solver determines whether a logical formula is satisfiable — whether there exists an assignment of values to variables that makes the formula true — while reasoning over structured theories such as integers, bit-vectors, arrays, and real numbers, rather than only raw Boolean logic (SAT). Z3 is a widely used SMT solver [Fact: Z3 is developed by Microsoft Research] that CTF players use to automate reasoning that would otherwise require manual algebra, brute force, or hand-tracing of program logic.

At its core, Z3 extends classical SAT solving (which determines satisfiability of Boolean formulas via algorithms such as DPLL/CDCL) by adding theory-specific decision procedures. For example, the bit-vector theory (`BitVec`) allows the solver to reason precisely about fixed-width integer arithmetic, overflow, and bitwise operations exactly as a CPU would execute them — this is what makes Z3 valuable for reverse engineering compiled binaries, since the solver can model the exact machine semantics rather than idealized mathematics.

The general workflow is: define symbolic variables, add constraints that describe relationships those variables must satisfy, then call `solve()` or `check()`. If satisfiable, the solver returns a concrete **model** — one valid assignment of values — which in CTF contexts is very often the flag itself or an input that produces it.

### What the Challenge Looks Like

- A reverse engineering binary with a `check_password()` or `verify_flag()` function containing many chained arithmetic operations, XORs, or comparisons, where working backward by hand would be tedious or infeasible in the competition time window.
- A crackme with opaque or obfuscated control flow where the *relationships* between input bytes and internal state are clear from decompilation, but manually inverting them is impractical.
- Logic puzzle challenges explicitly framed as constraint problems (Sudoku-style grids, scheduling puzzles, "who owns the zebra" style clue sets).
- Challenges involving hash-like mixing functions, custom checksum algorithms, or polynomial constraints over known bit-widths.
- Binary exploitation challenges where symbolic execution tools (angr, which uses Z3 as its backend constraint solver [Fact]) are used to find an input satisfying a specific program path condition.

### How to Recognize It

| Signal | Why Z3 Applies |
| --- | --- |
| Decompiled function has many sequential arithmetic/bitwise checks on input bytes | Each check is directly translatable to a constraint |
| Function returns true/false (or exits) based on cumulative comparisons | Natural satisfiability problem — find inputs where all checks pass |
| Puzzle explicitly states rules/constraints in prose ("A is left of B", "sum equals X") | Direct constraint modeling |
| Brute force is computationally infeasible (large keyspace, e.g., 16+ unknown bytes) | Z3 prunes the search space using constraint propagation rather than exhaustive enumeration |
| Custom hash/checksum with reversible-looking operations (XOR, add, rotate — no lossy hashing like SHA in the check path) | Bit-vector modeling can represent these operations exactly |

**Caution:** [Inference] If the check path includes a genuinely one-way cryptographic hash function (e.g., comparing `sha256(input) == known_digest`) with no other constraints narrowing the input, Z3 generally cannot invert it efficiently, since SMT solvers do not have a shortcut around cryptographic hash preimage resistance — the problem remains as hard as the underlying hash's security properties suggest. This is a reasoned expectation based on how hash functions and SMT decision procedures work, not something I have benchmarked directly.

### Why It Works at a Low Level

Z3's bit-vector theory solver (the primary theory used in CTF reverse-engineering work) typically operates by translating bit-vector constraints into an equisatisfiable Boolean SAT formula — a process called **bit-blasting** — and then applying CDCL (Conflict-Driven Clause Learning) SAT solving techniques to search the space efficiently. [Inference] This is a general description of how bit-vector SMT solving is commonly implemented; Z3's actual internal solver selection may use additional or alternative decision procedures depending on the theory combination and version, and I cannot verify the exact internal algorithm choices Z3 makes for any specific query without inspecting Z3's own documentation or source for the version in use.

CDCL search intelligently backtracks and learns from conflicting assignments, avoiding the exponential blowup of naive brute-force enumeration in the common case — this is why Z3 can solve problems with keyspaces (e.g., $2^{256}$ possible 32-byte inputs) that would be entirely infeasible to brute force, provided the constraints sufficiently narrow the solution space. [Inference] Whether a *specific* challenge's constraints narrow the space enough for Z3 to solve it quickly cannot be predicted with certainty in advance; solver performance is highly formula-dependent, and no guarantee exists that any given constraint set resolves in reasonable time. Do not assume Z3 will always succeed quickly — treat this as a tool to attempt, not a certainty.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 280" font-family="monospace" font-size="13">
<text x="410" y="24" text-anchor="middle" font-size="15" font-weight="bold">Z3 CTF Workflow (svg_diagram)</text>
<rect x="30" y="60" width="180" height="55" rx="6" fill="#fde68a" stroke="#92400e" />
<text x="120" y="83" text-anchor="middle">Decompile check</text>
<text x="120" y="100" text-anchor="middle">function logic</text>
<rect x="260" y="60" width="180" height="55" rx="6" fill="#bfdbfe" stroke="#1e3a8a" />
<text x="350" y="83" text-anchor="middle">Model as Z3</text>
<text x="350" y="100" text-anchor="middle">BitVec constraints</text>
<rect x="490" y="60" width="180" height="55" rx="6" fill="#bbf7d0" stroke="#065f46" />
<text x="580" y="83" text-anchor="middle">solver.check()</text>
<text x="580" y="100" text-anchor="middle">SAT / UNSAT</text>
<line x1="210" y1="87" x2="255" y2="87" stroke="#333" stroke-width="2" marker-end="url(#a3)" />
<line x1="440" y1="87" x2="485" y2="87" stroke="#333" stroke-width="2" marker-end="url(#a3)" />
<rect x="490" y="160" width="180" height="55" rx="6" fill="#fecaca" stroke="#7f1d1d" />
<text x="580" y="183" text-anchor="middle">if SAT:</text>
<text x="580" y="200" text-anchor="middle">solver.model()</text>
<rect x="260" y="160" width="180" height="55" rx="6" fill="#ddd6fe" stroke="#4c1d95" />
<text x="350" y="183" text-anchor="middle">Extract concrete</text>
<text x="350" y="200" text-anchor="middle">values / flag bytes</text>
<line x1="580" y1="115" x2="580" y2="155" stroke="#333" stroke-width="2" marker-end="url(#a3)" />
<line x1="485" y1="188" x2="445" y2="188" stroke="#333" stroke-width="2" marker-end="url(#a3)" />
</svg>

### Tools and Techniques

- **`z3-solver` (Python bindings)** — the primary interface used in CTF scripting; installed as a pip package, provides `Solver()`, `BitVec()`, `Int()`, `And()`, `Or()`, etc.
- **`angr`** — a binary analysis framework that performs symbolic execution and uses Z3 internally as its constraint solving backend [Fact]; used when you want to explore program paths automatically rather than manually transcribing decompiled logic into constraints yourself.
- **Ghidra / IDA decompiler output** — the usual source of the arithmetic/comparison logic that gets manually translated into Z3 constraints.
- **`BitVec(name, size)`** — declares a fixed-width symbolic bit-vector, essential for matching exact machine integer behavior (wraparound on overflow, specific bit-widths) rather than Z3's unbounded `Int()` type, which does not model overflow the way a real CPU register does.

### Worked Example: Reversing a Chained XOR/Add Check

Suppose decompilation reveals a check function equivalent to:

```c
int check(unsigned int input[4]) {
    unsigned int a = input[0] ^ 0xDEADBEEF;
    unsigned int b = input[1] + a;
    unsigned int c = input[2] ^ b;
    unsigned int d = input[3] + c;
    return (a == 0x12345678) && (b == 0x9ABCDEF0) &&
           (c == 0x11111111) && (d == 0x22222222);
}
```

Manually inverting this by hand is possible but error-prone across four chained variables. Z3 encodes it directly:

```python
from z3 import BitVec, Solver, sat

# Declare each input as a 32-bit bit-vector, matching the C 'unsigned int' width exactly
i0, i1, i2, i3 = BitVec('i0', 32), BitVec('i1', 32), BitVec('i2', 32), BitVec('i3', 32)

s = Solver()

a = i0 ^ 0xDEADBEEF
b = i1 + a
c = i2 ^ b
d = i3 + c

# Add each comparison from the decompiled function as a constraint
s.add(a == 0x12345678)
s.add(b == 0x9ABCDEF0)
s.add(c == 0x11111111)
s.add(d == 0x22222222)

if s.check() == sat:
    m = s.model()
    print(hex(m[i0].as_long()), hex(m[i1].as_long()),
          hex(m[i2].as_long()), hex(m[i3].as_long()))
else:
    print("UNSAT — constraints as modeled have no solution")
```

- `BitVec('i0', 32)` declares a 32-bit symbolic variable — the width must match the original variable's type in the decompiled source exactly, or the solver models different overflow/wraparound behavior than the real program.
- Standard Python operators (`^`, `+`, `==`) are overloaded by the `z3` library to build symbolic expression trees rather than evaluating immediately — this is why plain Python arithmetic syntax works directly against `BitVec` objects.
- `s.check()` invokes the actual solving process, returning `sat`, `unsat`, or `unknown` (the latter possible for some theory combinations or timeouts, though `unknown` is uncommon for pure bit-vector problems).
- `s.model()` is only valid to call after a `sat` result — it returns one satisfying assignment, not necessarily the only one, since underconstrained systems can have multiple valid solutions.
- `m[i0].as_long()` extracts the concrete integer value from the symbolic model result for a specific variable.

**If UNSAT results:** this means the constraints as transcribed have no solution — in practice during CTF work this almost always indicates a transcription error from the decompiled logic (wrong bit-width, sign confusion, missed operation, incorrect operand order) rather than the challenge being unsolvable, since CTF authors design these to be solvable. [Inference] This is a reasonable working assumption in a competition context but is not something I can confirm applies to any specific challenge without seeing it directly.

### Worked Example: Logic Puzzle (Prose Constraints)

```python
from z3 import Int, Solver, Distinct, sat

# "Five friends, numbered 1-5, but Alice is not first,
#  Bob is immediately after Alice, and Carol is last."
alice, bob, carol, dave, eve = Int('a'), Int('b'), Int('c'), Int('d'), Int('e')

s = Solver()
for v in [alice, bob, carol, dave, eve]:
    s.add(v >= 1, v <= 5)
s.add(Distinct(alice, bob, carol, dave, eve))  # each position used exactly once
s.add(alice != 1)
s.add(bob == alice + 1)
s.add(carol == 5)

if s.check() == sat:
    m = s.model()
    print({str(v): m[v] for v in [alice, bob, carol, dave, eve]})
```

- `Distinct(...)` is a Z3 convenience constraint enforcing pairwise inequality across all listed variables — equivalent to writing every pairwise `!=` manually but far more concise, and this is the standard pattern for permutation-style puzzles (Sudoku, scheduling, seating arrangements).

**Key Points**

- Z3 finds satisfying assignments efficiently by combining SAT-style search with theory-specific reasoning; it does not perform brute-force enumeration in the naive sense, but I cannot guarantee runtime for any particular formula — some constraint sets remain slow or intractable even for Z3.
- `BitVec` is required (not `Int`) whenever exact machine integer behavior, including overflow and specific bit-widths, matters for correctness in a reverse-engineering context.
- Z3 is not a general break for cryptographic hash functions; do not expect it to invert `sha256`, `md5`, or similar one-way functions absent additional narrowing constraints. [Inference]
- An `unsat` result during CTF solving most often indicates a modeling error, not an unsolvable challenge, though I cannot verify this holds for every specific case without direct inspection.

**Related Topics**

- Reverse Engineering — Symbolic execution with `angr` for automated path exploration
- Reverse Engineering — Manual crackme analysis with Ghidra decompiler output
- Binary Exploitation — Using symbolic execution to find exploitable program paths (constraint-guided fuzzing)
- Miscellaneous/General — Scripting workflows for automating repetitive reverse-engineering tasks
- Cryptography — Recognizing when a check is a genuine one-way hash versus a reversible custom mixing function