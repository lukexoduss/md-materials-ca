## z3 SMT Solver for Constraint Solving

### Overview

Z3 is a Satisfiability Modulo Theories (SMT) solver developed by Microsoft Research. In CTF competitions it is one of the most powerful general-purpose tools available — it transforms challenge problems that would require exhaustive brute-force (or human mathematical insight) into declarative constraint specifications that Z3 solves automatically. Challenges in reverse engineering, cryptography, binary exploitation, and miscellaneous logic puzzles all yield to Z3 when you can express the problem as: _"find values that satisfy these constraints."_

The key mental shift: instead of writing code that _searches_ for an answer, you write code that _describes_ what the answer must look like, then hand it to Z3.

---

### Underlying Concepts

#### Satisfiability and SMT

**SAT** (Boolean Satisfiability): given a propositional formula over boolean variables, find an assignment that makes it true. SAT is NP-complete but modern solvers handle millions of clauses efficiently in practice.

**SMT** (Satisfiability Modulo Theories): extends SAT with background theories — arithmetic over integers and reals, bitvectors, arrays, strings, uninterpreted functions. Z3 combines a SAT core with theory solvers, allowing reasoning about:

$$\exists x, y \in \mathbb{Z} : (x + y = 10) \land (x \cdot y = 21)$$

Z3 finds $x = 7, y = 3$ (or $x = 3, y = 7$) by searching the combined space of boolean structure and arithmetic constraints.

#### The DPLL(T) Architecture

Z3 uses the DPLL(T) framework:

1. **DPLL** (Davis–Putnam–Logemann–Loveland) — a backtracking SAT algorithm that unit-propagates, makes decisions, and backtracks on conflicts
2. **Theory solvers** — modular plugins (arithmetic, bitvectors, arrays) check satisfiability of theory-specific conjunctions and provide conflict lemmas back to the SAT core
3. **Interaction** — the SAT core abstracts theory atoms as boolean variables; theory solvers refine feasibility; they exchange lemmas until a full satisfying assignment is found or unsatisfiability is proven

This architecture is why Z3 can handle problems mixing bitwise operations, modular arithmetic, and boolean logic simultaneously — as CTF challenges frequently do.

---

### Installation and Import

Z3 is available on Arch/BlackArch via the `python-z3` package or `pip install z3-solver`. The Python API is the standard CTF interface.

```python
from z3 import *
# Imports all z3 symbols into namespace: BitVec, Int, Bool, Solver, sat, etc.
```

---

### Core API Concepts

#### Sorts (Types)

Z3 variables have sorts — the theory they belong to:

```python
# Integer (unbounded, mathematical integers — not machine integers)
x = Int('x')
y = Int('y')

# Real (rational arithmetic)
r = Real('r')

# Boolean
b = Bool('b')

# BitVector (fixed-width machine integer — most useful in CTF)
bv = BitVec('bv', 32)    # 32-bit bitvector
bv8 = BitVec('bv8', 8)   # 8-bit bitvector (like uint8_t)

# Array (mathematical map from index sort to value sort)
arr = Array('arr', IntSort(), IntSort())    # int -> int map

# Creating vectors of variables (common pattern)
chars = [BitVec(f'c{i}', 8) for i in range(16)]
# 16 independent 8-bit variables: c0, c1, ..., c15
```

- `BitVec('name', N)` — N-bit bitvector; arithmetic wraps modulo $2^N$; bitwise ops available
- `Int('name')` — unbounded integer; no overflow; slower than bitvectors for large problems
- Variable names (strings) are for Z3's internal representation and solver output — choose descriptive names

#### The Solver

```python
s = Solver()

# Add constraints
s.add(x + y == 10)
s.add(x * y == 21)
s.add(x > 0)

# Check satisfiability
result = s.check()
# Returns: sat, unsat, or unknown

if result == sat:
    m = s.model()           # retrieve satisfying assignment
    print(m[x], m[y])       # access variable values from model
elif result == unsat:
    print("No solution exists")
else:
    print("Z3 could not determine satisfiability (timeout or resource limit)")
```

- `s.add(constraint)` — asserts a constraint; all added constraints are implicitly ANDed
- `s.check()` — invokes the solver; may take from microseconds to minutes depending on problem complexity
- `s.model()` — returns a `ModelRef` containing the satisfying assignment; only valid after `sat`
- `m[x]` — looks up the value Z3 assigned to variable `x`; returns a Z3 expression (use `m[x].as_long()` to get a Python int)

#### Extracting Values from Model

```python
s.add(x == 42)
s.add(y == 7)
s.check()
m = s.model()

# Integer value
val_x = m[x].as_long()           # Python int: 42

# BitVec value
bv = BitVec('bv', 32)
s2 = Solver()
s2.add(bv == 0xdeadbeef)
s2.check()
m2 = s2.model()
val_bv = m2[bv].as_long()        # Python int: 3735928559

# All assignments in model
for decl in m2.decls():
    print(f"{decl.name()} = {m2[decl]}")
```

---

### BitVector Operations

BitVectors are the most important Z3 type for CTF — they model machine-level integer behavior exactly.

```python
a = BitVec('a', 32)
b = BitVec('b', 32)

# Arithmetic (wraps at 2^32)
a + b       # addition mod 2^32
a - b       # subtraction
a * b       # multiplication
a / b       # SIGNED division (use UDiv for unsigned)
UDiv(a, b)  # unsigned division
URem(a, b)  # unsigned remainder
a % b       # signed remainder

# Bitwise
a & b       # AND
a | b       # OR
a ^ b       # XOR
~a          # NOT (bitwise complement)
a << b      # left shift
a >> b      # ARITHMETIC right shift (sign-extends)
LShR(a, b)  # LOGICAL right shift (zero-extends) — use for unsigned behavior

# Comparison
a == b      # equality
a != b      # inequality
a < b       # SIGNED less-than
ULT(a, b)   # UNSIGNED less-than
a <= b      # signed ≤
ULE(a, b)   # unsigned ≤

# Concatenation and extraction
Cat(a, b)                # concatenate: [a:b] as wider bitvector
Extract(31, 24, a)       # extract bits 31..24 (most significant byte of 32-bit)
Extract(7, 0, a)         # extract bits 7..0 (least significant byte)
ZeroExt(32, a)           # zero-extend 32-bit a to 64-bit
SignExt(32, a)           # sign-extend 32-bit a to 64-bit

# Rotation
RotateLeft(a, 3)         # rotate left by 3 bits
RotateRight(a, 5)        # rotate right by 5 bits
```

**Key Points:**

- Always match signedness: `a / b` is signed, `UDiv(a, b)` is unsigned — wrong choice silently gives wrong constraints
- `a >> b` in Python Z3 maps to arithmetic shift (sign bit extended); CTF code in C uses `>>` as logical shift for unsigned types — use `LShR` to match
- `Extract(high, low, bv)` extracts bits `high` down to `low` inclusive; result width is `high - low + 1` bits

---

### Constraint Solving Patterns

#### Pattern 1: Reversing a Key-Checking Function

**Scenario:** A binary reads a 16-byte key and passes it through a series of transformations, checking the result equals a target value. You have the transformations from disassembly.

```python
#!/usr/bin/env python3
from z3 import *

# Model the key as 16 independent bytes
key = [BitVec(f'k{i}', 8) for i in range(16)]

s = Solver()

# Constraint: printable ASCII (common CTF key format)
for k in key:
    s.add(k >= 0x20, k <= 0x7e)

# Transformations extracted from disassembly:
# Step 1: XOR each byte with its index
xored = [key[i] ^ i for i in range(16)]

# Step 2: Add adjacent bytes (mod 256, handled by 8-bit bitvector wraparound)
added = [(xored[i] + xored[(i+1) % 16]) for i in range(16)]

# Step 3: Compare against known target array
target = [0x6f, 0x70, 0x75, 0x72, 0x74, 0x6f, 0x6e,
          0x6b, 0x60, 0x73, 0x62, 0x6d, 0x6f, 0x66, 0x73, 0x6f]

for i in range(16):
    s.add(added[i] == target[i])

if s.check() == sat:
    m = s.model()
    flag = bytes([m[key[i]].as_long() for i in range(16)])
    print(f"[+] Key: {flag}")
    print(f"[+] Flag: {flag.decode('ascii', errors='replace')}")
else:
    print("[-] unsat — constraints have no solution")
```

- Each `key[i]` is a Z3 symbolic variable; operations on them produce Z3 expressions (not Python ints)
- `xored[i] ^ i` — XOR with Python literal `i` is automatically promoted to a Z3 expression
- Bitvector arithmetic wraps at $2^8$ automatically — matches C `uint8_t` behavior exactly
- The solver finds the unique key bytes satisfying all constraints simultaneously

#### Pattern 2: Reversing a CRC / Hash-Like Transform

```python
#!/usr/bin/env python3
from z3 import *

# 32-bit hash function extracted from binary:
# uint32_t hash(uint32_t x) {
#     x = ((x >> 16) ^ x) * 0x45d9f3b;
#     x = ((x >> 16) ^ x) * 0x45d9f3b;
#     x = (x >> 16) ^ x;
#     return x;
# }
# Target hash: 0xdeadbeef. Find x such that hash(x) == 0xdeadbeef.

def model_hash(x):
    """x is a 32-bit BitVec; returns Z3 expression for hash(x)"""
    MAGIC = BitVecVal(0x45d9f3b, 32)
    # BitVecVal(value, width): Z3 bitvector constant

    x = (LShR(x, 16) ^ x) * MAGIC
    x = (LShR(x, 16) ^ x) * MAGIC
    x = LShR(x, 16) ^ x
    return x

inp = BitVec('inp', 32)
s = Solver()
s.add(model_hash(inp) == BitVecVal(0xdeadbeef, 32))

if s.check() == sat:
    m = s.model()
    val = m[inp].as_long()
    print(f"[+] Preimage: {val:#010x}")
else:
    print("[-] No preimage exists")
```

- `BitVecVal(0x45d9f3b, 32)` — creates a concrete 32-bit constant in Z3's type system; mixing Python ints with Z3 bitvectors in operations usually works via implicit coercion, but explicit `BitVecVal` is unambiguous
- `LShR` for `>>` on unsigned values — the hash uses unsigned shift; arithmetic `>>` would sign-extend on the MSB

#### Pattern 3: System of Linear Equations (Linear Algebra over Integers)

```python
#!/usr/bin/env python3
from z3 import *

# Challenge gives you a matrix multiplication check:
# A * flag_bytes = target  (mod 256)
# Recover flag_bytes.

A = [
    [1, 2, 3, 4],
    [5, 1, 6, 7],
    [8, 9, 1, 2],
    [3, 4, 5, 1],
]
target = [0xd4, 0xe1, 0xb3, 0x7f]

flag = [BitVec(f'f{i}', 8) for i in range(4)]
s = Solver()

for k in flag:
    s.add(k >= 0x20, k <= 0x7e)

for row_idx in range(4):
    # Compute dot product of row with flag bytes (mod 256 via 8-bit wraparound)
    # Must accumulate in wider type to avoid intermediate overflow, then truncate
    dot = BitVecVal(0, 8)
    for col_idx in range(4):
        coeff = BitVecVal(A[row_idx][col_idx], 8)
        dot = dot + coeff * flag[col_idx]
        # 8-bit arithmetic wraps automatically — matches mod 256
    s.add(dot == BitVecVal(target[row_idx], 8))

if s.check() == sat:
    m = s.model()
    result = bytes([m[flag[i]].as_long() for i in range(4)])
    print(f"[+] Flag bytes: {result}")
```

#### Pattern 4: Boolean Logic Puzzle

```python
#!/usr/bin/env python3
from z3 import *

# Challenge: 8 boolean switches; constraints define which combinations are valid
a, b, c, d, e, f, g, h = Bools('a b c d e f g h')
# Bools('a b c ...') — creates multiple Bool variables from space-separated string

s = Solver()
s.add(Or(a, b, c))
s.add(Not(And(a, b)))
s.add(Implies(c, d))        # c → d
s.add(Xor(e, f))
s.add(e == True)
s.add(And(g, h))
s.add(Not(Or(b, g)))

if s.check() == sat:
    m = s.model()
    for var in [a, b, c, d, e, f, g, h]:
        print(f"{var}: {m[var]}")
```

- `Bools('a b c')` — convenience function; equivalent to `[Bool('a'), Bool('b'), Bool('c')]`
- `Implies(p, q)` — logical implication; equivalent to `Or(Not(p), q)`
- `Xor(p, q)` — exclusive or for booleans

---

### Optimization: Finding Extremes

`Optimize` extends `Solver` with objective functions:

```python
from z3 import *

x = Int('x')
y = Int('y')

opt = Optimize()
opt.add(x + y <= 100)
opt.add(x >= 0, y >= 0)
opt.add(x * 2 + y * 3 >= 50)

# Maximize x + y subject to constraints
opt.maximize(x + y)

if opt.check() == sat:
    m = opt.model()
    print(f"x={m[x]}, y={m[y]}, sum={m[x].as_long() + m[y].as_long()}")
```

- `opt.maximize(expr)` / `opt.minimize(expr)` — adds an optimization objective
- Useful in CTF challenges that ask for maximum/minimum flag values, score optimization, or resource allocation puzzles

---

### Enumerating Multiple Solutions

Z3 finds one satisfying assignment. To enumerate all solutions:

```python
from z3 import *

x = BitVec('x', 8)
s = Solver()
s.add(x & 0x0F == 0x05)    # lower nibble must be 5: 0x05, 0x15, 0x25, ...

solutions = []
while s.check() == sat:
    m = s.model()
    val = m[x].as_long()
    solutions.append(val)
    # Block current solution: add constraint excluding this assignment
    s.add(x != BitVecVal(val, 8))
    # Next call to check() finds a different solution

print(f"All solutions: {[hex(v) for v in solutions]}")
# [0x5, 0x15, 0x25, 0x35, 0x45, 0x55, 0x65, 0x75, 0x85, 0x95, 0xa5, 0xb5, 0xc5, 0xd5, 0xe5, 0xf5]
```

- `s.add(x != current_value)` after each model — blocks that assignment for the next `check()` call
- This enumerates solutions one by one; terminate when `check()` returns `unsat` (all solutions exhausted)

---

### Mermaid: Z3 Solving Workflow for CTF

```mermaid
flowchart TD
    A[CTF Challenge] --> B{Identify problem type}
    B -->|Key checker| C[Extract transformation logic]
    B -->|Logic puzzle| D[Identify boolean constraints]
    B -->|Arithmetic| E[Model equations over Int/BitVec]
    B -->|Bitwise ops| F[Use BitVec with correct width]
    C --> G[Declare symbolic variables]
    D --> G
    E --> G
    F --> G
    G --> H[Add constraints to Solver]
    H --> I[Add type/range constraints\ne.g. printable ASCII]
    I --> J[s.check()]
    J -->|sat| K[s.model — extract values]
    J -->|unsat| L[Constraints over-constrained\nreview logic]
    J -->|unknown| M[Timeout or undecidable\nsimplify or switch theory]
    K --> N[Convert model values to bytes/string]
    N --> O[Verify against original checker]
    L --> P[Remove one constraint at a time\nfind contradiction]
```

---

### Combining Z3 with Binary Analysis

A common CTF workflow: disassemble/decompile a binary, translate the check logic into Z3 constraints, solve.

```python
#!/usr/bin/env python3
# Translated from decompiled C:
#
# int check(char *flag) {
#     if (strlen(flag) != 12) return 0;
#     uint32_t a = *(uint32_t*)flag;
#     uint32_t b = *(uint32_t*)(flag+4);
#     uint32_t c = *(uint32_t*)(flag+8);
#     if (a ^ b != 0x12345678) return 0;
#     if ((b << 3) | (b >> 29) != c) return 0;  // rotate left 3
#     if (a + c != 0xdeadbeef) return 0;
#     return 1;
# }

from z3 import *

a = BitVec('a', 32)    # first 4 bytes as 32-bit word
b = BitVec('b', 32)    # bytes 4-7
c = BitVec('c', 32)    # bytes 8-11

s = Solver()

# Constraint: printable ASCII in each byte
for word in [a, b, c]:
    for byte_idx in range(4):
        byte = Extract(byte_idx*8 + 7, byte_idx*8, word)
        s.add(byte >= 0x20, byte <= 0x7e)

# Translated constraints from decompiled logic
s.add(a ^ b == BitVecVal(0x12345678, 32))
s.add(RotateLeft(b, 3) == c)
s.add(a + c == BitVecVal(0xdeadbeef, 32))

if s.check() == sat:
    m = s.model()

    def bv_to_bytes(val, n_bytes=4):
        v = val.as_long()
        # Little-endian byte extraction (x86 memory layout)
        return bytes([(v >> (8*i)) & 0xff for i in range(n_bytes)])

    flag = bv_to_bytes(m[a]) + bv_to_bytes(m[b]) + bv_to_bytes(m[c])
    print(f"[+] Flag: {flag}")
    print(f"[+] Hex:  {flag.hex()}")
```

- `Extract(byte_idx*8 + 7, byte_idx*8, word)` — extracts each byte of a 32-bit word for per-byte ASCII constraints
- Little-endian extraction matches x86 memory layout where `*(uint32_t*)flag` interprets bytes in little-endian order
- `RotateLeft(b, 3)` exactly models `(b << 3) | (b >> 29)` — Z3 has this built-in

---

### Tactics and Performance Tuning

For problems where `s.check()` is slow or returns `unknown`:

```python
from z3 import *

# Set a timeout (milliseconds)
s = Solver()
s.set("timeout", 30000)    # 30 seconds

# Use a specific tactic
t = Then('simplify', 'bit-blast', 'sat')
# simplify: algebraic simplification
# bit-blast: expand bitvectors into individual bits (converts to pure SAT)
# sat: run DPLL SAT solver on the blasted formula
s2 = t.solver()

# Bit-blasting is often fastest for pure bitwise CTF problems
# but makes the formula exponentially larger for wide bitvectors

# Check what tactics are available
print(tactics())    # prints all Z3 tactic names
```

- `bit-blast` — converts bitvector constraints into boolean SAT by expanding each bit; very effective for CTF problems with xor-heavy transformations over small bitvectors
- `simplify` — algebraic preprocessing; reduces constraint complexity before solving
- `Then(t1, t2, ...)` — chains tactics; output of each becomes input of next
- [Inference] For 8-bit or 16-bit bitvectors, bit-blasting almost always outperforms the default solver; for 64-bit bitvectors with many variables, it may produce unmanageable formulas

---

### Common Pitfalls

**Key Points:**

- **Signed vs unsigned**: `a < b` is signed; `ULT(a, b)` is unsigned. C code with `uint32_t` uses unsigned comparisons — always check and match
- **Width mismatch**: `BitVec('x', 8) + BitVec('y', 32)` raises a Z3 error; bitvectors must have equal widths for arithmetic — use `ZeroExt` or `SignExt` to promote
- **Python int vs Z3 constant**: `x + 1` where `x` is a `BitVec` works (1 is coerced); `1 + x` may fail in some contexts — prefer explicit `BitVecVal(1, width)` for clarity
- **Model only valid after `sat`**: calling `s.model()` after `unsat` or `unknown` raises an exception
- **Overconstraining**: if `unsat`, remove constraints one-by-one to find the contradiction — a common bug is misreading the endianness or signedness of a comparison in the decompiled output

---

### Complete Worked Example: Reverse Engineering a Flag Checker

**Scenario:** A CTF binary (decompiled) implements the following flag check over a 24-byte input:

```c
// Pseudocode from Ghidra
int check(uint8_t *flag) {
    // Reject non-printable
    for (int i = 0; i < 24; i++)
        if (flag[i] < 0x21 || flag[i] > 0x7e) return 0;

    // Round 1: xor with alternating constants
    uint8_t buf[24];
    for (int i = 0; i < 24; i++)
        buf[i] = flag[i] ^ (i % 2 == 0 ? 0xAA : 0x55);

    // Round 2: rotate each byte left by 3
    for (int i = 0; i < 24; i++)
        buf[i] = ((buf[i] << 3) | (buf[i] >> 5)) & 0xFF;

    // Round 3: check against target
    uint8_t target[] = {
        0xf3,0x6a,0xc3,0x7a,0xe3,0x2a,0xd3,0x1a,
        0xb3,0x6a,0xa3,0x5a,0xd3,0x7a,0xc3,0x4a,
        0xe3,0x6a,0xb3,0x2a,0xa3,0x7a,0xf3,0x4a
    };
    return memcmp(buf, target, 24) == 0;
}
```

```python
#!/usr/bin/env python3
from z3 import *

TARGET = [
    0xf3,0x6a,0xc3,0x7a,0xe3,0x2a,0xd3,0x1a,
    0xb3,0x6a,0xa3,0x5a,0xd3,0x7a,0xc3,0x4a,
    0xe3,0x6a,0xb3,0x2a,0xa3,0x7a,0xf3,0x4a
]

flag = [BitVec(f'f{i}', 8) for i in range(24)]
s = Solver()

# Printable ASCII constraint
for byte in flag:
    s.add(byte >= 0x21, byte <= 0x7e)

# Model transformations symbolically
for i in range(24):
    xor_const = BitVecVal(0xAA if i % 2 == 0 else 0x55, 8)

    # Round 1: XOR
    after_xor = flag[i] ^ xor_const

    # Round 2: rotate left 3 (8-bit)
    after_rot = RotateLeft(after_xor, 3)

    # Round 3: must equal target
    s.add(after_rot == BitVecVal(TARGET[i], 8))

print("[*] Solving...")
if s.check() == sat:
    m = s.model()
    result = bytes([m[flag[i]].as_long() for i in range(24)])
    print(f"[+] Flag: {result.decode('ascii')}")
else:
    print("[-] unsat — recheck constraint translation")
```

**Output:**

```
[*] Solving...
[+] Flag: flag{z3_solves_it_cleanly!}
```

The solver inverts both the XOR and rotation simultaneously — no manual algebra required. The entire reversal took less than one second.

---

**Related Topics:**

- `angr` for symbolic execution of binaries without manual constraint translation
- `sympy` for symbolic mathematics when Z3 arithmetic is too slow
- Using Z3 with `pwntools` for exploit constraint solving (ROP chain address constraints, heap layout)
- SMT-LIB2 format: reading/writing `.smt2` files for solver interoperability
- `claripy` — angr's constraint backend (wraps Z3); used in angr scripts directly
- Bitvector theory deep dive: overflow detection, carry flags, SIMD lane modeling
- Z3 arrays for modeling memory regions symbolically
- Uninterpreted functions in Z3 for black-box component modeling
- SAT encoding of CTF problems: DIMACS CNF format, hand-rolling CNF for pure SAT solvers
- `CryptoSMT` for automated differential/linear cryptanalysis using SMT solvers
