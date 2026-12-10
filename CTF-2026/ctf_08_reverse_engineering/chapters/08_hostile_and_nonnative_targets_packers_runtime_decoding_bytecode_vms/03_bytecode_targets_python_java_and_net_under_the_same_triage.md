## Bytecode Targets: Python, Java and .NET Under the Same Triage

### Advance Organizer

**Where you are.** Chapter 8 covers targets that fight the native toolchain. This unit covers the mildest case: the artifact is not machine code at all, but *bytecode*. Bytecode is a compact instruction list that a program called a VM (virtual machine, a program that pretends to be a CPU) reads and carries out.

**What you already have.**

- **ch01.it02:** `file` and magic bytes pick the toolchain.
- **ch07.it01:** a check is a per-byte transform followed by a compare, and you invert the transform.
- **ch05.it04:** a decompiler produces hypotheses, not facts.

**The problem.** `file` says "Byte-compiled Python module" or "compiled Java class data", and `objdump`, gdb and ltrace are useless. The question is whether you need a new method. You don't. You need a new *viewing tool* and a new *instruction set*.

**Concepts introduced (budget 4):**

1. Bytecode vs machine code: the VM interprets it, so the trace you annotate is the VM's instructions, not the CPU's.
2. Per-runtime free tools: Python `dis`, Java `javap` plus CFR or jadx, .NET `monodis` plus ILSpy.
3. Decompilers are much more accurate here, but annotating by hand still applies.

> [!warning] Artifact honesty (verified this session)
>
> - picoCTF 2021 **crackme-py** ships as `crackme.py`, a *source* file. Its `bezos_cc_secret` differs per instance (different writeups show different strings), so never copy a writeup's flag.
> - picoCTF 2019 **vault-door-N** ships as `VaultDoorN.java`, also *source*.
> - Neither ships bytecode, so you **compile the retired source yourself** and then treat the result as unseen. That is a legitimate drill, but say so in your notes.
> - No archived retired .NET artifact was verified, so the .NET part is recognition only.

**Timebox (novice, 60 min total):**

| Step | Minutes |
| --- | --- |
| Triage | 5 |
| Python worked example | 20 |
| Java | 20 |
| .NET recognition | 5 |
| Failed path | 10 |

> [!question] Entry Prediction  
> You compile the real `decode_secret()` function from crackme-py into a `.pyc` and run `strings -n 4` on it. Predict which of these appear as readable text: (a) the variable names `rotate_const` and `decoded`, (b) the number 47, (c) the order of the loop's operations.

> [!check]- Answer & Why  
> (a) appears and (b), (c) do not. Names and string constants are stored as text inside the file. A small integer like 47 is stored as a binary number, so it is not text. The operations are opcode *bytes*, which `strings` cannot read. This is the same limit you met with native binaries: `strings` sees data, not logic. The observed output is in the next section.

---

### Concrete-to-Abstract Model

**Concrete case: triage a `.pyc`.**

```bash
# Observed in: Ubuntu 24.04.5 (author's sandbox), python3 3.12.3, file 5.45.
# NOT Debian 12. Your Debian 12 container (debian:12) has python3 3.11.x,
# so the version words below will differ. Run it yourself and compare.
python3 -m py_compile crackme_excerpt.py        # excerpt = verbatim alphabet + decode_secret()
cp __pycache__/crackme_excerpt.cpython-312.pyc target.pyc
file target.pyc
xxd -l 16 target.pyc
```

```text
target.pyc: Byte-compiled Python module for CPython 3.12 or newer, timestamp-based, .py timestamp: Sat Dec  5 12:04:06 2026 UTC, .py size: 740 bytes
00000000: cb0d 0d0a 0000 0000 b6fd 136b e402 0000  ...........k....
```

The first two bytes (`cb 0d`, read little-endian as 3531) are a version label for CPython 3.12. The `0d 0a` that follows is constant across versions. The next 12 bytes are flags and timestamps. The rest is a `marshal` blob, which is Python's own serialisation format.

**Decision: which tool?**

| Signal from `file` | Runtime | Disassembler (free) | Decompiler (free, hypothesis only) |
| --- | --- | --- | --- |
| Byte-compiled Python module for CPython X.Y | CPython | `dis`, run by *the same X.Y* | pycdc, decompyle3, uncompyle6 (check each README for supported versions) |
| compiled Java class data, version N.0 (magic `CA FE BA BE`) | JVM | `javap -c -p` (JDK) | CFR, jadx |
| PE32 executable … **Mono/.Net assembly** | .NET | `monodis` (Debian: `mono-utils`) | ILSpy (`ilspycmd` needs a .NET SDK) |

The .NET row is a trap. It looks like a Windows `.exe`, but `file` names the runtime inside. [Unverified] Quote the exact `file` wording from your own build.

> [!note] Java magic collision  
> `CA FE BA BE` is also the magic of macOS fat binaries, so let `file` disambiguate.

```mermaid
flowchart LR
  subgraph N["Native ELF (ch02 to ch07)"]
    N1["source"] -->|compiler| N2["x86-64 machine code"] --> N3["CPU executes it"]
  end
  subgraph B["Bytecode artifact (this unit)"]
    B1["source"] -->|compiler| B2["bytecode: .pyc / .class / .NET IL"]
    B2 -->|read by| B3["VM: python3 / JVM / .NET runtime"]
    B3 -->|itself runs as| B4["CPU executes the VM"]
  end
  N2 -.->|"gdb / objdump"| T["your annotated trace"]
  B2 -.->|"dis / javap / monodis"| T
```

**Invariant.** The method is unchanged: find the verdict or transform, then annotate it line by line, then invert or bypass it. What changes is the *working area*. Machine code keeps its state in named registers. These VMs keep most of it on a **value stack**: push operands, an operation pops them and pushes a result. Your trace column is therefore "stack after this instruction".

**Why gdb is the wrong lens.** Running `gdb` on `python3` or `java` shows the *VM's* machine code, not the challenge's logic. The challenge's instructions are data that the VM reads.

---

### Worked → Faded Practice + Misconception Repair

**Worked example 1: Python (crackme-py excerpt). Timebox 20 min.**  
*Stop and fall back to the `dis` listing alone if* the decompiler errors out or disagrees with the listing (see the failed path below).

**Step 1: disassemble with the native tool before any decompiler.** Rejected alternative: a decompiler first. Its output looks like source, which invites trust before there is evidence (ch05.it04).

```bash
# Observed in: Ubuntu 24.04.5, python3 3.12.3. Debian 12 (3.11.x) opcode names will differ.
python3 - <<'EOF'
import dis, marshal
with open("target.pyc","rb") as f:
    f.read(16)                 # skip the 16-byte header
    dis.dis(marshal.load(f))
EOF
```

The module level is four instructions: store `alphabet`, make a function, store `decode_secret`, return. The function's listing is the part that matters:

```text
Disassembly of <code object decode_secret at 0x7f4e403410b0, file "crackme_excerpt.py", line 6>:
  6           0 RESUME                   0

 13           2 LOAD_CONST               1 (47)
              4 STORE_FAST               1 (rotate_const)

 16           6 LOAD_CONST               2 ('')
              8 STORE_FAST               2 (decoded)

 19          10 LOAD_FAST                0 (secret)
             12 GET_ITER
        >>   14 FOR_ITER                56 (to 130)
             18 STORE_FAST               3 (c)

 20          20 LOAD_GLOBAL              0 (alphabet)
             30 LOAD_ATTR                3 (NULL|self + find)
             50 LOAD_FAST                3 (c)
             52 CALL                     1
             60 STORE_FAST               4 (index)

 21          62 LOAD_FAST                4 (index)
             64 LOAD_FAST                1 (rotate_const)
             66 BINARY_OP                0 (+)
             70 LOAD_GLOBAL              5 (NULL + len)
             80 LOAD_GLOBAL              0 (alphabet)
             90 CALL                     1
             98 BINARY_OP                6 (%)
            102 STORE_FAST               5 (original_index)

 22         104 LOAD_FAST                2 (decoded)
            106 LOAD_GLOBAL              0 (alphabet)
            116 LOAD_FAST                5 (original_index)
            118 BINARY_SUBSCR
            122 BINARY_OP                0 (+)
            126 STORE_FAST               2 (decoded)
            128 JUMP_BACKWARD           58 (to 14)

 19     >>  130 END_FOR

 24         132 LOAD_GLOBAL              7 (NULL + print)
            142 LOAD_FAST                2 (decoded)
            144 CALL                     1
            152 POP_TOP
            154 RETURN_CONST             3 (None)
```

**Step 2: annotate by hand.** Offsets skip by more than 2 (20 → 30 → 50) because some instructions have hidden cache slots. Don't read that as missing code.

| Offsets | Stack after (top at right) | Meaning |
| --- | --- | --- |
| 2–4 | empty | `rotate_const = 47` |
| 6–8 | empty | `decoded = ""` |
| 10–12 | iterator over `secret` | start a `for` loop |
| 14 `FOR_ITER` | iterator, next char | take the next char, or jump to 130 when exhausted: the loop's exit condition |
| 18 | iterator | `c = next char` |
| 20–60 | method `find` bound to `alphabet`, then `c`, then the result, then stored | `index = alphabet.find(c)` |
| 62–66 | `index + 47` | add the constant |
| 70–98 | `sum`, then `len(alphabet)`, then `sum % len` | modulo the alphabet length |
| 104–126 | `decoded + alphabet[original_index]` | append one char |
| 128 |  | `JUMP_BACKWARD` to 14: a loop is a backward jump with an exit condition, as in ch03 |

The 94 is **not** in the bytecode. It is computed at run time from the string stored at offset 2. That string runs from `!` (0x21) to `~` (0x7e), which is 94 characters.

**Step 3: reconstruction from the trace, then verify.**

```python
ALPHA = "".join(chr(c) for c in range(0x21, 0x7F))
def mine(s): return "".join(ALPHA[(ALPHA.find(c) + 47) % len(ALPHA)] for c in s)
```

Differential test (ch07 habit) against the compiled target, loaded with `SourcelessFileLoader` and no `.py` involved:

```text
# Observed: python3 3.12.3, Ubuntu 24.04.5
len(ALPHA) = 94 | matches target's alphabet: True
A     -> 'p' 'p'
A:4@r -> 'picoC' 'picoC'
involution on 'A': A
mismatches over random inputs: 0
space -> 'O' 'O'
```

The test is a strong check because it covers edge cases: NUL, high-bit characters, and a space. A space is not in the alphabet, so `find` returns −1, yet both versions still agree. The 2000 random inputs ran with a fixed seed (8). Applying the function twice returns the input, because $(x+47)+47 = x+94 \equiv x \pmod{94}$. That is the same "undo by repeating" idea as XOR. On a real instance, the first five characters of your `bezos_cc_secret` should decode to `picoC`.

> [!question] Faded step  
> Without running anything, predict `mine("B")`. Use only: `B` is 0x42 and the alphabet starts at 0x21.

> [!check]- Answer & Why  
> `B` is 0x42, so its index is 0x42 − 0x21 = 33. Then (33 + 47) % 94 = 80, and 0x21 + 80 = 0x71, which is `q`. This follows the same pattern as the observed `A` → `p`. Computing from the trace (index, add 47, wrap at 94) is what the recorded listing lets you do without the source.

---

**Worked example 2: Java (vault-door-1). Timebox 20 min.**  
*Stop and re-read the bytecode if* the decompiler's constants or the number of checks differ from `javap`.

```bash
# Debian 12 container. Plan: openjdk-17-jdk-headless (Debian 12's JDK).
# Observed output: NONE. The author had no JDK in this session, so nothing below is captured.
docker run --rm -it -v "$PWD":/w -w /w debian:12
apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless file
javac VaultDoor1.java && mkdir ../hidden && mv VaultDoor1.java ../hidden/   # treat the class as unseen
file VaultDoor1.class
javap -c -p VaultDoor1
```

The verified source facts are these. `main` reads a line from stdin, strips `picoCTF{` and the final character, and prints "Access granted." or "Access denied!". `checkPassword` is a chain of `password.length() == 32 && password.charAt(i) == 'x' && …`.

**Predicted bytecode shape [Inference from javac conventions, not captured output]:** each comparison is a five-instruction group.

1. `aload_1` pushes `password`.
2. `bipush N` pushes the index.
3. `invokevirtual … String.charAt:(I)C` pops both and pushes a char.
4. `bipush K` pushes the expected char code.
5. `if_icmpne` jumps to the "return false" block if the two values differ.

Small indexes (0–5) use `iconst_N`, and larger ones use `bipush`.

**Decision.** Rejected: brute force, because the per-position structure means reading the table is cheaper than searching. Rejected: gdb, because it would show the JVM's own code and not the challenge's. Count the checks as a differential test that needs no output from me:

```bash
grep -o 'charAt(' ../hidden/VaultDoor1.java | wc -l      # checks in source
javap -c -p VaultDoor1 | grep -c 'String.charAt'         # checks in bytecode
```

The two counts should be equal. Then read each `(index, char-code)` pair from the `bipush` pairs and place it by index into a 32-slot array. Your instance's flag will not match any writeup.

> [!question] Faded step  
> For `password.charAt(7) == 'b'`, write the five-instruction group, including both operands.

> [!check]- Answer & Why  
> `aload_1`, `bipush 7`, `invokevirtual … String.charAt:(I)C`, `bipush 98`, `if_icmpne <false-block>`. Index 7 is above 5, so `bipush` is used rather than an `iconst`. `b` is 0x62 = 98 in the ASCII table you already know. [Inference] Confirm the codegen against your own `javap` output.

---

**Failed path: "the decompiled `.pyc` is the program."**  
Wrong hypothesis: a decompiler's output for a `.pyc` equals the logic. It breaks when the decompiler doesn't support the file's Python version. Evidence you can produce:

```bash
# Observed: Ubuntu 24.04.5, python3 3.12.3. I had no decompiler offline, so this uses a stand-in:
# overwrite the 2 magic bytes with the value for CPython 3.11 (3495 = a7 0d).
python3 -c "d=bytearray(open('target.pyc','rb').read()); d[0:2]=(3495).to_bytes(2,'little'); open('wrongver.pyc','wb').write(d)"
file wrongver.pyc     # -> ...for CPython 3.11, timestamp-based...
python3 wrongver.pyc  # -> RuntimeError: Bad magic number in .pyc file   (exit=1)
```

What this shows: the header is only a label, the interpreter refuses a mismatched one, and `marshal` plus `dis` read the body regardless. Tools that *choose their opcode table from the label* are fragile.

**Kill rule.** Before trusting any decompiled text, check that the constants and operators in your `dis` listing (here: `47`, `%`, `alphabet`, `len`) appear in it. If the decompiler errors, or its constants or operators disagree with `dis`, trust `dis`. Also run `dis` with the *same minor version* as the label. In a Debian 12 container that may mean fetching an older Python image.

> [!note] Version-sensitive spellings  
> [Inference] Opcode names such as `RETURN_CONST` and `END_FOR` first appear in 3.12, and older versions spell calls differently. Diff your own Debian listing against the one above rather than trusting this note.

**Misconception repaired: "bytecode challenges need a different method."** They need a different *tool and instruction set*. You annotated a loop, a transform and a compare, then inverted by reimplementation, exactly as in ch03 and ch07.

---

**.NET recognition drill (5 min, no worked example).**

- The PE `file` line names a Mono/.Net assembly, so choose `monodis` for an IL listing and ILSpy for C#.
- Debian 12's `mono-utils` provides `monodis`. Run `apt-cache policy mono-utils` for the pinned version.
- ILSpy is [Unverified] on Debian 12 without a .NET SDK.
- IL is also a stack machine, so the annotation column is the same.
- Depth over coverage: a verified retired .NET artifact earns its own unit.

---

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two sentences: why is "break main, step with `stepi`" the wrong first move on a `.class` file, and what takes its place?

> [!check]- Answer & Why  
> gdb would trace the JVM's own machine instructions, while the challenge's logic is *data* those instructions read. What takes its place is a bytecode listing (`javap -c -p`) annotated with the value stack. That is the same trace artifact as ch03, taken one level up.

> [!question] Novel application  
> `file` reports "Byte-compiled Python module for CPython 3.10". Your container's Python is 3.11, and the decompiler you tried printed a traceback. State your first three moves and which output you trust.

> [!check]- Answer & Why  
> (1) Get a 3.10 interpreter, for example an official `python:3.10` Docker image, so `dis` matches the label. (2) Run `dis` through `marshal` as above and annotate the loop and the compare. (3) Reimplement and run a differential test against the `.pyc` on random inputs including edge characters. Trust `dis`, because the decompiler failed and its text, even from another tool, is only a hypothesis. A 3.11 interpreter would refuse the file with "Bad magic number", as the failed-path run showed.

---

### Retention Anchors

**Core primitives**

- `file` plus the magic bytes name the runtime.
- Disassemble with the native tool first. Use `dis` (same minor version), `javap -c -p`, or `monodis`.
- Annotate a *stack column*, not registers.

**Causal edges**

- The VM interprets the bytecode, so the trace is of the VM's instructions, not the CPU's. This is why gdb is the wrong lens.
- A decompiler picks its opcode table from the version label, so a version mismatch produces errors or misleading text.
- A transform that is its own inverse, such as ROT47 on 94 characters, means one function both encodes and decodes.

**Boundary conditions**

- Both retired artifacts ship as source here, so you build the bytecode yourself, and flags are per-instance.
- Timebox 60 min. If a decompiler fails on obfuscated bytecode, fall back to the disassembly listing.
- Debian 12 versions (Python 3.11.x, OpenJDK 17) differ from the observed Python 3.12.3 output above.
