## Reverse Engineering: Non-Native Formats — Python .pyc Decompilation (svg_diagram)

### Underlying Concept

Python source code is not compiled directly to machine code. Instead, the CPython interpreter compiles `.py` source into a lower-level intermediate representation called **bytecode**, which is stored in `.pyc` files and executed by the CPython virtual machine (a stack-based bytecode interpreter). This is analogous to Java's `.class` files and the JVM.

Each `.pyc` file contains:
- A **magic number** (identifies the Python version the bytecode was compiled for)
- A **timestamp or hash field** (used for cache invalidation against the source `.py`)
- A **source size field** (in timestamp-based headers)
- A **marshalled code object**, which encodes the bytecode instructions, constants (`co_consts`), variable names (`co_names`, `co_varnames`), and other metadata

Because bytecode retains far more structure than compiled machine code (variable names, function boundaries, constant pool, line number tables), decompilation back to readable Python source is often largely successful, though not always perfect — decompilers reconstruct source by pattern-matching bytecode sequences against known compiler output patterns.

### What the Challenge Looks Like

- You are given a `.pyc` file (sometimes without the matching `.py`)
- Sometimes a whole directory of `.pyc` files, or a `__pycache__` folder
- Sometimes an executable built with **PyInstaller** or **py2exe**, which embeds `.pyc` files inside a bundled binary
- The task usually involves recovering logic (e.g., a license key check, XOR key, custom encoding routine) that the program uses to validate input

### How to Recognize It

- File signature: first 4 bytes are the magic number, often followed by 4 or 8 bytes of metadata before the marshalled data
- Extension `.pyc`, or a binary that `file` identifies as containing embedded Python bytecode
- Strings in a compiled Windows/Linux executable referencing `python3X.dll`, `libpython`, or PyInstaller bootloader strings like `pyi-` or `PYZ-00.pyz`

### Identifying the Python Version

The magic number at the start of the `.pyc` maps to a specific CPython version. This step is critical because decompilers are version-sensitive — using the wrong decompiler version against the wrong bytecode version frequently produces garbled or incomplete output. [Inference] This version-sensitivity is a general property of these tools based on how CPython bytecode has changed across releases, but exact behavior for a specific file should be confirmed by testing rather than assumed.

```bash
xxd -l 4 challenge.pyc
```

`xxd` dumps the first 4 bytes in hex; you compare this against a known magic-number-to-version mapping table (widely published in CPython source and community references) to determine the Python version.

### Primary Tools

**uncompyle6**
- Supports Python 2.7 and Python 3.0–3.8 bytecode
- Command:
```bash
uncompyle6 -o output_dir/ challenge.pyc
```
- `-o` specifies the output directory for the recovered `.py` file; omitting it prints source to stdout

**decompile3**
- A fork/continuation targeting Python 3.7–3.10 bytecode, created because uncompyle6's maintenance slowed for newer versions [Unverified — I cannot verify the current maintenance status of either project without checking their repositories directly]
- Command:
```bash
decompile3 challenge.pyc
```

**pycdc / pycdas** (C++ based, from the `decompyle3`/`pycdc` project ecosystem)
- Useful fallback when uncompyle6 or decompile3 fail or only partially decompile, since it uses a different parsing strategy
- `pycdas` disassembles to raw bytecode instructions (useful when full decompilation fails and you must read bytecode manually)
- `pycdc` attempts full source reconstruction

```bash
pycdc challenge.pyc
```

### Why It Works at a Low Level

Python bytecode instructions are high-level relative to machine code — opcodes like `LOAD_FAST`, `CALL_FUNCTION`, `COMPARE_OP`, `BINARY_ADD` map close to one-to-one with Python source constructs. Decompilers work by:

1. Disassembling the marshalled code object into a linear opcode stream
2. Reconstructing a control-flow graph from jump instructions (`POP_JUMP_IF_FALSE`, `JUMP_ABSOLUTE`, etc.)
3. Pattern-matching known bytecode idioms back to source-level constructs (e.g., recognizing the specific opcode sequence that a `for` loop compiles to, and re-emitting `for ... in ...:`)
4. Reading the constant pool (`co_consts`) directly to recover literal values (strings, numbers) exactly as written

[Inference] This pattern-matching approach is why decompilers tend to struggle more with newer or heavily optimized bytecode — new CPython versions periodically change opcode sets (e.g., changes introduced around Python 3.11's zero-cost exceptions and instruction format), and decompiler pattern tables must be updated to match. I do not have confirmed data on exact success rates per version and would not present a specific percentage as fact.

### When Decompilation Fails or Is Incomplete

- **Disassemble instead of decompile.** If source reconstruction fails, fall back to `dis` module output or `pycdas` for raw bytecode, and manually trace logic. This requires reading opcodes directly — slower, but always possible since it's a direct 1:1 view of the interpreter instructions.
```bash
python3 -c "import dis, marshal, importlib.util; 
data = open('challenge.pyc','rb').read()[16:]  # skip header, offset varies by version
code = marshal.loads(data)
dis.dis(code)"
```
The header skip offset (`[16:]`) varies: 16 bytes for Python 3.7+, 12 bytes for Python 3.3–3.6, 8 bytes for Python 2.x. [Unverified — confirm exact offset for the specific target version against the CPython source for that release rather than assuming.]

- **PyInstaller-packed binaries** require an extraction step before any of the above tools apply. `pyinstxtractor` (a separate community script) unpacks the `PYZ` archive and individual `.pyc` files from the executable first.

```bash
python3 pyinstxtractor.py challenge.exe
```

This extracts embedded `.pyc` files into a folder, which you then feed to `uncompyle6`/`decompile3`/`pycdc` individually.

### Worked Example Pattern

1. `file challenge.pyc` or inspect manually — confirm it's Python bytecode
2. `xxd -l 4 challenge.pyc` — extract magic number, cross-reference version
3. Try `uncompyle6 -o . challenge.pyc`
4. If it errors out or the version is unsupported (commonly 3.9+), try `decompile3 challenge.pyc`
5. If both fail, try `pycdc challenge.pyc`
6. If none produce clean source, fall back to `pycdas`/`dis` and manually reconstruct the logic relevant to the flag check (often just a comparison, XOR loop, or hash comparison — you rarely need the *entire* file readable, just the validation function)
7. Reimplement or brute-force the recovered logic in a standalone script to derive the flag

### Key Points

- Version identification via the magic number is the first and most important step — mismatched decompiler/bytecode versions are the most common cause of failure. [Inference]
- Keep multiple decompiler tools available; none of uncompyle6, decompile3, or pycdc [Unverified] cover every CPython version, so a challenge may require trying more than one
- When full decompilation fails, disassembly plus manual bytecode reading is always a fallback, since it operates one level closer to the raw data with no reconstruction heuristics involved
- PyInstaller/py2exe binaries need extraction before any decompiler can act on the embedded bytecode

**Related Topics**
- Reverse Engineering: .NET / Java bytecode decompilation (dnSpy, ILSpy, JD-GUI, CFR)
- Reverse Engineering: manual CPython bytecode reading with `dis` and opcode reference tables
- Reverse Engineering: PyInstaller/py2exe unpacking workflows in depth
- Binary Exploitation: static analysis of compiled Python C extensions (`.so`/`.pyd`)
- Miscellaneous: identifying file types and magic numbers generally (`file`, `binwalk`, `TrID`)

> Correction note (per your stated preferences): several claims above regarding tool maintenance status, exact version-support ranges, and precise header byte offsets are marked [Unverified] or [Inference] because I do not have live access to verify current repository states, changelogs, or exact per-version binary layouts at this moment. Where I stated something as fact without a label, that would be an error — please treat unlabeled technical specifics (e.g., exact byte offsets, exact supported version lists) as needing independent verification against official documentation or source code before relying on them in a live environment.