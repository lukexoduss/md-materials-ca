## Automating Patch Application and Binary Diffing

### Underlying Concept

Binary diffing is the process of comparing two versions of a compiled binary to identify semantic differences in their disassembled code, rather than raw byte differences. This matters because a single source-level change (e.g., adding a bounds check, fixing an off-by-one) can shift function addresses, alter instruction encodings, and change byte offsets throughout the entire file, even in code unrelated to the actual fix. A naive byte-level `diff` on two binaries is therefore nearly useless — the CS problem being solved is essentially **graph isomorphism between two control-flow graphs (CFGs)**: matching functions and basic blocks between binary A and binary B despite address shifts, register allocation differences, and instruction reordering from recompilation.

Patch diffing tools solve this by:
1. Disassembling both binaries into function-level CFGs.
2. Computing a similarity metric per function (based on graph structure, instruction mnemonics, call graph position, or a combination) — this is a heuristic matching problem, not exact, since two structurally similar functions are not necessarily semantically identical.
3. Matching functions between the two binaries using these similarity scores (often via a bipartite matching or greedy nearest-neighbor approach).
4. Flagging functions with low similarity or structural divergence as "changed."

**[Inference]** The specific similarity algorithms differ meaningfully between tools (e.g., BinDiff's use of graph and prime-product hashing versus other tools' instruction n-gram approaches), so results from different diffing tools on the same binary pair are not guaranteed to agree. This is reasoned from how each tool's public documentation describes its approach, not from direct comparison testing on my part.

### How to Recognize This Challenge Type

CTF challenges built around patch diffing typically present as:

- Two binaries explicitly labeled (e.g., `chall_v1` / `chall_v2`, or `patched` / `unpatched`), sometimes framed as "before" and "after" a security patch, mirroring real-world **n-day exploitation** research (where a vendor patch reveals the location of a fixed vulnerability, which attackers then reverse-engineer to build exploits against unpatched systems).
- A single binary with an accompanying source-level patch file (`.patch` or `.diff` in unified diff format) that must be applied and recompiled, with the challenge task being to identify what changed in the compiled output or exploit the pre-patch version.
- Firmware or library CTF challenges where two versions of a shared object (`.so`) or DLL are provided and the goal is to locate the newly introduced or newly removed vulnerable function.

If a challenge provides two binaries with highly similar file sizes, overlapping strings, and near-identical import tables, this is a strong signal that binary diffing — rather than full independent reverse engineering of both — is the intended approach.

### Tools and Why They Work

**BinDiff** (paired with IDA Pro or Ghidra via BinExport) is the most widely used patch diffing tool.

```bash
# Export both binaries from Ghidra/IDA using the BinExport plugin first, producing .BinExport files
bindiff chall_v1.BinExport chall_v2.BinExport
```

BinDiff's matching algorithm relies on graph-theoretic invariants of each function's CFG — things like the number of basic blocks, edges, and call references — combined with a hashing scheme so that functions preserving these structural properties across the two binaries score a high similarity even if their addresses or exact instruction bytes differ. **[Unverified]** I cannot confirm the precise internal weighting BinDiff assigns to each heuristic without direct access to its source or a technical paper describing the current implementation.

Output is typically a matched function list with a similarity score (0.0–1.0) and a confidence score per match; functions below a similarity threshold (commonly rendered in red/orange in the UI) are the ones worth manual inspection first, since they represent the actual code change.

**diaphora** (open-source, works with IDA and Ghidra) is a free alternative with a similar workflow:

```bash
# Run inside IDA/Ghidra's scripting console against each binary separately to produce a .sqlite export
# Then diff the two exports
python diaphora.py chall_v1.sqlite chall_v2.sqlite
```

diaphora stores extracted function features (pseudocode hash, assembly hash, CFG metrics, string references) in a SQLite database per binary, then runs multiple matching heuristics in sequence — from exact hash matches down to fuzzy structural matches — reporting the confidence level used for each pairing. This tiered approach exists because exact matches are cheap and reliable when available, while looser structural heuristics are needed to catch functions where the compiler reordered instructions but preserved logic.

**radiff2** (part of the radare2 suite) is a fast, scriptable command-line option well suited to CTF time constraints:

```bash
radiff2 -A -g main chall_v1 chall_v2
```

- `-A` enables graph-based (CFG-aware) diffing rather than pure byte comparison.
- `-g main` restricts the graph diff output to a specific function (`main`), rendering a visual diff of that function's basic blocks in the two versions — useful once you already suspect where the change lives (e.g., from string or import differences) and want to confirm at instruction granularity.

```bash
radiff2 -s chall_v1 chall_v2
```

- `-s` performs a **structural similarity diff at the whole-binary level**, printing a percentage-match score, faster than a full function-by-function graph diff and useful as a first pass to confirm the binaries are meaningfully different before investing time in deeper diffing.

### Worked Example Pattern — Locating an n-day Patch

**Step 1 — Confirm the binaries differ meaningfully:**

```bash
md5sum chall_v1 chall_v2
radiff2 -s chall_v1 chall_v2
```

If the structural similarity is very high (e.g., >95%), the patch is likely small and localized — a single function or a few lines. This directly informs strategy: prioritize function-level diffing over trying to reverse both binaries from scratch.

**Step 2 — Extract function-level matches and isolate low-similarity functions:**

```bash
# Using diaphora after exporting both binaries
python diaphora.py chall_v1.sqlite chall_v2.sqlite -o result.sqlite
```

The resulting diff report separates matches into categories (commonly: "best matches," "partial matches," "unmatched"). Functions in "unmatched" or with low partial-match scores are the candidates most likely to contain the actual patch, since a function whose logic changed will diverge structurally from its pre-patch counterpart.

**Step 3 — Manual confirmation at the disassembly/decompiler level:**

Once a candidate function is isolated, pull up its decompiled pseudocode (Ghidra/IDA) side by side for both versions. Typical patch patterns to look for:

- A newly inserted bounds check (`if (idx >= len) return -1;`) immediately before an array access — indicative of a fixed buffer overflow or out-of-bounds read/write.
- A changed integer type (e.g., `int` to `size_t` or `unsigned int`) — indicative of a fixed integer overflow or signedness bug.
- An added call to a sanitization or validation function that did not exist in v1.
- A changed comparison operator (`<=` vs `<`) — indicative of a fixed off-by-one.

**Step 4 — Reconstruct the pre-patch vulnerability:**

Once the specific check is identified, the corresponding **unpatched binary** (`chall_v1`) is the exploitation target, since it lacks the protection. The patch diff has effectively told you both *where* the bug is and *what class* of bug it is, collapsing what would otherwise be a full manual audit into a targeted search.

### Automating Patch Application (Source-Level)

Some challenges provide a `.patch` file rather than two prebuilt binaries, requiring you to apply it and rebuild before diffing is even possible.

```bash
patch -p1 < fix.patch
```

- `-p1` strips the first path component from file paths listed in the patch header (standard when patches are generated via `git diff` against a repository root, since paths are prefixed with `a/` and `b/`), so the patch applies correctly against your local directory structure without manual path editing.

```bash
git apply --check fix.patch   # dry run, reports conflicts without modifying files
git apply fix.patch           # apply if check passes
```

`git apply --check` performs a trial application, useful for verifying compatibility before committing to changes — patches generated against a different base commit or file version can fail to apply cleanly, and catching this before rebuilding avoids wasted compilation cycles in a time-limited CTF.

After applying, rebuild with the same compiler flags as the original binary where possible (check for a `Makefile`, `build.sh`, or compiler flags embedded in strings/debug info of the original binary) — mismatched optimization levels (`-O0` vs `-O2`) between the two binaries being diffed introduces substantial code-shape noise unrelated to the actual patch, which degrades the accuracy of automated diffing tools.

**[Inference]** This degradation happens because compiler optimization passes (inlining, loop unrolling, dead code elimination) restructure the CFG independently of source-level logic changes, so a diffing tool comparing an `-O0` build against an `-O2` build will report many spurious "differences" that have nothing to do with the intended patch. This is reasoned from general compiler behavior, not from a specific test I ran on this scenario.

### Scripting a Diff-and-Report Pipeline

For repeated use across multiple challenge binaries, wrapping diaphora's CLI output into a filter script saves manual triage time:

```python
#!/usr/bin/env python3
import sqlite3
import sys

def load_diff_results(db_path, threshold=0.7):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # Table/column names depend on the diaphora version in use — verify against
    # the actual schema with `.schema` in sqlite3 before relying on this query.
    cur.execute("""
        SELECT name1, name2, ratio
        FROM results
        WHERE ratio < ?
        ORDER BY ratio ASC
    """, (threshold,))
    rows = cur.fetchall()
    conn.close()
    return rows

if __name__ == "__main__":
    db_path = sys.argv[1]
    for name1, name2, ratio in load_diff_results(db_path):
        print(f"[CANDIDATE] {name1} <-> {name2}  similarity={ratio:.3f}")
```

**[Unverified]** The exact table and column names (`results`, `ratio`, `name1`, `name2`) shown above are illustrative of the general pattern diaphora's SQLite output tends to follow, but I cannot verify the current schema without inspecting an actual diaphora output database — confirm with `.schema` in the `sqlite3` CLI against your real export before relying on this query in a competition setting.

### Diagram: Patch Diffing Pipeline (svg_diagram)

```mermaid
flowchart TD
    A[Two binary versions or patch file] --> B{Patch file only?}
    B -->|Yes| C[git apply / patch -p1]
    C --> D[Rebuild with matched compiler flags]
    B -->|No, two binaries given| E[Confirm meaningful diff: radiff2 -s]
    D --> E
    E --> F[Export CFGs: BinExport / diaphora SQLite]
    F --> G[Run matcher: BinDiff or diaphora]
    G --> H[Filter low-similarity function matches]
    H --> I[Manual pseudocode comparison of candidates]
    I --> J[Classify bug type: bounds check, integer type, validation call]
    J --> K[Target unpatched binary for exploitation]
```

### Key Points

- Binary diffing solves a CFG matching problem, not a byte-comparison problem — this is why structural/graph-aware tools (BinDiff, diaphora, `radiff2 -A`) are necessary rather than plain `diff`.
- Low structural similarity between matched functions is the primary signal pointing to the location of a patch.
- Compiler optimization mismatches between the two binaries being compared introduce noise into diffing results — reasoning from general compiler behavior, this is an [Inference], not something I have directly confirmed against a specific diffing tool's output in this conversation.
- Patch diffing in CTF directly mirrors real-world n-day vulnerability research: the patch reveals both the location and general class of the original bug.
- Tool internals (BinDiff's weighting, diaphora's schema) are described here only at the level documented publicly or inferable from general design patterns — I do not have verified access to their current source to confirm implementation-level details, so the entire tool-internals discussion above should be treated as [Unverified] where not explicitly labeled otherwise.

### Related Topics

- Reverse Engineering: Control Flow Graph Recovery and Function Signature Matching
- Reverse Engineering: n-day Exploit Development from Patch Analysis
- Binary Exploitation: Identifying Bounds-Check and Integer-Overflow Patches for Exploit Construction
- Miscellaneous CTF Skills: Reproducing Build Environments from Binary Metadata
- Reverse Engineering: Symbolic Execution with angr for Automated Vulnerability Path Discovery