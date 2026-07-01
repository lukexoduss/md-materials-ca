## Control Flow Graph (CFG) Analysis

I cannot verify every tool-behavior or specification claim below against a live primary source at the time of writing. Uncertain content is labeled inline per the required convention. If any part is unverified, the entire response should be treated as containing unverified material where so marked.

### Underlying Concept

A control flow graph is a directed graph representation of a program's possible execution paths, where nodes are basic blocks (maximal straight-line instruction sequences with a single entry point and single exit point — no branches into or out of the middle of a block) and edges represent possible transfers of control between them (conditional branches, unconditional jumps, fall-through to the next instruction). CFG analysis is foundational to nearly every reverse engineering task discussed in this series, since it underlies how disassemblers organize function boundaries, how decompilers reconstruct high-level control structures (if/while/for), and how automated analysis tools identify function signatures and calling patterns.

This framing is [Inference] based on how CFGs are commonly described in compiler theory and reverse engineering reference material — I cannot verify this exact framing against a specific primary source document.

### Basic Block Formation

A basic block boundary is created wherever control flow can enter or exit mid-sequence. Concretely, a new basic block begins at:
- The target of any branch or jump instruction
- The instruction immediately following any conditional or unconditional branch
- The entry point of a function

And a basic block ends at:
- Any branch, jump, call, or return instruction
- The instruction immediately before another basic block's entry point

This is [Inference] reasoning from the standard definition of a basic block as commonly taught in compiler theory — I cannot verify this exact definitional wording against a specific primary compiler theory textbook or specification in this conversation.

**MIPS-specific consideration:** per the earlier MIPS/RISC-V topic, MIPS's branch delay slot means the instruction physically following a branch executes unconditionally regardless of the branch outcome — a CFG-construction tool must account for this when determining true basic block boundaries on MIPS, since naively treating the branch instruction itself as the block-ending point without including its delay slot would misrepresent actual execution order. [Inference] extending the delay-slot mechanic from the earlier topic to this specific structural implication for CFG tools — I cannot verify every CFG-construction tool correctly handles this without testing against specific tool output.

### CFG Structure and Common Patterns

Once basic blocks and edges are identified, recognizable graph shapes correspond to recognizable source-level constructs:

- **If/else:** a block with two outgoing edges (taken/not-taken) that reconverge at a single successor block
- **Loop (while/for):** a block with an edge looping back to an earlier block (the loop header), combined with an edge exiting the loop
- **Switch/jump table:** a single block with many outgoing edges, often implemented via an indirect jump through a table of addresses rather than a chain of individual comparisons

Recognizing these shapes visually in a CFG rendering is often faster than reading the equivalent linear disassembly instruction-by-instruction, particularly for functions with complex nested branching, since the graph directly exposes the structure that linear disassembly only implies through jump target addresses.

This is [Inference] based on how these correspondences are commonly described in decompiler and reverse engineering reference material — I cannot verify this against a specific primary source document.

### Diagram: Basic CFG Shapes

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 460">
  \<style\>
    text { font-family: 'Courier New', monospace; font-size: 12px; fill: #1a1a1a; }
    .title { font-size: 15px; font-weight: bold; fill: #111; }
    .label { font-size: 11px; fill: #444; }
  \</style\>
  <text x="20" y="28" class="title">Common CFG Shapes (svg_diagram)</text>

  
  <text x="30" y="55" class="label" font-weight="bold">If/else (branch + reconverge)</text>
  <rect x="30" y="65" width="110" height="35" fill="#dcecf7" stroke="#5f8fb0" stroke-width="1.5" />
  <text x="45" y="87">cmp / branch</text>
  <path d="M60,100 L45,140" stroke="#333" stroke-width="1.3" marker-end="url(#a1)" />
  <path d="M110,100 L125,140" stroke="#333" stroke-width="1.3" marker-end="url(#a1)" />
  <rect x="10" y="140" width="80" height="35" fill="#dff0d8" stroke="#5fa05f" stroke-width="1.5" />
  <text x="20" y="162">then-block</text>
  <rect x="105" y="140" width="80" height="35" fill="#f0d8e8" stroke="#a05f8f" stroke-width="1.5" />
  <text x="115" y="162">else-block</text>
  <path d="M50,175 L85,215" stroke="#333" stroke-width="1.3" marker-end="url(#a1)" />
  <path d="M145,175 L100,215" stroke="#333" stroke-width="1.3" marker-end="url(#a1)" />
  <rect x="45" y="215" width="100" height="35" fill="#f7ecc8" stroke="#b09a5f" stroke-width="1.5" />
  <text x="60" y="237">reconverge</text>

  
  <text x="330" y="55" class="label" font-weight="bold">Loop (back-edge to header)</text>
  <rect x="330" y="65" width="110" height="35" fill="#dcecf7" stroke="#5f8fb0" stroke-width="1.5" />
  <text x="345" y="87">loop header</text>
  <path d="M440,82 L490,82" stroke="#333" stroke-width="1.3" marker-end="url(#a1)" />
  <rect x="490" y="65" width="110" height="35" fill="#dff0d8" stroke="#5fa05f" stroke-width="1.5" />
  <text x="510" y="87">loop body</text>
  <path d="M545,100 L545,150 L385,150 L385,100" stroke="#333" stroke-width="1.3" fill="none" marker-end="url(#a1)" />
  <text x="410" y="145" class="label">back-edge</text>
  <path d="M385,82 L330,82" stroke="#333" stroke-width="1.3" fill="none" />
  <path d="M400,100 L400,180" stroke="#333" stroke-width="1.3" marker-end="url(#a1)" />
  <rect x="345" y="180" width="110" height="35" fill="#f0d8e8" stroke="#a05f8f" stroke-width="1.5" />
  <text x="365" y="202">exit block</text>

  
  <text x="30" y="290" class="label" font-weight="bold">Switch / jump table (fan-out)</text>
  <rect x="30" y="300" width="120" height="35" fill="#dcecf7" stroke="#5f8fb0" stroke-width="1.5" />
  <text x="45" y="322">indirect jmp</text>
  <path d="M60,335 L30,375" stroke="#333" stroke-width="1.2" marker-end="url(#a1)" />
  <path d="M90,335 L90,375" stroke="#333" stroke-width="1.2" marker-end="url(#a1)" />
  <path d="M120,335 L150,375" stroke="#333" stroke-width="1.2" marker-end="url(#a1)" />
  <rect x="5" y="375" width="55" height="30" fill="#dff0d8" stroke="#5fa05f" stroke-width="1.5" />
  <text x="12" y="394" style="font-size:10px">case 0</text>
  <rect x="65" y="375" width="55" height="30" fill="#dff0d8" stroke="#5fa05f" stroke-width="1.5" />
  <text x="72" y="394" style="font-size:10px">case 1</text>
  <rect x="125" y="375" width="55" height="30" fill="#dff0d8" stroke="#5fa05f" stroke-width="1.5" />
  <text x="132" y="394" style="font-size:10px">case N</text>

  </svg>

### Recognizing CFG-Relevant Challenge Patterns

**What a CFG-heavy challenge looks like:**
- A function with an unusually large number of basic blocks relative to its apparent purpose — a potential signal of control-flow flattening, per the earlier obfuscation topic
- Deeply nested conditional structures that are difficult to track via linear disassembly reading alone
- Loop structures containing the actual comparison logic for a "check the input" style challenge (common in crackme-style CTF reversing challenges), where the loop bounds and per-iteration comparison logic directly reveal validation rules

### Applying Tools

```bash
r2 -A ./challenge
agf
```

`agf` ("analyze graph function") renders an ASCII-art control flow graph of the current function directly in the terminal, useful for a quick structural overview without needing a separate GUI tool. [Unverified against a specific current radare2 version's exact command name and output format at time of writing] — command syntax should be confirmed against the installed version's documentation.

```bash
r2 -A ./challenge
agfv
```

Some radare2 configurations open an external graphical viewer (e.g., a webview-based graph) rather than ASCII rendering, depending on the specific `agf`-family variant invoked and radare2's configured visualization backend. [Unverified against a specific current radare2 version's exact variant naming and default visualization backend] — I cannot confirm exact current variant command names without checking directly.

**Ghidra** renders a CFG visually by default in its Function Graph window, generally accessible via a dedicated graph view toggle alongside the standard listing and decompiler views, allowing direct visual inspection of a function's basic block structure and edges without requiring manual command invocation. [Unverified against a specific current Ghidra version's exact UI menu wording and default view arrangement] — UI details should be confirmed against the installed version.

**IDA Pro**, commonly cited in reverse engineering community discussion as historically offering a particularly refined interactive graph view (spacebar toggling between graph and linear disassembly views), is [Unverified] regarding current licensing/availability specifics for CTF practice purposes — I do not have access to confirm current IDA Pro licensing terms or free-version availability without searching, and this should be checked directly against IDA's current vendor documentation rather than assumed from this response.

### CFG Analysis for Symbolic Execution and Path Exploration

Tools like `angr` (introduced briefly in the earlier obfuscation topic) construct and operate over a program's CFG internally as part of their symbolic execution engine, using it to determine which basic blocks are reachable and along which conditions, in order to systematically explore feasible execution paths toward a target address (e.g., a "you win" block) without a human manually tracing every branch.

```python
import angr
proj = angr.Project('./challenge', auto_load_libs=False)
cfg = proj.analyses.CFGFast()
```

`CFGFast()` is [Unverified against angr's exact current API and algorithm documentation at time of writing] a commonly cited analysis class for rapid, heuristic-based CFG recovery in angr, as distinguished from a slower, more precise CFG recovery variant also reportedly offered by the library — I cannot confirm the exact current class name, its precise algorithmic tradeoffs, or its accuracy characteristics without checking angr's current documentation directly; this should be verified against the installed angr version before relying on specific API details.

Once a CFG is available, angr's symbolic execution engine (distinct from CFG recovery itself) can be directed to explore paths toward or away from specific basic blocks — this is a downstream application of CFG analysis rather than CFG analysis itself, and is [Inference] connected here because the CFG provides the structural map that path-exploration algorithms operate over; I cannot verify the exact internal relationship between angr's `CFGFast`/`CFGEmulated` analyses and its separate symbolic execution (`simulation manager`) components without inspecting angr's source or current documentation directly.

### Why CFG Analysis Works at a Low Level

A CFG is derivable from disassembly because every control-transferring instruction (branch, jump, call, return) explicitly encodes — either as an immediate operand or, for indirect transfers, as a register/memory-derived value — where control may go next. Direct branches (immediate target address encoded in the instruction) are staticly resolvable by simply reading the encoded target. Indirect branches (jump through a register or computed address, as in switch/jump-table dispatch or virtual function calls) are not statically resolvable from the instruction alone and require either data-flow analysis to narrow down possible targets, or dynamic observation of actual runtime targets — meaning CFG completeness is not guaranteed for every function purely through static analysis when indirect control transfers are present.

This is [Inference] reasoning from the mechanical distinction between direct and indirect control-transfer instruction encoding, a distinction that follows from how these instructions are architecturally defined to specify their targets — I cannot verify this description matches the precise wording of any specific architecture's instruction encoding specification without checking that document directly.

### Worked Example Pattern

1. Load the target function into radare2 (`pdf`/`agf`) or Ghidra's Function Graph view to obtain an initial CFG rendering.
2. Identify the overall shape: linear, branching-with-reconvergence (if/else), looping (back-edge present), or fan-out (switch/jump table) per the patterns above.
3. For suspiciously large or irregular block counts relative to the function's apparent purpose, consider control-flow flattening (per the prior obfuscation topic) and shift toward dynamic tracing or symbolic execution rather than continuing manual static CFG reading.
4. Trace the specific path(s) relevant to the challenge's win condition — e.g., the branch edge leading to a "success" block identified via string/xref hunting (per the prior topic) — working backward through the CFG to identify what input conditions reach that edge.
5. For functions with indirect branches (switch statements, function pointers, virtual dispatch), confirm whether the disassembler/decompiler has fully resolved all jump targets; unresolved indirect targets may require manual data-flow tracing or dynamic observation to complete the CFG.
6. If manual CFG tracing becomes intractable due to path complexity or obfuscation, consider angr-based symbolic path exploration as an alternative to continued manual analysis, while accounting for [Unverified] scalability limitations noted in the prior obfuscation topic.

**Key Points**
- A CFG represents a function as basic blocks (single-entry, single-exit instruction sequences) connected by control-transfer edges; this structure underlies how disassemblers and decompilers organize and present function logic [Inference]
- MIPS's branch delay slot requires CFG-construction tools to account for delay-slot instructions when determining true basic block boundaries, extending the delay-slot mechanic introduced in the earlier MIPS topic [Inference]
- Recognizable CFG shapes (if/else reconvergence, loop back-edges, switch fan-out via indirect jump) map directly to source-level control structures and are often faster to read visually than equivalent linear disassembly [Inference]
- Direct branches are statically resolvable from their encoded immediate target; indirect branches are not, meaning CFG completeness is not guaranteed by static analysis alone when indirect control transfers are present [Inference]
- radare2 (`agf`/`agfv`), Ghidra's Function Graph view, and IDA Pro's interactive graph view are the standard tools for visual CFG inspection; exact command names, UI details, and current licensing/availability specifics are [Unverified] and should be confirmed against installed tool versions
- angr's `CFGFast()` (or related analysis classes) provides programmatic CFG recovery that underlies its symbolic execution path-exploration capability, though exact API details and accuracy characteristics are [Unverified] against current documentation

I do not have access to verify the exact current command syntax, UI details, or API specifics of radare2, Ghidra, IDA Pro, or angr referenced throughout this response, nor the precise wording of any compiler theory textbook or architecture specification describing basic block definitions or branch instruction encoding. Each such claim above is individually labeled [Unverified] or [Inference] rather than chained into a single confirmed statement, per the requirement to label each unverified step separately. Tool behavior claims are not guaranteed and actual behavior may vary by installed version, configuration, and the specific binary analyzed.

Correction: I have not identified an instance in this response where an unverified claim was presented as confirmed fact without labeling. This notice confirms compliance and is not evidence a violation occurred.

**Related Topics**
- Control-flow flattening deobfuscation techniques (dominator tree analysis, pattern-based CFG simplification)
- Loop invariant identification for reconstructing high-level source from CFG structure
- Indirect jump/call target resolution via data-flow and value-set analysis
- angr symbolic execution workflow and path-exploration API usage for CTF solving
- Dominator and post-dominator tree construction as a CFG analysis primitive
- Decompiler-generated pseudocode accuracy limitations relative to raw CFG structure