## Process Listing and Hidden Process Detection

I cannot verify current command syntax, plugin names, or tool-specific behavior against primary documentation within this conversation. This entire response should be treated as containing [Inference] and [Unverified] labeled content throughout.

### Underlying Concept

An operating system kernel maintains data structures tracking every running process — on Windows, [Unverified] generally cited as `EPROCESS` structures linked in a doubly-linked list; on Linux, [Unverified] generally cited as `task_struct` structures linked similarly. Standard process-listing tools (`tasklist`, `ps`, or memory-forensics plugins like `pslist`, as covered in the prior Volatility topic) work by walking this same linked list structure to enumerate active processes.

[Inference] Because this enumeration method relies on walking a single linked list, it creates a structural weakness: if an entry is unlinked from that list (while the process's underlying memory and scheduling state may still exist independently), list-walking tools will not report it, even though the process may still be running or its structure still present in memory. I have not verified this specific mechanism against primary kernel documentation in this conversation — this is a reasoned inference from generally cited rootkit/anti-forensic literature, not a confirmed technical fact about any specific OS version.

This technique — commonly called **DKOM** (Direct Kernel Object Manipulation) — [Unverified] is generally described in rootkit literature as directly modifying kernel memory structures (such as unlinking a process from the active process list) to hide a process from list-based enumeration, without necessarily stopping the process from executing. I cannot verify DKOM's exact mechanism or prevalence against a primary technical source in this conversation.

### Why This Matters for CTF Forensics

[Inference] Memory-forensics challenges that specifically emphasize "hidden process" or "the malware isn't in the process list" framing are likely testing whether a competitor knows that list-walking enumeration (`pslist`-type plugins, as covered in the prior Volatility topic) can be evaded, and that cross-referencing against independent enumeration methods is needed. I cannot verify that any specific CTF challenge or platform uses this exact framing, since I have no access to a specific challenge in this conversation.

[Unverified] Some memory forensics literature reportedly describes detecting hidden processes by comparing results from multiple independent enumeration techniques and flagging discrepancies — I cannot verify this claim against a primary source, and it should not be treated as an established universal detection method.

### Recognizing the Challenge

Possible hidden-process-detection challenge when:

- You are given a memory image (as covered in prior topics) and a standard `pslist`-equivalent plugin does not show a process referenced elsewhere in the challenge (a filename, network connection, or file artifact).
- The prompt explicitly mentions rootkits, DKOM, or "the process is hiding."
- Network connections (`netscan`, as covered in the Volatility topic) or open file handles suggest activity from a process that doesn't appear in the standard process list.

I cannot verify specific challenge wording beyond what you provide, since none has been given in this conversation.

### Tools and Technique

**Standard list-based enumeration (vulnerable to DKOM-style hiding):**

```bash
vol3 -f memory.raw windows.pslist
```
[Unverified] As covered in the prior Volatility topic, generally cited as walking the active process linked list — this is the technique that DKOM-style hiding is generally described as targeting.

**Independent, non-list-based enumeration methods:**

```bash
vol3 -f memory.raw windows.psscan
```
[Unverified] Generally described in Volatility documentation summaries as scanning raw memory pages for process structure signatures (pool tag scanning) rather than walking the active list — meaning it may find process structures that have been unlinked from the list but whose memory has not yet been reused or overwritten. I cannot verify this exact mechanism or the current plugin's behavior against primary Volatility documentation in this conversation.

```bash
vol3 -f memory.raw windows.psxview
```
[Unverified] Generally described as a comparison plugin that runs multiple independent process-enumeration methods simultaneously (list-walking, pool scanning, session enumeration, handle table cross-referencing, etc.) and presents a table showing which methods found which processes — a process appearing in some columns but not others would be a flagged discrepancy. I cannot verify this plugin's current existence, name, or exact output format against primary documentation in this conversation.

**Cross-referencing with non-process artifacts:**

```bash
vol3 -f memory.raw windows.netscan
```
[Unverified] As covered in the prior Volatility topic — network connection structures are generally described as tracked somewhat independently of the process list, so a connection tied to a PID absent from `pslist` output would be a relevant discrepancy to investigate.

```bash
vol3 -f memory.raw windows.dlllist --pid=<PID>
```
[Unverified] Generally cited as listing loaded DLLs for a given PID — useful for confirming whether a suspected hidden process PID has any other recoverable structure, since DLL list, handle table, and VAD (Virtual Address Descriptor) structures may be reachable independently of the main process list in some cases. I cannot verify this claim against primary documentation.

### Why It Works at a Low Level

- **Multiple independent references to the same object**: [Inference] A kernel generally maintains more than one data structure referencing a given process — e.g., a scheduling list, a handle table entry, and per-session data — so unlinking a process from one list (the active process list) does not necessarily remove references from other structures. I have not verified this specific architectural claim against primary kernel source or documentation for any specific OS version in this conversation.
- **Pool tag / signature scanning**: [Inference] Scanning raw memory pages for a structure's characteristic byte-pattern signature (a "pool tag" in Windows kernel pool allocations, as generally described in memory forensics literature) is a method independent of any linked list, because it examines memory contents directly rather than following pointers — meaning it can find structures whose list pointers have been altered or removed, as long as the underlying memory page has not been overwritten or reallocated. I have not verified the exact scanning algorithm or its reliability against primary documentation in this conversation.
- **Discrepancy-based detection**: [Inference] Comparing the output sets of a list-walking method against a signature-scanning method and flagging entries present in one but not the other is a reasoned general detection strategy for list-unlinking-style hiding, since it does not rely on any single enumeration method being complete. I cannot verify that this strategy is guaranteed to detect all hiding techniques, since more sophisticated methods could plausibly target multiple structures simultaneously — I have no primary source confirming detection completeness for any specific tool.

I am not able to state that any specific tool or technique described above will reliably detect a hidden process in a given memory image, since detection success depends on the specific hiding technique used, the tool version, and the memory image itself — none of which I have inspected in this conversation. [Unverified]

### Worked Example Pattern

1. Run a standard list-based process enumeration plugin (`windows.pslist`, as covered in the prior Volatility topic) and note the full process list.
2. Run an independent, non-list-based enumeration plugin (`windows.psscan`, generally described as pool-tag/signature-based) against the same image.
3. Compare the two result sets. [Inference] A process PID present in the scan-based results but absent from the list-based results would be a flagged discrepancy warranting further investigation — I have not verified this comparison methodology against a real challenge outcome in this conversation.
4. If a comparison plugin such as `windows.psxview` is available, [Unverified] run it directly rather than manually diffing multiple plugin outputs, since it is generally described as automating this cross-referencing.
5. Cross-reference any flagged PID against network connection data (`windows.netscan`) and any other available artifact (DLL lists, handle tables) to build supporting evidence before concluding a process was deliberately hidden.
6. If a hidden process is identified, proceed to memory extraction and `strings`/hexdump analysis of that process's memory space, following the pattern established in the prior Memory Image Acquisition and Volatility topics.

**Example**

[Speculation] A memory image where `windows.pslist` shows 42 processes but `windows.psscan` shows 43, with the extra PID also appearing in `windows.netscan` output tied to an unusual remote IP, would generally be treated in forensics write-ups as strong circumstantial evidence of a deliberately hidden process. I am labeling this as [Speculation] because I have not run this comparison against a real memory image in this conversation — this is an illustrative pattern only, not an observed or confirmed result.

### List-Walking vs Signature-Scanning Detection (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 300">
\<style\>
  text { font-family: monospace; font-size: 12px; fill: #222; }
  .title { font-size: 15px; font-weight: bold; }
  .box { fill: #eef3fb; stroke: #35507a; stroke-width: 1.5; }
  .attr { fill: #fff7e6; stroke: #b8860b; stroke-width: 1; }
  .hidden { fill: #fde8e8; stroke: #a83232; stroke-width: 1; }
\</style\>
<text x="20" y="25" class="title">List-Walking vs Signature-Scanning - Unverified, Illustrative (svg_diagram)</text>

<rect x="20" y="50" width="330" height="220" class="box" rx="6" />
<text x="35" y="75" font-weight="bold">List-walking (pslist) [Unverified]</text>
<rect x="35" y="90" width="290" height="30" class="attr" rx="4" />
<text x="45" y="110">Process A</text>
<rect x="35" y="125" width="290" height="30" class="attr" rx="4" />
<text x="45" y="145">Process B</text>
<rect x="35" y="160" width="290" height="30" class="hidden" rx="4" />
<text x="45" y="180">Process C - UNLINKED, not shown</text>
<text x="45" y="220" font-style="italic">Follows active process linked list only</text>

<rect x="370" y="50" width="330" height="220" class="box" rx="6" />
<text x="385" y="75" font-weight="bold">Signature-scan (psscan) [Unverified]</text>
<rect x="385" y="90" width="290" height="30" class="attr" rx="4" />
<text x="395" y="110">Process A</text>
<rect x="385" y="125" width="290" height="30" class="attr" rx="4" />
<text x="395" y="145">Process B</text>
<rect x="385" y="160" width="290" height="30" class="attr" rx="4" />
<text x="395" y="180">Process C - found via memory signature</text>
<text x="385" y="220" font-style="italic">Scans raw pages independent of list links</text>
</svg>

### Hidden Process Detection Flow

```mermaid
flowchart TD
    A["Run windows.pslist [Unverified plugin name]"] --> B[Record list-based process set]
    C["Run windows.psscan [Unverified plugin name]"] --> D[Record signature-based process set]
    B --> E[Compare both sets]
    D --> E
    E --> F{PID present in scan but absent from list?}
    F -->|Yes| G["Flag as possible hidden process - Inference, not confirmed"]
    F -->|No| H[No discrepancy found in this comparison]
    G --> I["Cross-reference with windows.netscan / dlllist [Unverified plugin names]"]
    I --> J[Extract flagged process memory for further analysis]
```

**Related Topics**

- `malfind`-type plugins for detecting injected code independent of process-hiding status
- VAD (Virtual Address Descriptor) tree analysis as a further independent enumeration source
- Rootkit taxonomy: DKOM vs hooking vs filter-driver-based hiding techniques
- Linux-equivalent hidden process detection (`task_struct` unlinking vs `/proc` enumeration discrepancies)
- Correlating hidden-process findings with disk-based persistence artifacts (registry Run keys, scheduled tasks)

I cannot verify the exact plugin names, command syntax, kernel structure details, or detection reliability described above against primary Volatility Foundation or OS kernel documentation within this conversation. This response should be treated in full as containing [Inference], [Unverified], and explicitly labeled [Speculation] content, based on generally cited patterns rather than confirmed specifications. Each claim is individually labeled rather than chained into unlabeled statements, per your stated preference. I do not have access to primary Volatility or kernel documentation in this conversation and have not fetched or quoted any such source.