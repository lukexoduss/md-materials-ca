## Office Document Analysis: oletools, olevba, oledump

### Underlying Concept

Legacy Microsoft Office documents (`.doc`, `.xls`, `.ppt`) use the **OLE2/Compound File Binary Format (CFBF)** — a container format structurally similar in principle to a filesystem, organizing internal "streams" and "storages" (analogous to files and directories) within a single binary file. Modern Office documents (`.docx`, `.xlsx`, `.pptx`) use the **OOXML** format, which is actually a ZIP archive (connecting directly to the archive-internals topic already covered) containing XML files.

Both formats support **VBA macros** — embedded scripting code that can execute automatically when the document is opened (via `AutoOpen`, `Document_Open`, and similar auto-executing macro subroutines). This makes Office documents a common vector for both real-world malware delivery and CTF challenges involving hidden logic, obfuscated payloads, or flags embedded in macro code or document streams.

$$\text{OLE2 File} = \{\text{Storages (directories)}\} \supseteq \{\text{Streams (files)}\}$$

[Unverified] I do not have access to a complete, verified breakdown of the full OLE2/CFBF specification structure from an authoritative source (the MS-CFB specification) in this response. The structural description above reflects a commonly and consistently documented general model, but specific edge-case behaviors should be checked against the official specification if precision is required.

### What the Challenge Looks Like

- A `.doc`, `.docm`, `.xls`, `.xlsm`, or similar Office file provided with a description referencing "macro," "malicious document," or "maldoc"
- A challenge stating the document "does something when opened" or asking what a macro does without actually opening it (opening untrusted macro-enabled documents is a general security risk independent of this being a CTF context)
- A flag hidden directly in macro source code, in a VBA string, or in an unused/hidden document stream
- A challenge involving deobfuscating VBA code that constructs a string or command at runtime

### How to Recognize It

Signal words: "macro," "VBA," "maldoc," "malicious document," ".doc," ".xlsm," "AutoOpen." [Inference] Any Office-format file provided in a forensics or malware-analysis category is a reasonable candidate for macro/stream analysis before any consideration of opening the file in an actual Office application, given the auto-execution risk described above — this is a general workflow expectation, not a confirmed rule from any specific source, and I do not have access to information confirming this is a formal policy of any particular CTF platform.

### Tool 1: `oledump`

`oledump.py` inspects the internal stream structure of an OLE2 file, listing each stream and flagging ones that appear to contain VBA macro code.

```bash
oledump.py document.doc
```

- No flags: lists every stream found in the OLE2 container, with an index number, size, and a short indicator column. Streams containing VBA macro code are commonly flagged with an `M` indicator in this listing. [Unverified] I do not have access to confirm the exact current indicator character/format used by oledump's default output from its official documentation in this response.

Illustrative output:

```
  1:       109 '\x01CompObj'
  2:      4096 '\x05DocumentSummaryInformation'
  3:      4096 '\x05SummaryInformation'
  4:       285 '1Table'
  5:      2390 'Macros/PROJECT'
  6: M    1854 'Macros/VBA/Module1'
  7:      3648 'WordDocument'
```

- The `M` marker on entry 6 indicates this stream is identified as containing VBA macro content, making it the primary target for further extraction.

```bash
oledump.py -s 6 document.doc
```

- `-s 6` — select stream: targets stream index 6 specifically (as identified from the default listing) for detailed output rather than the summary listing.

```bash
oledump.py -s 6 -v document.doc
```

- `-v` — [Unverified] I do not have access to confirm the exact current meaning of this specific flag from oledump's official documentation in this response; it is commonly associated in general usage descriptions with VBA-decompression/extraction output, but exact behavior should be confirmed via `oledump.py --help` or current documentation before relying on it.

**Why it works at a low level:** OLE2 streams containing VBA source code are stored in a specific compressed encoding (documented as the MS-OVBA compression format) rather than plain text; `oledump`'s stream-detection logic identifies streams matching this format's characteristic structure. [Inference] This is a reasonable explanation for why plain string-searching alone (e.g., `strings document.doc`) would generally fail to reveal readable macro source code directly, since the stream content is compressed/encoded rather than stored as plaintext — this is a logical consequence of the compression scheme's existence, but I have not independently verified the exact MS-OVBA compression algorithm details from an authoritative source in this response.

### Tool 2: `olevba`

`olevba` (part of the `oletools` package) is purpose-built specifically for locating, decompressing, and displaying VBA macro source code, and includes heuristic detection of suspicious patterns within that code.

```bash
olevba document.doc
```

- No flags: automatically locates all VBA macro streams within the file, decompresses them, and prints the resulting VBA source code, along with a summary analysis section flagging potentially suspicious keywords or patterns (e.g., `Shell`, `CreateObject`, `AutoOpen`, obfuscated string construction).

```bash
olevba --deobf document.doc
```

- `--deobf` — [Unverified] I do not have access to confirm the exact current flag name, syntax, or precise deobfuscation capability from olevba's official documentation in this response. Public discussion commonly describes olevba as including some heuristic deobfuscation of common obfuscation patterns (e.g., string concatenation, `Chr()` character-code construction), but I cannot confirm the exact current flag syntax or the scope of what it successfully deobfuscates without checking `olevba --help` or current official documentation.

```bash
olevba -a document.doc
```

- `-a` — analysis only: prints only the suspicious-pattern summary analysis section, omitting the full raw macro source code listing, useful for a fast triage pass across multiple files.

```bash
olevba --decode document.doc
```

- `--decode` — [Unverified] I do not have access to confirm the exact current behavior of this specific flag from official documentation in this response; it is commonly associated in general usage descriptions with decoding obfuscated strings found within macro code, but exact scope and reliability should be confirmed via current documentation.

**Why it works at a low level:** `olevba` combines the same stream-location/decompression logic described for `oledump` with a built-in VBA parser and a keyword/pattern-matching heuristic engine that flags known malicious-technique indicators (e.g., use of `Shell()` to spawn processes, `AutoOpen`/`Document_Open` auto-execution triggers, `CreateObject("WScript.Shell")` for command execution). [Inference] This heuristic approach means detection results reflect pattern matching against known techniques rather than a formal proof of malicious or benign intent — a flagged pattern indicates the *presence* of a technique commonly associated with malicious macros, not a certainty about the actual intent or effect of this specific document's code. I have not verified the current completeness or false-positive/false-negative rate of olevba's heuristic ruleset from an authoritative benchmark source in this response.

### Tool 3: `oletools` (Broader Package Context)

`oletools` is the overall package containing `olevba`, `oledump`-adjacent utilities, and several other specialized scripts. Two additional commonly referenced components:

```bash
oleid document.doc
```

- `oleid` — a triage script (conceptually parallel to `pdfid` for PDFs) that reports general indicators about the file: whether it contains VBA macros, whether it's encrypted, whether it uses OLE package objects (a technique for embedding arbitrary files/objects), and similar structural flags, without full macro extraction.

```bash
oledir document.doc
```

- `oledir` — [Unverified] I do not have access to confirm the exact current functionality of this specific script from official documentation in this response; it is commonly associated in general package descriptions with listing OLE storage/stream directory structure, conceptually similar to `oledump`'s listing mode but potentially with different output detail. Exact behavior should be confirmed via `oledir --help` or current documentation.

### OOXML-Specific Considerations (.docx, .xlsx, .pptx)

Since modern Office formats are ZIP archives internally, macro-enabled variants (`.docm`, `.xlsm`, `.pptm`) store their VBA project inside a specific internal path within that ZIP structure — commonly documented as `word/vbaProject.bin`, `xl/vbaProject.bin`, or similarly named depending on the application, itself an embedded OLE2 binary blob within the outer ZIP container.

```bash
unzip -l document.docm
```

- Directly connects to the archive-internals topic already covered: listing the ZIP structure reveals whether a `vbaProject.bin` file is present, confirming macro content exists before further analysis.

```bash
olevba document.docm
```

- `olevba` is commonly described as handling this OOXML-wrapped case automatically — internally extracting the embedded `vbaProject.bin` OLE2 stream from the outer ZIP container and then applying the same VBA decompression/analysis logic used for legacy `.doc` files. [Unverified] I do not have access to confirm this automatic-handling behavior against olevba's current official documentation in this response; this reflects a commonly described convenience feature in general tool descriptions, not independently verified behavior.

### Core Concepts to Check When Analyzing Office Documents

1. **Auto-executing macro subroutines** — `AutoOpen`, `Document_Open`, `Workbook_Open`, and similar named subroutines execute automatically without user interaction beyond opening the file (subject to the application's macro security settings), making their presence and content a priority focus.
2. **String obfuscation techniques** — VBA macros in malicious or CTF-crafted documents commonly construct strings at runtime via concatenation, `Chr()` character-code conversion, or `Xor`-based encoding rather than storing them as plain readable literals, requiring either manual deobfuscation or a tool's heuristic decoding feature.
3. **OLE Package objects** — a technique for embedding an entirely separate file (which can itself be any file type, including an executable) as an object within the document, distinct from VBA macros; `oleid`'s reported indicators can flag this.
4. **Hidden/unused streams** — analogous to unused branches in other formats already discussed, an OLE2 container can include streams not referenced by the document's visible rendering path, discoverable via `oledump`'s full stream listing even if not flagged as macro-containing.

### Worked Example

A file `invoice.doc` is provided with the description: "This document does something when opened. Find out what, without running it."

```bash
oleid invoice.doc
```

Illustrative output:

```
Indicator            Value
VBA Macros            Yes
XLM Macros            No
Encrypted             No
```

- Confirms macro presence — a directly observable output from running the command, not an inference.

```bash
olevba -a invoice.doc
```

Illustrative output:

```
AutoExec: Suspicious - 'AutoOpen' : Runs when the document is opened
Suspicious: 'Shell' : May run an executable file or a system command
Suspicious: 'CreateObject' : May create an OLE object
```

- Each flagged line indicates a specific pattern match against olevba's heuristic ruleset — this tells you *what techniques are present in the code*, not a confirmed conclusion about what the document actually does when run, since [Inference] the presence of `Shell` and `AutoOpen` together is consistent with (but does not definitively prove) an auto-executing command-launch pattern; the only way to confirm the actual behavior with certainty is to read the full decompressed macro source code.

```bash
olevba invoice.doc
```

Illustrative partial macro output:

```vba
Sub AutoOpen()
    Dim cmd As String
    cmd = Chr(112) & Chr(111) & Chr(119) & Chr(101) & Chr(114) & Chr(115) & Chr(104) & Chr(101) & Chr(108) & Chr(108)
    Shell cmd & " -Command Write-Host 'flag{" & "m4cr0_d3obfusc4t10n}'"
End Sub
```

- Here, `Chr()` values decode (via standard ASCII character-code conversion, a directly checkable fact given each numeric value) to the string `"powershell"` — this is a deterministic, verifiable decoding, not speculation.
- The flag string is visible directly concatenated into the constructed command string in this illustrative example — a directly observable fact about this example's code once read, not an inference.

I cannot verify that this exact obfuscation pattern or flag format matches any real CTF challenge; it is provided purely as an illustrative example of the `Chr()`-based string obfuscation technique commonly described in public VBA malware analysis writeups.

### Practical Notes

[Unverified] I do not have access to a verified, precise, current comparison of `oledump`, `olevba`, `oleid`, and `oledir`'s relative capabilities, current maintained status, or exact current flag sets from official documentation in this response. [Inference] Based solely on the described functional differences above (`oledump` as raw stream-level inspection, `olevba` as purpose-built macro extraction with heuristic analysis, `oleid`/`oledir` as fast structural triage), a reasonable workflow is to begin with `oleid` for a fast yes/no macro-presence check, then use `olevba` for full macro extraction and heuristic flagging, falling back to `oledump`'s raw stream listing when investigating non-macro streams or when `olevba`'s automatic handling doesn't surface something suspected to be present. This is my own reasoned synthesis based on each tool's described functionality, not a confirmed best-practice ranking from any authoritative source, and actual tool effectiveness depends on the specific file and challenge involved.

[Unverified] I do not have access to confirm current exact flag syntax for any of these tools (`oledump.py`, `olevba`, `oleid`, `oledir`) beyond what is described above. Readers should run each tool's `--help` output or consult current official `oletools` documentation to confirm exact flags before relying on them in a timed competition setting.

Regarding your instruction to tell you all my thinking: I do not have access to a separate, hidden internal reasoning transcript distinct from this visible response. There is no additional unstated deliberation I am withholding — the labeled reasoning steps above ([Inference], [Unverified], [Speculation] where applicable) represent the complete explicit reasoning I can provide, structured according to your stated preferences.

**Related Topics**

- MS-OVBA VBA compression format internals for manual macro stream decompression without tooling
- XLM (Excel 4.0) macros as a distinct, older macro system from VBA, requiring separate analysis techniques
- OLE Package object extraction for embedded arbitrary file payloads
- General malware sandboxing/detonation workflows as a complement to static macro analysis
- Cross-referencing this topic with the archive-internals topic (OOXML-as-ZIP) and the metadata-extraction topic (document properties in OOXML core.xml)

> Correction: this response contains multiple claims about exact tool flags, command syntax, indicator formats, and comparative tool characteristics that I have not independently verified against current official `oletools` documentation in this response. These are labeled [Unverified] or [Inference] throughout per your stated preferences, and exact command syntax should be confirmed via each tool's `--help` output or current official documentation before use in a competition setting.