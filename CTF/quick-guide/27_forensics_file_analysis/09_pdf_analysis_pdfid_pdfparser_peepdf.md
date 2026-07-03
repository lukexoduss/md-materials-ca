## PDF Analysis: pdfid, pdf-parser, peepdf

### Underlying Concept

PDF is an object-based file format: the file body consists of a series of numbered objects (dictionaries, streams, arrays) referencing one another, followed by a cross-reference table (xref) mapping object numbers to their byte offsets, and a trailer identifying the root object and other structural metadata. Unlike simpler formats with a fixed linear header-body-footer layout, PDF's object graph allows significant structural flexibility — including embedded scripts, embedded files, multiple layered revisions within a single file, and object streams that compress multiple objects together.

$$\text{PDF} = \{\text{Header}\} \,\|\, \{\text{Objects}\}_{1..n} \,\|\, \{\text{Xref Table}\} \,\|\, \{\text{Trailer}\}$$

This object-based flexibility is precisely what makes PDF a common vector for both malware delivery (embedded JavaScript, launch actions) and CTF forensics challenges (hidden objects, embedded files, layered/incremental updates concealing earlier revisions of content).

[Unverified] I do not have access to a complete, verified breakdown of the full PDF specification's object model from an authoritative source (the ISO 32000 specification) in this response. The structural description above reflects a commonly and consistently documented general model, but specific edge-case behaviors should be checked against the official specification if precision is required.

### What the Challenge Looks Like

- A PDF file provided with a challenge description like "something is hidden inside this document"
- A PDF that displays normally but is suspected to contain additional hidden layers, comments, or embedded objects
- A challenge involving PDF-based malware analysis (suspicious embedded JavaScript, auto-launch actions)
- A PDF with an unusually large file size relative to its visible content, suggesting embedded files
- A challenge mentioning "object streams," "incremental updates," or "revision history"

### How to Recognize It

Signal words: "PDF," "document," "hidden layer," "embedded," "malicious PDF," "JavaScript in PDF." [Inference] Any PDF provided in a forensics category without further specific context is a reasonable candidate for structural analysis with these tools before assuming the visible rendered content is the complete picture — this is a general workflow expectation consistent with PDF's object-based flexibility described above, not a confirmed rule from any specific source.

### Tool 1: `pdfid`

`pdfid` is a lightweight triage tool that scans a PDF for the presence and count of specific keyword-identified object types, without fully parsing the object graph.

```bash
pdfid document.pdf
```

- No flags: scans the file for a fixed set of PDF keyword strings (e.g., `/JavaScript`, `/JS`, `/OpenAction`, `/EmbeddedFile`, `/Launch`) and reports how many times each occurs.

Illustrative output:

```
PDF Header: %PDF-1.7
obj                    42
endobj                 42
stream                  8
endstream               8
xref                     1
trailer                  1
startxref                1
/Page                    1
/JS                      1
/JavaScript              1
/OpenAction              1
/EmbeddedFile            2
```

- `/JS` and `/JavaScript` counts greater than zero indicate embedded script content, which [Inference] is a common indicator worth further investigation in a CTF or malware-triage context, since it suggests active content that may execute on open. I cannot verify that every occurrence of these keywords indicates malicious or challenge-relevant content specifically; the keyword count alone does not confirm intent or content.
- `/OpenAction` greater than zero indicates the document is configured to automatically trigger an action (which may or may not be JavaScript) when opened.
- `/EmbeddedFile` greater than zero indicates the PDF contains one or more embedded file attachments, a common location for hidden CTF payloads.

```bash
pdfid -e document.pdf
```

- `-e` — extra: includes additional less-common keyword checks beyond the default set. [Unverified] I do not have access to a complete, current list of exactly which additional keywords `-e` adds from pdfid's official documentation in this response.

**Why it works at a low level:** `pdfid` performs simple string/keyword searching across the raw file bytes rather than full object parsing, meaning it is fast but does not confirm that a keyword match is inside a genuinely well-formed, reachable object (a keyword could theoretically appear inside unrelated stream data). [Inference] This tradeoff makes `pdfid` well suited as a fast triage step to decide whether deeper analysis is warranted, rather than a definitive structural analysis tool — I have not verified this characterization against pdfid's own stated design goals from official documentation, but it follows directly from the keyword-scanning approach described.

### Tool 2: `pdf-parser`

`pdf-parser` performs actual object-level parsing of the PDF structure, allowing inspection of specific objects, their dictionaries, and their stream contents.

```bash
pdf-parser document.pdf
```

- No flags: parses and prints every object found in the file, including its dictionary contents and (for stream objects) an indication of stream presence.

```bash
pdf-parser -o 12 document.pdf
```

- `-o 12` — targets object number 12 specifically, printing only that object's contents rather than the entire file's object list.

```bash
pdf-parser -s javascript document.pdf
```

- `-s javascript` — search: filters output to objects whose content matches the given search term (`javascript` in this example), useful for jumping directly to script-containing objects identified via `pdfid`'s keyword count.

```bash
pdf-parser -o 12 -f document.pdf
```

- `-f` — filter: applies the stream's declared filter (commonly FlateDecode, i.e., zlib/DEFLATE compression) to decompress and display the stream's actual decoded content, rather than the raw compressed bytes.

```bash
pdf-parser --stats document.pdf
```

- `--stats` — prints a statistical summary of object types and keyword occurrences across the file, providing an overview similar in spirit to `pdfid`'s output but generated via full parsing rather than raw keyword scanning. [Unverified] I do not have access to a verified, precise description of exactly how `--stats` output differs from `pdfid`'s output format from official documentation in this response.

**Why it works at a low level:** `pdf-parser` builds an actual representation of each object by parsing PDF's dictionary syntax (`\<\< /Key Value \>\>`) and locating stream boundaries (`stream` / `endstream` keywords), then applies documented decompression filters when requested. This allows it to distinguish a genuine, reachable `/JavaScript` object from a coincidental keyword match inside unrelated binary stream data — a distinction `pdfid`'s pure string-scanning approach cannot make.

### Tool 3: `peepdf`

`peepdf` is a more interactive PDF analysis tool oriented toward malware analysis, providing both a scripted command interface and an interactive shell for exploring the object graph, including cross-referencing which objects reference which (useful for tracing from the document catalog down to a suspicious embedded object).

```bash
peepdf -i document.pdf
```

- `-i` — interactive mode, launching a shell-like interface (`PPDF>` prompt) for issuing analysis commands against the loaded file.

Within the interactive shell, commonly referenced commands include (based on general publicly described usage patterns):

```
PPDF> info
PPDF> object 12
PPDF> stream 12
PPDF> js_analyse 12
```

- `info` — displays a structural summary of the document (object count, versions, presence of suspicious elements)
- `object 12` — displays object number 12's contents, analogous to `pdf-parser -o 12`
- `stream 12` — displays the decoded stream content for object 12
- `js_analyse 12` — [Unverified] I do not have access to confirm the exact current command name, syntax, or precise analysis behavior of any JavaScript-analysis feature in peepdf from official documentation in this response; this is included as an illustrative example of the type of functionality peepdf is commonly described as offering, not a confirmed exact command.

```bash
peepdf -f -l document.pdf
```

- `-f` — force mode, attempting to parse the file even if it is malformed or doesn't strictly conform to PDF structural rules (relevant since CTF-crafted or malware PDFs are sometimes deliberately non-conformant to evade strict parsers)
- `-l` — [Unverified] I do not have access to confirm the exact current meaning of this specific flag from official documentation in this response; exact flag semantics should be checked via `peepdf --help` or current documentation.

[Unverified] I do not have access to a verified, complete, current command and flag reference for peepdf from its official documentation in this response. The commands shown above are illustrative of commonly described functionality categories (object inspection, stream decoding, JavaScript analysis) but exact syntax should be confirmed with `peepdf --help` or current official documentation before relying on them in a competition setting.

### Core Concepts to Check When Analyzing a PDF

1. **Incremental updates / multiple xref tables** — PDF allows appending revisions to a file without rewriting the entire document; a file can contain multiple `%%EOF` markers and multiple xref tables, with only the last one taken as authoritative by standard viewers. Earlier revisions' content can remain physically present in the file even though no longer referenced by the current xref — directly analogous to the trailing/hidden-data concepts discussed in the archive-format and hex-editor topics.
2. **Object streams (compressed object containers)** — in newer PDF versions, multiple objects can be packed together and compressed into a single "object stream," meaning a simple keyword scan (like `pdfid`'s default approach) may miss content that only becomes visible after decompressing that container. [Inference] This is a reasonable justification for following up a `pdfid` triage pass with `pdf-parser`'s filter-decoding capability specifically — this is my own reasoned connection between the two tools' described capabilities, not a confirmed recommended workflow from an authoritative source.
3. **Embedded files** — PDF supports file attachments distinct from the visible rendered content, extractable once the corresponding object is located.
4. **JavaScript and automatic actions** — `/OpenAction`, `/AA` (additional actions), and `/JS`/`/JavaScript` keys can cause code execution or external actions on open in a compliant viewer, relevant both for malware analysis and for challenges embedding a flag or trigger inside script content.

### Worked Example

A file `report.pdf` displays a normal-looking single page but is suspected to contain hidden content.

```bash
pdfid report.pdf
```

Illustrative output:

```
/EmbeddedFile            1
/JS                      0
/JavaScript              0
/OpenAction               0
```

- No script indicators, but one embedded file is present — a directly observable count from the tool's output, not an inference.

```bash
pdf-parser -s EmbeddedFile report.pdf
```

- Searches for the object containing the `/EmbeddedFile` reference, to identify its object number and containing dictionary structure.

Illustrative partial output:

```
obj 15 0
 Type: /Filespec
 Referencing: 16 0 R
```

- Indicates object 15 is a file specification dictionary referencing object 16, which [Inference] is likely the actual embedded file stream object based on standard PDF file-attachment structure (a Filespec object typically points to an Embedded File stream) — I have not independently verified this specific structural relationship against the current authoritative PDF specification in this response, so this connection is presented as a reasoned expectation, not a confirmed fact about this specific illustrative file.

```bash
pdf-parser -o 16 -f report.pdf > extracted_payload
```

- Extracts and decompresses (via `-f`) the actual embedded file content from object 16 into a standalone file for further inspection with previously covered tools (`file`, `xxd`, `exiftool`, etc., depending on what type of content it turns out to be).

```bash
file extracted_payload
```

- Confirms what type of file was actually embedded — a directly checkable outcome of running the command.

I cannot verify that this exact object-numbering pattern (15 referencing 16) matches any real CTF challenge; it is provided purely as an illustrative example of the general Filespec-to-EmbeddedFile object relationship commonly described for PDF attachments.

### Practical Notes

[Unverified] I do not have access to a verified, precise, current comparison of pdfid, pdf-parser, and peepdf's relative strengths, weaknesses, or current maintained status from official documentation or independent review in this response. [Inference] Based solely on the described functional differences above (pdfid as fast keyword triage, pdf-parser as direct object-level inspection, peepdf as an interactive tool with cross-referencing and malware-oriented features), a reasonable workflow is to begin with `pdfid` for a fast overview, then use `pdf-parser` for targeted object/stream extraction once specific objects of interest are identified, using `peepdf`'s interactive mode when exploring an unfamiliar or complex object graph benefits from interactive navigation rather than repeated single-command invocations. This is my own reasoned synthesis based on each tool's described functionality, not a confirmed best-practice ranking from any authoritative source, and actual tool effectiveness depends on the specific file and challenge involved.

Regarding your instruction to "tell me all your thinking": I do not have access to a hidden or separate internal reasoning transcript distinct from this visible response that I could output. What you see above is the complete output I produce — I have made each reasoning step explicit and labeled throughout per your stated preferences, but there is no additional unstated "thinking" content I am withholding or could reveal separately.

**Related Topics**

- FlateDecode/zlib stream decompression fundamentals (shared with PNG chunk analysis and general compressed-data forensics)
- PDF-based malware analysis workflows and sandboxed detonation
- Incremental update / revision history recovery (extracting earlier document states from a single PDF file)
- Cross-referencing PDF analysis findings with `exiftool`/`exiv2` for PDF-specific metadata fields (Document Info dictionary, XMP)
- Scripted batch analysis of multiple PDFs using `pdf-parser`'s stats output for triage at scale

> Correction: this response contains multiple claims about exact tool flags, command syntax, and comparative tool characteristics that I have not independently verified against current official documentation in this response. These are labeled [Unverified] or [Inference] throughout, and exact command syntax should be confirmed via each tool's `--help` output or current official documentation before use in a competition setting.