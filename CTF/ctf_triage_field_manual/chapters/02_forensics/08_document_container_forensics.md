## Document Container Forensics

### Overview

Document container challenges exploit the fact that modern office and PDF formats are themselves archives or structured containers with hidden layers — embedded objects, revision history, macros, and metadata that survive well past what's visible on screen. The flag typically lives in an embedded stream, a redaction that was only visual (not structural), a macro payload, or leftover data from a "Save As" that didn't fully purge prior content.

### File/Artifact Identification

**Key Points**
- Modern Office formats (`.docx`, `.xlsx`, `.pptx`) are ZIP containers — Archive Recovery skills apply directly once identified.
- Legacy Office formats (`.doc`, `.xls`, `.ppt`) use the OLE2/Compound File Binary Format (CFBF), a completely different container structure.
- PDF is neither ZIP nor OLE2 — it's a plaintext-structured format with its own object/stream model.

**Signature table**

| Format | Magic Bytes | Container Type | Notes |
|---|---|---|---|
| DOCX/XLSX/PPTX | `50 4B 03 04` | ZIP (OOXML) | Same as any ZIP; `file` reports "Microsoft Word/Excel 2007+" |
| DOC/XLS/PPT | `D0 CF 11 E0 A1 B1 1A E1` | OLE2/CFBF | Compound binary, FAT-like internal structure |
| PDF | `25 50 44 46 2D` (`%PDF-`) | Custom object/stream | Version in header e.g. `%PDF-1.7` |
| RTF | `7B 5C 72 74 66 31` (`{\rtf1`) | Plaintext-ish, custom | Can embed OLE objects |
| ODF (ODT/ODS/ODP) | `50 4B 03 04` | ZIP | OpenDocument, mimetype file identifies subtype |

**Command cheatsheet**
```bash
file document.docx
unzip -l document.docx              # OOXML: list internal parts
python3 -c "import olefile; print(olefile.OleFileIO('doc.doc').listdir())"   # OLE2 stream listing
pdfinfo document.pdf                # PDF metadata/version summary
qpdf --check document.pdf           # PDF structural validation
```

### Decision Tree

```mermaid
flowchart TD
    A[Document file provided] --> B{Magic bytes identify container type}
    B -- PK.. ZIP sig --> C[OOXML/ODF: unzip and inspect XML parts]
    B -- D0CF11E0 OLE2 sig --> D[Legacy binary: use olefile/oletools]
    B -- %PDF- --> E[PDF: inspect object structure]
    B -- RTF sig --> F[RTF: grep for embedded \object / OLE hex blobs]

    C --> G{docProps/core.xml or app.xml has suspicious metadata?}
    G -- Yes --> H[Extract author/revision/company fields]
    G -- No --> I{word/embeddings or xl/embeddings folder present?}
    I -- Yes --> J[Extract embedded files directly]
    I -- No --> K{Macros present? vbaProject.bin in xl/word folder}
    K -- Yes --> L[oletools olevba analysis]
    K -- No --> M[Check word/media for images with own steg potential]

    D --> N{oleobj/olevba finds embedded objects or macros?}
    N -- Yes --> O[Extract and recurse into embedded format]
    N -- No --> P[Check OLE streams for SummaryInformation/leftover deleted content]

    E --> Q{pdfinfo/qpdf shows incremental updates - multiple xref sections?}
    Q -- Yes --> R[Extract prior revisions: earlier object versions may hold unredacted content]
    Q -- No --> S{Embedded files/attachments present?}
    S -- Yes --> T[pdfdetach to extract]
    S -- No --> U{JavaScript or forms present?}
    U -- Yes --> V[peepdf/pdf-parser for embedded JS/actions]
    U -- No --> W[Check for visual-only redaction: extract text layer under black boxes]
```

### Investigative Question Sequence

1. **Is this OOXML (ZIP-based) or legacy OLE2 binary?** — Determines the entire toolchain: `unzip`+XML parsing vs. `olefile`/`oletools`.
2. **What does the document metadata (core properties, app properties) reveal?** — Author, company, last-saved application, and total edit time are often overlooked but visible without any extraction effort.
3. **Are there embedded objects or attachments?** — OOXML: check `word/embeddings/`, `xl/embeddings/`; PDF: `pdfdetach -list`.
4. **Does the document contain macros (VBA)?** — A macro payload may construct or reveal the flag at "runtime" without ever storing it in plaintext.
5. **For PDFs: is there more than one xref table/incremental update?** — Redactions applied by adding a black box on top of text (rather than removing the underlying text object) leave the original content in an earlier revision, still parseable.
6. **Is the "redacted" area actually removed from the content stream, or just visually covered?** — The single most common document forensics trap in CTFs.
7. **Are there tracked changes, comments, or speaker notes retained but hidden from the default view?** — PPTX speaker notes and DOCX tracked-changes/comments XML persist independently of the visible rendering.

### Tool-and-Command Cheatsheet

**Key Points**

*OOXML (DOCX/XLSX/PPTX) — ZIP-based inspection*
```bash
unzip -l document.docx
unzip document.docx -d extracted/
cat extracted/docProps/core.xml           # author, dates, revision count
cat extracted/docProps/app.xml            # application, edit time, company
ls extracted/word/embeddings/             # embedded OLE/other files
ls extracted/word/media/                  # embedded images
cat extracted/word/vbaProject.bin 2>/dev/null | file -   # macro presence check

# PPTX speaker notes (often skipped by viewers)
ls extracted/ppt/notesSlides/

# DOCX tracked changes / comments
cat extracted/word/comments.xml 2>/dev/null
grep -o '<w:ins[^>]*>' extracted/word/document.xml   # inserted-text tracked changes
```

*OLE2/Legacy binary formats*
```bash
python3 -c "
import olefile
ole = olefile.OleFileIO('doc.doc')
print(ole.listdir())
print(ole.get_metadata().author, ole.get_metadata().last_saved_by)
"

# oletools suite
olevba doc.doc                    # extract and analyze VBA macros
oleobj doc.doc                    # extract embedded OLE objects
oledump.py doc.doc                # stream-by-stream inspection with indicators
```

*PDF inspection and extraction*
```bash
pdfinfo document.pdf                       # version, page count, metadata summary
exiftool document.pdf                      # full metadata dump, often more thorough
qpdf --check document.pdf                  # structural integrity, xref count
qpdf --qdf --object-streams=disable in.pdf out.pdf   # decompress to readable object syntax
pdfdetach -list document.pdf               # list embedded attachments
pdfdetach -saveall document.pdf            # extract all attachments
pdftotext -layout document.pdf out.txt     # text layer extraction (bypasses visual redaction)
python3 -c "
import pikepdf
pdf = pikepdf.open('document.pdf')
print(pdf.docinfo)
"

# Incremental update / revision history extraction
qpdf --show-xref document.pdf              # reveals multiple xref sections = revision history
strings document.pdf | grep -c "%%EOF"     # count of EOF markers = number of incremental saves

# JavaScript/action inspection
peepdf -i document.pdf
pdf-parser.py --search /JavaScript document.pdf
```

### Visual-Only Redaction Recovery Branch

**Key Points**
- True redaction removes the underlying content object entirely; **fake redaction** merely draws an opaque shape on top, leaving the original text/image object fully intact and extractable.

```mermaid
flowchart TD
    A[Redacted region visible in document] --> B{pdftotext -layout still shows the hidden text?}
    B -- Yes, text present in extraction --> C[Confirmed fake redaction: text object never removed]
    B -- No, text genuinely absent --> D{Multiple EOF markers / incremental updates present?}
    D -- Yes --> E[Extract prior revision via qpdf/manual xref walk: unredacted version may be an earlier save]
    D -- No --> F{Redaction is an image overlay, not text?}
    F -- Yes --> G[Extract layered images separately: pdfimages, check z-order/stacking]
    F -- No --> H[Check document metadata/thumbnail cache for pre-redaction preview]
```

```bash
pdftotext -layout redacted.pdf - | grep -i "context_near_redaction"
pdfimages -all redacted.pdf images/          # extract every image layer, including ones under overlays
qpdf redacted.pdf --pages . 1 -- earlier_only.pdf   # isolate specific page/revision for inspection
```

For OOXML equivalents: a "redacted" DOCX often just has white-on-white text or a covering shape — extract raw `word/document.xml` and read the actual `<w:t>` text runs directly, bypassing any rendering.

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Trusting the visible rendering entirely**: the single biggest trap in this category — always extract the raw text/XML layer independent of how the document *looks* when opened normally.
- **Ignoring thumbnail/preview caches**: both OOXML and PDF can retain a cached thumbnail image (`docProps/thumbnail.jpeg` in OOXML) generated *before* a later redaction or edit — this can visually leak content the final version hides.
- **Assuming one `%%EOF` means one version**: PDFs support incremental updates where each save appends new objects and a new xref table without removing old ones — a naive parser (and even some viewers) may only show the *latest* state while the original remains fully present in the file bytes.
- **Overlooking `docProps/app.xml`'s edit-time and revision-count fields**: these numeric fields can hint at extensive editing history even when `core.xml` metadata looks clean, suggesting deeper embedded revision data is worth searching for.
- **Missing macros because the file "looks" too simple to have any**: always run `olevba`/check for `vbaProject.bin` regardless of visual complexity — a single-line macro can be enough to construct a flag string dynamically.
- **Forgetting speaker notes and comments as a distinct extraction target**: these are stored in entirely separate XML parts from the main content and are trivially missed if only `document.xml`/`slideN.xml` are inspected.
- **Password-protected documents treated as unsolvable**: office "password to open" (encryption) differs from "password to modify" (weaker, sometimes bypassable by editing the protection flag directly in the XML/OLE structure without cracking anything).

### Getting Unstuck Checklist

- Extract the raw XML (OOXML) or raw streams (OLE2) and grep everything — `grep -r "flag{" extracted/` catches content no renderer would ever surface.
- Check every metadata field explicitly: `exiftool` output is often more complete than format-specific tools and surfaces custom/non-standard properties authors forget to strip.
- For PDFs, always check for more than one revision via `qpdf --show-xref` or by counting `%%EOF` markers — don't assume the file is single-revision without checking.
- Run `pdfimages -all` even if the visible document appears text-only — hidden or off-canvas images are easy to miss visually but trivial to extract.
- If `olevba` reports macros but output looks obfuscated, look specifically for string-building patterns (`Chr()`, string concatenation, `Xor`) — CTF macros frequently construct the flag character-by-character to defeat simple static string search.
- Compare file size to expected content volume — a suspiciously large DOCX/PDF for its apparent visible content suggests substantial embedded or residual data worth full extraction.
- If a document is corrupted/won't open in its native application, extract with the container tools anyway (`unzip`, `olefile`, `qpdf --check`) — partial structural damage often still permits full content extraction at the container level.

**Related Topics**
- Forensics — Archive and Compressed File Recovery
- Forensics — Metadata Extraction and EXIF Analysis
- Steganography — Whitespace and Text-Layer Steganography
- Steganography — Image LSB Steganography (for embedded media analysis)
- Reverse Engineering — Macro/Script Deobfuscation