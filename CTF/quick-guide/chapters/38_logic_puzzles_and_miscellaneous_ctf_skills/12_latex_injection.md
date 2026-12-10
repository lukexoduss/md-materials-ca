## LaTeX Injection

### Underlying Concept

LaTeX is a document typesetting system that compiles plaintext source containing markup commands into formatted output (typically PDF). Because LaTeX source is processed by a Turing-complete macro engine capable of executing external commands under certain configurations, applications that let users submit text later compiled into a LaTeX document create an injection surface analogous to template injection or code injection in other languages. The vulnerability class exists because LaTeX commands (beginning with `\`) are interpreted as instructions by the compiler (`pdflatex`, `xelatex`, etc.), not as inert text, so unsanitized user input embedded into a `.tex` file can alter compilation behavior.

### What the Challenge Looks Like

CTF challenges in this category typically present:

- A web service that accepts user text (a "resume builder," "certificate generator," "report generator," etc.) and compiles it into a PDF using a LaTeX engine on the backend.
- A challenge goal of achieving local file read (reading `flag.txt` from the server filesystem and embedding its contents into the rendered PDF) or, in less restricted configurations, command execution.
- Source code provided showing how user input is concatenated into a `.tex` template, useful for identifying exactly where injection is possible.

### How to Recognize It

Indicators include:

- Any feature converting user-supplied text into a PDF or other typeset document.
- Backend code invoking `pdflatex`, `xelatex`, `lualatex`, or a LaTeX library/wrapper on user-controlled input.
- Provided source showing string concatenation or naive templating (e.g., inserting user input directly into a `\begin{document} ... \end{document}` block) without escaping special LaTeX characters (`\`, `{`, `}`, `$`, `%`, `#`, `&`, `_`, `^`).
- Challenge hints referencing "PDF," "certificate," "resume," "\input," or "shell-escape."

### Tools and Techniques

- **Manual payload crafting** — the core skill is knowledge of LaTeX commands with file-read or execution side effects, rather than an automated scanner.
- **`pdflatex` / `xelatex` (local testing)** — compiling candidate payloads locally against a similar template to observe behavior before submitting to the remote challenge, since local iteration is faster and avoids unnecessary requests to the target.
- **`\input{}` and `\include{}`** — LaTeX commands that read and typeset the contents of another file, usable to read arbitrary files on the compiling server if the compiler process has filesystem permission to access them.
- **`\write18{}`** — a LaTeX primitive that, when the compiler is invoked with the `--shell-escape` flag, executes an arbitrary shell command. This is [Inference] the most direct code-execution primitive in LaTeX injection, but it only functions if the target compiler was invoked with `--shell-escape` enabled — [Unverified] whether any specific challenge enables this without inspecting that challenge's compilation configuration directly.
- **`pdftotext` / `strings`** — for inspecting resulting PDF output after a payload is compiled, to extract text content (e.g., a flag embedded via `\input`) that may not be selectable/copyable in a rendered PDF viewer.
- **`unzip` (for PDF internals in rare cases)** — not standard, since PDF is not a ZIP-based format like OOXML, but examining raw PDF object streams with a text editor or `pdf-parser` can reveal embedded content the renderer displays unusually.

### Why It Works at a Low Level

- LaTeX source is compiled, not merely rendered — the compiler executes a macro-expansion process where commands can trigger filesystem I/O (`\input`, `\include`, `\openin`) or, with shell-escape enabled, process execution (`\write18`). This mirrors the general "template injection" pattern seen in other server-side templating engines (e.g., Jinja2 SSTI), where user data crosses from the "data" plane into the "code" plane of an interpreter.
- `\input{/etc/passwd}` or `\input{flag.txt}` works because the LaTeX compiler, when it encounters `\input`, opens the specified path relative to its working directory (or as an absolute path) and typesets its contents as if they were part of the document source — this is [Inference] intended for splitting large documents across multiple files, not for arbitrary file inclusion, but the compiler does not distinguish "intended" from "attacker-supplied" paths.
- Read primitives like `\input` succeed even without shell-escape because they rely only on LaTeX's own file-reading capability, which is enabled by default — this is why file-read is generally an easier target than full command execution in these challenges.
- `\write18{}`-based command execution requires the compiler process itself to have been launched with the `--shell-escape` (or `-shell-escape`) flag, because this flag explicitly grants the LaTeX macro engine permission to invoke the underlying OS shell — a permission disabled by default in most distributions specifically because of this risk. [Unverified]: exact default configurations vary by distribution and LaTeX distribution (TeX Live vs MiKTeX vs others), and this response cannot confirm current defaults for any specific version without checking that version's documentation directly.

### Worked Example Pattern

A vulnerable backend template (illustrative):

```latex
\documentclass{article}
\begin{document}
Name: USER_INPUT_HERE
\end{document}
```

If `USER_INPUT_HERE` is substituted directly with unescaped user input, a payload such as:

```latex
\input{/flag.txt}
```

submitted as the "name" field produces a compiled `.tex` file where LaTeX attempts to read and typeset the contents of `/flag.txt` into the output PDF.

Step-by-step recognition/exploitation pattern:

1. Identify the feature that compiles user input into a PDF or other document.
2. Test with a benign LaTeX command (e.g., `\today` or `\LaTeX{}`) to confirm the input is passed through uninterpreted to a real LaTeX compiler rather than being escaped or stripped.
3. If confirmed, attempt a file-read payload such as `\input{flag.txt}` or `\input{/etc/passwd}`, adjusting the path based on any provided source code or filesystem hints.
4. Download and inspect the resulting PDF with `pdftotext output.pdf -` to extract the flag text, since it may render awkwardly or be visually truncated in a standard PDF viewer.
5. If file-read alone does not yield the flag, and challenge context suggests command execution is the intended path (e.g., hints about `shell-escape`), attempt a `\write18{}`-based payload such as `\write18{cat flag.txt > leaked.tex}` followed by re-including the output file, though I cannot verify this specific technique will succeed against any given challenge's compiler configuration.

**Key Points**

- LaTeX injection is fundamentally a template-injection vulnerability class: user data crosses from "content" into "compiler-interpreted code."
- File-read via `\input`/`\include` is generally the lower-barrier attack, since it requires no special compiler flags.
- Command execution via `\write18{}` [Inference] requires `--shell-escape` to be enabled on the compiling process — I cannot verify this is present or absent in any specific challenge without direct inspection of that challenge's setup.
- Extracting flags from resulting PDFs may require text-extraction tools (`pdftotext`) rather than visual inspection, since injected content can render with unexpected formatting or overflow.
- I do not have access to information confirming current default `--shell-escape` policy across all TeX distributions; this should be verified against the specific distribution's documentation if relevant to a real challenge or system.

### Diagram: LaTeX Injection Flow (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300">
\<style\>
.box { fill: #f4f4f4; stroke: #333; stroke-width: 1.5; }
.txt { font-family: monospace; font-size: 13px; fill: #111; }
.lbl { font-family: monospace; font-size: 11px; fill: #555; }
.arrow { stroke: #333; stroke-width: 1.5; marker-end: url(#arrowhead3); fill: none; }
\</style\>
<text x="410" y="20" text-anchor="middle" class="txt" font-weight="bold">LaTeX Injection Flow (svg_diagram)</text>
<rect x="20" y="60" width="170" height="55" class="box" />
<text x="105" y="85" text-anchor="middle" class="txt">User submits</text>
<text x="105" y="101" text-anchor="middle" class="lbl">\input{flag.txt}</text>
<path class="arrow" d="M190,87 H270" />
<rect x="270" y="60" width="170" height="55" class="box" />
<text x="355" y="85" text-anchor="middle" class="txt">Server embeds</text>
<text x="355" y="101" text-anchor="middle" class="lbl">input into .tex source</text>
<path class="arrow" d="M440,87 H520" />
<rect x="520" y="60" width="170" height="55" class="box" />
<text x="605" y="85" text-anchor="middle" class="txt">pdflatex compiles</text>
<text x="605" y="101" text-anchor="middle" class="lbl">macro engine runs</text>
<path class="arrow" d="M605,115 V180" />
<rect x="440" y="180" width="170" height="55" class="box" />
<text x="525" y="205" text-anchor="middle" class="txt">\input reads file</text>
<text x="525" y="221" text-anchor="middle" class="lbl">from server filesystem</text>
<path class="arrow" d="M440,207 H270" />
<rect x="80" y="180" width="190" height="55" class="box" />
<text x="175" y="205" text-anchor="middle" class="txt">Flag typeset into</text>
<text x="175" y="221" text-anchor="middle" class="lbl">output PDF (extract via pdftotext)</text>
</svg>

**Related Topics**

- Server-Side Template Injection (SSTI) in web frameworks (Jinja2, Twig, FreeMarker) as a conceptually related "data becomes code" pattern
- PDF format internals and text-extraction tooling (`pdftotext`, `pdf-parser`)
- File inclusion vulnerabilities more broadly (LFI/RFI) as a comparison point for the file-read primitive
- Sandbox/jail escape techniques, relevant if a challenge restricts the compiling environment
- Document-based exploitation chains (macro injection, CSV/DDE injection) as adjacent "generated document" attack surfaces

**Next Steps**

- [Inference] A reasonable follow-on topic is Server-Side Template Injection (SSTI) in general-purpose web templating engines, since it generalizes the same code/data confusion principle beyond LaTeX specifically. I cannot verify this is the intended next topic in your sequence without confirmation from you.