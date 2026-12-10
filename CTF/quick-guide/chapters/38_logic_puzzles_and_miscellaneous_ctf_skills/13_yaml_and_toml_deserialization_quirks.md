## YAML and TOML Deserialization Quirks

### Underlying Concept

Deserialization is the process of converting a serialized data format (a text or binary representation) back into in-memory objects or data structures within a programming language. YAML and TOML are both human-readable configuration/data formats, but their parsers differ substantially in feature scope and, historically, in security posture. The vulnerability class arises when a parser's deserialization behavior does more than construct plain data (strings, numbers, lists, maps) — specifically, when it can be directed to instantiate arbitrary language-native objects, invoke constructors, or trigger side effects during parsing. This is [Inference] a general pattern in deserialization vulnerabilities across many formats (YAML, XML, Java serialization, Python pickle), not unique to YAML, but YAML's feature set makes it a common example in CTF contexts.

### What the Challenge Looks Like

CTF challenges in this category typically present:

- A web application or service that accepts YAML (or TOML) input — for example, a configuration upload feature, an API accepting `Content-Type: application/yaml`, or a CI/CD-style config parser.
- Provided source code showing which YAML/TOML parsing library and which load function is used (e.g., PyYAML's `yaml.load()` vs `yaml.safe_load()` in Python).
- A goal of achieving remote code execution, arbitrary object instantiation, or information disclosure purely through crafting the input file's syntax.
- Occasionally, a parser differential challenge: the same input is parsed differently by two different YAML/TOML implementations, and the task is to exploit that discrepancy (e.g., to bypass a validation check performed by one parser while the actual consumer uses another).

### How to Recognize It

Indicators include:

- Source code calling an "unsafe" or full-featured load function rather than a restricted/safe variant — for example, PyYAML's `yaml.load(data)` without a `Loader=yaml.SafeLoader` argument, or Ruby's `YAML.load` versus `YAML.safe_load`.
- File upload or config-import features accepting `.yaml`, `.yml`, or `.toml` extensions.
- Challenge descriptions referencing "config parser," "CI pipeline," "deserialization," or naming a specific library version.
- Presence of custom YAML tags in provided sample files (syntax like `!!python/object:...` in PyYAML-flavored YAML), which signal that type-tagging features are in play.

### Tools and Techniques

- **Manual payload crafting** — as with LaTeX and CSV injection, the primary skill is knowledge of format-specific syntax with dangerous side effects, not an automated scanner tool.
- **Local library testing** — installing the same parsing library and version (when identifiable from source or error messages) to test candidate payloads locally before submitting to the remote target, since local iteration avoids unnecessary requests and reveals parser-specific error messages that inform payload adjustment.
- **`pip show pyyaml` / language package managers** — to confirm the exact library version present in a provided environment or Docker image, since deserialization gadget availability is [Inference] often version-dependent.
- **Provided Dockerfiles or `requirements.txt`/`Gemfile`/`Cargo.toml`** — frequently included in CTF challenge bundles specifically so the competitor can identify the exact parser and version rather than guessing.
- **`grep` on source code** — searching for `yaml.load`, `YAML.load`, `toml.load`, or similar calls in provided source to locate the exact deserialization sink and confirm whether a safe-loader variant is used.

### Why It Works at a Low Level

- YAML's specification (in implementations such as PyYAML) supports tagged nodes, which allow the document itself to declare the target type an object should be deserialized into — for example, `!!python/object/apply:os.system ["id"]` in PyYAML instructs the loader, when using the full (`Loader=yaml.Loader` or default in older PyYAML versions) loader, to call a specific Python function during parsing. This is [Inference] a design feature intended to let YAML represent arbitrary Python objects for round-tripping data, not an intentional code-execution mechanism, but the loader does not distinguish "trusted" from "attacker-supplied" tags when using the full loader.
- `yaml.safe_load()` restricts the loader to a fixed, known-safe set of Python types (strings, numbers, lists, dicts, booleans, None) and rejects tags that would instantiate arbitrary classes or call arbitrary functions — this is the documented mitigation, and I cannot verify without checking a specific library version's changelog whether any particular version has additional caveats or edge cases.
- TOML's specification is comparatively more restrictive than YAML by design — [Inference] it does not include a native tagging/type-extension mechanism analogous to YAML's `!!python/object`, which is why TOML deserialization vulnerabilities in CTFs more often stem from application-level logic built on top of parsed TOML data (e.g., using parsed values unsafely elsewhere) rather than the TOML parser itself executing code. I cannot verify this characterization applies uniformly across all TOML parser implementations without reviewing each one directly.
- Parser differential issues (where challenge validation and actual consumption use different parsers or different loader modes) work because the two parsing passes may interpret ambiguous syntax (duplicate keys, anchors/aliases, differing type coercion rules) differently — this exploits the general principle that any two independent implementations of a specification can diverge in edge-case behavior, particularly around underspecified areas of a spec.

### Worked Example Pattern

A vulnerable Python service using PyYAML (illustrative, dependent on library version and configuration — I cannot verify this exact payload succeeds against any version I have not tested directly):

```python
import yaml
data = yaml.load(request.data, Loader=yaml.Loader)  # unsafe loader
```

A candidate exploitation payload for older/vulnerable PyYAML configurations:

```yaml
!!python/object/apply:os.system
args: ['id']
```

Step-by-step recognition/exploitation pattern:

1. Identify a YAML or TOML ingestion point (config upload, API body, CI file).
2. If source code is provided, locate the exact parse call and check whether it uses a restricted/safe loader or a full/unsafe loader.
3. If source is not provided, test with a syntactically valid but semantically distinctive YAML tag payload and observe error messages or behavioral differences that indicate whether the full loader is in use.
4. Identify the target language's dangerous callable (e.g., `os.system`, `subprocess.Popen` in Python; equivalent constructs in Ruby, PHP, or other ecosystems depending on the parser and language involved) — the specific gadget depends entirely on the language and library in use, and I cannot generalize this to a single universal payload.
5. Craft the tag-based payload matching that library's tagging syntax and the identified callable, test locally against a matching library version if possible, then submit to the target.
6. If a flag is not directly returned, look for out-of-band confirmation (e.g., a command that triggers a network callback) as with other injection classes, since command output may not be reflected directly in the HTTP response.

**Key Points**

- The core distinction driving this vulnerability class is "safe" versus "full-featured" deserialization functions — this is a documented, well-known distinction in YAML libraries such as PyYAML, though I cannot verify the exact current API surface of any specific library version without checking its current documentation directly.
- TOML is [Inference] generally lower-risk than YAML for this specific class of parser-level code execution because its specification lacks a native object-tagging mechanism, but I cannot verify this holds across every TOML parser implementation in every language without reviewing each one.
- Exploitation is entirely library- and language-specific — there is no single universal YAML or TOML deserialization payload, and any payload must be matched to the exact parser, version, and language identified in the challenge.
- Parser differential challenges exploit specification ambiguity rather than a single parser's bug, and require comparing behavior across two different implementations or loader modes.
- I do not have access to information confirming which specific library versions are vulnerable to which specific gadget chains beyond what is general, long-documented public knowledge (e.g., the PyYAML safe_load/load distinction); version-specific behavior should be verified directly against that version's own documentation or changelog before relying on it in a real challenge.

### Diagram: Safe vs Unsafe YAML Load Path (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300">
\<style\>
.box { fill: #f4f4f4; stroke: #333; stroke-width: 1.5; }
.txt { font-family: monospace; font-size: 13px; fill: #111; }
.lbl { font-family: monospace; font-size: 11px; fill: #555; }
.arrow { stroke: #333; stroke-width: 1.5; marker-end: url(#arrowhead4); fill: none; }
\</style\>
<text x="410" y="20" text-anchor="middle" class="txt" font-weight="bold">Safe vs Unsafe YAML Load Path (svg_diagram)</text>
<rect x="20" y="70" width="180" height="55" class="box" />
<text x="110" y="95" text-anchor="middle" class="txt">YAML input with</text>
<text x="110" y="111" text-anchor="middle" class="lbl">!!python/object tag</text>
<path class="arrow" d="M200,97 H280" />
<rect x="280" y="70" width="120" height="55" class="box" />
<text x="340" y="102" text-anchor="middle" class="txt">yaml.load()</text>
<path class="arrow" d="M340,125 V180" />
<rect x="220" y="180" width="240" height="55" class="box" />
<text x="340" y="205" text-anchor="middle" class="txt">Full loader: tag resolved</text>
<text x="340" y="221" text-anchor="middle" class="lbl">arbitrary object/callable invoked</text>
<path class="arrow" d="M400,97 H480" />
<rect x="480" y="70" width="160" height="55" class="box" />
<text x="560" y="102" text-anchor="middle" class="txt">yaml.safe_load()</text>
<path class="arrow" d="M560,125 V180" />
<rect x="500" y="180" width="240" height="55" class="box" />
<text x="620" y="205" text-anchor="middle" class="txt">Restricted loader: tag</text>
<text x="620" y="221" text-anchor="middle" class="lbl">rejected or raises error</text>
</svg>

**Related Topics**

- Pickle deserialization exploitation in Python (a related but distinct native serialization format with well-documented code-execution risk)
- XML External Entity (XXE) injection, as a conceptually related "parser feature abused for unintended effect" pattern
- CI/CD pipeline configuration exploitation (GitLab CI, GitHub Actions YAML abuse)
- Language-specific gadget chain research for object deserialization (Java, PHP, Ruby)
- JSON parser edge cases and type-confusion challenges as a comparison point

**Next Steps**

- [Inference] A reasonable follow-on topic is Pickle/native object deserialization exploitation (Python `pickle`, Java `ObjectInputStream`, PHP `unserialize`), since it generalizes the same "parser reconstructs arbitrary objects" principle beyond YAML specifically. I cannot verify this is your intended next topic without confirmation from you.

Correction: I have not identified any unverified claim requiring correction in this response; all uncertain statements above have been labeled at the point they occur.