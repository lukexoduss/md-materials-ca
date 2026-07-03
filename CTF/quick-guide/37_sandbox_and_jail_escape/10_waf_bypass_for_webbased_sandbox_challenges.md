## WAF Bypass for Web-Based Sandbox Challenges

### Underlying Concept

A Web Application Firewall (WAF) sits between the client and the application server, inspecting incoming requests against a ruleset — typically regex-based signature matching, sometimes augmented with anomaly scoring (e.g., ModSecurity's OWASP Core Rule Set) or machine-learning classifiers. The WAF does not understand the application's grammar the way the backend interpreter does; it only pattern-matches against a serialized string. This creates a parser differential: the WAF's model of "malicious input" and the backend's model of "executable input" are two separate parsers operating on the same bytes, and any place they disagree is an exploitable gap. [Inference] This is the single unifying principle behind nearly all WAF bypass techniques — the bypass doesn't defeat the WAF's logic, it exploits the WAF's incomplete model of the downstream parser.

In sandbox-flavored CTF challenges, the WAF is usually a thin blocklist filtering command-injection or code-injection payloads before they reach a sandboxed execution context (a restricted shell, a `eval()`-based calculator, a templating engine, a restricted PHP/Python function). The chain is: **WAF filter → sandbox/interpreter restrictions**. You must clear both layers, and techniques often need to satisfy both simultaneously (e.g., a payload that bypasses the regex but still contains characters blocked by the sandbox's own character whitelist).

### Recognizing the Challenge

- A web form, search box, or API parameter that appears to execute commands, evaluate math, or render templates.
- Immediate rejection with a generic "blocked", "forbidden", or WAF-branded error page (Cloudflare, ModSecurity, Akamai signatures) when using canonical payloads (`; cat /flag`, `\<script\>`, `{{7*7}}`).
- Response headers or error banners naming a specific WAF product/version — a strong hint to pull its known bypass CVEs or public ruleset.
- Challenge naming conventions: "waf", "filter", "restricted-shell", "calc-jail", "safe-eval".
- Behavior differs from a plain blocklist: rate-limiting, JA3/TLS fingerprinting rejection, or JS-challenge pages suggest a commercial WAF (Cloudflare/Akamai) rather than a custom regex filter — usually out of scope for CTF and a sign you're hitting infra, not the intended challenge.

### Category 1: Encoding and Normalization Mismatches

**Concept:** The WAF inspects the raw request bytes (or a partially-decoded form) while the backend decodes further before executing. Any encoding layer the backend understands but the WAF doesn't check is a bypass surface.

**Techniques:**

- **URL encoding / double encoding**: `%2500`, `%253Cscript%253E` — backend web servers often decode twice (once at the routing layer, once at the application layer) while WAF regex may only decode once.
- **Unicode normalization**: fullwidth characters (`％３Ｃ`), homoglyphs, or NFKC-normalized equivalents that the backend's Unicode-aware parser folds into the same codepoint as the blocked character, but the WAF's byte-level regex misses.
- **Case variation**: `SeLeCt`, `ScRiPt` — defeats naive case-sensitive blocklists; almost never defeats real WAFs but common in beginner CTF filters.
- **Null byte / control character injection**: inserting `%00`, `\x0b`, `\x0c` mid-keyword (`SEL%00ECT`) if the backend strips nulls before parsing but the WAF regex treats them as string terminators or breaks the token match.
- **Comment injection (SQL/JS specific)**: `SEL/**/ECT`, `UN/**/ION` — breaks the literal keyword string the regex is matching while SQL parsers ignore comments and reassemble the keyword.

**Why it works at a low level:** Regex engines match exact byte/character sequences. Inserting a semantically-inert token (comment, null byte, encoding layer) between characters of a blocked keyword breaks the regex's contiguous match while the downstream parser's tokenizer either strips the inert content or normalizes the encoding before tokenizing — restoring the original meaning invisibly to the WAF.

### Category 2: Blocklist Enumeration Gaps

**Concept:** Blocklists enumerate *known-bad* tokens; anything functionally equivalent but lexically different sails through. This is the fundamental weakness of denylisting versus allowlisting.

**Techniques for command injection sandboxes:**

| Blocked | Bypass | Mechanism |
| --- | --- | --- |
| Space | `${IFS}`, `<`, `{cat,/flag}` (brace expansion), `%09` (tab) | Shell accepts alternate field separators |
| `cat` | `c'a't`, `c"a"t`, `ca\t`, `$(printf 'cat')` | Quote/escape insertion is a no-op for the shell but breaks string match |
| `/flag` | `/fl''ag`, `/fl*g`, `/f???` (globbing) | Shell glob expansion resolves after the filter sees the string |
| All commands | Variable indirection: `a=cat;b=/flag;$a $b` | Filter sees no command keyword at all, only assignment |

**Why it works:** Bash performs word-splitting, glob expansion, and variable substitution *after* the string has passed the WAF, but the shell that ultimately executes it treats the expanded/substituted form identically to the "banned" literal. The WAF is filtering pre-expansion text; the shell executes post-expansion semantics.

### Category 3: HTTP Parameter Pollution and Request Smuggling

**Concept:** Different components of the stack (WAF, load balancer, backend) can disagree on how to parse a request with ambiguous structure — duplicate parameters, malformed Content-Length/Transfer-Encoding, or non-standard multipart boundaries.

**Techniques:**

- **Parameter pollution**: `?id=1&id=\<script\>` — WAF inspects the first `id`, backend framework (depending on language: PHP takes last, ASP.NET concatenates, Node/Express takes first or an array) uses a different one.
- **Content-Type confusion**: sending a payload as `multipart/form-data` or `application/xml` when the WAF's rules are tuned primarily for `application/x-www-form-urlencoded` or JSON.
- **HTTP request smuggling (CL.TE / TE.CL)**: front-end WAF and back-end server disagree on where one request ends and the next begins, letting a smuggled request skip WAF inspection entirely. [Unverified — whether smuggling is in-scope depends heavily on the challenge's proxy topology; more common in dedicated "smuggling" categories than sandbox challenges specifically]

**Why it works:** This is the same parser-differential principle applied at the HTTP layer instead of the payload-string layer — the WAF and backend are literally different pieces of software with different RFC interpretations.

### Category 4: Sandbox-Specific Filter Bypass (Language-Level)

Once past the network-layer WAF, many "sandbox" challenges layer a second filter *inside* the application — a Python/PHP function blacklist before `eval()`, or a restricted `exec()` environment. This is functionally the same problem (blocklist vs. actual grammar) but solved with language tricks instead of encoding tricks.

**Python `eval`/`exec` sandbox bypass patterns:**

- **Attribute-chain traversal to reach builtins without naming them**:

```python
  ().__class__.__base__.__subclasses__()
```

walks from an empty tuple instance up to `object`, then enumerates all loaded subclasses — including things like `subprocess.Popen` — without ever typing the string `"subprocess"` or `"os"`, defeating a filter that blocklists those identifiers as substrings.

- **String construction to avoid banned substrings**: `chr(111)+chr(115)` building `"os"` at runtime, or `getattr(__builtins__, chr(101)+chr(118)+chr(97)+chr(108))` to reconstruct `eval` character-by-character.
- **Unicode identifier tricks**: some interpreters normalize alternate Unicode identifier characters to ASCII equivalents at parse time, letting a visually/lexically distinct identifier resolve to a banned name.
- **`__import__` obfuscation**: `__import__('os'.translate(...))` or building the module name via list joins to defeat substring blocklists on `'os'` or `'subprocess'`.

**Why it works at a low level:** Python's object model exposes its entire class hierarchy via `__class__`, `__bases__`, `__subclasses__()`, and `__mro__` — this is intentional introspection machinery, not a bug, so it can't be "patched out" without breaking the language. A filter that blocklists identifier strings (`os`, `subprocess`, `eval`) is enumerating *names*, but Python execution only cares about *objects*, and objects are reachable through introspection chains that never require typing the blocked name.

### Worked Example — Command Injection Sandbox

**Scenario:** A web form takes a "ping" target and runs it server-side. The WAF blocks requests containing `;`, `|`, `&`, spaces, and the literal strings `cat`, `flag`, `/etc`.

**Payload construction, step by step:**

1. Need command chaining without `;`/`|`/`&`. Use `$(...)` command substitution instead, which the naive filter may not enumerate.
2. Need to avoid literal spaces: use `${IFS}` (Internal Field Separator variable, expands to whitespace at shell parse time).
3. Need to avoid literal `cat`: reconstruct via `$(printf '\x63\x61\x74')` (hex-encoded printf output) or brace expansion `{c,a,t}` won't directly work for concatenation — use `c""at` (empty-string concatenation, no-op to the shell).
4. Need to avoid literal `flag`/`/etc`: use a glob, `/f*` or `/???/f*ag*`, letting the shell's filename expansion resolve the actual path without the literal substring ever appearing in the request.

**Final payload:**

```
127.0.0.1$(c""at${IFS}/f*)
```

**Why each piece survives the WAF:** no semicolon/pipe/ampersand (uses command substitution), no literal space (uses `${IFS}`), no literal `cat` (broken by an empty-string concatenation the shell discards), no literal `flag` or `/etc` (resolved via glob at execution time, never present in the transmitted string).

### Diagram — WAF/Backend Parser Differential

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 380" font-family="monospace">
<text x="410" y="24" text-anchor="middle" font-size="15" font-weight="bold">WAF vs Backend Parser Differential (svg_diagram)</text>
<rect x="30" y="60" width="230" height="60" fill="none" stroke="black" stroke-width="1.5" />
<text x="145" y="85" text-anchor="middle" font-size="12">Raw HTTP Request</text>
<text x="145" y="102" text-anchor="middle" font-size="11">cat${IFS}/f*</text>
<line x1="260" y1="90" x2="330" y2="90" stroke="black" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="330" y="40" width="220" height="100" fill="none" stroke="black" stroke-width="1.5" />
<text x="440" y="60" text-anchor="middle" font-size="13" font-weight="bold">WAF Regex Layer</text>
<text x="440" y="80" text-anchor="middle" font-size="11">Looks for literal:</text>
<text x="440" y="96" text-anchor="middle" font-size="11">"cat", " ", "flag"</text>
<text x="440" y="114" text-anchor="middle" font-size="11" font-weight="bold">No match -&gt; PASS</text>
<line x1="440" y1="140" x2="440" y2="190" stroke="black" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="330" y="190" width="220" height="100" fill="none" stroke="black" stroke-width="1.5" />
<text x="440" y="210" text-anchor="middle" font-size="13" font-weight="bold">Shell Interpreter</text>
<text x="440" y="230" text-anchor="middle" font-size="11">Expands ${IFS} -&gt; space</text>
<text x="440" y="246" text-anchor="middle" font-size="11">Expands /f* -&gt; /flag</text>
<text x="440" y="264" text-anchor="middle" font-size="11" font-weight="bold">Executes: cat /flag</text>
<line x1="440" y1="290" x2="440" y2="330" stroke="black" stroke-width="1.5" marker-end="url(#arrow)" />
<text x="440" y="350" text-anchor="middle" font-size="12" font-weight="bold">Flag Disclosed</text>

<text x="620" y="90" font-size="11" fill="black">Same bytes,</text>

<text x="620" y="106" font-size="11" fill="black">two different</text>

<text x="620" y="122" font-size="11" fill="black">interpretations</text>

</svg>

### Detection and Recon Workflow

```mermaid
flowchart TD
    A[Send baseline payload] --> B{Blocked?}
    B -- No --> C[Direct exploitation, no WAF bypass needed]
    B -- Yes --> D[Identify WAF product via headers/error page]
    D --> E[Fuzz individual tokens to map blocklist]
    E --> F{Space blocked?}
    F -- Yes --> G[Try IFS, tabs, brace expansion]
    F -- No --> H{Keyword blocked?}
    H -- Yes --> I[Try quote insertion, glob, encoding]
    H -- No --> J[Try full payload with substitutions]
    G --> J
    I --> J
    J --> K{Executes on backend?}
    K -- No --> E
    K -- Yes --> L[Flag retrieved]
```

### Tooling

- **`wafw00f`** — fingerprints the WAF product/vendor from response signatures; informs which known bypass database to consult.
- **Burp Suite (Intruder + Repeater)**: fuzz individual filtered characters/keywords one at a time using a payload list of encoding variants, observe which survive; manually chain surviving primitives in Repeater.
- **`ffuf` with a bypass wordlist**: automate probing large sets of encoding/obfuscation variants against a single injection point.
- **PayloadsAllTheThings (WAF Bypass, Command Injection sections)**: curated, regularly updated payload lists — the practical starting point rather than deriving every bypass from scratch under time pressure.

### Key Points

- WAF bypass is not "breaking" the WAF — it's exploiting the WAF's incomplete or divergent model of what the backend will actually execute.
- Every bypass fits one of a few categories: encoding/normalization mismatch, blocklist enumeration gap, or multi-layer parser disagreement (HTTP-level or interpreter-level).
- Sandbox CTF challenges often stack two independent filters (network WAF + in-app blocklist); a working payload must satisfy both simultaneously.
- [Inference] Real-world commercial WAFs (Cloudflare, Akamai, AWS WAF) are far harder to bypass than the illustrative regex filters typically used in CTF challenges; techniques shown here scale down cleanly to CTF-grade filters but should not be assumed to work unmodified against production WAF products.
- Behavior of shell expansion, Python introspection chains, and encoding normalization can vary by interpreter version and configuration; verify assumptions against the actual challenge environment rather than relying purely on memorized payloads.

**Related Topics**

- PHP-specific sandbox escapes (`preg_replace` `/e` modifier, `assert()` injection, disable_functions bypass via LD_PRELOAD)
- Server-Side Template Injection (SSTI) payload construction and engine fingerprinting (Jinja2, Twig, FreeMarker)
- HTTP request smuggling mechanics (CL.TE, TE.CL, TE.TE) as a dedicated topic
- Python `eval`/`exec` jailbreaks — full builtins-recovery technique catalog
- Regular expression ReDoS as an adjacent WAF-abuse vector
- Deserialization-based sandbox escapes (`pickle`, PHP object injection)