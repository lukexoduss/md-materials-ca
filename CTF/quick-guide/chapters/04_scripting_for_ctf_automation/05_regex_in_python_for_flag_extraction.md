## Regex in Python for Flag Extraction

### The Underlying Concept: Regular Languages and Finite Automata

A regular expression describes a **regular language** — a set of strings recognizable by a **Deterministic Finite Automaton** (DFA). At runtime, the regex engine compiles your pattern into a state machine and drives it over the input string.

```mermaid
stateDiagram-v2
    [*] --> S0
    S0 --> S1 : C
    S1 --> S2 : T
    S2 --> S3 : F
    S3 --> S4 : \{
    S4 --> S4 : [^}]
    S4 --> S5 : \}
    S5 --> [*]
```

The DFA above recognizes the simplest CTF flag format `CTF{...}`. Python's `re` module uses a **backtracking NFA** engine (not a pure DFA), which supports backreferences and lookarounds at the cost of potential exponential worst-case behavior on pathological inputs — irrelevant for CTF but worth knowing.

**Key insight for CTF:** Flag extraction is fundamentally a pattern recognition problem over raw bytes or strings. The regex engine does not understand meaning — it matches structure. Your job is to precisely describe the structure of what you are looking for.

---

### Python `re` Module Fundamentals

#### The Five Core Functions

```python
import re

text = "score=100 flag=CTF{s0me_fl4g_here} user=admin"

# re.search() — find first match anywhere in string, return Match object or None
m = re.search(r'CTF\{[^}]+\}', text)

# re.match() — match only at the START of the string (not useful for extraction)
m = re.match(r'CTF\{[^}]+\}', text)   # returns None — not at start

# re.findall() — return list of all matching strings (or groups if groups present)
matches = re.findall(r'CTF\{[^}]+\}', text)   # ['CTF{s0me_fl4g_here}']

# re.finditer() — return iterator of Match objects (preferred for large inputs)
for m in re.finditer(r'CTF\{[^}]+\}', text):
    print(m.group(), m.start(), m.end())

# re.sub() — replace matches
cleaned = re.sub(r'\x1b\[[0-9;]*m', '', text)  # strip ANSI escape codes
```

**Key Points:**
- `re.search()` is the primary function for flag extraction — it scans the whole string.
- `re.match()` anchors to position 0. In CTF, flags are rarely at the start of output — avoid `match()` for extraction.
- `re.findall()` returns a list of strings when there are no groups, or a list of group tuples when groups are present. This behavior is a frequent source of bugs.
- `re.finditer()` is memory-efficient for large inputs (binary dumps, pcaps converted to text) — it yields matches lazily.

---

### The Match Object

```python
m = re.search(r'(CTF|FLAG)\{([^}]+)\}', text)

if m:
    m.group()       # full match: 'CTF{s0me_fl4g_here}'
    m.group(0)      # same as group()
    m.group(1)      # first capture group: 'CTF'
    m.group(2)      # second capture group: 's0me_fl4g_here'
    m.groups()      # tuple of all groups: ('CTF', 's0me_fl4g_here')
    m.start()       # start index of full match
    m.end()         # end index (exclusive)
    m.span()        # (start, end) tuple
    m.groupdict()   # dict of named groups (empty if none named)
```

---

### Regex Syntax Reference for CTF

#### Character Classes and Quantifiers

```
.          any character except newline (use re.DOTALL to include \n)
\w         word character: [a-zA-Z0-9_]
\W         non-word character
\d         digit: [0-9]
\s         whitespace: [ \t\n\r\f\v]
\S         non-whitespace

[abc]      any of: a, b, c
[a-z]      range
[^abc]     any character NOT in set — critical for flag extraction
[^}]       anything except closing brace

*          zero or more (greedy)
+          one or more (greedy)
?          zero or one
{n}        exactly n
{n,m}      between n and m (greedy)
*?         zero or more (lazy — match as few as possible)
+?         one or more (lazy)
```

**Greedy vs lazy — why it matters in CTF:**

```python
html = '<b>flag</b><b>decoy</b>'

re.search(r'<b>(.+)</b>', html).group(1)    # 'flag</b><b>decoy'  — greedy, overshoots
re.search(r'<b>(.+?)</b>', html).group(1)   # 'flag'  — lazy, stops at first </b>
re.search(r'<b>([^<]+)</b>', html).group(1) # 'flag'  — negated class, most explicit
```

**Key Points:**
- Negated character classes (`[^}]`, `[^<]`, `[^"']`) are more predictable than lazy quantifiers.
- Prefer `[^}]+` over `.+?` inside braces — it is unambiguous regardless of input.

#### Anchors and Boundaries

```
^          start of string (or start of line with re.MULTILINE)
$          end of string (or end of line with re.MULTILINE)
\b         word boundary
\A         absolute start of string (unaffected by re.MULTILINE)
\Z         absolute end of string
```

```python
# Extract flag only if it appears on its own line
re.search(r'^[A-Z0-9_]+\{[^}]+\}$', text, re.MULTILINE)
```

#### Groups

```python
# Capturing group — captures content for group()
r'(CTF|FLAG)\{([^}]+)\}'

# Non-capturing group — groups without capturing (for alternation)
r'(?:CTF|FLAG)\{[^}]+\}'

# Named group — access by name
r'(?P<prefix>[A-Z0-9_]+)\{(?P<content>[^}]+)\}'
m.group('prefix')    # 'CTF'
m.group('content')   # 'flag_content'
m.groupdict()        # {'prefix': 'CTF', 'content': 'flag_content'}

# Lookahead — match position before pattern (zero-width, not consumed)
r'(?=flag)'          # position where 'flag' follows
r'(?!flag)'          # position where 'flag' does NOT follow

# Lookbehind — match position after pattern (zero-width, fixed width)
r'(?<=flag:\s)'      # position after 'flag: '
r'(?<!not_a_)'       # position NOT after 'not_a_'

# Backreference — match same text as group N captured
r'(.)\1'             # any repeated character (aa, bb, 11, ...)
```

---

### Flags (Regex Flags, Not CTF Flags)

```python
re.IGNORECASE   # re.I  — case-insensitive matching
re.MULTILINE    # re.M  — ^ and $ match line boundaries
re.DOTALL       # re.S  — . matches \n as well
re.VERBOSE      # re.X  — allow whitespace and comments in pattern
re.ASCII        # re.A  — \w \d etc. match ASCII only (not Unicode)

# Combine with |
re.search(r'flag', text, re.I | re.M)

# Inline flags inside pattern (useful when passing pattern as string)
r'(?i)flag'       # case-insensitive
r'(?s).+'         # dot matches newline
r'(?m)^flag'      # multiline anchors
r'(?is)pattern'   # combine
```

---

### CTF Flag Format Patterns

Most CTF platforms use a fixed prefix followed by brace-enclosed content. Common formats:

```python
# Generic — covers most CTF platforms
r'[A-Z0-9_]+\{[^}]+\}'

# Specific platform formats
r'CTF\{[^}]+\}'            # Generic CTF
r'flag\{[^}]+\}'           # lowercase prefix variant
r'FLAG\{[^}]+\}'
r'picoCTF\{[^}]+\}'        # picoCTF
r'HTB\{[^}]+\}'            # HackTheBox
r'THM\{[^}]+\}'            # TryHackMe
r'DUCTF\{[^}]+\}'          # DownUnderCTF
r'CDDC\{[^}]+\}'
r'MMSU\{[^}]+\}'           # local CTF — adjust prefix to competition

# Case-insensitive prefix (covers flag{}, Flag{}, FLAG{})
r'(?i)flag\{[^}]+\}'

# Capture only the content inside braces
r'(?i)[a-z0-9_]+\{([^}]+)\}'  # group(1) is the inner content

# Greedy universal (may catch false positives — use as last resort)
r'\{[^}]{8,}\}'             # any brace-enclosed string of 8+ chars
```

---

### Compiled Patterns: `re.compile()`

For patterns used repeatedly (inside loops, across multiple inputs):

```python
FLAG = re.compile(r'[A-Z0-9_]+\{[^}]+\}')

# Reuse across many strings — avoids recompilation overhead
for response in responses:
    m = FLAG.search(response.text)
    if m:
        print(m.group())

# Compiled pattern objects support the same methods
FLAG.search(text)
FLAG.findall(text)
FLAG.finditer(text)
FLAG.sub('REDACTED', text)
```

**Key Points:**
- `re.compile()` compiles once and caches the pattern object. The `re` module also has an internal LRU cache for uncompiled patterns (size 512 in CPython), so repeated `re.search(pattern, text)` calls with the same pattern string are cached automatically. Explicit `compile()` is still preferred for clarity in CTF scripts.

---

### Extracting from Binary Data

Many CTF contexts produce binary output: memory dumps, pcap payloads, disassembled output, decoded base64. The `re` module works on `bytes` objects directly:

```python
# Pass bytes pattern and bytes string
data = b'\x00\x00CTF{binary_flag_here}\xff\xff'

m = re.search(rb'[A-Z0-9_]+\{[^}]+\}', data)
# rb'' prefix: raw bytes literal
if m:
    print(m.group())             # b'CTF{binary_flag_here}'
    print(m.group().decode())    # 'CTF{binary_flag_here}'
```

**Key Points:**
- `rb'pattern'` is a raw bytes literal — the `r` prevents backslash interpretation, the `b` makes it bytes.
- `re.search(rb'\x41\x42', data)` matches literal bytes `0x41 0x42`.
- Bytes patterns cannot be mixed with string inputs — types must match.

#### Scanning a Binary File for Flags

```python
import re

FLAG = re.compile(rb'[A-Z0-9_]{2,}\{[^\}]{1,100}\}')

with open('memory.dmp', 'rb') as f:
    data = f.read()

for m in FLAG.finditer(data):
    offset = m.start()
    print(f"0x{offset:08x}: {m.group().decode('latin-1')}")
```

**Why `latin-1`:** `latin-1` (ISO 8859-1) maps bytes 0x00–0xFF bijectively to Unicode codepoints — it never raises a decode error, making it safe for displaying arbitrary binary data as text.

---

### Worked Example: Extracting Flag from Multi-Format Server Output

**Scenario:** A server response mixes ANSI color codes, base64 noise, and the flag somewhere in the output.

```python
import re, base64

raw = (
    "\x1b[32m[+]\x1b[0m Processing...\n"
    "data: aGVsbG8gd29ybGQ=\n"            # base64: 'hello world'
    "result: \x1b[1;33mCTF{regex_master_0x41}\x1b[0m\n"
    "checksum: 0xdeadbeef\n"
)

# Step 1: Strip ANSI escape codes
ansi = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
clean = ansi.sub('', raw)
print(repr(clean))
# '[+] Processing...\ndata: aGVsbG8gd29ybGQ=\nresult: CTF{regex_master_0x41}\n...'

# Step 2: Extract flag from cleaned output
FLAG = re.compile(r'[A-Z0-9_]+\{[^}]+\}')
m = FLAG.search(clean)
if m:
    print(f"[+] Flag: {m.group()}")

# Step 3: Also decode and search base64 blobs (flag may be encoded)
B64 = re.compile(r'[A-Za-z0-9+/]{16,}={0,2}')
for b64_m in B64.finditer(clean):
    try:
        decoded = base64.b64decode(b64_m.group() + '==')  # pad liberally
        flag_in_b64 = FLAG.search(decoded.decode('latin-1'))
        if flag_in_b64:
            print(f"[+] Flag in base64 blob: {flag_in_b64.group()}")
    except Exception:
        pass
```

---

### Worked Example: Multiline Extraction from Command Output

**Scenario:** Script captures output of a shell command or netcat session. Flag is on one line but surrounded by noise.

```python
import subprocess, re

result = subprocess.run(
    ['./challenge_binary', '--solve'],
    capture_output=True, text=True, timeout=10
)

output = result.stdout + result.stderr  # check both streams

# Multiline flag search
FLAG = re.compile(r'[A-Z0-9_]+\{[^}]+\}', re.MULTILINE)
flags = FLAG.findall(output)

if flags:
    for f in flags:
        print(f"[+] {f}")
else:
    print("[-] No flag found. Output:")
    print(output[:2000])
```

---

### Worked Example: Named Groups for Structured Extraction

**Scenario:** Server returns multiple structured tokens. Extract each field by name.

```python
import re

server_output = """
Session started.
Username: admin_user
Token: eyJhbGciOiJIUzI1NiJ9.eyJmbGFnIjoiQ1RGe2p3dF9mbGFnfSJ9.sig
Flag: CTF{named_groups_are_clean}
Timestamp: 1718000000
"""

pattern = re.compile(
    r'Username:\s*(?P<username>\S+).*?'
    r'Token:\s*(?P<token>\S+).*?'
    r'Flag:\s*(?P<flag>[A-Z0-9_]+\{[^}]+\}).*?'
    r'Timestamp:\s*(?P<timestamp>\d+)',
    re.DOTALL
)

m = pattern.search(server_output)
if m:
    d = m.groupdict()
    print(f"User:  {d['username']}")
    print(f"Token: {d['token']}")
    print(f"Flag:  {d['flag']}")
    print(f"Time:  {d['timestamp']}")
```

---

### Worked Example: Extracting Flags Across Many Files

**Scenario:** Forensics challenge unzips into hundreds of files. Search all of them.

```python
import re
from pathlib import Path

FLAG = re.compile(rb'[A-Z0-9_]{2,}\{[^\}]{1,200}\}')

root = Path('./extracted_files')
found = []

for path in root.rglob('*'):
    if path.is_file():
        try:
            data = path.read_bytes()
            for m in FLAG.finditer(data):
                flag_str = m.group().decode('latin-1')
                found.append((str(path), m.start(), flag_str))
        except PermissionError:
            pass

for filepath, offset, flag in found:
    print(f"{filepath}  @0x{offset:x}  {flag}")
```

---

### Common Pitfalls

#### `findall()` Group Behavior Bug

```python
text = 'CTF{flag_one} and CTF{flag_two}'
pattern = r'CTF\{([^}]+)\}'

# Without groups: returns full matches
re.findall(r'CTF\{[^}]+\}', text)     # ['CTF{flag_one}', 'CTF{flag_two}']

# WITH a group: returns only the GROUP content, not the full match
re.findall(r'CTF\{([^}]+)\}', text)   # ['flag_one', 'flag_two']

# With multiple groups: returns list of tuples
re.findall(r'(CTF)\{([^}]+)\}', text) # [('CTF', 'flag_one'), ('CTF', 'flag_two')]
```

When you add a capturing group to get the inner content, `findall()` stops returning the full match. Use `finditer()` with `.group(0)` and `.group(1)` if you need both.

#### Catastrophic Backtracking

[Inference] Patterns like `(a+)+b` on input `aaaaaaaaac` can cause exponential backtracking in Python's NFA engine. In CTF, this is rarely a practical concern since you control the pattern and the input is bounded — but be aware when writing nested quantifiers.

#### Dot Doesn't Match Newline by Default

```python
# Flag spanning a newline (rare but possible in formatted output)
text = "flag=CTF{multi\nline_flag}"

re.search(r'CTF\{.+\}', text)              # None — dot misses \n
re.search(r'CTF\{.+\}', text, re.DOTALL)   # matches
re.search(r'CTF\{[^}]+\}', text)           # matches — [^}] includes \n
```

`[^}]+` is always safer than `.+` inside braces because it handles newlines naturally without needing `re.DOTALL`.

---

### Practical One-Liners for CTF Scripts

```python
import re

# Extract first flag from any string
flag = lambda s: (re.search(r'[A-Z0-9_]+\{[^}]+\}', s, re.I) or type('', (), {'group': lambda *a: None})()).group()

# Strip ANSI codes
strip_ansi = lambda s: re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', s)

# Extract all hex strings of length >= 8
hex_strings = lambda s: re.findall(r'\b[0-9a-fA-F]{8,}\b', s)

# Extract all base64 blobs
b64_blobs = lambda s: re.findall(r'[A-Za-z0-9+/]{16,}={0,2}', s)

# Extract all URLs
urls = lambda s: re.findall(r'https?://[^\s\'"<>]+', s)

# Extract all IPv4 addresses
ips = lambda s: re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', s)

# Extract key=value pairs
kvs = lambda s: dict(re.findall(r'(\w+)=([^\s&]+)', s))

# Check if string looks like base64
is_b64 = lambda s: bool(re.fullmatch(r'[A-Za-z0-9+/]+=*', s) and len(s) % 4 == 0)
```

---

### Verbose Pattern Documentation

For complex patterns, `re.VERBOSE` allows inline comments:

```python
FLAG_PATTERN = re.compile(r"""
    (?:                     # non-capturing group for prefix
        [A-Z]{2,10}         # prefix: 2-10 uppercase letters
        (?:CTF|[0-9]+)?     # optional CTF suffix or digits
    )
    \{                      # literal opening brace
    [^}]{1,300}             # flag content: anything except }, 1-300 chars
    \}                      # literal closing brace
""", re.VERBOSE | re.IGNORECASE)
```

---

**Related Topics**

- Regex for SQL injection response parsing — extracting data from error messages and blind oracle outputs
- Regex on binary streams — applying patterns to raw pcap payloads and memory dumps
- Parsing structured log files with regex — extracting timing data, tokens, and session IDs
- Python `re` vs `regex` module — possessive quantifiers, atomic groups, Unicode categories
- Automating flag submission — integrating extraction into a full solve-and-submit pipeline
- XPath and CSS selectors vs regex — when each approach is appropriate for HTML extraction
- Regex for JWT decoding — extracting and decoding header/payload segments from token strings
- Grep and ripgrep patterns — equivalent CLI tools for rapid manual flag hunting