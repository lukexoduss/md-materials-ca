## CyberChef Usage and Recipe Chaining

### What CyberChef Is

CyberChef is a browser-based data transformation tool built by GCHQ. It operates on a pipeline model: data flows through a sequence of **operations** (called a **recipe**), each transforming the output of the previous step. The input can be text, binary, hex, files, or raw bytes. The output updates live as operations are added or modified.

In CTF contexts, CyberChef is the primary tool for:
- Decoding obfuscated or encoded payloads
- Identifying and stripping multi-layer encodings
- Performing quick crypto operations (XOR, AES, etc.)
- Parsing file formats, extracting embedded data
- Automating repetitive transformations via saved recipes

It is available at [https://gchq.github.io/CyberChef/](https://gchq.github.io/CyberChef/) or locally via the BlackArch package `cyberchef`.

---

### The Pipeline Model

Understanding CyberChef at the architectural level helps you build correct recipes.

```
Input → [Op 1] → [Op 2] → [Op 3] → ... → Output
```

Each operation receives a byte array or string from the previous step and emits one. Operations are **not commutative** — order matters critically. If you reverse two operations in a decoding chain, you get garbage.

**Key Points:**
- The input is always treated as the raw starting value
- Each operation's output feeds directly into the next
- Operations that fail silently can pass malformed data downstream — watch for `[no output]` or garbled results mid-chain
- The output pane always reflects the full chain result, not any intermediate step (use the **fork** or **label/jump** operations to inspect intermediates)

---

### The CyberChef Interface

```
┌─────────────────────────────────────────────────────┐
│  Operations Panel   │   Recipe Panel                │
│  (searchable list)  │   (drag-drop, ordered ops)    │
├─────────────────────┼───────────────────────────────┤
│  Input Pane         │   Output Pane                 │
│  (paste data here)  │   (live result)               │
└─────────────────────┴───────────────────────────────┘
```

**Key operations to know by category:**

| Category       | Operations                                                          |
| -------------- | ------------------------------------------------------------------- |
| Encoding       | From Base64, To Base64, From Hex, To Hex, URL Decode, From Charcode |
| Compression    | Gunzip, Inflate, Bzip2 Decompress                                   |
| Crypto         | XOR, AES Decrypt, ROT13, Vigenère Decode                            |
| Binary/Bitwise | AND, OR, XOR (with key), Bit shift                                  |
| Data parsing   | Extract strings, Regex, Split, Merge                                |
| Conversion     | To/From decimal, Binary, Octal, HTML entity                         |
| Flow control   | Fork, Merge, Label, Jump, Conditional Jump                          |

---

### Recognizing Encoding Layers in CTF Challenges

CTF challenge authors frequently stack multiple encodings. The skill is pattern-recognizing each layer and peeling them in order.

**Common layer patterns:**

| What you see | Likely encoding |
|---|---|
| `SGVsbG8=` or trailing `==/=` | Base64 |
| `%48%65%6c%6c%6f` | URL encoding |
| `48 65 6c 6c 6f` or `48656c6c6f` | Hex |
| `&#72;&#101;...` | HTML entities |
| All letters shifted by fixed amount | ROT13 / Caesar |
| High ratio of `\xNN` | Hex escape sequences |
| Alternating `01` strings | Binary |
| Starts with `H4sI` | Base64-encoded gzip |
| `eJy...` | zlib-compressed, Base64-encoded |

**Key Point:** `H4sI` is the Base64 encoding of the gzip magic bytes `\x1f\x8b\x08`. Recognizing this pattern alone saves significant time in encoding challenges.

---

### Building a Recipe: Step-by-Step Pattern

**Example challenge:** You receive this blob:

```
%NTM2NTY3NDU3NDY1Njc2NTc0NjU2Nzc0NjU2Nzc0%
```

**Step 1 — Strip wrapper / sanitize input**

The `%` delimiters look like decoration. Use `Find / Replace` with regex `%` → empty string, or just manually clean.

```
NTM2NTY3NDU3NDY1Njc2NTc0NjU2Nzc0NjU2Nzc0
```

**Step 2 — Identify encoding**

Ends cleanly, all alphanumeric + mixed case → likely Base64.

Operation: `From Base64`

```
536567457465676574657474
```

**Step 3 — Identify next layer**

All hex digits, even length → hex string.

Operation: `From Hex`

```
SegeEtegeteett
```

**Step 4 — Evaluate result**

If the output is readable ASCII, you're done. If not, look for ROT13, XOR with a key, or another encoding.

---

### Magic Operation

CyberChef's **Magic** operation (`Ctrl+Shift+M` shortcut or search "Magic") attempts to auto-detect encodings and suggest recipes. It uses entropy analysis and known byte patterns.

**Key Points:**
- Magic works well on single-layer encodings
- It often fails on multi-layer or non-standard encodings
- Use it as a hypothesis generator, not a definitive answer
- Set the "depth" parameter higher (3–5) for more exhaustive search — this is computationally expensive

[Inference] Magic's usefulness degrades proportionally with encoding complexity. Treat its suggestions as starting points, not conclusions.

---

### XOR in CyberChef

XOR is one of the most common obfuscation primitives in CTF challenges. CyberChef's XOR operation takes a key and an input scheme.

**Operation: XOR**

Parameters:
- **Key**: the XOR key, entered as hex (e.g., `3f`) or as a string
- **Scheme**: how the key is applied
  - `Standard` — key cycles across all bytes
  - `Differential` — each output byte is XOR'd with the previous input byte
  - `Cascade` — XOR with key, then with previous output byte

**Example recipe for single-byte XOR brute force:**

CyberChef does not have a native brute-force XOR operation, but you can use:

1. `XOR Brute Force` (it exists as a distinct operation from plain XOR)
2. Set key length to `1`
3. Set "Print key" to true
4. Look for printable ASCII in the output column

The output shows all 256 possible single-byte keys and their results. Scan for the one with readable output.

---

### Recipe Chaining: Multi-Layer Decode Pattern

**Example challenge walkthrough:**

Input:
```
4c 6f 72 65 6d 20 69 70 73 75 6d
```

**Recipe:**
```
From Hex
→ output: "Lorem ipsum"
```

That was one layer. A harder version:

Input:
```
TG9yZW0gaXBzdW0=
```

**Recipe:**
```
From Base64
→ "Lorem ipsum"
```

Still one layer. Now a real multi-layer example:

Input:
```
Ym 90 6c 33 6e 65 6c 6c 69 20 62 61 73 65
```
(spaces are decorative, hex pairs are the data)

**Recipe:**
```
From Hex
→ From Base64
→ From Hex
→ ROT13 (if needed)
→ ...
```

At each step, inspect the output before adding the next operation. CyberChef's live preview makes this fast — add one operation at a time.

---

### Fork and Merge: Processing Multiple Values

In some forensics or crypto challenges, you have multiple encoded blobs in one file, each on its own line. Processing them one at a time is slow. **Fork** lets you split the input on a delimiter and apply subsequent operations to each piece independently. **Merge** reassembles them.

**Recipe pattern:**
```
[Input: multiple base64 strings, one per line]
Fork (split on \n)
→ From Base64
→ Merge
```

**Key Points:**
- Fork splits on any delimiter: newline, comma, custom regex
- All subsequent operations until `Merge` apply to each chunk independently
- After `Merge`, all results are concatenated
- Nesting Forks is possible but quickly becomes hard to debug

---

### Label and Jump: Conditional Looping

CyberChef supports a primitive loop construct using **Label** (marks a position in the recipe) and **Jump** (returns to that label N times).

**Use case:** An input encoded 10 times with Base64.

**Recipe:**
```
Label [start]
From Base64
Jump [start] 9 (execute 9 more times = 10 total)
```

**Key Points:**
- Jump takes a label name and an iteration count
- This is not a conditional loop — it runs exactly N additional times
- **Conditional Jump** (`If`) checks a regex against the current output; if it matches, jumps to the label. Use this for "loop until the output looks like a flag."

**Example Conditional Jump for CTF:**
```
Label [top]
From Base64
Conditional Jump [top] (regex: `^[A-Za-z0-9+/]+=*$`, max iterations: 20)
```

[Inference] This pattern exits the loop when the output is no longer valid Base64, meaning you've hit the final decoded layer. Behavior depends on whether the regex correctly identifies your specific encoding — verify on your actual input.

---

### Saving and Sharing Recipes

CyberChef encodes the entire recipe + input into the URL fragment (the `#recipe=...` part). This means:

- You can share a complete recipe as a URL
- Recipes can be saved as `.json` files via the save button
- Saved recipes can be imported into a fresh CyberChef session

**For CTF team collaboration:** save your recipe file alongside the challenge artifact. This preserves your full decode chain for writeups.

**CLI equivalent with `cyberchef-cli` (or `cchef` on some distros):**

```bash
cchef -r recipe.json -i input.txt -o output.txt
```

- `-r` specifies the recipe JSON file
- `-i` specifies the input file (binary-safe)
- `-o` writes the output to a file instead of stdout

[Unverified] CLI availability and flag syntax may differ across package versions. Verify with `cchef --help` on your system.

---

### Common CTF Recipe Patterns

**Pattern 1 — Base64 → Hex → ASCII:**
```
From Base64 → From Hex
```

**Pattern 2 — URL decode → Base64 → decompress:**
```
URL Decode → From Base64 → Gunzip
```

**Pattern 3 — Strip binary decoration → binary to text:**
```
Find/Replace (regex `[^01]` → '') → From Binary
```

**Pattern 4 — XOR with known key → Base64:**
```
XOR (key: deadbeef, scheme: Standard) → From Base64
```

**Pattern 5 — Reverse string → ROT13 → From Hex:**
```
Reverse → ROT13 → From Hex
```

**Pattern 6 — Unknown layers (Magic-assisted start):**
```
Magic (depth 3) → inspect suggestions → manually build recipe
```

---

### Recognizing When CyberChef Is Not the Right Tool

CyberChef is a good fit for data transformation. It is not the right tool for:

- **Custom crypto with unknown keys** — use Python with `pycryptodome` for scripted brute-forcing
- **Binary format parsing** (PE headers, ELF structures) — use `010 Editor`, `binwalk`, or `pwndbg`
- **Network traffic decoding** — use Wireshark dissectors
- **Large file operations** — CyberChef's browser-based engine can be slow or fail on files over ~10MB

[Inference] For anything requiring iteration over many keys or many inputs, scripting in Python with the same underlying libraries (e.g., `base64`, `zlib`, `Crypto`) will be faster and more controllable than CyberChef's GUI.

---

### Worked Challenge Pattern: Flag Extraction

**Challenge description:** "We intercepted this message. Decode it to find the flag."

```
wx+hoq4XFgpNe1tbWlVSEUBJTlFQFllWW1VSD1laWQ==
```

**Step 1:** Trailing `==` → Base64.
`From Base64` → produces binary-looking output.

**Step 2:** Output starts with non-printable bytes → could be XOR'd.
Try `XOR Brute Force` (key length 1) → scan results for `CTF{` or `flag{` or known flag format.

**Step 3:** Key `0x3f` produces: `flag{r3c1p3_ch41n1ng_ftw}` (hypothetical example).

**Conclusion:** The challenge was Base64 → XOR with single byte `0x3f`. Total recipe:
```
From Base64 → XOR (key: 3f, scheme: Standard)
```

---

**Related Topics:**
- Base64 encoding internals and padding mechanics
- XOR cipher and single/multi-byte key brute forcing
- Entropy analysis for identifying encrypted vs. compressed data
- Scripting CyberChef-equivalent pipelines in Python
- Identifying and decoding gzip/zlib streams in CTF artifacts
- Custom alphabets in Base32/Base64 variants
- Hex editors vs. CyberChef for binary forensics workflows
- ROT13, Caesar, Atbash, and classical substitution ciphers