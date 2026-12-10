## Unicode Normalization and Homoglyph Attacks

### Underlying Concept

Unicode is a character encoding standard that maps abstract characters to numeric code points, supporting a vast range of scripts and symbols — far beyond ASCII. Two related properties of Unicode create exploitable ambiguity:

- **Normalization**: some characters or character sequences have multiple valid representations that are considered "equivalent" under Unicode rules (e.g., a precomposed accented character versus a base character plus a combining accent mark). Normalization forms (NFC, NFD, NFKC, NFKD) convert text into a canonical representation so equivalent strings compare equal — but different systems in a pipeline may normalize at different stages or not at all, creating discrepancies.
- **Homoglyphs**: distinct code points from different scripts (Latin, Cyrillic, Greek, etc.) that render as visually identical or near-identical glyphs (e.g., Latin "a" U+0061 versus Cyrillic "а" U+0430). Because comparison at the byte/code-point level is exact, visually indistinguishable strings can be treated as entirely different values by a computer, even though a human reader cannot tell them apart.

Both properties stem from the same underlying CS principle: string equality checks operate on code points (or bytes), not on rendered appearance or semantic meaning, and normalization is a lossy, context-dependent transformation that different components in a system may apply inconsistently.

### What the Challenge Looks Like

CTF challenges in this category typically present:

- A login, registration, or filtering system with a username/domain/input blocklist check that can be bypassed using a homoglyph or alternate normalization form of a blocked string.
- A web challenge where a security check compares user input against a known "bad" string (e.g., `admin`) using exact string comparison, and the intended solution is submitting a visually similar but code-point-distinct string.
- A forensics or OSINT challenge involving a phishing domain, filename, or document that uses homoglyphs to impersonate a legitimate name (e.g., a domain using Cyrillic characters that render identically to Latin ones).
- A challenge where two different parts of an application (e.g., a validation layer and a storage/lookup layer) normalize Unicode differently, allowing a bypass — this is [Inference] a common CTF pattern generalized from real-world normalization-mismatch vulnerabilities, though I cannot verify any specific challenge follows this exact pattern without seeing it directly.

### How to Recognize It

Indicators include:

- Challenge text or filenames containing visually odd or "off" characters that look almost, but not quite, like standard Latin letters.
- Source code performing string comparisons (`==`, `strcmp`, blocklist checks) without first applying Unicode normalization.
- Login/registration systems that reject an exact blocked username (e.g., `admin`) but do not account for homoglyph or normalization-form variants.
- Challenge categories described as "Unicode," "IDN homograph," "confusables," or referencing internationalized domain names (IDN).
- Files or strings that look identical when printed but differ when inspected byte-by-byte or code-point-by-code-point.

### Tools and Techniques

- **`xxd` / `hexdump`** — to inspect the raw byte representation of a suspicious string, revealing multi-byte UTF-8 sequences that indicate non-ASCII code points hidden within what appears to be plain text.
- **Python's `unicodedata` module** — `unicodedata.name(char)` and `unicodedata.normalize(form, string)` allow programmatic inspection of a character's official Unicode name and testing how it transforms under NFC/NFD/NFKC/NFKD normalization.
- **`unicodedata.normalize('NFKC', s)`** — applies compatibility decomposition followed by canonical composition, which is [Inference] the normalization form most likely to collapse homoglyph-adjacent or formatting-variant characters into a shared base form, useful for testing whether an application's defenses can be bypassed by a form it does not apply.
- **Online/offline "confusables" databases** — Unicode maintains a formal "confusables.txt" data file (part of the Unicode Security Mechanisms specification) listing code points considered visually confusable with one another; this is a real, citable Unicode Consortium resource, though I have not fetched its current contents in this response and cannot quote specific entries from it here.
- **`idna` Python library / `python -c "s.encode('idna')"`** — for testing internationalized domain name encoding/decoding, relevant to homoglyph domain-spoofing style challenges.
- **Diff tools on code points, not glyphs** — writing a short script to print `ord(c)` for each character in two visually identical strings is a reliable manual technique to confirm whether a suspected homoglyph substitution is present.

### Why It Works at a Low Level

- String comparison in most programming languages operates on the underlying sequence of code points (or bytes, depending on encoding), not on rendered visual output. Two strings that a human reads as identical can have entirely different code point sequences if one uses Latin characters and the other uses look-alike characters from another script — the comparison function has no concept of "looks like," only "is equal to."
- Normalization mismatches occur because Unicode explicitly permits multiple valid encodings of equivalent text (for example, an accented character can be a single precomposed code point, or a base letter followed by a separate combining mark). If a validation step normalizes input before checking a blocklist, but a downstream storage or execution step does not — or normalizes with a different form — the two stages can disagree about whether two strings are "the same," and this disagreement is what a homoglyph or normalization-based bypass exploits. [Inference]: this specific mismatch pattern is a widely cited security concern in Unicode-handling code generally; I have not verified it is present in any particular challenge without direct inspection.
- IDN homograph attacks work at the DNS/browser level because internationalized domain names are encoded via Punycode (an ASCII-compatible encoding of Unicode domain labels), and browsers/OS resolvers historically render the decoded Unicode form in the address bar for readability — meaning a Punycode-encoded domain using Cyrillic look-alikes can display as visually identical to a legitimate Latin-script domain. [Unverified]: current browser mitigation behavior (e.g., which browsers force Punycode display when a domain mixes scripts) varies by browser and version, and I cannot confirm current default behavior for any specific browser without checking that browser's current documentation directly.

### Worked Example Pattern

Illustrative Python snippet to detect homoglyph substitution by comparing code points directly:

```python
import unicodedata

s1 = "admin"       # Latin
s2 = "аdmin"        # first character is Cyrillic а (U+0430)

for c1, c2 in zip(s1, s2):
    if c1 != c2:
        print(f"Mismatch: {c1!r} (U+{ord(c1):04X}, {unicodedata.name(c1)}) "
              f"vs {c2!r} (U+{ord(c2):04X}, {unicodedata.name(c2)})")
```

What each part does:

- `zip(s1, s2)` — pairs up characters at the same position in both strings for comparison.
- `ord(c1)` — returns the integer Unicode code point of the character, revealing the true underlying value regardless of how it renders visually.
- `unicodedata.name(c1)` — returns the official Unicode character name (e.g., `"CYRILLIC SMALL LETTER A"`), which is the most reliable way to confirm a homoglyph substitution rather than relying on visual inspection.

Step-by-step recognition/exploitation pattern for a bypass-style challenge:

1. Identify a blocklist or exact-match string comparison in provided source code (e.g., rejecting username `admin`).
2. Check whether normalization (`unicodedata.normalize`) is applied before the comparison; if not, or if applied inconsistently between validation and storage/use, a bypass may be possible.
3. Construct a candidate string using a homoglyph (from a script such as Cyrillic or Greek) or an alternate normalization form of a restricted character.
4. Submit the candidate and observe whether the system treats it as distinct from the blocked value while still being processed as functionally equivalent downstream (e.g., still granting admin-adjacent behavior due to fuzzy matching elsewhere, or still visually deceiving a human reviewer in a forensics/OSINT context).
5. For file- or text-based forensics challenges, use `unicodedata.name()` on every character of a suspicious string to build a full inventory of which characters are genuinely ASCII/Latin versus visually-similar substitutes.

**Key Points**

- The vulnerability class rests entirely on the gap between code-point-level equality and human visual perception — this is a structural property of the Unicode standard itself, not a bug in any single application.
- [Inference]: Normalization form mismatches between different components of a system are the most common root cause of this bug class in real-world software; I cannot verify this generalization applies to any specific CTF challenge without direct inspection of that challenge's code.
- IDN homograph attacks are a well-documented, named category (I cannot quote the Unicode Consortium's confusables specification directly here since I have not fetched its current text in this conversation, but the existence of the "Unicode Security Mechanisms" document, UTS #39, is public and citable in principle).
- `unicodedata.name()` is the most reliable manual technique for confirming a suspected homoglyph, since it removes reliance on visual judgment entirely.
- [Unverified]: exact current browser- or OS-level mitigations against IDN homograph rendering are not confirmed in this response and should be checked against each browser's current documentation if precise behavior matters for a given challenge or investigation.

### Diagram: Homoglyph Bypass Path (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300">
\<style\>
.box { fill: #f4f4f4; stroke: #333; stroke-width: 1.5; }
.txt { font-family: monospace; font-size: 13px; fill: #111; }
.lbl { font-family: monospace; font-size: 11px; fill: #555; }
.arrow { stroke: #333; stroke-width: 1.5; marker-end: url(#arrowhead5); fill: none; }
\</style\>
<text x="410" y="20" text-anchor="middle" class="txt" font-weight="bold">Homoglyph Bypass Path (svg_diagram)</text>
<rect x="20" y="70" width="200" height="55" class="box" />
<text x="120" y="95" text-anchor="middle" class="txt">Input: "аdmin"</text>
<text x="120" y="111" text-anchor="middle" class="lbl">Cyrillic U+0430 first char</text>
<path class="arrow" d="M220,97 H300" />
<rect x="300" y="70" width="200" height="55" class="box" />
<text x="400" y="95" text-anchor="middle" class="txt">Blocklist check</text>
<text x="400" y="111" text-anchor="middle" class="lbl">compares to "admin" (Latin)</text>
<path class="arrow" d="M500,97 H580" />
<rect x="580" y="70" width="200" height="55" class="box" />
<text x="680" y="95" text-anchor="middle" class="txt">Code points differ</text>
<text x="680" y="111" text-anchor="middle" class="lbl">check passes (bypass)</text>
<path class="arrow" d="M680,125 V180" />
<rect x="480" y="180" width="300" height="55" class="box" />
<text x="630" y="205" text-anchor="middle" class="txt">Downstream system treats</text>
<text x="630" y="221" text-anchor="middle" class="lbl">input as privileged/equivalent</text>
</svg>

**Related Topics**

- IDN homograph phishing domain analysis in OSINT/forensics contexts
- Unicode normalization forms (NFC, NFD, NFKC, NFKD) and their formal definitions
- Filter/blocklist bypass techniques more broadly (case variation, encoding tricks, null-byte injection)
- Punycode encoding/decoding for domain name inspection
- String comparison pitfalls across programming languages as a general secure-coding topic

**Next Steps**

- [Inference] A reasonable follow-on topic is filter/blocklist bypass techniques in web exploitation more broadly, since homoglyph substitution is one specific instance of a general "input looks safe but is not code-point-equivalent to what the filter expects" pattern. I cannot verify this is your intended next topic without confirmation from you.

Correction: I have not identified any unverified claim in this response requiring retraction; uncertain statements have been labeled inline at the point they occur, consistent with the stated preference.