## URL Encoding and HTML Entity Encoding

### The Concept: Character Set Restrictions in Protocols

Both URL encoding and HTML entity encoding solve the same class of problem: certain characters carry **syntactic meaning** within a protocol or markup language, making it impossible to use them as literal data without ambiguity or breakage. Encoding provides an escape mechanism — a way to represent those characters as data rather than syntax.

The two systems operate in different contexts, encode different sets of characters, and use different escape syntax. Conflating them is a common source of CTF mistakes and a source of real-world vulnerabilities.

---

### URL Encoding (Percent Encoding)

#### Underlying Standard

Defined in RFC 3986. A URL is composed of components — scheme, authority, path, query, fragment — each with its own set of characters that are either **reserved** (syntactically meaningful), **unreserved** (safe anywhere), or neither.

**Unreserved characters** (never encoded):

$$\texttt{A-Z} \quad \texttt{a-z} \quad \texttt{0-9} \quad \texttt{-} \quad \texttt{\_} \quad \texttt{.} \quad \texttt{\textasciitilde}$$

**Reserved characters** (carry structural meaning in URLs):

```
: / ? # [ ] @ ! $ & ' ( ) * + , ; =
```

Every other byte — including reserved characters used as data — must be percent-encoded.

#### Encoding Mechanics

Percent encoding replaces a byte with `%XX` where `XX` is the uppercase two-digit hex value of the byte.

$$\text{byte} \rightarrow \texttt{\%} + \text{hex}(\text{byte})$$

**Examples:**

```
space → %20
/     → %2F
=     → %3D
&     → %26
+     → %2B  (note: + means space in form data, not URL path)
"     → %22
<     → %3C
>     → %3E
#     → %23
%     → %25  (the encoding of the escape character itself)
null  → %00
```

**Multi-byte characters (UTF-8):** Non-ASCII characters are first encoded as UTF-8 bytes, then each byte is percent-encoded.

$$\text{€} \xrightarrow{\text{UTF-8}} \texttt{E2 82 AC} \xrightarrow{\text{percent}} \texttt{\%E2\%82\%AC}$$

#### The `+` Ambiguity

In `application/x-www-form-urlencoded` (HTML form POST bodies and query strings), `+` encodes a space — this is a separate convention from RFC 3986 percent encoding, where space is `%20` and `+` is a literal plus sign.

This distinction matters for CTF input handling:

```
Query string: name=hello+world   → name = "hello world"  (form encoding)
Query string: name=hello%20world → name = "hello world"  (RFC 3986)
Query string: name=hello%2Bworld → name = "hello+world"  (literal plus)
```

Mismatches between how a server decodes these create injection opportunities.

#### Double Encoding

A server that decodes percent encoding twice will interpret `%2500` as `%00` (null byte) because:

$$\texttt{\%2500} \xrightarrow{\text{decode}} \texttt{\%00} \xrightarrow{\text{decode again}} \texttt{null byte}$$

This is because `%25` decodes to `%`, which combines with `00` to form `%00` on the second pass.

Double encoding bypasses filters that scan for encoded dangerous characters but apply the filter before full decoding.

```
Filter blocks:  %00         (null byte encoded)
Attacker sends: %2500       (double-encoded null)
Server decodes once → %00 passes filter
Server decodes again → null byte reaches target
```

[Inference] Whether double decoding occurs depends entirely on the application's input pipeline. Behavior varies across frameworks and cannot be generalized. This is an architectural observation, not a guaranteed bypass.

---

### URL Encoding: CTF Patterns and Tool Application

#### Recognition

- Strings containing `%XX` sequences where `XX` is a valid hex pair
- Input in HTTP traffic (Wireshark/pcap challenges), web challenge source code, or encoded cookie values
- URL encoding is often layered — a value encoded once for a URL, then that URL embedded in another URL

#### Tool Application

```bash
# Decode URL-encoded string
python3 -c "from urllib.parse import unquote; print(unquote('%66%6C%61%67%7B%75%72%6C%7D'))"
# unquote: decodes %XX sequences; handles UTF-8 multi-byte sequences correctly

# Decode + as space (form encoding)
python3 -c "from urllib.parse import unquote_plus; print(unquote_plus('flag+value%3Dtest'))"
# unquote_plus: also converts + → space

# Encode a string for use in a URL path
python3 -c "from urllib.parse import quote; print(quote('flag{url}/test'))"
# quote: encodes everything except unreserved chars; / is NOT encoded by default
# quote('flag{url}/test', safe='') encodes / as well

# Encode for query string value
python3 -c "from urllib.parse import quote_plus; print(quote_plus('a=1&b=2'))"
# quote_plus: encodes space as +, encodes & and =

# curl with automatic encoding
curl -G --data-urlencode "q=flag{value}&id=1" http://target/search
# --data-urlencode: encodes the value and appends as query parameter

# Using python requests
python3 -c "
import requests
r = requests.get('http://target/', params={'q': 'flag{value}&id=1'})
print(r.url)  # shows how requests encodes the parameters
"
```

**Manual decode in bash:**

```bash
# Using printf with hex escapes
printf '%b' "$(echo '%66%6C%61%67' | sed 's/%/\\x/g')"
# sed: replaces % with \x so printf interprets them as hex escapes
# %b: interpret backslash escapes

# Using xxd pipeline
echo '%66%6C%61%67' | tr -d '%' | xxd -r -p
# tr -d '%': strip all % characters
# xxd -r -p: treat remaining as plain hex, decode to binary
# Note: only works correctly if no non-hex chars remain
```

---

### HTML Entity Encoding

#### Underlying Standard

Defined by the HTML specification (WHATWG). HTML documents use `<`, `>`, `&`, `"`, and `'` as structural syntax. To include these as literal text content, they must be escaped using **character references**.

Three syntactic forms exist:

**Named entities** — mnemonic names for characters:
```
&lt;    → 
&gt;    → >
&amp;   → &
&quot;  → "
&apos;  → '  (valid in XML/XHTML; inconsistent in older HTML parsers)
&nbsp;  → non-breaking space (U+00A0)
```

**Decimal numeric references** — `&#N;` where N is the Unicode code point in decimal:
```
&#60;   → <    (U+003C)
&#62;   → >    (U+003E)
&#38;   → &    (U+0026)
&#34;   → "    (U+0022)
&#65;   → A    (U+0041)
```

**Hexadecimal numeric references** — `&#xN;` where N is the Unicode code point in hex:
```
&#x3C;  → 
&#x3E;  → >
&#x26;  → &
&#x22;  → "
&#x41;  → A
```

All three forms are equivalent and interchangeable for the same character. A conforming HTML parser will decode all of them to the same Unicode code point.

#### Encoding Mechanics

The code point of a character is its integer position in Unicode. HTML numeric references directly encode this value.

$$\texttt{\&\#} + \text{decimal}(\text{codepoint}) + \texttt{;} \quad \text{or} \quad \texttt{\&\#x} + \text{hex}(\text{codepoint}) + \texttt{;}$$

For ASCII characters, the Unicode code point equals the ASCII value:

$$\text{`A'} = \text{ASCII } 65 = \text{Unicode U+0041} \rightarrow \texttt{\&\#65;} \equiv \texttt{\&\#x41;} \equiv \texttt{\&A?} \text{ (no named entity)}$$

Named entities exist only for a defined subset of Unicode characters. Numeric references work for any Unicode code point.

---

### HTML Entity Encoding: CTF Patterns and Tool Application

#### Recognition

- Strings containing `&name;`, `&#decimal;`, or `&#xhex;` sequences
- Common in web challenge source code, HTTP responses, or challenge description text
- Often used to obfuscate script payloads or flag text in HTML source
- Mixed encoding (some chars as named entities, others as numeric) is a deliberate obfuscation technique

#### Tool Application

```bash
# Python — decode HTML entities
python3 -c "
from html import unescape
print(unescape('&#102;&#108;&#97;&#103;&#123;&#104;&#116;&#109;&#108;&#125;'))
"
# html.unescape: decodes all named, decimal, and hex numeric references
# Output: flag{html}

# Encode to HTML entities
python3 -c "
from html import escape
print(escape('<script>alert(1)</script>'))
"
# html.escape: encodes &, <, >, optionally " and '
# Output: &lt;script&gt;alert(1)&lt;/script&gt;

# Decode using BeautifulSoup (handles malformed entities)
python3 -c "
from bs4 import BeautifulSoup
soup = BeautifulSoup('&#102;l&#97;g', 'html.parser')
print(soup.get_text())
"

# Full decode including named entities
python3 -c "
import html.parser
print(html.unescape('&lt;b&gt;flag&amp;value&lt;/b&gt;'))
"
```

#### Numeric Range Notes

```python
# All printable ASCII as decimal entities
''.join(f'&#{ord(c)};' for c in 'flag{html}')
# &#102;&#108;&#97;&#103;&#123;&#104;&#116;&#109;&#108;&#125;

# Hex entities (zero-padded or not — both valid)
''.join(f'&#x{ord(c):02x};' for c in 'flag{html}')
# &#x66;&#x6c;&#x61;&#x67;&#x7b;&#x68;&#x74;&#x6d;&#x6c;&#x7d;
```

---

### Security-Relevant Distinctions: XSS Context

The core reason HTML entity encoding matters in CTF web challenges is **Cross-Site Scripting (XSS)**. Whether an entity-encoded payload executes depends entirely on **which HTML parsing context it lands in**.

```
HTML context:    &#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;
                 → parser decodes to: <script>alert(1)</script>
                 → EXECUTES if injected into raw HTML content

Attribute context: <input value="&#x22;>&#x3C;script&#x3E;alert(1)">
                    → &#x22; decodes to " which closes the attribute
                    → EXECUTES

JavaScript context: <script>var x = "&#x3C;script&#x3E;"</script>
                    → JS engine receives the literal string &#x3C;...
                    → HTML entities are NOT decoded inside <script> blocks
                    → DOES NOT execute as HTML
```

[Inference] HTML parser behavior varies across browsers and parsing modes. The above reflects standard behavior under the HTML5 specification but may differ in legacy contexts. Behavior is not guaranteed to be uniform.

**The rule:** HTML entities are decoded by the HTML parser before the content is handled. If your payload lands in a JavaScript string context, CSS context, or URL attribute before the HTML parser touches it, entity decoding may not apply.

---

### Interaction Between URL and HTML Encoding

Web applications frequently apply both encodings in sequence. Understanding the order of decoding is critical.

A URL embedded in an HTML page:

```html
<a href="/search?q=%3Cscript%3E">click</a>
```

The browser processes this as:
1. HTML parser reads the attribute value: `/search?q=%3Cscript%3E`
2. Browser fetches the URL; HTTP layer decodes `%3C` → `<`, `%3E` → `>`
3. Server receives query parameter `q` = `<script>`

Now consider HTML entity encoding inside the URL:

```html
<a href="/search?q=&#x3C;script&#x3E;">click</a>
```

1. HTML parser decodes `&#x3C;` → `<`, `&#x3E;` → `>` in the attribute value
2. Result: `/search?q=<script>` — the `<` and `>` are now literal, not percent-encoded
3. Browser may or may not percent-encode them before sending the request

[Inference] The order of decode operations depends on the browser and application stack. Chained encoding behavior requires empirical testing in each target environment.

---

### Mixed and Layered Encoding: CTF Worked Example

**Challenge source:**

```
&#37;&#54;&#54;&#37;&#54;&#67;&#37;&#54;&#49;&#37;&#54;&#55;&#37;&#55;&#66;&#37;&#54;&#68;&#37;&#54;&#57;&#37;&#55;&#56;&#37;&#55;&#68;
```

**Step 1 — Identify outer encoding:** `&#NN;` patterns — HTML decimal entities.

```python
from html import unescape
s = "&#37;&#54;&#54;&#37;&#54;&#67;&#37;&#54;&#49;&#37;&#54;&#55;&#37;&#55;&#66;&#37;&#54;&#68;&#37;&#54;&#57;&#37;&#55;&#56;&#37;&#55;&#68;"
decoded = unescape(s)
print(decoded)
# %66%6C%61%67%7B%6D%69%78%7D
```

**Step 2 — Identify inner encoding:** `%XX` patterns — URL percent encoding.

```python
from urllib.parse import unquote
print(unquote(decoded))
# flag{mix}
```

---

### Null Byte Injection via Encoding

In languages like C and PHP (legacy), strings are null-terminated. A `%00` in a URL or `&#0;` in HTML input can truncate string operations.

```
Request: /files/%2e%2e%2f%2e%2e%2fetc%2fpasswd%00.jpg
Decoded: /../../../etc/passwd\0.jpg
C layer: reads until null → /../../../etc/passwd
Extension check: sees .jpg → passes
File opened: /etc/passwd
```

[Inference] Null byte injection effectiveness depends heavily on the language runtime, PHP version, and whether the application uses C-extension file operations. This class of vulnerability is largely patched in modern PHP (5.3.4+) but may appear in CTF challenges simulating legacy systems.

---

### Path Traversal via URL Encoding

Directory traversal strings `../` can be encoded to bypass naive filters:

```
Plain:           ../../../etc/passwd
Encoded:         %2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd
Double-encoded:  %252e%252e%252f%252e%252e%252f
Mixed:           ..%2f..%2f..%2fetc%2fpasswd
Unicode encoded: %c0%ae%c0%ae%2f  (non-standard UTF-8 for .)
```

Each variant targets a different layer of filtering. The principle: if a WAF or filter checks for literal `../` but the application decodes before accessing the filesystem, the encoded form bypasses the filter.

---

### Python Cheat Sheet: Both Systems

```python
from urllib.parse import quote, unquote, quote_plus, unquote_plus
from html import escape, unescape

# URL encode (safe='' encodes everything including /)
quote('flag{url}/path', safe='')
# 'flag%7Burl%7D%2Fpath'

# URL decode
unquote('%66%6C%61%67%7B%75%72%6C%7D')
# 'flag{url}'

# Double URL encode
quote(quote('flag{url}', safe=''), safe='')
# 'flag%257Burl%257D'

# HTML encode
escape('<script>alert("xss")</script>', quote=True)
# '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'
# quote=True: also encodes double quotes

# HTML decode
unescape('&#102;&#108;&#97;&#103;')
# 'flag'

# Encode to full numeric HTML entities (no named entities)
''.join(f'&#{ord(c)};' for c in 'flag{html}')

# Encode to hex HTML entities
''.join(f'&#x{ord(c):x};' for c in 'flag{html}')
```

---

### Quick Reference: Common Encoded Characters

| Char | URL (`%XX`) | HTML Named | HTML Decimal | HTML Hex |
|---|---|---|---|---|
| `<` | `%3C` | `&lt;` | `&#60;` | `&#x3C;` |
| `>` | `%3E` | `&gt;` | `&#62;` | `&#x3E;` |
| `&` | `%26` | `&amp;` | `&#38;` | `&#x26;` |
| `"` | `%22` | `&quot;` | `&#34;` | `&#x22;` |
| `'` | `%27` | `&apos;` | `&#39;` | `&#x27;` |
| ` ` | `%20` / `+` | `&nbsp;` | `&#160;` | `&#xA0;` |
| `/` | `%2F` | — | `&#47;` | `&#x2F;` |
| `%` | `%25` | — | `&#37;` | `&#x25;` |
| `\x00` | `%00` | — | `&#0;` | `&#x0;` |
| `=` | `%3D` | — | `&#61;` | `&#x3D;` |

---

**Related Topics**

- XSS (Cross-Site Scripting) — injection contexts, filter bypass using encoding variants
- SQL injection encoding — hex literals, char() functions, URL-encoded payloads in HTTP parameters
- Path traversal and directory traversal — `../` variants through encoding layers
- Unicode normalization attacks — NFC/NFKC collapsing encoded forms to bypass filters
- HTTP request smuggling — encoding interactions between proxies and backend servers
- Content Security Policy — how browsers decide what decoded content is safe to execute
- CyberChef encoding recipes — chaining decode operations for multi-layer CTF challenges
- XML entity encoding and XXE — `&lt;`, CDATA sections, and external entity injection