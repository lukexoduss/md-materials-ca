## Parsing HTML with BeautifulSoup and lxml

### The Underlying Concept: HTML as a Tree

HTML is a serialized representation of a **DOM tree** (Document Object Model). Parsing HTML means deserializing that text back into a navigable tree structure where each element is a node with a parent, children, siblings, and attributes.

```mermaid
graph TD
    A[html] --> B[head]
    A --> C[body]
    B --> D[title]
    C --> E[div.container]
    C --> F[form#login]
    E --> G[h1]
    E --> H[p]
    F --> I["input[name=username]"]
    F --> J["input[name=csrf_token type=hidden]"]
    F --> K["button[type=submit]"]
```

In CTF, the DOM tree contains:
- **CSRF tokens** hidden in `<input type="hidden">`
- **Nonces**, **session identifiers**, and **API keys** embedded in `<script>` tags or `data-*` attributes
- **Flag text** rendered inside a specific `<div>` or `<span>`
- **Links** to hidden endpoints embedded in `<a href>`
- **Comments** (`<!-- -->`) that developers left in HTML containing credentials or internal paths

Parsing this reliably with regex alone is fragile. A dedicated HTML parser navigates the actual tree.

---

### Parser Backend Comparison

BeautifulSoup is a **parsing interface** — it delegates actual HTML parsing to a backend. The backend determines correctness, speed, and tolerance for malformed HTML.

| Backend | `pip` name | Speed | Malformed HTML tolerance | Notes |
|---|---|---|---|---|
| `html.parser` | stdlib | Medium | Medium | No install needed; pure Python |
| `lxml` | `lxml` | Fast | High | C-based; most commonly used in CTF |
| `html5lib` | `html5lib` | Slow | Highest | Parses exactly as a browser would |
| `lxml-xml` | `lxml` | Fast | Strict | For valid XML only |

**For CTF:** Use `lxml` as the default backend. It is fast and handles the broken HTML common in CTF challenge pages. Use `html5lib` only when the challenge requires browser-accurate parsing (e.g., an XSS challenge where you need to understand what the browser's parser produces).

---

### Instantiating BeautifulSoup

```python
from bs4 import BeautifulSoup

html = requests_response.text          # string from requests
# or
html = open('page.html').read()
# or
html = b'<html>...</html>'             # bytes also accepted

soup = BeautifulSoup(html, 'lxml')
# second argument is the parser backend — always specify it explicitly
# omitting it triggers a warning and non-deterministic backend selection
```

**Key Points:**
- `BeautifulSoup(html, 'lxml')` returns the root `BeautifulSoup` object, which behaves like a `Tag` representing the entire document.
- Pass `features='lxml'` as an alternative to the positional string — both work.
- For XML documents (API responses, SVG): `BeautifulSoup(data, 'lxml-xml')` or `BeautifulSoup(data, 'xml')`.

---

### Core Navigation Model

Every node in the tree is a `Tag` object (or `NavigableString` for text content). Key properties:

```python
tag = soup.find('div')

tag.name            # 'div'
tag.attrs           # dict: {'class': ['container'], 'id': 'main'}
tag['id']           # 'main'  — attribute access like a dict
tag.get('id')       # 'main'  — safe get, returns None if missing
tag.string          # text if tag has exactly one text child, else None
tag.get_text()      # all text content recursively, including nested tags
tag.get_text(separator=' ', strip=True)  # join text nodes with separator, strip whitespace

tag.parent          # immediate parent Tag
tag.children        # iterator over direct children
tag.descendants     # iterator over all descendants (recursive)
tag.next_sibling    # next node at the same level (may be NavigableString '\n')
tag.previous_sibling
tag.next_element    # next node in parse order (depth-first)
tag.contents        # list of direct children
```

**Key Points:**
- `tag.string` returns `None` if the tag contains multiple children or nested tags — use `tag.get_text()` to extract all text recursively.
- `tag.next_sibling` is often a `NavigableString` containing just whitespace. Filter with `isinstance(node, Tag)` when iterating siblings.
- `tag.attrs` returns lists for multi-value attributes like `class` (`['container', 'active']`), and strings for single-value attributes.

---

### Finding Elements

#### `find()` — Returns the First Match

```python
# By tag name
soup.find('h1')                        # first <h1>

# By attribute
soup.find('input', {'name': 'csrf_token'})
soup.find('input', attrs={'type': 'hidden', 'name': 'token'})

# By id (shorthand)
soup.find(id='flag')                   # equivalent to attrs={'id': 'flag'}

# By CSS class (note: class is a Python keyword, use class_)
soup.find('div', class_='secret')
soup.find('div', class_='alert alert-success')  # matches if all classes present

# Returns None if not found — always check
tag = soup.find('div', id='flag')
if tag:
    print(tag.get_text())
```

#### `find_all()` — Returns a List of All Matches

```python
# All links
soup.find_all('a')

# All hidden inputs
hidden = soup.find_all('input', {'type': 'hidden'})
for inp in hidden:
    print(inp.get('name'), inp.get('value'))

# Limit results
soup.find_all('a', limit=10)           # first 10 only

# By regex on attribute value
import re
soup.find_all('input', {'name': re.compile(r'token|csrf|nonce', re.I)})

# By regex on tag name
soup.find_all(re.compile(r'^h[1-6]$'))  # all heading tags h1-h6

# Recursive=False: direct children only
soup.find('div', id='wrapper').find_all('a', recursive=False)
```

#### CSS Selectors with `select()` and `select_one()`

CSS selector syntax is often more concise than `find`/`find_all` for complex queries:

```python
# select() returns a list; select_one() returns the first or None

# By tag
soup.select('a')
soup.select_one('h1')

# By id
soup.select_one('#flag')               # equivalent to find(id='flag')
soup.select_one('div#flag')

# By class
soup.select('.secret')
soup.select('div.alert.alert-success') # both classes

# Descendant (space)
soup.select('div.container a')         # all <a> inside div.container

# Direct child (>)
soup.select('ul > li')                 # <li> that are direct children of <ul>

# By attribute
soup.select('input[type="hidden"]')
soup.select('a[href^="http"]')         # href starts with "http"
soup.select('a[href$=".php"]')         # href ends with ".php"
soup.select('a[href*="admin"]')        # href contains "admin"

# Nth-child
soup.select('tr:nth-of-type(2)')       # second <tr>
soup.select('li:first-child')

# Combine
soup.select('form#login input[type="hidden"]')
```

**Key Points:**
- `select()` supports most CSS3 selectors but not pseudo-elements or pseudo-classes requiring JS state.
- CSS selectors are often cleaner than chained `find()` calls for multi-condition queries.
- `select_one()` is equivalent to `find()` but uses CSS selector syntax.

---

### Extracting Common CTF Artifacts

#### CSRF Token

```python
# Pattern 1: hidden input
csrf = soup.find('input', {'name': re.compile(r'csrf|token|_token', re.I)})
token = csrf['value'] if csrf else None

# Pattern 2: meta tag (common in SPA frameworks)
meta = soup.find('meta', {'name': re.compile(r'csrf', re.I)})
token = meta.get('content') if meta else None

# Pattern 3: inline JavaScript variable
script_text = soup.find('script', string=re.compile(r'csrf|csrfToken'))
if script_text:
    m = re.search(r'csrf[Tt]oken\s*[=:]\s*["\']([^"\']+)["\']', script_text.string)
    token = m.group(1) if m else None
```

#### All Hidden Input Values

```python
hidden_fields = {}
for inp in soup.find_all('input', {'type': 'hidden'}):
    name = inp.get('name')
    value = inp.get('value', '')
    if name:
        hidden_fields[name] = value

print(hidden_fields)
# e.g., {'csrf_token': 'a3f...', '_method': 'PUT', 'user_id': '42'}
```

This pattern is used to reconstruct a full form submission with all required hidden fields.

#### All Links (Endpoint Discovery)

```python
from urllib.parse import urljoin

BASE = 'http://challenge.ctf.example'
links = set()

for a in soup.find_all('a', href=True):
    href = a['href'].strip()
    if href and not href.startswith(('javascript:', 'mailto:', '#')):
        full = urljoin(BASE, href)   # resolve relative URLs
        links.add(full)

for link in sorted(links):
    print(link)
```

**Key Points:**
- `urljoin(BASE, href)` handles relative paths (`/admin/flag`), relative URLs (`../secret`), and absolute URLs correctly.
- Always filter `javascript:` and `mailto:` hrefs — they are not HTTP endpoints.

#### HTML Comments

```python
from bs4 import Comment

comments = soup.find_all(string=lambda text: isinstance(text, Comment))
for c in comments:
    print(c.strip())
    # May contain: <!-- password: hunter2 --> or <!-- TODO: remove /debug endpoint -->
```

#### `data-*` Attributes

```python
# <div data-token="secret123" data-user-id="42">
div = soup.find('div', attrs={'data-token': True})  # any value
print(div['data-token'])    # 'secret123'
print(div['data-user-id'])  # '42'

# Find all elements with any data attribute
for tag in soup.find_all(True):  # True matches all tags
    for attr, val in tag.attrs.items():
        if attr.startswith('data-'):
            print(f"{tag.name}[{attr}] = {val}")
```

#### Script Tag Content (Embedded JSON / Tokens)

```python
# <script type="application/json" id="__NEXT_DATA__">{"props": {"token": "..."}}</script>
import json

script = soup.find('script', {'id': '__NEXT_DATA__'})
if script:
    data = json.loads(script.string)
    token = data['props']['token']

# Generic: extract all inline scripts
for script in soup.find_all('script'):
    if script.string:
        text = script.string
        # Search for API keys, tokens, flags
        for m in re.finditer(r'["\']([A-Za-z0-9_\-]{20,})["\']', text):
            print(m.group(1))
```

---

### Using lxml Directly

BeautifulSoup is the easier interface, but `lxml` directly offers:
- **XPath** — a more powerful query language than CSS selectors
- **Significantly faster** parsing for large documents
- Better suited for XML APIs and SOAP responses

#### lxml + XPath

```python
from lxml import etree, html

# Parse HTML
tree = html.fromstring(response.text)
# For XML
tree = etree.fromstring(response.content)

# XPath queries — always returns a list
# Select by tag
tree.xpath('//a')                                # all <a> tags
tree.xpath('//a/@href')                          # all href attribute values (strings)

# Select by attribute
tree.xpath('//input[@type="hidden"]/@value')     # value attrs of all hidden inputs
tree.xpath('//input[@name="csrf_token"]/@value') # specific input value

# Text content
tree.xpath('//div[@id="flag"]/text()')           # direct text children
tree.xpath('//div[@id="flag"]//text()')          # all text recursively

# Conditional
tree.xpath('//a[contains(@href, "admin")]/@href')       # href containing "admin"
tree.xpath('//input[starts-with(@name, "token")]')      # name starting with "token"

# Position
tree.xpath('//table/tr[2]/td[1]/text()')         # row 2, col 1 of table
tree.xpath('(//div[@class="result"])[1]')        # first result div

# Comments
tree.xpath('//comment()')

# Combined: inputs inside a specific form
tree.xpath('//form[@id="login"]//input/@name')
```

**Key Points:**
- XPath uses 1-based indexing: `[1]` is the first element, not `[0]`.
- `//` means "anywhere in the document". `/` means direct child.
- `@attr` selects attribute values. Without `@`, selects element nodes.
- `text()` selects direct text node children. `//text()` selects all descendant text.
- XPath returns a list even for single matches — index `[0]` or check length.

#### lxml XPath for Tables (Common CTF Data Extraction)

```python
from lxml import html

tree = html.fromstring(r.text)
rows = tree.xpath('//table[@id="results"]/tbody/tr')

for row in rows:
    cells = row.xpath('td//text()')   # text from all td descendants
    print(cells)
    # ['username', 'admin', '2024-01-01']
```

---

### Worked Example: Scraping Paginated Admin Panel

**Challenge:** Admin panel lists users across multiple pages. One user has the flag in their profile. Enumerate all pages and find it.

```python
import requests, re
from bs4 import BeautifulSoup
from urllib.parse import urljoin

s = requests.Session()
BASE = 'http://challenge.ctf.example'
FLAG = re.compile(r'[A-Z0-9_]+\{[^}]+\}')

# Login first
r = s.get(f'{BASE}/login')
soup = BeautifulSoup(r.text, 'lxml')
csrf = soup.find('input', {'name': 'csrf_token'})['value']

s.post(f'{BASE}/login', data={
    'username': 'admin', 'password': 'admin', 'csrf_token': csrf
})

# Enumerate pages
page = 1
while True:
    r = s.get(f'{BASE}/admin/users', params={'page': page})
    if r.status_code != 200:
        break

    soup = BeautifulSoup(r.text, 'lxml')

    # Extract user profile links
    links = [urljoin(BASE, a['href'])
             for a in soup.select('table tbody tr td a[href*="/user/"]')]

    if not links:
        print(f"[*] No more links on page {page}, stopping.")
        break

    for url in links:
        profile = s.get(url)
        m = FLAG.search(profile.text)
        if m:
            print(f'[+] Flag found at {url}: {m.group()}')
            import sys; sys.exit(0)

    # Check for next page link
    next_btn = soup.select_one('a[rel="next"], a:contains("Next")')
    if not next_btn:
        break

    page += 1

print('[-] Flag not found across all pages')
```

---

### Worked Example: Extracting Embedded JSON State

**Challenge:** A React/Next.js app embeds its state in `<script id="__NEXT_DATA__">`. The flag or a token is inside.

```python
import requests, json
from bs4 import BeautifulSoup

r = requests.get('http://challenge.ctf.example/')
soup = BeautifulSoup(r.text, 'lxml')

script = soup.find('script', {'id': '__NEXT_DATA__'})
if not script or not script.string:
    print('[-] No __NEXT_DATA__ found')
    exit()

data = json.loads(script.string)

# Pretty print to explore structure
import json
print(json.dumps(data, indent=2)[:3000])

# Navigate to suspected flag location
try:
    flag = data['props']['pageProps']['flag']
    print(f'[+] Flag: {flag}')
except KeyError:
    # Recursively search all string values for flag pattern
    import re
    FLAG = re.compile(r'[A-Z0-9_]+\{[^}]+\}')

    def search_json(obj, path=''):
        if isinstance(obj, str):
            m = FLAG.search(obj)
            if m:
                print(f'[+] Flag at {path}: {m.group()}')
        elif isinstance(obj, dict):
            for k, v in obj.items():
                search_json(v, f'{path}.{k}')
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                search_json(v, f'{path}[{i}]')

    search_json(data)
```

---

### Handling Encoding Issues

CTF pages sometimes use non-UTF-8 encodings, or `requests` guesses wrong:

```python
# requests may guess wrong encoding from headers
print(r.encoding)           # what requests thinks the encoding is
print(r.apparent_encoding)  # chardet/charset-normalizer detection

# Force correct encoding before passing to BeautifulSoup
r.encoding = 'utf-8'        # or 'latin-1', 'shift-jis', etc.
soup = BeautifulSoup(r.text, 'lxml')

# Or pass raw bytes to BeautifulSoup and let the parser detect
soup = BeautifulSoup(r.content, 'lxml')  # lxml reads <meta charset>
```

---

### Malformed HTML Behavior

CTF servers sometimes serve intentionally broken HTML (unclosed tags, mismatched nesting). Parser behavior in these cases:

[Inference] `lxml` closes unclosed tags according to its internal HTML5-like rules, which [Inference] may not match exactly what a browser produces. `html5lib` aims to match browser behavior most closely. For XSS challenges where you need to reason about what the browser parses, use `html5lib` as your reference.

```python
broken = '<div><p>text<span>more</div>'
soup_lxml = BeautifulSoup(broken, 'lxml')
soup_html5 = BeautifulSoup(broken, 'html5lib')

# These may produce different trees
print(soup_lxml.prettify())
print(soup_html5.prettify())
```

---

### Quick Reference

```python
# One-liners for common CTF extractions
soup = BeautifulSoup(r.text, 'lxml')

csrf    = soup.find('input', {'name': 'csrf_token'})['value']
flag    = soup.find(id='flag').get_text(strip=True)
links   = [a['href'] for a in soup.find_all('a', href=True)]
hidden  = {i['name']: i.get('value','') for i in soup.find_all('input',{'type':'hidden'}) if i.get('name')}
comments = [str(c) for c in soup.find_all(string=lambda t: isinstance(t, __import__('bs4').Comment))]
scripts = [s.string for s in soup.find_all('script') if s.string]

# lxml XPath one-liners
from lxml import html as lhtml
tree = lhtml.fromstring(r.text)
csrf  = tree.xpath('//input[@name="csrf_token"]/@value')[0]
hrefs = tree.xpath('//a/@href')
texts = tree.xpath('//div[@class="output"]//text()')
```

---

**Related Topics**

- Automated form submission and CSRF token extraction in multi-step attack chains
- XPath injection attacks — using XPath query syntax as an attack vector in XML-based auth
- Web scraping for OSINT — extracting structured data from public pages at scale
- Parsing JSON APIs — `r.json()`, `jq` patterns, nested key extraction
- Parsing XML and SOAP responses with `lxml.etree`
- Template injection detection — identifying server-side rendering patterns in HTML output
- HTML diff analysis — comparing authenticated vs unauthenticated page responses to find hidden content
- JavaScript source analysis — extracting tokens and endpoints from minified JS with regex