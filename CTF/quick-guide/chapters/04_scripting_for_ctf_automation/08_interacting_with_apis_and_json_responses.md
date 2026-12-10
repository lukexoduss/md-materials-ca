## Interacting with APIs and JSON Responses

### Overview

In CTF competitions, API interaction is a recurring challenge vector across multiple categories: web exploitation challenges expose REST endpoints with hidden flags or authentication bypasses; forensics challenges include HTTP captures of API traffic to reconstruct; OSINT challenges require querying public APIs for target data; and miscellaneous challenges hand you an API spec and expect you to extract a flag through correct sequencing of requests. The underlying mechanism is HTTP — a stateless request/response protocol layered over TCP, where structured data (almost always JSON) flows between client and server.

Understanding how to interact with APIs programmatically — constructing requests, handling authentication, parsing responses, chaining calls — is the difference between solving these challenges in seconds versus minutes.

---

### Underlying Concepts

#### HTTP Request Structure

Every HTTP request consists of:

```
METHOD /path?query=value HTTP/1.1
Host: target.com
Header-Name: Header-Value
Content-Type: application/json

{"body": "data"}
```

- **Method** — semantic verb: `GET` (retrieve), `POST` (submit), `PUT` (replace), `PATCH` (partial update), `DELETE` (remove)
- **Path** — resource identifier on the server
- **Query string** — `?key=value&key2=value2`; URL-encoded parameters
- **Headers** — metadata: content type, authentication tokens, session cookies, accepted encodings
- **Body** — payload for `POST`/`PUT`/`PATCH`; typically JSON, form-encoded, or binary

#### JSON Structure

JSON (JavaScript Object Notation) maps directly to language-native types:

|JSON|Type|Example|
|---|---|---|
|`{}`|Object (key-value map)|`{"flag": "ctf{...}"}`|
|`[]`|Array|`["a", "b", "c"]`|
|`"..."`|String|`"hello"`|
|`123` / `1.5`|Number|`42`|
|`true`/`false`|Boolean|`true`|
|`null`|Null|`null`|

JSON is text — it must be parsed into native structures before you can traverse it programmatically.

---

### Tool Landscape

|Tool|Best For|
|---|---|
|`curl`|Raw HTTP requests, scripting, flexibility|
|`httpie` (`http`)|Human-readable output, quick inspection|
|`jq`|JSON parsing, filtering, transformation|
|`python3` + `requests`|Complex logic, sessions, chaining|
|`wget`|Simple GET, recursive download|
|`Burp Suite`|Interception, replay, fuzzing|

In Bash-based CTF automation, the primary stack is `curl` + `jq`, supplemented by Python when logic complexity grows.

---

### `curl` Deep Dive

#### Basic GET

```bash
curl https://api.target.ctf/flag
```

No flags — sends a plain GET, prints response body to stdout.

#### Useful `curl` Flags

```bash
curl -s -S -X POST \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer eyJhbGc..." \
     -d '{"username":"admin","password":"secret"}' \
     https://api.target.ctf/login
```

- `-s` — silent mode: suppresses progress meter and error messages
- `-S` — show errors even when silent (counterpart to `-s`; together they suppress progress but not errors)
- `-X POST` — explicitly sets the HTTP method; `-X GET` is usually redundant since GET is default
- `-H "Header: Value"` — appends a request header; repeatable for multiple headers
- `-d '...'` — request body; automatically sets method to POST if `-X` not specified; for JSON, always pair with `-H "Content-Type: application/json"`
- `--data-raw` — like `-d` but does not interpret `@filename` or leading `@`

#### Capturing Response Headers

```bash
curl -i https://api.target.ctf/endpoint
# -i: include response headers in output (above the body)

curl -D headers.txt https://api.target.ctf/endpoint
# -D: dump response headers to a file; body still goes to stdout
```

Response headers often contain: `Set-Cookie` (session tokens), `Location` (redirects), `X-Flag` (CTF flags hidden in headers), `WWW-Authenticate` (auth scheme details).

#### Following Redirects

```bash
curl -L https://api.target.ctf/redirect-me
# -L: follow Location headers (301/302/307/308 redirects)
# without -L, curl prints the redirect response body and stops
```

#### Cookies

```bash
# Save cookies to jar
curl -c cookies.txt https://api.target.ctf/login \
     -d '{"user":"admin","pass":"pass"}'

# Send cookies from jar on next request
curl -b cookies.txt https://api.target.ctf/flag

# Inline cookie header
curl -H "Cookie: session=abc123; token=xyz" https://api.target.ctf/profile
```

- `-c cookies.txt` — write received cookies to file (Netscape cookie jar format)
- `-b cookies.txt` — read and send cookies from file; can also be `-b "name=value"` for inline

#### Full Request/Response Verbosity

```bash
curl -v https://api.target.ctf/endpoint
# -v: verbose; shows TLS handshake, sent headers (>), received headers (<), body
# lines prefixed: * = connection info, > = sent, < = received

curl --trace-ascii trace.txt https://api.target.ctf/endpoint
# --trace-ascii: full hex+ASCII dump of all traffic to file; maximum detail
```

#### Sending Files / Multipart

```bash
curl -F "file=@payload.php" -F "submit=Upload" https://target.ctf/upload
# -F: multipart/form-data field; @filename uploads a file
# used when a web form has enctype="multipart/form-data"
```

#### Storing Response for Processing

```bash
response=$(curl -s https://api.target.ctf/data)
echo "$response" | jq .
```

`$()` captures stdout of `curl` into the variable; `jq .` pretty-prints the JSON.

---

### `jq` Deep Dive

`jq` is a stream-oriented JSON processor. It takes JSON on stdin (or from a file), applies a filter expression, and outputs transformed JSON or raw values.

#### Basic Filters

```bash
echo '{"flag":"ctf{hello}","score":100}' | jq .
# . — identity filter: pretty-print entire input

echo '{"flag":"ctf{hello}","score":100}' | jq '.flag'
# .key — extract object field; output: "ctf{hello}" (with quotes)

echo '{"flag":"ctf{hello}","score":100}' | jq -r '.flag'
# -r (raw output): strips JSON string quotes; output: ctf{hello}
```

- `-r` is critical when piping `jq` output to other tools — without it, strings retain their JSON `"` delimiters

#### Array Operations

```bash
echo '[{"id":1,"val":"a"},{"id":2,"val":"b"}]' | jq '.[0]'
# .[N] — array index

echo '[{"id":1,"val":"a"},{"id":2,"val":"b"}]' | jq '.[] | .val'
# .[] — iterate array elements; | pipes each element to next filter
# output (one per line): "a" \n "b"

echo '[{"id":1,"val":"a"},{"id":2,"val":"b"}]' | jq '[.[] | .val]'
# wrapping in [] collects iteration results back into an array
# output: ["a","b"]
```

#### Selecting and Filtering

```bash
echo '[{"score":10},{"score":99},{"score":5}]' \
    | jq '.[] | select(.score > 50)'
# select(condition) — passes element through only if condition is true
# output: {"score":99}

echo '[{"name":"flag","value":"ctf{x}"},{"name":"other","value":"nope"}]' \
    | jq -r '.[] | select(.name == "flag") | .value'
# chained: iterate → filter by name → extract value
# output: ctf{x}
```

#### Constructing New Objects

```bash
echo '{"user":"admin","token":"abc","junk":"ignore"}' \
    | jq '{username: .user, auth: .token}'
# constructs new object with renamed/selected fields
# output: {"username":"admin","auth":"abc"}
```

#### Recursive Descent (Searching Nested JSON)

```bash
echo '{"a":{"b":{"flag":"ctf{deep}"}}}' | jq '.. | strings | select(test("ctf\\{"))'
# .. — recursive descent: visits every node in the tree
# | strings — passes only string-typed values
# | select(test("regex")) — filters strings matching regex
# output: "ctf{deep}"
```

This is the most powerful `jq` pattern for CTFs: when you receive a large unknown JSON blob and need to find anything matching a flag pattern.

#### `jq` with Files

```bash
jq '.results[].token' response.json
# reads from file instead of stdin; all filters apply equally
```

---

### Combining `curl` and `jq`

#### Single-line Extraction

```bash
curl -s https://api.target.ctf/user/1 | jq -r '.data.flag'
```

#### Authenticated Request → Parse Token → Use Token

```bash
# Step 1: Login, extract token
TOKEN=$(curl -s -X POST \
    -H "Content-Type: application/json" \
    -d '{"username":"admin","password":"admin"}' \
    https://api.target.ctf/auth/login \
    | jq -r '.token')

echo "Got token: $TOKEN"

# Step 2: Use token in subsequent request
curl -s \
    -H "Authorization: Bearer $TOKEN" \
    https://api.target.ctf/secret/flag \
    | jq -r '.flag'
```

This pattern — extract credential from response, inject into next request — covers the majority of CTF API chain challenges.

---

### Common CTF API Challenge Patterns

#### Pattern 1: Brute-Forcing a Parameter

```bash
#!/usr/bin/env bash
# brute_id.sh — iterate user IDs looking for a flag in the response

BASE="https://api.target.ctf/user"
TOKEN="known_token_here"

for id in $(seq 1 500); do
    result=$(curl -s \
        -H "Authorization: Bearer $TOKEN" \
        "$BASE/$id" \
        | jq -r '.data // empty')

    if echo "$result" | grep -qP 'flag\{|ctf\{'; then
        echo "[ID=$id] FLAG: $result"
        break
    fi
done
```

- `seq 1 500` — generates numbers 1 through 500
- `.data // empty` — `//` is `jq`'s alternative operator: if `.data` is null or missing, output `empty` (which produces no output line, avoiding null noise)
- `break` — exits loop immediately on first match

#### Pattern 2: Paginated API Enumeration

Many APIs return paginated results. You must iterate pages until exhausted.

```bash
#!/usr/bin/env bash
# paginate.sh — walk all pages of /items endpoint

PAGE=1
FOUND=""

while true; do
    response=$(curl -s "https://api.target.ctf/items?page=$PAGE&limit=50")

    # Extract items count to detect empty page
    count=$(echo "$response" | jq '.items | length')

    if [[ "$count" -eq 0 ]]; then
        echo "No more pages at page $PAGE"
        break
    fi

    # Search current page for flag
    hit=$(echo "$response" | jq -r '.items[] | .. | strings | select(test("flag\\{|ctf\\{"))')
    if [[ -n "$hit" ]]; then
        echo "FLAG on page $PAGE: $hit"
        FOUND="$hit"
        break
    fi

    echo "Page $PAGE: $count items, no flag"
    (( PAGE++ ))
done
```

- `jq '.items | length'` — counts array elements; 0 signals end of data
- `(( PAGE++ ))` — arithmetic increment without `$` inside `(( ))`

#### Pattern 3: Chained Multi-Step API Flow

Some challenges require a precise sequence: register → verify → request challenge → submit solution → receive flag.

```bash
#!/usr/bin/env bash
set -euo pipefail

BASE="https://api.target.ctf"

# Step 1: Register
echo "[*] Registering..."
REG=$(curl -s -X POST "$BASE/register" \
    -H "Content-Type: application/json" \
    -d '{"username":"solver","email":"solve@x.com"}')
USER_ID=$(echo "$REG" | jq -r '.id')
echo "    user_id: $USER_ID"

# Step 2: Get challenge
echo "[*] Fetching challenge..."
CHALL=$(curl -s "$BASE/challenge/$USER_ID")
QUESTION=$(echo "$CHALL" | jq -r '.question')
CHALL_ID=$(echo "$CHALL" | jq -r '.challenge_id')
echo "    question: $QUESTION"

# Step 3: Compute answer (example: reverse the question string)
ANSWER=$(echo "$QUESTION" | rev)
echo "    answer: $ANSWER"

# Step 4: Submit answer
echo "[*] Submitting..."
FLAG=$(curl -s -X POST "$BASE/submit" \
    -H "Content-Type: application/json" \
    -d "{\"challenge_id\":\"$CHALL_ID\",\"answer\":\"$ANSWER\"}" \
    | jq -r '.flag')

echo "[+] FLAG: $FLAG"
```

#### Pattern 4: GraphQL API Interaction

GraphQL challenges expose a single `/graphql` endpoint accepting POST with a `query` field.

```bash
# Introspection — discover all types and fields
curl -s -X POST https://api.target.ctf/graphql \
    -H "Content-Type: application/json" \
    -d '{"query":"{ __schema { types { name fields { name } } } }"}' \
    | jq '.data.__schema.types[] | select(.fields != null) | {name, fields: [.fields[].name]}'

# Query a specific type once discovered
curl -s -X POST https://api.target.ctf/graphql \
    -H "Content-Type: application/json" \
    -d '{"query":"{ flags { id content } }"}' \
    | jq -r '.data.flags[].content'
```

- GraphQL introspection is often left enabled in CTF challenges; it acts as a self-documenting schema
- `__schema` and `__type` are reserved introspection fields in the GraphQL spec

#### Pattern 5: Extracting Flags from Response Headers

```bash
curl -sI https://api.target.ctf/endpoint \
    | grep -i 'x-flag\|x-secret\|flag'
# -I: HEAD request only (no body); fetches headers only
# grep -i: case-insensitive match
```

Always check headers — CTF challenge authors sometimes hide flags in custom `X-*` headers.

---

### Handling Authentication Schemes

#### Bearer Token (JWT)

```bash
curl -H "Authorization: Bearer $TOKEN" https://api.target.ctf/resource
```

JWT tokens are Base64url-encoded — you can decode the payload without the secret:

```bash
TOKEN="eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.XXXX"
PAYLOAD=$(echo "$TOKEN" | cut -d. -f2)
# Pad base64url to standard base64
PADDED="${PAYLOAD}$(printf '%0.s=' $(seq 1 $(( (4 - ${#PAYLOAD} % 4) % 4 ))))"
echo "$PADDED" | base64 -d 2>/dev/null | jq .
```

- `cut -d. -f2` — splits on `.`, takes second field (the payload segment)
- Base64url uses `-` and `_` instead of `+` and `/`; padding may be stripped — must be restored before `base64 -d`

#### API Key in Header vs Query String

```bash
# Header
curl -H "X-Api-Key: $API_KEY" https://api.target.ctf/data

# Query string
curl "https://api.target.ctf/data?api_key=$API_KEY"

# Basic Auth
curl -u "admin:password" https://api.target.ctf/admin
# -u: sends Authorization: Basic base64(user:pass) header
```

---

### Mermaid: API Interaction Decision Flow

```mermaid
flowchart TD
    A[Receive API Challenge] --> B{What do you have?}
    B -->|URL only| C[curl -v GET — inspect headers and body]
    B -->|Credentials| D[POST to /login or /auth — extract token]
    B -->|GraphQL| E[Introspect __schema — map types and fields]
    C --> F{Flag in response?}
    F -->|Body| G[jq recursive descent search]
    F -->|Headers| H[grep X- headers]
    F -->|No| I[Enumerate endpoints / IDs]
    D --> J[Store token — Bearer or Cookie]
    J --> K[Authenticated requests to protected endpoints]
    K --> F
    I --> L[Brute-force loop with curl + jq]
    L --> F
    E --> M[Query discovered types for flag fields]
    M --> F
```

---

### Python `requests` for Complex Logic

When Bash control flow becomes unwieldy (nested JSON construction, HMAC signing, complex state), switch to Python:

```python
#!/usr/bin/env python3
import requests
import json

BASE = "https://api.target.ctf"
s = requests.Session()
# Session persists cookies and headers across calls automatically

# Login
r = s.post(f"{BASE}/login", json={"username": "admin", "password": "admin"})
r.raise_for_status()          # raises HTTPError on 4xx/5xx
token = r.json()["token"]

# Authenticated enumeration
s.headers.update({"Authorization": f"Bearer {token}"})

for uid in range(1, 200):
    r = s.get(f"{BASE}/user/{uid}")
    if r.status_code != 200:
        continue
    data = r.json()
    # Recursive search for flag pattern
    raw = json.dumps(data)
    if "flag{" in raw or "ctf{" in raw:
        print(f"[UID={uid}] {raw}")
        break
```

- `requests.Session()` — maintains cookies, headers, and connection pooling across requests
- `json=` kwarg — automatically serializes dict to JSON body and sets `Content-Type: application/json`
- `r.raise_for_status()` — raises on HTTP error codes; prevents silently processing error responses
- `json.dumps(data)` — re-serializes parsed response to string for naive substring search across entire structure

---

### Common Pitfalls

**Key Points:**

- `curl -d` without `-H "Content-Type: application/json"` sends `application/x-www-form-urlencoded` — the server may reject or misparse the body
- `jq '.field'` outputs `null` (not empty) when the field is missing — use `// empty` or `// "default"` to handle absent keys
- Shell variable quoting: `"$BASE/$id"` not `$BASE/$id` — unquoted variables with special characters break the URL
- URL-encode query parameters when they contain special characters: `curl -G --data-urlencode "q=flag{test}" https://api/search` — `--data-urlencode` encodes the value and `-G` appends it as a query string
- [Inference] Many CTF APIs have rate limiting or intentional delays; adding `sleep 0.1` between iterations may be necessary to avoid triggering 429 responses, though actual rate limits vary per challenge

---

### Worked Example: Full CTF API Challenge Walkthrough

**Scenario:** A CTF challenge gives you `https://api.ctf.local/`. You must discover the flag hidden somewhere in the API.

```bash
#!/usr/bin/env bash
set -euo pipefail
BASE="https://api.ctf.local"

# Phase 1: Discover endpoints via OPTIONS or common paths
echo "=== Phase 1: Probe root ==="
curl -s "$BASE/" | jq .
# Response: {"endpoints":["/auth","/users","/admin/flag"]}

# Phase 2: Authenticate
echo "=== Phase 2: Auth ==="
TOKEN=$(curl -s -X POST "$BASE/auth" \
    -H "Content-Type: application/json" \
    -d '{"user":"guest","pass":"guest"}' \
    | jq -r '.access_token')
echo "Token: $TOKEN"

# Phase 3: Try admin endpoint (expect 403)
echo "=== Phase 3: Probe /admin/flag ==="
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/admin/flag" | jq .
# Response: {"error":"Admin only","hint":"user_id=1 is admin"}

# Phase 4: Enumerate users to find admin token
echo "=== Phase 4: Enumerate users ==="
for id in $(seq 1 10); do
    resp=$(curl -s -H "Authorization: Bearer $TOKEN" "$BASE/users/$id")
    role=$(echo "$resp" | jq -r '.role // "none"')
    echo "ID $id: role=$role"
    if [[ "$role" == "admin" ]]; then
        ADMIN_TOKEN=$(echo "$resp" | jq -r '.token')
        echo "Admin token: $ADMIN_TOKEN"
        break
    fi
done

# Phase 5: Use admin token to get flag
echo "=== Phase 5: Fetch flag ==="
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE/admin/flag" | jq -r '.flag'
```

**Output:**

```
=== Phase 5: Fetch flag ===
flag{api_enum_chain_complete}
```

---

**Related Topics:**

- WebSocket interaction in CTF (`wscat`, Python `websockets`)
- JWT attacks: algorithm confusion (`alg: none`), weak secret brute-force with `hashcat`/`jwt-cracker`
- GraphQL injection and batch query abuse
- REST API fuzzing with `ffuf` and `wfuzz` for hidden endpoints
- OAuth flow exploitation: redirect URI manipulation, state parameter bypass
- SSRF via API parameters targeting internal metadata endpoints
- `python-requests` session handling for multi-step web challenges
- Rate limit bypass techniques: header spoofing (`X-Forwarded-For`), parameter variation
- `jq` advanced: `reduce`, `env`, `@base64`, `@uri` format strings
- HTTP/2 and HTTP/3 interaction with `curl --http2`
