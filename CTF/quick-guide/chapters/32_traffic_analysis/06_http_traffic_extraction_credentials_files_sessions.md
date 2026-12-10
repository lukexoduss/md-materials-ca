## HTTP Traffic Extraction: Credentials, Files, Sessions

### Underlying Concept

HTTP is a plaintext (unless wrapped in TLS) request-response protocol built on top of TCP. Every interaction is a discrete request from client to server and a discrete response back, each with a header block (metadata as key-value pairs) followed by an optional body (the actual payload — form data, file bytes, JSON, HTML). Because HTTP has no built-in confidentiality, any HTTP traffic captured on the wire is fully readable by anyone with the packet capture. Extraction in this context means parsing captured HTTP requests/responses to recover three specific classes of data: credentials submitted in forms or headers, files transferred as bodies or attachments, and session identifiers used to track authenticated state.

### What the Challenge Looks Like

- A `.pcap` containing a login sequence — the flag is the plaintext username/password submitted over unencrypted HTTP.
- A file (image, document, archive) transferred via HTTP GET/POST that needs to be reassembled and saved.
- A session cookie or token visible in traffic that, combined with a separate vulnerability, permits session hijacking analysis.
- Multiple HTTP requests where the interesting one is buried among ordinary asset requests (CSS, JS, images) — realistic browsing noise added deliberately.

### How to Recognize the Challenge

- Protocol hierarchy or filter shows `http` traffic, not `tls`/`https` (if TLS, payload is encrypted and this technique does not apply directly).
- POST requests are present, especially to endpoints named `/login`, `/upload`, `/auth`, or similar.
- `Set-Cookie` headers appear in responses, or `Cookie` headers appear in subsequent requests.
- `Content-Disposition: attachment` or `Content-Type` headers indicating non-HTML payloads (`image/png`, `application/zip`, `application/octet-stream`).

### Tools and Technique

**Wireshark HTTP filters:**
```
http.request.method == "POST"
http.cookie
http.request.uri contains "login"
```
- `http.request.method == "POST"` isolates form submissions and file uploads, which is where credentials are usually sent (GET requests can leak credentials in the URL itself, which is also worth checking via `http.request.uri`).
- `http.cookie` matches any packet with a `Cookie` or `Set-Cookie` header, useful for session tracking.

**Follow HTTP Stream:**
`Follow → HTTP Stream` on a POST request reconstructs the full request including headers and body in one readable block, showing the raw form-encoded or multipart body where credentials typically appear as `username=admin&password=hunter2` or similar key-value pairs.

**Export Objects (bulk file recovery):**
`File → Export Objects → HTTP` scans the entire capture for HTTP responses with recognizable content types and lists every transferred file (images, documents, executables) for one-click extraction. This works because Wireshark's HTTP dissector already tracks `Content-Type` and `Content-Length` per response, so export is essentially "dump the reassembled body to disk with the right filename."

**tshark for scripted extraction:**
```
tshark -r capture.pcapng -Y "http.request.method==POST" -T fields -e http.file_data
```
- `-Y` filters to POST requests only.
- `-T fields -e http.file_data` extracts just the request body field, useful for piping directly into further parsing (e.g., `grep`, `python -m urllib.parse`) without manual GUI inspection.

**Decoding cookies and tokens:**
Session identifiers are often opaque-looking strings (e.g., `PHPSESSID=a3f9...`) that are server-side references and not decodable on their own [Unverified — the actual encoding depends entirely on the specific server-side framework generating the token, which cannot be determined from the traffic alone]. However, some frameworks embed structured data directly in the cookie (e.g., JWTs, which are base64url-encoded JSON). A cookie value with the pattern `xxx.yyy.zzz` (three dot-separated base64 segments) is [Inference] likely a JWT based on the well-known format, decodable with:
```
echo -n "<base64_segment>" | base64 -d
```
- `-n` suppresses the trailing newline `echo` would otherwise add, which can corrupt base64 padding.
- `-d` decodes rather than encodes.
- JWTs use base64url encoding (`-` and `_` instead of `+` and `/`), so `tr '_-' '/+'` may be needed before standard `base64 -d` will parse it correctly.

### Why It Works at a Low Level

HTTP's header-body structure is delimited by a blank line (`\r\n\r\n`); everything before it is metadata, everything after (up to `Content-Length` bytes, or per `Transfer-Encoding: chunked` framing) is the body. Because this structure is a simple text-based grammar, dissectors can parse it deterministically without needing to understand the application's business logic. Credentials appear in plaintext specifically because HTTP itself provides zero confidentiality — encryption is an entirely separate layer (TLS) that, if absent, leaves every byte visible to anyone capturing the traffic between client and server. Session cookies work as bearer tokens: the server treats possession of the correct cookie value as proof of authentication, which is why an intercepted cookie can be used for session hijacking in principle [Inference — actual exploitability depends on server-side session validation logic not visible in traffic alone].

### Worked Example

1. Filter `http.request.method == "POST"` to find candidate login submissions.
2. Right-click → `Follow → HTTP Stream`.
3. Read the request body for `username=`/`password=` or JSON-encoded credential fields.
4. Check the corresponding response for `Set-Cookie`, indicating successful authentication and issuance of a session token.
5. Filter `http.cookie` on subsequent requests to confirm the session token is reused, establishing the authenticated session's scope in the capture.
6. If a file transfer is the actual objective, use `File → Export Objects → HTTP` instead, locate the object by content type or filename, and save it to disk for follow-on analysis (`file`, `binwalk`, `exiftool`, etc., depending on file type).

### Common Pitfall

Multipart form data (used for file uploads, `Content-Type: multipart/form-data`) wraps each field in boundary markers rather than simple `key=value` pairs. [Inference] Reading this format by eye in the "Follow Stream" view is more error-prone than reading standard `application/x-www-form-urlencoded` bodies, because the actual field value is separated from its name by several lines of MIME boundary and header text; using `Export Objects` or scripted field extraction is generally more reliable for these cases, though this is a general observation rather than a documented benchmark.

### Correction Notice

I cannot verify the specific behavior of any particular web framework's session or cookie implementation beyond what is directly observable in captured traffic. Any claim above about what a cookie "contains" or "means" server-side is inference based on common, but not universal, web development conventions.

**Related Topics**
- HTTPS/TLS traffic and why plaintext extraction fails without decryption keys
- JWT structure, signature verification, and common misconfigurations (`alg: none`)
- Multipart MIME parsing for file upload reconstruction
- Session fixation and hijacking as a distinct exploitation technique from traffic analysis
- Automating bulk credential extraction with tshark + regex pipelines
- Detecting HTTP traffic tunneled over non-standard ports