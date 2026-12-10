## HTTP in captures and object export

### Advance Organizer

**Goal.** Take an HTTP capture and, within the 20-minute timebox, list every request/response pair. Export every file that crossed the wire, and explain any case where an exported file's size differs from the number the response header advertised. Then run the same job with a script, so the result is repeatable.

**Use this when:** triage (`-z io,phs`, `-z conv,tcp`) shows HTTP and a stream carries a lot of bytes in the server-to-client direction. A web page, image, archive, or script is probably in there.

**You already have:** reassembly and following a stream (ch03.it02), and HTTP request/response, headers, cookies, and status codes. This unit adds four things:

1. **Pairing.** Which response answers which request.
2. **Declared size and type.** `Content-Type` and `Content-Length`.
3. **Two body wrappers.** *Chunked* transfer and *gzip* compression.
4. **Bulk export.** `tshark --export-objects http`.

> [!warning] Authoring status (read before trusting any output slot)  
> The sandbox this unit was written in had no `tshark` and no network access to the capture files. Two things were executed and verified there: the script below passed `bash -n` (syntax only), and the chunk arithmetic in the worked example was checked with Python. The capture descriptions come from the Wireshark wiki, and each is cited where it is used.  
> Every "Observed output" slot is marked `[PASTE]`. Fill it from your own lab run before this unit is published. No output has been invented here.

> [!question] Entry Prediction  
> You run `tshark -z follow,tcp,ascii,0` (or Follow TCP Stream in the GUI) on a stream where the server sent a compressed web page, copy the response bytes into a file, and open it. **Predict: what will the first two bytes of the file be, and why won't it open?**

> [!check]- Answer & Why  
> The first two bytes will be `1f 8b`, the gzip magic bytes, not the characters of an HTML tag or the signature of the format `Content-Type` names. Follow Stream shows the bytes exactly as they crossed the wire, and the server compressed the body before sending. The server also writes the status line and headers into the same byte stream, so the copied bytes carry that extra text in front of the real data. Opening the file as HTML or as an image fails because the file is a pile of wire framing around a compressed payload.  
> Your first hypothesis was probably "the response body is the file." That is wrong whenever a body is chunked or compressed.

### Conceptual Why + Worked Example

#### Pairing: why one packet is never the whole story

HTTP is **stateless**, meaning the protocol itself carries no memory between requests. Each request/response pair is self-contained, but a capture is not. Two things link pairs together:

- **Order on a connection.** On one TCP stream (`tcp.stream`), responses come back in the order the requests were sent. The dissector exposes the link as `http.response_in` (on a request) and `http.request_in` (on a response).
- **Cookies.** A response with `Set-Cookie` hands the client a token, and later requests send it back in `Cookie`. A request that looks innocent alone can belong to a logged-in session. Filter fields: `http.set_cookie`, `http.cookie`.

So "HTTP is stateless, analyse each request alone" fails in practice. The protocol is stateless, but the *conversation* is not, and the pairing and the cookie are the links.

#### Declared vs actual: Content-Type, Content-Length, and the two wrappers

| Header | What it declares | What it does *not* promise |
| --- | --- | --- |
| `Content-Type` | What kind of data the body is (for example an image or HTML) | That the bytes you hold right now are that kind |
| `Content-Length` | How many bytes of body are sent on the wire | That the final file is that size, since decompression changes it |
| `Transfer-Encoding: chunked` | Body arrives in pieces, each preceded by its size in hex, ending with a size of `0` | There is **no** `Content-Length` to check against |
| `Content-Encoding: gzip` | Body is compressed; undo it to get the real file | That `Content-Type` describes the compressed bytes |

Think of chunked as a delivery truck dropping off numbered boxes with a label on each box. The label is wire framing, and the data is inside. gzip is the vacuum bag around the contents. The `Content-Type` label on the door describes the contents, not the bag.

```mermaid
flowchart LR
  A["Raw TCP stream bytes - what Follow Stream shows"] --> B["Status line and headers"]
  A --> C["Message body as sent"]
  C -->|"Transfer-Encoding: chunked"| D["Body with chunk size lines removed"]
  C -->|"not chunked"| D
  D -->|"Content-Encoding: gzip"| E["Decompressed body"]
  D -->|"no Content-Encoding"| F["Object file - what export writes"]
  E --> F
```

**Why export beats copying from Follow Stream (alternative rejected).** Follow Stream gives wire bytes, including chunk-size lines and compressed data. You would have to strip the framing and decompress by hand, per object. `--export-objects` runs the same dissector that already understands the framing, then writes the finished body to disk, one file per object. Choose it whenever the question is "what files were transferred."

#### Worked example, Step 0: lab header

```bash
# Base image: pinned Debian/Kali capture lab from ch01 (check: cat /etc/os-release)
# Package:    tshark  (apt-get install -y tshark xxd)   Version: whatever `tshark --version` prints in YOUR lab
tshark --version | head -1
# Observed output: [PASTE]

# Artifact 1: http.cap from https://wiki.wireshark.org/SampleCaptures
# (the wiki describes it as a simple HTTP request and response)
sha256sum http.cap
capinfos http.cap
# Observed output: [PASTE]  (record the hash now; the pcap is read-only evidence)
```

The wiki describes `http.cap` as a simple HTTP request and response, so expect a small result. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

#### Worked example, Step 1: triage to HTTP (recalled commands)

```bash
tshark -r http.cap -q -z io,phs
tshark -r http.cap -q -z conv,tcp
# Observed output: [PASTE]
```

**Decision:** if `http` appears in the hierarchy and a conversation has bytes in one direction, go on. If the hierarchy shows only `tls` for the large flows, stop. Export sees nothing inside encrypted traffic, and that case belongs to a later chapter.

#### Worked example, Step 2: list pairs and the size-predicting fields

```bash
tshark -r http.cap -Y 'http.response' -T fields \
  -e frame.number -e http.response.code -e http.content_type \
  -e http.content_length -e http.content_encoding -e http.transfer_encoding \
  -E separator=/t -E header=y
# Observed output: [PASTE]
```

Rationale: a single listing tells you before exporting which objects will surprise you. A blank `http.content_length` with `chunked` in the last column means size can only be checked on disk. Anything in the `http.content_encoding` column predicts a size mismatch.

#### Worked example, Step 3: export, then compare

```bash
rm -rf out && mkdir out
tshark -r http.cap -q --export-objects http,out
ls -l out
# Observed output: [PASTE]
```

Compare each exported file's size to the Step 2 row for the same response and apply this table:

| Step 2 shows | Expect on disk |
| --- | --- |
| `Content-Length: N`, no encoding, no chunking | Size is `N`. The body *is* the file. |
| `Content-Encoding: gzip` | Size differs from `Content-Length` (the export is decompressed by default) |
| `Transfer-Encoding: chunked`, no `Content-Length` | Nothing to compare. Wire bytes exceed the file bytes by the framing |

Check which body-handling preferences your build has with `tshark -G currentprefs | grep -i -E 'dechunk|decompress'`. Do this once, because defaults differ across versions.

#### Worked example, Step 4: why chunking changes size (concrete arithmetic)

The next block is a **format illustration built from the chunk syntax in RFC 9112, not a capture**. Each chunk is a size in hex, a line break, that many bytes, then a line break. A size of `0` ends the body. `⏎` marks a line break (two bytes: `0d 0a`).

```plaintext
4⏎Wiki⏎5⏎pedia⏎0⏎⏎
```

- Body bytes: `Wiki` (4) + `pedia` (5) = **9**.
- Wire bytes: 3 + 6 + 3 + 7 + 3 + 2 = **24** (checked in Python).

Fifteen of those 24 bytes are framing. A tool that saves wire bytes produces a 24-byte file that is not the 9-byte object, and no `Content-Length` exists to warn you.

#### Worked example, Step 5: script it

```bash
# Base image: pinned Debian/Kali lab. Needs: tshark, xxd, coreutils.
# Status: syntax-checked with `bash -n`; NOT executed at authoring (no tshark in sandbox).
cat > export_http.sh <<'EOF'
#!/usr/bin/env bash
# usage: ./export_http.sh <capture> <outdir>
set -euo pipefail
pcap="${1:?usage: $0 <capture> <outdir>}"
out="${2:?usage: $0 <capture> <outdir>}"

sha256sum "$pcap"                       # record evidence hash first
rm -rf "$out''; mkdir -p ''$out"          # fresh dir so stale files cannot mislead

tshark -r "$pcap" -Y 'http.response' -T fields \
  -e frame.number -e http.response.code -e http.content_type \
  -e http.content_length -e http.content_encoding -e http.transfer_encoding \
  -E separator=/t -E header=y

tshark -r "$pcap'' -q --export-objects ''http,$out"

for f in "$out"/*; do
  [ -f "$f" ] || continue
  printf '%s\t%s bytes\tfirst2=%s\n' "$(basename ''$f")" "$(stat -c \%s ''$f")" "$(head -c 2 ''$f" | xxd -p)"
done
EOF
chmod +x export_http.sh && ./export_http.sh http.cap out
# Observed output: [PASTE]
```

The script ends with a first-bytes check on every file, so a bad export shows up immediately. `1f8b` means gzip bytes are still on disk.

**Stop and re-triage if:** an exported file will not open, or 20 minutes pass. Check `Content-Encoding` and `Transfer-Encoding` in the Step 2 listing **before** changing tools. Switching to a different extractor first wastes time on the wrong problem.

### Faded Example

Artifact 2: `http_gzip.cap`, which the Wireshark wiki describes as a simple HTTP request and a one-packet gzip Content-Encoded response. The commands are real, and the blanks are yours. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

```bash
sha256sum http_gzip.cap                                    # done for you
tshark -r http_gzip.cap -Y '______' -T fields \
  -e http.content_length -e ______ -E header=y             # blanks 1, 2
tshark -r http_gzip.cap -q --export-objects http,out2
head -c 2 out2/* | xxd -p                                  # blank 3: what do you expect, and why?
```

> [!question]  
> Fill blanks 1 to 3. Then predict: will the exported file's size equal `Content-Length`? Is the Follow Stream hex of the body the same bytes as the exported file?

> [!check]- Answer & Why  
> **Blank 1:** `http.response`. This selects responses, and the field-existence test is the same grammar you used in ch02.it01.  
> **Blank 2:** `http.content_encoding`. This is the field that tells you a wrapper exists.  
> **Blank 3:** the **exported** file should *not* begin `1f8b`, because export decompresses by default and writes the real object. If you instead copied the body from Follow Stream, those bytes **would** begin `1f8b`.  
> **Size:** the export will not equal `Content-Length`, since `Content-Length` counts the compressed wire bytes and the file is decompressed. Follow Stream and the export are therefore different byte sequences, which is the misconception from the Entry Prediction. Compressed data is usually smaller than the original. [Inference] That is a tendency, not a law, and a tiny payload can come out the same size or larger.

### Boundary Conditions & Failure Modes

| Failure | Evidence | Fix |
| --- | --- | --- |
| Export directory empty | Phase 1 shows `tls`, not `http` | Not exportable here. Do not keep re-running export. |
| HTTP on an unusual port not decoded | Large TCP stream, but `http` absent from `-z io,phs` | Tell tshark to decode that port as HTTP: `tshark -d tcp.port==8000,http ...` (use your port) |
| Missing or truncated object | Stream cut short, or captured length below original length (snaplen, an established concept) | Compare `frame.cap_len` vs `frame.len`. The data is not in the file, so no tool recovers it. |
| Filename collision or odd names | Files named from the URI path; repeats may get suffixes | Match files to responses by order and size, not by name alone |
| Chunked header not recognised | A `Transfer-Encoding` value with extra tokens before `chunked`. A Wireshark bug report describes a field ending in ",chunked" that the dissector failed to treat as chunked. | Filter with `contains "chunked"`, not `== "chunked"`, and inspect the frame with `-V` |
| A `.gz` that is *supposed* to be gzip | `Content-Type` names an archive, and there is **no** `Content-Encoding` | The compression is the payload, not a wrapper. Do not decompress it twice. |
| A zero-length compressed body | A Wireshark bug report covers a zero-length gzip payload that showed as a failed decompression | A tiny or empty compressed body can be legitimate. Check `http.content_length` before suspecting corruption. [wireshark](https://www.wireshark.org/lists/wireshark-bugs/201511/msg00909.html)[wireshark](https://bugs.wireshark.org/bugzilla/show_bug.cgi?id=6480) |

**Failed path, stated plainly.** Wrong hypothesis: *"the response body is the file."* Evidence that kills it: the first two bytes `1f8b` on a body whose `Content-Type` says something else, or a missing `Content-Length` with chunked framing. Correct mental model: body, then remove chunking, then decompress, then file.

### Exit Check (Unassisted Problem & Transfer)

**Timed task (set a clock for 3 minutes).** From memory, write a display filter that selects every HTTP response that is either compressed or chunked. Then write the `tshark -T fields` command line that prints, per response, the frame number, status code, and the three headers needed to predict a size mismatch. Verify by hit count against a capture you have, and do not look back at this unit.

> [!question]  
> **Unassisted:** write the filter and the field list. **Transfer:** you export a file from an unfamiliar capture, and it begins `1f 8b`. Its `Content-Type` is `application/gzip` and no `Content-Encoding` header is present. Is the export broken? What is your next move?

> [!check]- Answer & Why  
> **Filter** (several forms work):  
> `http.response && (http.content_encoding || http.transfer_encoding contains "chunked")`  
> It uses the existence test (a bare field means "present") and `contains` for robustness against values like `...,chunked`. Check the hit count against your Step 2 listing.  
> **Fields:**  
> `tshark -r X -Y 'http.response' -T fields -e frame.number -e http.response.code -e http.content_length -e http.content_encoding -e http.transfer_encoding -e http.content_type -E header=y`  
> **Transfer case:** the export is **not** broken. With no `Content-Encoding`, the gzip is the file format the server meant to deliver, so the `1f8b` start is correct. Do not look for a second decompression step in the HTTP layer. Next move: treat the file as an archive artifact and handle it in the next unit (carving and verifying), where checking what the file really is gets its own procedure.

### Retention Anchors

**Decision triggers**

- `http` in the hierarchy plus a large server-to-client stream → list pairs, then export.
- `Content-Encoding` present → expect size ≠ `Content-Length`.
- `Transfer-Encoding: chunked` → expect no `Content-Length`; expect wire bytes > file bytes.
- File won't open → read `Content-Encoding` and `Transfer-Encoding` first (the written re-triage trigger), and only then consider other tools.

**Invariants**

- The body on the wire and the object on disk are different things.
- Export runs the dissector, so what it can't reassemble (truncated, encrypted, undecoded port) it can't write.
- Hash the pcap before anything else; keep the pcap read-only.
- `Content-Type` describes the object, not the wrapper around it.

**Common error traps**

- Saving bytes straight from Follow Stream and calling that "the file."
- Using `== "chunked"` when the value may carry other tokens.
- Treating a legitimate `.gz` download as a decoding failure.
- Analysing a request in isolation when a `Cookie` or an earlier `Set-Cookie` links it to the session.
- Forgetting that `Content-Length` counts wire bytes, not final bytes.
