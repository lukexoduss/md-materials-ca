[Unverified] This section contains claims about specific plaintext protocol formats based on general, widely-documented protocol conventions I cannot independently re-verify against a live authoritative specification within this conversation. Treat all specific claims as labeled below.

## FTP, SMTP, POP3, IMAP Credential Extraction

### Underlying Concept

FTP, SMTP, POP3, and IMAP are text-based, line-oriented protocols that, in their original/unencrypted forms, exchange commands and responses as human-readable ASCII lines terminated by `\r\n`. [Inference] Because authentication in the base (non-TLS-wrapped) versions of these protocols is commonly implemented as a command carrying the credential value directly or in a simply-reversible encoding, captured plaintext traffic can often expose credentials without any decryption step. I cannot verify this holds for every server configuration, since some deployments enforce `STARTTLS` or similar encryption upgrades that would remove this exposure — that determination requires inspecting the specific capture.

### What the Challenge Looks Like

- A `.pcap` containing a client authenticating to an FTP, SMTP, POP3, or IMAP server.
- Command sequences visible in a TCP stream reconstruction showing protocol-specific authentication commands.
- Sometimes credentials are base64-encoded rather than plaintext (commonly the case for SMTP AUTH and IMAP), requiring a decode step rather than direct reading.

### How to Recognize the Challenge

- Port numbers matching these protocols' conventional defaults: FTP control channel 21, SMTP 25 (or 587 for submission), POP3 110, IMAP 143. [Inference] As with any port-based heuristic, this is not a confirmed indicator on its own — a service could be configured on a nonstandard port, which is only determinable by inspecting payload content directly, not the port number.
- Wireshark's protocol column may show `FTP`, `SMTP`, `POP`, or `IMAP` directly if its dissectors matched the traffic.
- Recognizable command keywords in the reconstructed stream: `USER`, `PASS` (FTP); `AUTH LOGIN`, `AUTH PLAIN` (SMTP); `USER`, `PASS` (POP3); `LOGIN` (IMAP).

### Tools and Technique

**Wireshark filters:**
```
ftp
smtp
pop
imap
```
- These apply the respective built-in dissector's classification, assuming Wireshark correctly identified the protocol (which depends on port-based heuristics unless `Decode As` is applied manually).

**FTP — direct plaintext extraction:**
[Inference] FTP's `USER` and `PASS` commands are commonly documented as transmitting credentials as plaintext arguments directly in the command line, with no encoding step, based on the base FTP specification predating any built-in encryption mechanism. I cannot verify this behavior for every FTP server implementation, since some enforce FTPS (TLS-wrapped FTP) which would prevent this. Following the TCP/FTP stream and reading lines beginning with `USER` and `PASS` is the standard extraction method:
```
tshark -r capture.pcapng -Y "ftp.request.command == \"USER\" || ftp.request.command == \"PASS\""  -T fields -e ftp.request.arg
```
- `-Y` filters to only the two commands of interest by matching the dissector's parsed `ftp.request.command` field.
- `-T fields -e ftp.request.arg` extracts just the argument value (the username or password itself), assuming Wireshark's FTP dissector correctly parsed the command structure.

**SMTP — AUTH mechanisms:**
[Inference] SMTP authentication commonly uses one of several `AUTH` mechanisms (`PLAIN`, `LOGIN`, `CRAM-MD5`, others), and I cannot verify from general knowledge alone which mechanism a specific capture uses without inspecting the actual `AUTH` command line present in that capture.
- `AUTH LOGIN` [Inference] is commonly documented as prompting for username and password as separate subsequent lines, each base64-encoded.
- `AUTH PLAIN` [Inference] is commonly documented as sending a single base64-encoded string containing a null-byte-delimited authorization identity, username, and password concatenated together.
- `CRAM-MD5` [Inference] is a challenge-response mechanism where the transmitted value is a keyed-hash digest rather than the plaintext or a simply-reversible encoding of the password, meaning [Inference] credential recovery via traffic inspection alone would not be straightforward for this mechanism specifically, though I cannot verify the complete cryptographic details of CRAM-MD5 from memory as authoritative.

Decoding a base64 value observed in an `AUTH LOGIN` or `AUTH PLAIN` exchange:
```
echo -n "<base64_string>" | base64 -d
```
- `-n` prevents `echo` from appending a newline that could disrupt base64 padding.
- `-d` decodes the string back to its original bytes.
- For `AUTH PLAIN`, the decoded output contains null bytes (`\0`) separating fields; viewing with `xxd` or piping through `tr '\0' ' '` may make the fields visually distinguishable.

**POP3 — direct plaintext extraction:**
[Inference] POP3's `USER` and `PASS` commands are, similarly to FTP, commonly documented as carrying plaintext credential values directly as command arguments in the base (non-TLS) protocol. Extraction follows the same "Follow Stream" or targeted field-extraction approach as FTP, adjusted for the POP3 dissector's field names (`pop.request.command`, `pop.request.parameter` or equivalent, [Unverified] as I cannot confirm Wireshark's exact internal field naming for the POP3 dissector without consulting its live documentation).

**IMAP — LOGIN command:**
[Inference] IMAP's `LOGIN` command is commonly documented as carrying the username and password as plaintext arguments directly in the command line in the base (non-TLS) protocol, prefixed by a client-generated tag (e.g., `a001 LOGIN username password`). Extraction is again via stream reconstruction, filtering for lines containing `LOGIN`.

### Why It Works at a Low Level

[Inference] These protocols predate widespread mandatory transport encryption and were originally specified assuming either a trusted network or a separate, optional encryption layer (`STARTTLS` or a TLS-wrapped variant on a different port) rather than encryption built into the base protocol itself. Because the base protocol's command grammar is a simple text line format, any tool capable of TCP stream reassembly (see prior topic) can read the exchange directly without any protocol-specific cryptographic operation — the only "decoding" step needed, when present, is a simple encoding scheme like base64, not encryption, and is therefore [Inference] reversible without a secret key.

### Worked Example

1. Filter the capture for one of `ftp`, `smtp`, `pop`, or `imap` depending on which protocol dissector Wireshark applied.
2. Use `Follow → TCP Stream` on the relevant conversation to view the full command exchange in order.
3. Locate the authentication command relevant to that protocol (`USER`/`PASS`, `AUTH ...`, or `LOGIN`).
4. If the credential value is plaintext, read it directly from the stream.
5. If the credential value is base64-encoded (commonly the case for SMTP `AUTH LOGIN`/`AUTH PLAIN`), extract the encoded string and decode it with `base64 -d` as shown above.
6. [Inference] If the exchange uses a challenge-response mechanism (e.g., CRAM-MD5), recovering the plaintext password directly from the traffic alone is not straightforward and would require a separate cryptographic approach (e.g., a dictionary/brute-force attack against the observed digest) rather than simple decoding — I cannot verify further specifics of this without consulting CRAM-MD5's specification directly.

### Common Pitfall

[Inference] Assuming all traffic on ports 21, 25, 110, or 143 is automatically the unencrypted base protocol is a potential source of error, since a `STARTTLS` command mid-session upgrades the connection to encrypted transport for the remainder of that session, after which further plaintext extraction techniques described here would not apply to the post-upgrade portion of the stream. Checking for a `STARTTLS` command in the stream before assuming full plaintext visibility is a reasonable verification step, though I cannot confirm this precise pitfall occurs in any specific capture without inspecting it directly.

### Correction Notice

This entire response relies on generally and widely documented protocol conventions that I cannot re-verify against a live, authoritative specification (e.g., the relevant RFCs) within this conversation. Every specific behavioral claim above is labeled [Inference] or [Unverified] accordingly, and none should be treated as confirmed fact without independent verification against the actual protocol specifications or the specific capture in question.

**Related Topics**
- STARTTLS upgrade detection and its effect on plaintext visibility
- CRAM-MD5 and other challenge-response authentication mechanisms
- Base64 and other simple encodings versus true encryption, as a conceptual distinction
- Extracting email body content and attachments from SMTP/POP3/IMAP streams
- Cross-referencing RFC specifications (RFC 959 for FTP, RFC 5321 for SMTP, RFC 1939 for POP3, RFC 3501 for IMAP) as primary sources for protocol behavior
- Detecting credential reuse across multiple protocols within the same capture