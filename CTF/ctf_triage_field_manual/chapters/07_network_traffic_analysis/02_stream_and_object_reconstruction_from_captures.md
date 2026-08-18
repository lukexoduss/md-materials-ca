## Stream and Object Reconstruction from Captures

### Overview

Once protocol triage identifies where the interesting traffic lives, the next task is reassembling that traffic into something usable — a downloaded file, an uploaded payload, an image, a chat transcript, or a raw byte stream that needs manual carving. This is where CTF PCAP challenges most often live or die: the data is present in the capture but split across multiple packets, out of order, encoded, or hidden behind a dissector that doesn't automatically export it.

### File/Artifact Identification

**Key Points**

- Reconstruction strategy depends on whether the transport layer's dissector already understands the file boundaries (TCP stream reassembly) or whether manual byte-level carving is required.
- Check for known file magic bytes inside a reassembled stream to confirm what you're extracting before spending time on a decoder.

| Signal | Indicates | Next Action |
|---|---|---|
| `Follow TCP Stream` shows clean file magic (`PK\x03\x04`, `\x89PNG`, `%PDF`, `GIF89a`) | Standard file transfer over raw TCP | Extract stream payload, strip protocol headers, save to disk |
| HTTP with `Content-Type` header present | Wireshark can auto-export | Use `File > Export Objects > HTTP` |
| Chunked transfer encoding (`Transfer-Encoding: chunked`) | Payload split into length-prefixed chunks | Reassemble chunks before treating as a single file |
| `Content-Encoding: gzip` | Payload compressed after transfer encoding | Decompress after chunk reassembly |
| No clear headers, just raw bytes with recognizable magic mid-stream | Custom protocol or raw socket transfer | Manual `tcpflow` or `tshark -x` hex dump and carve by offset |

### Decision Tree: Reconstruction Path

If the protocol is HTTP/FTP/TFTP/SMB and Wireshark's dissector recognizes it → use built-in Export Objects first; only fall back to manual extraction if the export produces truncated or empty files.

If Export Objects produces a file but it's corrupted or won't open → check for chunked encoding or gzip that wasn't automatically decoded, then reassemble/decompress manually.

If the protocol is unrecognized or raw TCP → follow the stream, save raw bytes, then identify file type by magic bytes at the start of the payload (after stripping any application-layer header).

If bytes appear encoded (no recognizable magic anywhere) → suspect Base64, hex, or XOR before assuming the file is corrupt; test standard decodings first.

If the stream is UDP-based (TFTP, custom protocol) → reassembly is not automatic in the same way as TCP; packets may arrive out of order and require manual sorting by sequence field before concatenation.

```mermaid
flowchart TD
    A[Identify candidate stream] --> B{Dissector recognizes protocol?}
    B -- Yes: HTTP/FTP/TFTP/SMB --> C[Export Objects]
    C --> D{File opens correctly?}
    D -- Yes --> E[Done: file extracted]
    D -- No / corrupted --> F{Chunked or gzip encoded?}
    F -- Yes --> G[Reassemble chunks / decompress]
    G --> D
    F -- No --> H[Manual hex dump: tshark -x / tcpflow]
    B -- No: raw TCP/UDP --> H
    H --> I{Magic bytes visible at some offset?}
    I -- Yes --> J[Strip preceding header bytes, carve from offset]
    J --> E
    I -- No --> K{Looks like Base64/hex/XOR?}
    K -- Yes --> L[Decode candidate encoding]
    L --> I
    K -- No --> M[UDP out-of-order? Sort by sequence field first]
    M --> H
```

### Ordered Investigative Questions

1. **Does Wireshark already have a dissector for this protocol?** If yes, always try `Export Objects` before anything manual — it handles reassembly and dechunking for you.
2. **Does the exported/extracted file's magic bytes match its expected extension?** If not, the transfer likely involved an encoding or compression layer the dissector didn't unwrap.
3. **Is the transport TCP or UDP?** TCP gives Wireshark's stream reassembly for free; UDP-based file transfers (TFTP, custom protocols) usually need manual sequencing.
4. **Are there multiple streams carrying pieces of the same file?** Some challenges deliberately split a file across parallel connections or interleave it with decoy traffic.
5. **Does the payload have a length field inconsistent with the actual bytes present?** This flags truncation, chunked encoding not yet reassembled, or padding to search past.
6. **If viewing as ASCII shows garbage but the protocol looks textual, is it actually binary data mislabeled, or could it be XOR'd/encoded text?**

### Tool-and-Command Cheatsheet

```bash
# Follow a TCP stream and save raw bytes (both directions or one direction)
tshark -r capture.pcap -q -z follow,tcp,raw,0 > stream0.raw
# then strip the follow-stream text wrapper and hex-decode the payload

# tcpflow: automatically splits each TCP stream into separate files, no manual follow needed
tcpflow -r capture.pcap -o output_dir/
ls output_dir/

# Wireshark CLI export (all common object types in one pass)
tshark -r capture.pcap --export-objects http,./out_http
tshark -r capture.pcap --export-objects tftp,./out_tftp
tshark -r capture.pcap --export-objects smb,./out_smb
tshark -r capture.pcap --export-objects smb2,./out_smb2
tshark -r capture.pcap --export-objects imf,./out_imf   # email (SMTP) attachments

# Hex dump of a specific stream for manual carving
tshark -r capture.pcap -q -z follow,tcp,hex,3

# Identify file type once bytes are extracted
file extracted_payload
xxd extracted_payload | head

# Carve a file starting at a known byte offset within a raw stream dump
dd if=stream0.raw of=carved_file bs=1 skip=128

# Decompress gzip payload that wasn't auto-decoded
python3 -c "import gzip; open('out','wb').write(gzip.decompress(open('payload','rb').read()))"

# Decode common encodings found wrapping payloads
base64 -d payload.b64 > decoded
xxd -r -p payload.hex > decoded
```

### Handling Chunked Transfer Encoding Manually

When Wireshark fails to reassemble chunked HTTP responses (rare, but happens with malformed or intentionally obfuscated chunk headers):

$$
\text{chunk} = \langle \text{length}_{16} \rangle \texttt{CRLF} \; \langle \text{data} \rangle \; \texttt{CRLF}
$$

Each chunk begins with its length in hex followed by CRLF, then that many bytes of data, then a trailing CRLF; a chunk of length `0` marks the end. Reassembly means stripping each length header/CRLF pair and concatenating the data segments in order.

### Red Herrings and Misdiagnosis Traps

- `Export Objects` sometimes lists the same file multiple times (retransmissions, redirects) — always check file size and hash before assuming duplicates are separate artifacts.
- A file that "opens" but shows garbage content may have the right magic bytes by coincidence in a truncated stream; verify the file size roughly matches what the `Content-Length` header (or protocol equivalent) declared.
- FTP passive-mode data transfers happen on a *separate* TCP stream from the control connection — searching only the control-channel stream for file data will find nothing; you must locate the paired data connection.
- TFTP transfers use small fixed-size blocks (512 bytes standard) sent as separate UDP packets — assuming a single "stream" exists the way TCP has one is a common early mistake; blocks must be concatenated in packet order.
- Decoy/junk streams with plausible-looking file headers are sometimes planted specifically to waste time on `binwalk`/`foremost` runs that yield nothing — if a carved file fails to open cleanly and its size doesn't match any embedded length field, deprioritize it rather than debugging indefinitely.

### Getting Unstuck Checklist

- If `tcpflow` output looks empty or wrong, cross-check against `tshark --export-objects` for the same protocol — they use different reassembly logic and one occasionally succeeds where the other fails.
- Compute and compare file hashes/sizes across every extracted candidate file — duplicates or near-duplicates often reveal which is the real payload vs. a retransmission artifact.
- If a UDP-based transfer seems scrambled, sort captured packets by their protocol-specific sequence/block-number field before concatenating, rather than trusting packet capture order.
- Try `binwalk -e` against every extracted file, even ones that already "opened successfully" — many CTF files are polyglots or contain appended data after a valid EOF marker.
- If nothing carves cleanly, re-check for XOR encoding: single-byte XOR against a repeating key is common in this category. A byte-frequency check against expected magic bytes (e.g., known first two bytes of a PNG) can recover the key quickly.
- Re-verify direction: `Follow Stream` shows both client→server and server→client bytes interleaved by default; make sure you're not treating a request as if it were the response payload.

### Related Topics

- Network Traffic Analysis — Credential Extraction from Cleartext Protocols
- Network Traffic Analysis — C2 Beacon Analysis and Periodicity Detection
- Forensics — File Carving and Magic Byte Recovery
- Steganography — Polyglot File Identification
- Cryptography — XOR Cipher Identification and Key Recovery