## Chapter 4 Synthesis: Cleartext Protocols: Objects, Files, and Credentials

This chapter has one workflow with several branches. Pin the evidence, triage by protocol, extract by the cheapest method that works, then verify against a written pass condition. Every unit fills in one step of that loop.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Pcap arrives"] --> B["Hash it, keep read-only"]
    B --> C["Protocol hierarchy triage"]
    C --> D{"Which protocol?"}
    D -->|"http plus big server-to-client stream"| E["List request/response pairs"]
    D -->|"ftp control commands and replies"| F["Read control stream, get 227 data port"]
    D -->|"telnet or mail login"| G["Read one direction, decode 334 or AUTH PLAIN"]
    D -->|"filters empty, odd port"| H["Rank streams, check first bytes"]
    H --> D
    E --> I["Export Objects"]
    F --> J["Find data stream by its SYN"]
    I --> K{"Files delivered equals files promised?"}
    J --> K
    K -->|"yes"| N["Verify"]
    K -->|"no, gap"| L["Carve: cut at first 0d0a0d0a, body at sep + 4"]
    I -->|"file will not open"| M["Re-triage: read Content-Encoding and Transfer-Encoding"]
    M --> L
    L --> N
    N --> O["Compare len body to Content-Length, then parse the format"]
    O -->|"mismatch, 3rd offset edit"| M
    O -->|"pass"| P["Written verdict: protocol, location, checks, sha256"]
    G --> P
```

The diagram has three loops. A silent filter sends you back to protocol identification. A file that won't open sends you back to the headers. A failed length check sends you back to the headers instead of to another offset edit.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when… | Use the second when… | Typical failure mode |
| --- | --- | --- | --- |
| **Export Objects** vs **carving from Follow Stream** | The dissector can reassemble the object (HTTP, and FTP data on a recognised port). | Export gave fewer files than there were big server-to-client streams. | Exporting once, getting nothing, and concluding "no files". Or carving first and skipping the cheap export. |
| **Follow Stream bytes** vs **the file** | You are reading the conversation. | You need the object, so cut the headers off at the first `0d0a0d0a`. | Saving Follow Stream output as "the file" with headers and wrapper still attached. |
| **`Content-Length`** vs **`Transfer-Encoding: chunked`** | A length is declared, so compare it to the carved length. | There is no `Content-Length`, and wire bytes exceed file bytes. | Expecting a length that was never sent. Or forgetting that `Content-Length` counts wire bytes, not final bytes. |
| **`Content-Encoding`** vs **`Content-Type`** | The body is wrapped (for example gzip), so size ≠ `Content-Length`. | You want to know what the object is. | Treating `Content-Type` as a description of the wrapper. Treating a legitimate `.gz` download as a decoding failure. |
| **`file` / viewer** vs **a format parse** | You only need to know the start is right. | You need to prove completeness. | A holed PNG passes `file` and still shows as a PNG. |
| **FTP control stream** vs **data stream** | You want commands, replies, and the `227` port. | You want the transferred bytes, found by the data stream's SYN. | Looking for file bytes in the control stream, or mixing up the two sets of sequence numbers. |
| **PASV (`227`)** vs **active (`PORT`)** | The `227 (a,b,c,d,p1,p2)` reply gives the data port as `p1 × 256 + p2`. | `PORT` names the client's port and the server connects out. | Assuming the server is always the listener. |
| **Telnet one direction** vs **both directions** | You are reconstructing what was typed: read one direction, drop `0xff`-led packets, join the bytes. | You want to read the dialogue. | Echo makes both-direction follow double the characters. |
| **Mail `334` challenges** vs **`AUTH PLAIN`** | `334` base64 decodes to `Username:` and `Password:`, and the credentials follow as separate base64 lines. | `AUTH PLAIN` decodes to NUL, user, NUL, password. | Decoding the challenge and mistaking it for the credential. |
| **Empty `ftp.*` / `smtp.*` filter** vs **no such traffic** | The port is standard, so empty means the traffic isn't there. | The port is non-standard, so tshark never picked the dissector. Use stream ranking and the first-bytes check. | Concluding "nothing here" when the dissector just didn't fire. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The missing fourth file.**  
> A capture's protocol hierarchy shows `http`. The conversation list shows four large server-to-client streams. Export Objects → HTTP lists three files. One of the three is `report.csv.gz`, and its saved size differs from the `Content-Length` in its response headers. A teammate says, "The gz export is corrupt, and the fourth stream is just noise." What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Hash the pcap first and keep it read-only.** All later work compares against this evidence.
> 2. **Don't treat the `.gz` as corrupt yet.** `Content-Encoding` means size ≠ `Content-Length` is expected, because `Content-Length` counts wire bytes and the saved object is a different thing. A legitimate `.gz` download is not a decoding failure. Read `Content-Encoding` and `Transfer-Encoding` first.
> 3. **The fourth stream is not noise.** Three files from four big streams is a gap, and a gap means carve. Export runs the dissector, so a truncated, encrypted, or undecoded-port stream can't be written.
> 4. **Carve it.** Cut at the first `0d0a0d0a`, take the body from `sep + 4`, and compare `len(body)` to `Content-Length` (or check for `chunked`, which has no length and needs de-chunking).
> 5. **Verify by parsing the format**, then write the verdict.
>
> This blends the HTTP unit (headers explain the size mismatch) with the carving unit (count the gap, then carve).

> [!question]  
> **Problem 2: The FTP capture where every filter is empty.**  
> `ftp.request.command` returns nothing, and the protocol hierarchy shows only generic TCP. The server is listening on a non-standard port. Stream ranking surfaces a stream whose first bytes start with `220` . Later in that stream you find `227 Entering Passive Mode (10,0,0,5,195,80)`. The control channel shows two `RETR` commands. The exporter delivers one file. (a) What is the data port? (b) Why were the filters empty? (c) What next?

> [!check]- Answer & Why  
> **(a)** The port is `p1 × 256 + p2 = 195 × 256 + 80 = 49920 + 80 = 50000`.
>
> **(b)** Tshark picks dissectors by port number, so a non-standard port leaves `ftp.*` empty. The traffic is there, but the dissector never fired. The fallback is stream ranking plus the first-bytes check, which is exactly how you found the `220`  banner.
>
> **(c)** Count what the control channel promised (two `RETR`s) against what the exporter delivered (one). A gap means carve. Find the missing data stream by its SYN to port 50000 (or by looking for the second `227` reply), since it is a separate connection with its own sequence numbers. Skip retransmission overlap, since sequence numbers are byte offsets. Then verify with a format parse.
>
> Watch the trap in the drill: if the data stream's command text reads `SIZE q.exe`, it is not a `RETR`, so don't count it as a promised file.

> [!question]  
> **Problem 3: Three login sources, one capture.**  
> You have (i) a Telnet session where Follow Stream (both directions) shows `llooggiinn:`, (ii) an SMTP session with the client lines `VXNlcm5hbWU6` and `UGFzc3dvcmQ6` from the server after `334`, and then a line `AGFsaWNlAHMzY3JldA==` after `AUTH PLAIN`, and (iii) SMTP traffic on ports 465 and 587 in the Ultimate PCAP. Which of these can give you cleartext credentials, and how do you read each?

> [!check]- Answer & Why  
> **(i) Telnet:** The doubling is echo. The server echoes each typed character, so a both-direction follow shows each one twice. Read one direction only, drop packets led by `0xff` (option negotiation), and join the bytes.
>
> **(ii) SMTP port 25:** The two `334` challenges decode to `Username:` and `Password:`. They are prompts, not credentials. The `AUTH PLAIN` string decodes to NUL, user, NUL, password, which here gives user `alice` and password `s3cret`.
>
> **(iii) Ports 465 and 587:** In the Ultimate PCAP these use TLS (`[Verified]` listing), so there are no cleartext credentials there. Don't spend time decoding them.
>
> What each session actually contains in your own capture stays `[Unverified]` until you record it. Check the real streams before you report anything.

> [!question]  
> **Problem 4: The PNG that opens with holes.**  
> You carved a PNG from a stream. `file` says "PNG image data", and the viewer shows an image with a missing band. You have already changed the slice offset twice (first 100, then 106 after a different capture "needed" 106). The response had no `Content-Length`. What is wrong with your process, and what should you do now?

> [!check]- Answer & Why
>
> - **Stop editing offsets.** A third offset edit is the stop-and-re-triage trigger. The offsets 100 and 106 came from earlier captures, and hard-coding an offset from a previous capture is a trap. The body starts at `sep + 4`, where `sep` is the first `0d0a0d0a`.
> - **Re-triage with the headers.** No `Content-Length` points to `Transfer-Encoding: chunked`. Chunked bodies carry chunk-size lines on the wire, so wire bytes exceed file bytes. A raw slice at the boundary leaves those chunk markers inside the image, which would explain the damage. Check `Content-Encoding` too.
> - **Don't trust `file` or a viewer for completeness.** They show the start is right. `file` accepted a holed PNG in the unit's observation. A format parse proves completeness.
> - **Fix:** de-chunk the body, then parse the PNG. If a length is declared, compare it to the carved length. Hash the result.

### Novel Transfer Challenge

> [!question]  
> You are handed `device.pcap` from a small IoT gateway. Protocol hierarchy shows almost all traffic as generic TCP, with no `http`, `ftp`, or `smtp` entries. Stream ranking puts two streams on top. **Stream A** (port 8081) is large and mostly server-to-client. Its first bytes are `HTTP/1.1 200 OK` and the header block includes `Content-Encoding: gzip` and `Transfer-Encoding: chunked`. **Stream B** (port 2110) is small. Its first bytes are `+OK` and a short login exchange follows in clear text. You must (1) recover the firmware image from Stream A, (2) report the login from Stream B, and (3) write a verdict a teammate can trust. You have not seen this device before. Give your plan and the pass condition.

> [!check]- Answer & Why  
> **Step 0: Evidence.** Hash `device.pcap` and keep it read-only.
>
> **Step 1: Why the filters are blank.** The ports are non-standard (8081, 2110), so the dissectors never fired and the empty `http` and `smtp` entries mean nothing. Fall back on stream ranking and the first-bytes check, which have already told you Stream A is HTTP-shaped and Stream B is a `+OK`-style text dialogue. Don't conclude "nothing here".
>
> **Step 2: Stream A.**
>
> - Export Objects can't be relied on for an undecoded port, so plan to carve.
> - Cut at the **first** `0d0a0d0a` and start the body at `sep + 4`. Never use the last `\r\n\r\n` or an offset from another capture.
> - `chunked` means no `Content-Length` and wire bytes > file bytes, so de-chunk before anything else. Test with `Transfer-Encoding` containing `chunked`, not `== "chunked"`, since the header may carry other tokens.
> - `Content-Encoding: gzip` means the de-chunked body is still a wrapper, so decompress it. A `.gz` that is meant to be a `.gz` is not a failure, but here the wrapper hides the real object.
> - `Content-Type` describes the firmware object, not the gzip wrapper.
>
> **Step 3: Stream B.** Read one direction at a time (the client side for what was typed), the way you would for Telnet, so echo can't double characters. Report only what you actually see in the stream. Treat anything you haven't recorded as `[Unverified]`.
>
> **Pass condition, written before extraction:** the de-chunked, decompressed result parses as the expected format (not just `file` agreeing on the first bytes). Magic bytes outrank labels. Compare the carved length to the declared length wherever a length exists, and hash the output. A hash only helps when you have something to compare it to.
>
> **Never execute the carved sample.** Put the steps in a script, so the next capture is a one-line rerun.
>
> **Verdict template:** "This is *HTTP on a non-standard port (8081), plus a plaintext mail-style login on 2110*. The file is in *stream A*. It passed *chunk reassembly, gzip decompression, and a format parse*, sha256 *(…)*."
>
> This one problem draws on all four units. Unit 1 supplies the header reading, Unit 2 the carve and length discipline, Unit 3 the non-standard-port fallback and one-direction reading, and Unit 4 the pass condition, script, and verdict.
