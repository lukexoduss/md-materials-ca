## Chapter 3 Synthesis: Streams: Identity, Reassembly, and Finding the Interesting One

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Cold pcap: hash, capinfos, io,phs, conv"] --> B["Group packets into streams: tcp.stream / udp.stream"]
    B --> C["Rank: packets, bytes each way, duration, first bytes"]
    C --> D["Shortlist with an evidence card"]
    D --> E{"Transport?"}
    E -->|TCP| F["Sequence numbers number bytes"]
    F --> G["Reassemble: order by seq, drop duplicate bytes"]
    E -->|UDP| H["No sequence numbers"]
    H --> I["Concatenate in arrival order and state that limit"]
    G --> J["Read one direction at a time"]
    I --> J
    J --> K{"What are the bytes?"}
    K -->|Readable text| L["Candidate"]
    K -->|"Encoded or known magic"| M["Extract raw bytes, then decode"]
    M --> L
    K -->|"Noise or markers"| N["Check header fields and neighbor streams"]
    N --> C
    L --> O["Verify format and context, watch for decoys"]
    O -->|Fails| C
```

**The chain in one sentence:** identity tells you *which packets belong together*, ordering tells you *what bytes they form*, and ranking tells you *which group to read first*.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode if mixed up |
| --- | --- | --- | --- |
| **A:** `tcp.stream` / **B:** 4-tuple | Selecting one specific connection | Describing endpoints, or finding it again in another file | A reused tuple merges two connections. A copied index points to the wrong stream. |
| **A:** retransmitted SYN / **B:** new connection | Same tuple, **same** ISN | Same tuple, new SYN with a **different** ISN | You glue two conversations together, or split one in two. |
| **A:** `frame contains` / **B:** Follow stream | The string sits whole and unencoded in one frame | The string may span segments | Zero hits gets read as "not in the capture". |
| **A:** Follow TCP / **B:** Follow UDP | You want a byte stream ordered by sequence number | You want datagrams in arrival order | You trust UDP order as if it were guaranteed. |
| **A:** `ascii` view / **B:** `raw` view | Reading and orienting | Extracting binary data or evidence | Dots replace non-printable bytes and corrupt your file. |
| **A:** size lens / **B:** asymmetry lens | Setting aside likely bulk transfers | Spotting traffic that breaks a request/reply baseline | You chase the biggest flow, or treat every one-way flow as proof. |
| **A:** hex-as-text / **B:** Base64 | Only `0-9a-f` (or `A-F`), usually even length | Mixed case, wider letters, maybe `+ /` or `=` | Hex characters are also valid Base64 characters, so test for hex first. |
| **A:** conversation table / **B:** stream index | Comparing endpoints, bytes and duration | Addressing one stream in a filter or follow command | A row position in the table is mistaken for the index. |

### Interleaved Practice Set

All captures below are hypothetical. Do not copy their values into your lab notes.

> [!question] Problem 1: The missing string  
> In `tcp.stream == 4`, the client sends these segments (relative sequence numbers):
>
| Order seen | seq | len | payload |
| --- | --- | --- | --- |
| 1 | 1 | 7 | `key=pic` |
| 2 | 8 | 10 | `oCTF{demo_` |
| 3 | 8 | 10 | `oCTF{demo_` |
| 4 | 18 | 5 | `only}` |
| 5 | 23 | 0 | FIN |
>
> `frame contains "picoCTF{"` returns nothing.
>
> 1. Why are there zero hits?
> 2. What is the reassembled message, and how many bytes is it?
> 3. What `ack` acknowledges all the data? What `ack` acknowledges the FIN?
> 4. Later, a SYN with a different ISN appears on the same 4-tuple. What does it mean?

> [!check]- Answer & Why
>
> 1. `picoCTF{` is split between segments 1 and 2, so no single frame holds it.
> 2. `key=picoCTF{demo_only}`, which is **22 bytes** (7 + 10 + 5). Row 3 repeats row 2's byte range, so it is dropped.
> 3. The data occupies bytes 1 to 22, so `ack = 23`. The FIN consumes one number, so its acknowledgment is `ack = 24`.
> 4. It is a new connection. Expect a different `tcp.stream` index.
>
> **Why it matters:** joining payloads in packet order would duplicate `oCTF{demo_`. Reassembly works on byte positions, not on packet count.

> [!question] Problem 2: Which flow first?  
> You have three UDP streams:
>
| Stream | Pattern | First bytes |
| --- | --- | --- |
| 2 | 1 request, 1 reply, port 53, small both ways | DNS-like header |
| 7 | 40 datagrams, one way, every `udp.length == 9` | joined: `cGljb0NURn...` |
| 9 | 900 datagrams, about 1.2 MB, mostly one way | no recognized class |
>
> Which do you open first? How many payload bytes does stream 7 carry? How do you extract it, and what limit must you state?

> [!check]- Answer & Why  
> **Open stream 7 first.** It breaks the request/reply baseline, uses tiny equal-sized datagrams, and its joined bytes fit the Base64 charset. `cGljb0NURn` is how Base64 text begins when the plaintext starts with `picoCTF`.
>
> Each datagram carries 9 − 8 = **1 byte**, so the total is **40 bytes**.
>
> 
>
```bash
tshark -r capture.pcap -Y "udp.stream == 7 && udp.length == 9" \
  -T fields -e udp.payload | tr -d ':\n' | xxd -r -p | base64 -d
```
>
> **Limit:** UDP has no sequence numbers, so this is capture order only.
>
> Stream 2 looks like baseline traffic. Stream 9 is deprioritized as likely bulk data, though it is not proven irrelevant.

> [!question] Problem 3: Garbage on screen  
> Following `tcp.stream == 3` in `ascii`, you see a readable client request, `GET_BACKUP`. The server's reply is mostly dots and odd symbols. In the raw view, the reply begins `1f8b08`.
>
> What is your diagnosis, and how do you recover the content without damaging it?

> [!check]- Answer & Why  
> **Check direction first:** the request is readable and only the server side looks garbled. `1f 8b` is the **gzip** magic number, so this is a known format rather than noise.
>
> Extract only the server direction from the raw view. In `tshark` follow output, Node 1's lines are tab-indented. Check the header to confirm that Node 1 is the server.
>
> 
>
> ```bash
> tshark -r capture.pcap -q -z follow,tcp,raw,3 \
| grep -P '^\t[0-9a-f]+$' | tr -d '\t' | xxd -r -p > server.bin
> file server.bin
> gzip -dc server.bin > server.out
> ```
>
> **Why not copy from `ascii`?** It substitutes non-printable bytes, so the archive would be corrupted.
>
> **Why not just dump `tcp.payload` per packet?** That can include retransmitted bytes, which also corrupts the file.

> [!question] Problem 4: The teammate's note  
> A teammate writes: "Flag is in stream 12." You open your copy, which was re-exported with some packets removed. Stream 12 is ordinary traffic. You then find a `picoCTF{...}` string in stream 2. Are you done?

> [!check]- Answer & Why  
> **Not yet.**
>
> - A stream index is valid only for one file in one tool run. Ask for the 4-tuple, time, first bytes and file hash, then find the stream again.
> - A format-valid string can be a decoy. Check its direction, its surrounding messages and the neighbor streams, and compare it with what the challenge asks for.
> - Write an evidence card for **your** file: hash, index, filter, count and first bytes.

### Novel Transfer Challenge

> [!question] Twenty-four tiny conversations  
> A hypothetical capture has 24 UDP datagrams from one host to `10.0.0.9:8888`. Every payload is the same word, `ping`. `tshark` lists them as **24 different UDP streams**. `frame contains "picoCTF"` returns nothing, and following any one stream shows only `ping`.
>
> The first eight source ports, in capture order, are:
>
> `5112, 5105, 5099, 5111, 5067, 5084, 5070, 5123`
>
> Where is the message, why did stream-by-stream triage miss it, and how would you test your idea?

> [!check]- Answer & Why  
> **The message is in the header field `udp.srcport`**, not in the payload. Subtracting 5000 gives:
>
| Port − 5000 | 112 | 105 | 99 | 111 | 67 | 84 | 70 | 123 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ASCII | `p` | `i` | `c` | `o` | `C` | `T` | `F` | `{` |
>
> **Why triage missed it:**
>
> - Each new source port makes a new 4-tuple, so each datagram becomes its own stream.
> - The message spans **streams**, so following a single stream cannot assemble it.
> - Identical payloads are a clue to look at the headers and neighbor streams.
>
> **Test it on all 24 datagrams:**
>
> 
>
> ```bash
> tshark -r capture.pcap -Y "ip.dst == 10.0.0.9 && udp.dstport == 8888" \
>   -T fields -e udp.srcport \
| python3 -c 'import sys; print("".join(chr(int(p) - 5000) for p in sys.stdin))'
> ```
>
> The offset of 5000 is a **hypothesis** suggested by the known prefix. It holds only if the other 16 values also decode sensibly and the result ends in `}`. State that the order is capture order.
>
> **Transferable idea:** the tool's grouping is a helpful default, but the sender's message does not have to follow it.
