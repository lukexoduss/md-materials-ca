## Chapter 6 Synthesis: Hidden Channels and Layered Encodings

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Traffic looks routine<br/>one protocol at about 100%"] --> B["Name the baseline<br/>what a normal flow keeps constant"]
    B --> C["Count distinct values per field<br/>sort then uniq -c"]
    C --> D["A field that varies where the baseline<br/>says it should not is the candidate carrier"]
    A -.->|"payload is a decoy"| H
    D --> H["Header fields<br/>ports, TTL, IP ID"]
    D --> I["ICMP payload<br/>data.data in echo requests"]
    D --> N["DNS labels<br/>many unique subdomains under one parent"]
    H --> F["Filter to one direction<br/>requests only"]
    I --> F
    N --> F
    F --> G["Order by frame.number"]
    G --> K["Classify alphabet and length<br/>before decoding"]
    K --> L["Decode one layer<br/>hex, base32, base64, ROT13, XOR"]
    L --> M{"Output matches<br/>the flag format?"}
    M -->|"yes"| O["Validate, then submit"]
    M -->|"no, still encoded"| K
    M -->|"3 layers, nothing printable"| P["Re-triage<br/>maybe encrypted, or another carrier"]
    C -.->|"nothing varies"| P
    P --> B
```

**How to read it:** The top half answers *where is the data hiding?* It works the same way for every carrier: baseline, count, find the field that varies. The bottom half answers *what is it?* and is the same loop whichever carrier fed it. The dotted edges are the two re-triage exits: nothing varies, or three layers produce nothing printable.

### Side-by-Side Discrimination Table

| Confusable pair | Reach for A when... | Reach for B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Header-field channel** vs **ICMP payload channel** | The payload is a decoy and a header field (for example source port) varies where the protocol keeps it constant | ICMP runs between two hosts and `data.data` varies across echo requests | Reading the payload when the carrier is a header, or assuming a header mapping works without a printable result. Prove the mapping, or move to another field. |
| **Echo request (type 8)** vs **echo reply (type 0)** | You are extracting content: take requests only | You are checking symmetry: replies mirror requests | Treating each reply as a new message. In the lab capture, 10,115 of 10,115 replies mirrored their requests. |
| **Many distinct subdomains under one parent** vs **many queries overall** | You are looking for a DNS channel: caching forces unique names per chunk | You are only measuring volume, which says nothing about a channel | The failed path "most queries = channel". The busiest destination is often ordinary traffic. |
| **Isolate by destination** vs **isolate by carrier name** | The stream is narrowed by a rare destination or rare record type (TXT = 16, NULL = 10) | You already confirmed the parent domain | Gibberish labels can sit under the carrier name too, so name-only isolation pulls in non-payload. |
| **Hex / base32 / base64** | Hex: even length, hex digits only. Base32: capitals and `2-7`, length a multiple of 8, `=` padding. | Base64: mixed case, `+`, `/`, `=` padding, length a multiple of 4 | A decoder accepting input does not prove the encoding. A hex string is also legal base64, so the output check decides. |
| **ROT13** vs **single-byte XOR** | ROT13: letters shift by 13, digits and punctuation stay, applying it twice restores the input (`Gur` is `The`) | XOR: one key on every byte, length unchanged, output not confined to a text alphabet | Scoring XOR keys by "all printable" is weak (15 of 256 keys passed on a blob that was not XOR'd). Score against your goal format. |
| **Encoded** vs **encrypted** | Each decode yields something that classifies as another encoding or as your goal format | Three layers deep with no printable output | Peeling forever on ciphertext. Re-triage at 3 layers and honour the 15-minute timebox (about 5 to find the stream, about 10 to decode). |

### Interleaved Practice Set

These are constructed drills. The numbers are invented for practice and are not from a real capture. Commands are `[Unverified]` until you reproduce them in your lab.

> [!question] **Problem 1: The quiet pair**  
> A capture has 2,000 frames, all ICMP between `10.0.0.5` and `10.0.0.9`. Every `ip.ttl` is 64 and every `data.len` is 40. Counting `data.data` across the type-8 frames gives 1,000 distinct values. Counting it across the type-0 frames gives the same 1,000 values.
>
> 1. Which frames do you extract from?
> 2. Which two counts did you run first, and what did they tell you?
> 3. A teammate says "1,000 requests plus 1,000 replies is 2,000 messages." What do you say?
> 4. What would change your plan if `data.data` had only one distinct value?

> [!check]- Answer & Why
>
> 1. **Type 8 requests only.** Replies mirror requests, so including them duplicates every chunk.
> 2. **Distinct `ip.ttl` (1 value) and distinct `data.data` (1,000 values).** The baseline for a normal ping is one repeated pattern. A constant TTL rules out a header carrier here, and a varying payload means someone is writing the field.
> 3. **It is 1,000 messages, seen twice.** The replies carry the same data as the requests, so they add nothing new.
> 4. **Re-triage.** Identical payloads mean the channel is probably in timing or sizes, so change the carrier before changing the decoder.

> [!question] **Problem 2: Busy is not suspicious**  
> You build your own two-column table of destination against distinct query names. Resolver A received 1,900 queries and 40 distinct names. Resolver B received 120 queries and 120 distinct names, all under one parent, with 8-character labels made of capitals and the digits `2-7`. The first label in frame order is `JBSWY3DP`.
>
> 1. Which resolver is the candidate, and why not the busy one?
> 2. Classify the first label by alphabet and length. What does it decode to?
> 3. What filter fields isolate your subset?

> [!check]- Answer & Why
>
> 1. **Resolver B.** Caching forces unique names per chunk, so many distinct subdomains under one parent signals a channel. "Most queries = channel" is the failed path: Resolver A is busy but repeats the same 40 names.
> 2. **Base32.** It uses capitals and `2-7`, and 8 characters is a multiple of 8. It decodes to `Hello` (5 bytes). Short labels like this are legitimate here.
> 3. **`dns.flags.response == 0` and `dns.qry.name`**, plus the destination address. Isolate by destination first, because gibberish labels can sit under the carrier name too.

> [!question] **Problem 3: Right field, wrong-looking flag**  
> The payload is a decoy. Across 400 packets, `ip.ttl` has 1 distinct value, the destination port has 1, and the source port has 4. Ordered by `frame.number`, the first four source ports are 40080, 40071, 40083, 40123. Subtracting 40000 and mapping to ASCII gives `PGS{`. Your flag format is `CTF{...}`.
>
> 1. Why is the source port the candidate?
> 2. Does the printable mapping prove the channel, and what comes next?
> 3. Which tool do you reach for, and what is your stop condition?

> [!check]- Answer & Why
>
> 1. **It varies where the other fields do not.** One distinct TTL and one distinct destination port are baseline. Four source-port values are the anomaly, and the printable mapping then supports it.
> 2. **Yes, it proves the mapping.** The result is readable text, which an assumed mapping would not give you. But `PGS{` fails the flag-format check, so you classify again instead of submitting. Letters shifted with digits and punctuation untouched point to ROT13.
> 3. **`tr 'A-Za-z' 'N-ZA-Mn-za-m'`** turns `PGS{` into `CTF{`. Stop when the output matches the format. If three layers give nothing printable, re-triage.

> [!question] **Problem 4: Four blobs, one habit**  
> Classify each blob by alphabet and length *before* decoding any of them.
>
> - (a) `48656c6c6f21`
> - (b) `JBSWY3DPEE======`
> - (c) `SGVsbG8h`
> - (d) `{abc} SGVs`
>
> Then answer: blob (a) is also legal base64. What stops you from reporting it as base64?

> [!check]- Answer & Why
>
> - **(a) Hex.** It has even length and hex digits only. It decodes to `Hello!`.
> - **(b) Base32.** It has capitals, `2-7`, and `=` padding, and its 16 characters are a multiple of 8. It decodes to `Hello!`.
> - **(c) Base64.** It has mixed case, no illegal characters, and 8 characters is a multiple of 4. It decodes to `Hello!`.
> - **(d) Not base64.** The space and braces rule it out on sight, which costs one `tr` and is why the alphabet test comes first.
>
> **Why (a) is not base64:** a decoder accepting the input does not prove the input was that encoding. Decoding (a) as base64 produces bytes that do not match your goal format, and the output check is what makes the loop safe.

### Novel Transfer Challenge

This protocol is not covered in the chapter, and this is a constructed drill. A capture holds 600 HTTP GET requests from one client to one server. Method, path (`/status`), `Host` header and response are identical in every frame. The only request header that differs between frames is a custom `X-Request-Tag`. In `frame.number` order, the first four values are `UEdT`, `e3Ni`, `aGFx`, `fQ==`.

> [!question] Recover the flag. State what you count first, which direction you extract from, how you classify the data, and what stops you from submitting too early. You have 15 minutes.

> [!check]- Answer & Why
>
> 1. **Baseline and count.** Everything is constant except one header. That is the same signature as a normal flow with one varying field, so `X-Request-Tag` is the candidate carrier. You count its distinct values to confirm it varies. If nothing varied, you would re-triage toward timing or sizes.
> 2. **Direction.** Extract from the requests, where the tag lives. Server responses are identical, so they carry nothing.
> 3. **Order, then classify.** Order by `frame.number` and join the values: `UEdTe3NiaGFxfQ==`. Mixed case, `=` padding, and a length of 16 (a multiple of 4) mean base64.
> 4. **Decode one layer.** Base64 gives `PGS{sbhaq}`. This does not match `CTF{...}`, so you classify again rather than submit. Letters shifted with punctuation untouched point to ROT13.
> 5. **Decode the second layer and validate.** ROT13 gives `CTF{found}`, which matches the format. Submit. Only now has the chain been validated.
>
> **Why it transfers:** the carrier changed from ICMP, DNS, or a TCP header to an HTTP header, but the method did not. Baseline, count, find the varying field, filter one direction, order, classify, decode one layer, validate, repeat.

**Next Steps**

- Attempt the timed drill cold, without re-reading this sheet. Name an anomaly before minute 7, hash the pcap first, and keep it read-only.
- Re-run any `tshark` commands in your own lab. Until you do, their outputs here are `[Unverified]`.
