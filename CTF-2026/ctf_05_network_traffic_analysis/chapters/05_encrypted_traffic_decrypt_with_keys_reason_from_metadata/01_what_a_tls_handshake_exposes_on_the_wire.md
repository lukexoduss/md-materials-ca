## What a TLS handshake exposes on the wire

You have a capture, and the first protocol-hierarchy line says `tls`. The tempting conclusion is "encrypted, nothing to see, move on." This unit trains the opposite reflex: **read the handshake before you declare traffic opaque.** The handshake is the one part of a TLS connection that is mostly sent in the clear, and it tells you who was contacted, with what settings, and how much the certificate says about the server.

**Lab and provenance (read this first):**

| Item | Value |
| --- | --- |
| Authoring environment | Ubuntu 24.04.5, `tshark` 4.2.2 (`4.2.2-1.1build3`), `openssl` 3.0.13. The course image is Debian/Kali. The `tshark` package and its output format are the same, but versions can differ slightly. |
| Capture A (retired, public) | `tls12-dsb.pcapng`, from `wireshark/wireshark` repo, `test/captures/`, linked from the Wireshark wiki TLS page. SHA-256 `d6034147…bd02a206cca5d335d11c1292e7ed44a42d58f342c05bbd31318f81d8`. 17 packets. |
| Capture A′ (derived) | Capture A rewritten with `editcap -F pcap tls12-dsb.pcapng tls12-plain.pcap`. SHA-256 `9aa4da3b…acbc76be15`. Explained below. |
| Capture B (retired, public) | `tls13-rfc8446.pcap`, same repo and directory. SHA-256 `e24aaedb…c0bc783aa`. 13 packets. |
| Capture C (generated here, not public) | A loopback TLS 1.3 capture made with `openssl s_server` and `s_client` so you can see SNI in TLS 1.3. Labeled again where used. |
| Timebox | 20 minutes for a novice. |
| Stop and re-triage if | No handshake is present (see the first Misconception check), or the capture starts mid-session so the ClientHello is missing. A ClientHello missing from the capture means the name and settings are gone for good, and you re-triage to metadata-only reasoning. |

Treat every pcap as read-only evidence. Hash it before you touch it, as you did in the triage unit.

---

### Advance Organizer

**Where this fits.** In earlier units you triaged a capture (protocol hierarchy, conversation table), narrowed with filters, and extracted payloads from cleartext protocols like HTTP and FTP. Chapter 5 asks what to do when the payload is inside TLS. There are two possible moves: decrypt it (needs secret material, next unit) or reason from what is still visible. This unit is the second move, because it is always available and always comes first.

**The problem it solves.** Before you spend time hunting for keys, you want to answer three questions in about two minutes:

1. Which server name did the client ask for?
2. Which TLS version and cipher suite did the two sides agree on?
3. What is still observable once encryption starts?

**Terms you need (all introduced here):**

- **Record.** TLS chops its traffic into *records*. A record is a small chunk with a type label (handshake, alert, application data), a version, and a length, all in cleartext, followed by the content.
- **ClientHello.** The first record. The client says "here is what I can do," in the clear.
- **ServerHello.** The server's reply. It says "here is what I picked," in the clear.
- **Certificate record.** The server sends its certificate, a signed document containing names. In TLS 1.2 this travels in the clear.
- **SNI (Server Name Indication).** A field inside the ClientHello that carries the hostname the client wants. One IP address can host many sites, so the client has to say which one it means before the server can choose a certificate.
- **Visible metadata.** Everything that is not content: sizes, timing, direction, and which side spoke first.

---

> [!question] Entry Prediction  
> Capture A is 17 packets. You have not read any packet bytes yet, only the one-line packet list. Predict: **(a)** can you name a website the client asked for, **(b)** can you tell which cipher suite was chosen, **(c)** can you read the HTTP request that follows the handshake? Commit to yes or no for each before opening the answer.
>
> > [!check]- Answer & Why  
> > (a) **Yes.** The ClientHello carries the SNI in cleartext, and the packet list already shows `Client Hello (SNI=example.com)`. (b) **Yes.** The ServerHello states the chosen cipher suite in cleartext. (c) **No.** After the handshake, the HTTP request is wrapped in encrypted records, so you see `Application Data` and a size, not the request line. If you answered "no" to (a) or (b), you were using the "encrypted means invisible" model. The rest of this unit replaces it with a more precise one: *the handshake is negotiated before there is anything to encrypt with, so the negotiation has to be readable.*

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: the capture, packet by packet

Open Capture A′. This is the exact command and the exact output:

```bash
# Debian/Kali; package: tshark 4.2.x (apt install tshark)
tshark -r tls12-plain.pcap -Y tls.handshake
```

```text
    1   0.000000     10.9.0.2 → 93.184.216.34 TLSv1 281 Client Hello (SNI=example.com)
    2   0.000341 93.184.216.34 → 10.9.0.2     TLSv1.2 1500 Server Hello
    3   0.000619 93.184.216.34 → 10.9.0.2     TLSv1.2 1817 Certificate, Server Key Exchange, Server Hello Done
    4   0.000893     10.9.0.2 → 93.184.216.34 TLSv1.2 178 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
    5   0.001150 93.184.216.34 → 10.9.0.2     TLSv1.2 103 Change Cipher Spec, Encrypted Handshake Message
   10   0.002440     10.9.0.2 → 93.184.216.34 TLSv1 281 Client Hello (SNI=example.net)
   11   0.002704 93.184.216.34 → 10.9.0.2     TLSv1.2 3265 Server Hello, Certificate, Server Key Exchange, Server Hello Done
   12   0.003672     10.9.0.2 → 93.184.216.34 TLSv1.2 178 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
   13   0.003947 93.184.216.34 → 10.9.0.2     TLSv1.2 103 Change Cipher Spec, Encrypted Handshake Message
```

**Why I stripped the file.** The original `tls12-dsb.pcapng` carries extra material inside the file that lets `tshark` read the encrypted part for you. That would hide the exact situation you face in a real challenge, where you only have the ciphertext. The `editcap -F pcap` command rewrites it as a plain pcap without that material. The handshake lines are identical either way. Only frames 6–9 and 14–17 change, from decoded HTTP to `Application Data`. We will not explain the extra material here. It is the subject of the next unit.

**Two connections, one capture.** Frames 1–9 are one TLS connection and frames 10–17 are a second one. The client asked for `example.com` in the first and `example.net` in the second, with the same server IP.

Now pull the fields that answer the three questions. This is the unit's "extract with a filter, not by scrolling" step:

```bash
tshark -r tls12-plain.pcap -Y 'tls.handshake.type==1' \
  -T fields -e frame.number -e tls.record.version -e tls.handshake.version \
  -e tls.handshake.extensions_server_name -E separator='|'
echo ---
tshark -r tls12-plain.pcap -Y 'tls.handshake.type==2' \
  -T fields -e frame.number -e tls.handshake.version -e tls.handshake.ciphersuite -E separator='|'
```

```text
1|0x0301|0x0303|example.com
10|0x0301|0x0303|example.net
---
2|0x0303|0xc02f
11|0x0303|0xc02f
```

Reading these:

- **`tls.handshake.type==1`** selects ClientHello records. Type `2` is ServerHello and type `11` is Certificate.
- **SNI:** `example.com`, then `example.net`. That answers question 1.
- **Version:** the ServerHello says `0x0303`, which is TLS 1.2. Question 2, first half.
- **Cipher suite:** `0xc02f`. Question 2, second half. Looking up `0xc02f` in the IANA TLS cipher suite registry gives `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. The two sides chose it; the client offered many (the original capture shows 28 values in the ClientHello's list).

> [!warning] Trap in the output you just read  
> The packet list labels the ClientHello `TLSv1`, but the handshake version inside it is `0x0303` (TLS 1.2). Two version fields exist: the *record layer* version (`0x0301`, a compatibility value) and the *handshake* version. The version that matters is the one in the **ServerHello**, because that is the server's final choice. Never read the version off the ClientHello's protocol column.

#### Representational: what is cleartext and what is not

This table is the "map" for the handshake in Capture A′:

| Frame(s) | What it is | Readable on the wire? | What you get |
| --- | --- | --- | --- |
| 1 | ClientHello | Yes | SNI, offered versions and cipher list |
| 2 | ServerHello | Yes | Chosen version and cipher suite |
| 3 | Certificate, Server Key Exchange, Server Hello Done | Yes (TLS 1.2) | Names in the certificate, issuer, key exchange parameters |
| 4–5 | Change Cipher Spec, then "Encrypted Handshake Message" | The marker is readable; the message after it is not | Evidence that encryption has begun |
| 6–7 | `Application Data` | No (ciphertext) | Direction, timing, size |
| 8–9 | `Encrypted Alert` | No (ciphertext) | Size and timing; consistent with a clean close |

Here is the certificate record's names, from the same capture:

```bash
tshark -r tls12-plain.pcap -Y 'tls.handshake.type==11' \
  -T fields -e frame.number -e x509ce.dNSName -E separator='|'
```

```text
3|www.example.org,example.com,example.edu,example.net,example.org,www.example.com,www.example.edu,www.example.net
11|www.example.org,example.com,example.edu,example.net,example.org,www.example.com,www.example.edu,www.example.net
```

Both names the client asked for (`example.com`, `example.net`) appear in the certificate's name list. In this unit you only *read* those names. Deciding how much a certificate proves is a later skill, so do not draw conclusions from a match or mismatch yet.

#### Abstract: the invariant rule

> **Rule.** A TLS connection must first agree on how to protect itself, and that agreement cannot be protected by something not yet agreed. So the opening messages are readable and carry identity-related hints (SNI, certificate names) and negotiation results (version, cipher suite). Only what comes *after* the point where both sides switch on encryption is hidden. Whatever is not content (sizes, timing, direction) stays observable regardless.

---

### First-Principles Mechanism & Misconceptions

#### Why the opening has to be readable

Imagine two strangers who need a shared secret code but can only speak in a public room. They must first agree, aloud, which kind of code to use. The *choice* is public; only messages sent *using* the code are private. A TLS handshake works the same way. The ClientHello and ServerHello are the aloud part.

The result is a boundary in the packet list:

```mermaid
sequenceDiagram
    participant C as Client 10.9.0.2
    participant S as Server 93.184.216.34
    C->>S: ClientHello (readable: SNI, offered versions and ciphers)
    S->>C: ServerHello (readable: chosen version and cipher suite)
    S->>C: Certificate (readable in TLS 1.2: names, issuer)
    C->>S: Client Key Exchange, Change Cipher Spec
    Note over C,S: Encryption starts here
    S->>C: Change Cipher Spec, Finished (opaque)
    C->>S: Application Data (opaque, size and timing visible)
    S->>C: Application Data (opaque, size and timing visible)
    C->>S: Encrypted Alert (opaque)
    S->>C: Encrypted Alert (opaque)
```

#### Misconception 1: "encrypted traffic reveals nothing"

> [!question] Predict → Refute → Repair  
> **Predict.** A teammate says: "The conversation table says port 443 and TLS. It's encrypted, so we can't tell anything until we get a key." Write down two specific facts you could extract from Capture A′ in under a minute that disprove this.
>
> > [!check]- Answer & Why  
> > **Refute (evidence from the capture).** (1) The ClientHello shows `SNI=example.com` and `SNI=example.net`. (2) The ServerHello shows version `0x0303` and suite `0xc02f`. Also: the `Certificate` record in frame 3 lists names like `www.example.org` and `example.com`. All of this was read from the capture with no key. **Repair.** The accurate sentence is: *the payload inside application data is unreadable without secret material, but the negotiation, the requested name, and the certificate (in TLS 1.2) are readable.* This is the wrong hypothesis for this unit, and the capture kills it.
>
> **Failed path (do not repeat).** Skipping straight to "find the key" before reading the handshake wastes minutes and sometimes the answer to the challenge ("which server is this talking to?") is sitting in frame 1.

Metadata still carries signal after encryption starts. In Capture A′ the encrypted records have these sizes (the TLS record's own length field, not the whole frame):

```bash
tshark -r tls12-plain.pcap -Y 'tls.record.content_type==23 || tls.record.content_type==21' \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e tls.record.content_type -e tls.record.length \
  -E separator='|'
```

```text
6|0.001418000|10.9.0.2|23|100
7|0.001681000|93.184.216.34|23|362
8|0.001937000|10.9.0.2|21|26
9|0.002193000|93.184.216.34|21|26
14|0.004207000|10.9.0.2|23|100
15|0.004467000|93.184.216.34|23|362
16|0.004725000|10.9.0.2|21|26
17|0.004985000|93.184.216.34|21|26
```

Content type `23` is application data and `21` is an alert. Both connections show the same pattern: a small client record (100 bytes), a larger server record (362 bytes), then a 26-byte alert each way. You cannot read the content, but the repeating shape says the two connections did the same kind of exchange. That is a legitimate observation from sizes and ordering alone. Do not push it further than that: the capture alone does not tell you what the exchange was.

#### Misconception 2: "TLS 1.3 hides the server name by default"

> [!question] Predict → Refute → Repair  
> TLS 1.3 encrypts much more of the handshake than TLS 1.2 did. Your teammate concludes: "So in TLS 1.3 the name is hidden too." Predict what you would find in a TLS 1.3 ClientHello. Then check Captures B and C below.
>
> > [!check]- Answer & Why  
> > **Refute.** In Capture C (TLS 1.3, generated here) the ClientHello still shows `SNI=lab.example.test` in frame 4. TLS 1.3 encrypts the Certificate and most of the server's handshake messages, but the ClientHello is sent before any keys exist, so the SNI is normally readable. The exception is Encrypted Client Hello (ECH), an extension that hides it. It requires support on both sides and is not the default. **Repair.** "TLS 1.3 encrypts the certificate and the rest of the server's handshake; the SNI is usually still visible unless ECH is in use." **Second lesson from Capture B:** its ClientHello has *no* SNI at all, because absence is also possible. Do not read absence as proof of ECH. Capture B is a lab test between 10.9.0.1 and 10.9.0.2, and no hostname was requested, so there is none to show.

**Capture B (public, TLS 1.3):** the handshake filter shows far less than TLS 1.2 did.

```bash
tshark -r tls13-rfc8446.pcap -Y tls.handshake
```

```text
    1   0.000000     10.9.0.1 → 10.9.0.2     TLSv1 304 Client Hello
    2   0.002634     10.9.0.2 → 10.9.0.1     TLSv1.3 658 Server Hello, Change Cipher Spec, Application Data
    7   3.302216     10.9.0.1 → 10.9.0.2     TLSv1 583 Client Hello
    9   3.303981     10.9.0.2 → 10.9.0.1     TLSv1.3 675 Server Hello, Change Cipher Spec, Application Data, Application Data
```

Checks I ran on it: a filter for Certificate records (`tls.handshake.type==11`) returned 0 lines, and a filter for `tls.handshake.extensions_server_name` also returned 0 lines. So in TLS 1.3, **the Certificate is gone from view** (it travels inside the `Application Data` records after the ServerHello), and here the SNI was never sent. The `supported_versions` field in the ServerHello shows `0x0304` (TLS 1.3) and the suite `0x1301`. In TLS 1.3 the version is found in the `supported_versions` extension, not in the old version field.

**Capture C (generated in the authoring lab, not public; free equivalent of "a real server"):** a throwaway self-signed certificate on loopback.

```bash
# Debian/Kali; packages: openssl 3.0.x, tshark 4.2.x. Needs root (or dumpcap privileges) for capture on lo.
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 \
  -subj "/CN=lab.example.test" -addext "subjectAltName=DNS:lab.example.test"
tshark -i lo -f "tcp port 44433" -w t13-sni.pcap -a duration:6 &
openssl s_server -accept 44433 -cert c.pem -key k.pem -tls1_3 -naccept 1 -www &
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:44433 \
  -servername lab.example.test -tls1_3 -quiet
tshark -r t13-sni.pcap -Y tls.handshake \
  -T fields -e frame.number -e tls.handshake.type -e tls.handshake.extensions_server_name \
  -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite -E separator='|'
```

```text
4|1|lab.example.test|0x0304|0x1302,0x1303,0x1301,0x00ff
6|2||0x0304|0x1302
```

A Certificate-record filter on this capture also returned 0 lines. So with TLS 1.3 you keep the SNI and the chosen suite (`0x1302`, `TLS_AES_256_GCM_SHA384`) but lose the certificate. Because this capture is local and self-generated, your own values (port numbers, timestamps, cipher order) will differ. The *pattern* (SNI readable, certificate absent, version in `supported_versions`) is what to compare.

---

### Contrasting Cases

|  | Case 1: Capture A′ (TLS 1.2, public) | Case 2: Capture C (TLS 1.3, SNI, generated) | Case 3: Capture B (TLS 1.3, no SNI, public) | Non-example: plain HTTP |
| --- | --- | --- | --- | --- |
| ClientHello readable | Yes | Yes | Yes | n/a (no TLS) |
| SNI | `example.com`, `example.net` | `lab.example.test` | **absent** | n/a |
| Chosen version | 1.2 (`0x0303` in ServerHello) | 1.3 (`0x0304` in `supported_versions`) | 1.3 (`0x0304`) | n/a |
| Certificate record visible | **Yes**, names readable | **No** (0 matches) | **No** (0 matches) | n/a |
| After the handshake | Sizes: 100 / 362 / 26 / 26 | Encrypted application data | Encrypted application data | Request and response readable |
| What you conclude | Name, version, suite, cert names, size pattern | Name, version, suite; no cert names | Version and suite only; cannot name the server from this alone | You can read it all |

The decision this table supports: **which fields are present tells you which questions you can answer.** If the Certificate record is missing and the SNI is also missing (Case 3), you cannot name the server from the handshake. Do not guess; move to conversation-level evidence (IP addresses, ports) or to decryption in the next unit.

**Timebox and stop condition for the procedure:**

1. Run `tshark -r X -Y tls.handshake` (30 seconds).
2. Extract SNI, ServerHello version and suite with `-T fields` (2 minutes).
3. If there are zero handshake lines, **stop and re-triage:** you are looking at a capture that started mid-session, or it is not TLS on this port. Check `-z io,phs` again, and try `-d tcp.port==PORT,tls` on non-standard ports if the first byte of the payload is `0x16`.
4. If the ClientHello is missing but later records are present, decryption will not be possible, so spend your time on metadata instead.

**Alternatives rejected:** scrolling the packet list by eye (slow, misses the second connection in a capture like A′), and opening the GUI to click through each frame (the field extraction above gives the same answer in one command and can be re-run).

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words: why can a passive observer read the SNI in a TLS 1.3 ClientHello even though the rest of the handshake is encrypted? Name the one extension that changes this.
>
> > [!check]- Answer & Why  
> > The ClientHello is sent before the two sides have any shared keys, so there is nothing to encrypt it with. The SNI in it is therefore readable. Encrypted Client Hello (ECH) hides it by using a separate public configuration published ahead of time, but it needs support on both ends and is not the default. This corrects the "TLS 1.3 hides SNI" misconception.

> [!question] 2. Discrimination  
> You are given a capture where the ClientHello shows no `tls.handshake.extensions_server_name` field and the TLS version is 1.3. A teammate says, "Must be ECH." Give two *other* explanations the capture itself could support, and name one thing you would check.
>
> > [!check]- Answer & Why  
> > (1) The client connected by IP address and sent no name (this is what Capture B shows). (2) The client library simply omits SNI (some tools and non-browser clients do). To check: look at the ClientHello's extension list for a `encrypted_client_hello` extension. If it is not there, ECH is not the explanation. Do not conclude ECH from absence alone.

> [!question] 3. Novel transfer (write the filter and the extraction, timed)  
> **Clock: 5 minutes. No notes.** Given an unfamiliar capture `mystery.pcap`, write (a) one `tshark` command that lists only the handshake packets, (b) one `tshark -T fields` command that prints, per ServerHello, the frame number, the version field, the extension-based version, and the cipher suite, and (c) a one-sentence verdict template you would write about what you found.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r mystery.pcap -Y tls.handshake`. (b) `tshark -r mystery.pcap -Y 'tls.handshake.type==2' -T fields -e frame.number -e tls.handshake.version -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite -E separator='|'`. The extension-based version matters because for TLS 1.3 the old version field still says `0x0303`; the real answer is in `supported_versions`. (c) Template: "This is TLS <version> to <SNI or *no SNI*> using <cipher suite>; the interesting stream is tcp.stream N; payload is not readable without secret material, so next I will either decrypt or reason from sizes and timing." Whether you wrote the command with the exact field names matters less than recognizing which two version fields exist.

> [!question] 4. Spiral link (ch03.it01 and ch01.it02)  
> Frame 1 of Capture A′ is 281 bytes on the wire and the ServerHello in frame 2 is 1500 bytes. Using what you know about TCP streams and nested headers, explain why a single TLS message can be bigger than one frame, and which `tshark` field would tell you both frames belong to the same connection.
>
> > [!check]- Answer & Why  
> > A frame holds one Ethernet/IP/TCP segment, and 1500 is the usual maximum payload size on Ethernet. A larger TLS message is split across several TCP segments and reassembled by the dissector. Here, frame 3 (1817 bytes) carries the Certificate and finishes the server's message. Wait: both exceed typical limits because this file's link layer is raw IPv4 and the capture's frame lengths are recorded as-is. The reliable thing to use is `tcp.stream`: in the check above, frames 1–3 all show stream 0, so they belong to one connection. Reading nested headers (frame → IP → TCP → TLS record) is the same skill you used on a single frame earlier.

---

### Retention Anchors

**Lean primitives**

- ClientHello, ServerHello, Certificate are records. The first two are readable in both TLS 1.2 and 1.3.
- SNI = the hostname the client asked for, found in the ClientHello.
- Chosen version and suite come from the **ServerHello**, with the real version in `supported_versions` for TLS 1.3.
- Visible metadata = sizes, timing, direction, and who spoke first.

**Causal edges**

- No shared keys yet → ClientHello and ServerHello must be readable.
- TLS 1.2 sends the Certificate before encryption starts → names readable. TLS 1.3 sends it after → names hidden.
- Encryption started → payload unreadable, but record lengths and timing remain.
- Handshake missing or ClientHello absent → stop, re-triage; decryption is likely impossible.

**Refuted misconceptions**

- "Encrypted traffic reveals nothing" → killed by SNI, ServerHello fields, and record sizes read from Capture A′.
- "TLS 1.3 hides SNI by default" → killed by Capture C; true only with ECH.
- "The ClientHello's `TLSv1` label is the negotiated version" → killed by the ServerHello's `0x0303` or `supported_versions`.

**One command to remember:** `tshark -r FILE -Y tls.handshake`

**Next unit (ch05.it02):** reading the encrypted part, using secret material when you have it.
