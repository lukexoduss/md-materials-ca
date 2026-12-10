## Chapter 5 Synthesis: Encrypted Traffic: Decrypt with Keys, Reason from Metadata

This chapter has one decision tree. First read the handshake. Then check whether you hold a secret that fits. If you do, decrypt and prove it with a hit count. If you don't, reason from metadata and say how far that evidence goes.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Capture with TLS in protocol hierarchy"] --> B["tshark -r FILE -Y tls.handshake"]
    B --> C{"ClientHello and ServerHello present?"}
    C -- "No" --> R["Stop and re-triage: decryption likely impossible"]
    C -- "Yes" --> D["Read ServerHello: version and cipher suite"]
    D --> E["Visible without keys: SNI, sizes, timing, direction, who spoke first"]
    D --> F{"Which secret do you hold?"}
    F -- "RSA private key, suite TLS_RSA, TLS 1.2 or lower, type-16 frame" --> G["Key recovers pre-master secret from the wire: no forward secrecy"]
    F -- "Key log, any suite or TLS 1.3" --> H["Key log gives the secrets directly"]
    F -- "ECDHE or DHE or TLS 1.3 and only a private key" --> I["Key is not eligible: silence, not garbage"]
    F -- "No secret in hand" --> M["Metadata-only analysis"]
    I --> M
    G --> J["Run with its own -o option each time"]
    H --> J
    J --> K{"Hit count above 0?"}
    K -- "No" --> L["Read the suite line, check key file and handshake present, then stop blind retries"]
    K -- "Yes" --> N["Export objects, verify with file and a hash"]
    M --> O["Connection gaps, bytes per direction, SNI, certificate if TLS 1.2"]
    O --> P["Narrow band is a reason to look closer, never proof"]
    P --> Q["No pattern after 3 views or 15 minutes: mark unresolved and move on"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode | Quick check |
| --- | --- | --- | --- | --- |
| **RSA private key** vs **key log** | A: suite starts `TLS_RSA_`, TLS ≤1.2, and a type-16 frame is in the capture | B: ECDHE, DHE or TLS 1.3, or any time you have one. It works whatever the exchange. | Wrong key (client, CA or another server's) gives zero hits, not garbled output. An ECDHE suite with an RSA key is also silent. | Read the ServerHello suite line first. |
| **TLS 1.2** vs **TLS 1.3** handshake | 1.2: Certificate travels before encryption starts, so names are readable | 1.3: Certificate comes after encryption starts, so names are hidden. Real version is in `supported_versions`. | Expecting certificate names in 1.3. Reading the ClientHello `TLSv1` label as the negotiated version. | The ServerHello shows `0x0303` or `supported_versions`. |
| **SNI** vs **certificate names** | SNI: the name the client *asked for*, in the ClientHello | Certificate subject, issuer, validity and DNS names: the identity the server *claims* | Believing 1.3 hides SNI by default. That is true only with ECH. Treating a valid certificate as proof of what the payload is. | Check SNI in the ClientHello. Check the certificate only in 1.2. |
| **Decrypting** vs **metadata analysis** | Decrypt when you hold a secret that fits the suite | Use metadata when you hold no secret, or the secret doesn't fit | Grinding on decryption without a secret. Treating metadata as content. | Do you hold a secret that matches the suite? |
| **Hit count above 0** vs **saved preference** | Hit count: readable decrypted data is the only success | A saved preference or loaded key file shows nothing | Calling it done after loading the key. Reading zero hits as "no HTTP in the capture". | Run the filter before and after, and compare counts. |
| **Regular timing** vs **malware** | Narrow gap band: a reason to look closer | Evidence of malicious behavior needs more than the timer pattern | A legitimate timer makes the same band. Jitter widens it. SYN retransmissions create fake gaps near 1 s. | Round the gaps, count them, and check SNI, bytes and certificate too. |
| **File extension** vs **file type** | Check with `file` and a hash | Don't trust `.png` or `.ico` names | 3 of 11 exports were 404 HTML pages. | `file` plus a hash on every export. |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You hold a server's RSA private key file. The ServerHello suite line starts with `ECDHE_RSA`, and the version is TLS 1.2. You load the key with `-o`, run your HTTP filter, and get 0 hits. A teammate says, "There's just no HTTP in this capture." What do you tell them, and what do you ask for?

> [!check]- Answer & Why  
> Zero hits here doesn't mean "no HTTP". The suite is ECDHE, which has forward secrecy, so the RSA key never recovered the pre-master secret. The key is ineligible, and the result is silence, not garbled output. You need a **key log**. Without one, move to metadata analysis. The decision comes from reading the suite line, not from retrying the command.

> [!question]  
> **Problem 2.** A capture has no key material. The ServerHello carries `supported_versions` showing TLS 1.3. A colleague says, "The SNI is hidden because it's 1.3, and the certificate will tell us the site." You list the connection-start gaps in seconds after rounding: `60, 59, 60, 61, 60, 60, 300, 60`. What is wrong with your colleague's claims, and what can you say about the gaps?
>
> What would you check next?

> [!check]- Answer & Why  
> Both claims are wrong. TLS 1.3 does not hide SNI by default, only with ECH, so read it from the ClientHello. The certificate is **hidden** in 1.3 because it is sent after encryption starts, so it can't name the site. The gaps form a narrow band near 60 s with one outlier. That is a reason to look closer, not proof, because a legitimate timer produces the same band. Next, check the per-direction bytes in the conversation table and the SNI. Add more views if needed. If nothing resolves after 3 views or 15 minutes, mark it unresolved and move on.

> [!question]  
> **Problem 3.** Timed drill. You are given a capture and a key file. The protocol hierarchy shows TLS and no HTTP. The ServerHello suite is `TLS_RSA_WITH_AES_128_GCM_SHA256` on TLS 1.2. At minute 6 you still have 0 hits. After a successful fix, you export 11 files, and 3 turn out to be 404 pages named `.png` or `.ico`.
>
> (a) In what order do you check things?
>
> (b) What mistake do the exports illustrate?

> [!check]- Answer & Why  
> (a) The suite is `TLS_RSA_`, so a private key is eligible and the likely causes are the key file or the capture. Recheck that the key file is the **server's** key, not a client or CA key. Confirm that every tshark run carries its own `-o`, since nothing carries over. Then check that the capture contains the handshake, because a capture that starts mid-connection can't be decrypted even with the right key. Prove success only with a hit count above 0.
>
> (b) Trusting file extensions. Verify every export with `file` and a hash, because the name alone isn't evidence of the content.

> [!question]  
> **Problem 4.** Analyst X says, "The traffic is encrypted, so it reveals nothing, so I can't triage it." Analyst Y says, "The gaps are regular at 30 s and the certificate is valid, so it's benign."
>
> Using only metadata and handshake fields, name two things Analyst X is missing and two things Analyst Y is over-claiming.

> [!check]- Answer & Why  
> **X is missing:** the SNI and ServerHello fields (version and suite) are readable. Record sizes, timing, direction and who spoke first also remain visible. "Encrypted traffic reveals nothing" is refuted. The command `tshark -r FILE -Y tls.handshake` shows the handshake fields.
>
> **Y is over-claiming:** a narrow gap band is produced by legitimate timers and malware alike, so regularity never proves either. A valid certificate proves the name and issuer, not the payload. Y should treat the pattern as a lead and look at bytes per direction and SNI too.

### Novel Transfer Challenge

> [!question]  
> You receive a capture from a smart sensor. It talks to a collector on **port 8883**, not 443, and the traffic is not HTTP. The `tls.handshake` filter shows a ClientHello and ServerHello, and the ServerHello suite is ECDHE with TLS 1.2. The vendor sends you the collector's RSA private key file and says "that should open it." The sensor firmware can't write a key log.
>
> (a) What is your first command, and what do you read from it?
>
> (b) Will the vendor's key work? Why or why not?
>
> (c) What evidence can you still use, and what is the limit of your conclusion?

> [!check]- Answer & Why  
> (a) Run `tshark -r FILE -Y tls.handshake`. Read the SNI from the ClientHello. Read the version and suite from the ServerHello, with the real version in `supported_versions` if it were 1.3. Note the sizes, timing and direction. The port and protocol differ from the practice cases, but the handshake logic is the same.
>
> (b) No. The suite is ECDHE, so the RSA key cannot recover the secrets, and you would get silence rather than garbled output. Loading the key and calling it done would also skip the before/after hit count. You need a key log, and the sensor can't produce one, so you have no secret in hand and should stop trying to decrypt.
>
> (c) Use metadata. The gaps between connection starts (rounded, stack-counted) show whether the sensor reports on a timer. Bytes per direction come from the conversation table. SNI gives the requested name. Because it's TLS 1.2, the certificate subject, issuer, validity and DNS names are also readable, and they are the server's claimed identity. A regular band fits a timer-driven sensor, but a legitimate timer produces the same band, so it cannot prove the traffic is benign or malicious. A valid certificate proves the name and issuer, not the payload. State the finding with that limit, and if no pattern emerges after 3 views or 15 minutes, mark it unresolved and move on.
