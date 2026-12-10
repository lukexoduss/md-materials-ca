## HTTPS/TLS Traffic: Decryption with Session Keys or Private Keys

### Underlying Concept

TLS wraps a TCP stream in a cryptographic layer that provides confidentiality and integrity. [Unverified] The exact cryptographic primitives and handshake sequence depend on the TLS version negotiated (TLS 1.2 vs 1.3 differ significantly), which cannot be determined without inspecting the specific handshake in a given capture. Broadly, a TLS session begins with a handshake in which the client and server negotiate a cipher suite and derive a shared symmetric key, after which all application data (including the entire HTTP request/response) is encrypted with that symmetric key. Because the symmetric key is ephemeral and derived per-session, decrypting captured TLS traffic after the fact requires either the server's long-term private key (only usable in some configurations) or the specific per-session symmetric key material logged at the time of the connection.

This matters in CTF contexts because a captured `.pcap` alone is [Inference] generally not decryptable without one of these two additional artifacts being separately provided, since TLS is designed specifically to prevent passive decryption by a third party observing the wire.

### What the Challenge Looks Like

- A `.pcap` file containing `tls` or `ssl`-labeled traffic, provided alongside a second file — commonly named `keylog.txt`, `sslkeylog.log`, or similar — described as a "session key log."
- A `.pcap` alongside a `.pem` or `.key` file, described as the server's private key, typically paired with an older-style challenge.
- A challenge description explicitly stating that traffic is encrypted and providing decryption material as a separate download.

### How to Recognize the Challenge

- Wireshark's protocol column shows `TLSv1.2` or `TLSv1.3` rather than `HTTP`.
- Attempting `Follow → TCP Stream` on this traffic shows unreadable binary/ciphertext rather than legible headers.
- A companion file is provided in the challenge archive that is not itself a pcap — this is the strongest signal that decryption material has been intentionally supplied.

### Tools and Technique

**Using a TLS key log file (`(Pre)-Master-Secret` log):**

[Unverified] Some TLS client implementations, when configured via the `SSLKEYLOGFILE` environment variable, write per-session key material to a log file at connection time. This is a feature of the client application, not of TLS itself, and its availability depends entirely on whether the traffic was captured with this logging enabled at generation time — it cannot be added retroactively to an already-completed capture.

To apply a key log file in Wireshark:
1. `Edit → Preferences → Protocols → TLS`.
2. Set `(Pre)-Master-Secret log filename` to the path of the provided key log file.
3. Wireshark then decrypts application data in place, and `Follow → HTTP Stream` becomes available on the decrypted content as though it were plaintext HTTP.

Via tshark:
```
tshark -r capture.pcapng -o tls.keylog_file:keylog.txt -Y http
```
- `-o tls.keylog_file:keylog.txt` sets the TLS key log preference for this invocation without modifying global Wireshark preferences.
- `-Y http` filters to HTTP after decryption succeeds, since the dissector chain re-evaluates the decrypted payload as HTTP once TLS is stripped.

**Using a server private key:**

[Unverified] Decryption using only the server's static private key is possible only for cipher suites that do not use ephemeral (forward-secret) key exchange — specifically, older RSA key exchange suites where the pre-master secret is encrypted directly with the server's public key. If the handshake in the capture used an ephemeral Diffie-Hellman variant (ECDHE, commonly the default in modern TLS 1.2 and mandatory in TLS 1.3), the private key alone is [Inference] not sufficient to decrypt the session, because the actual key exchange never transmits key material encrypted under the server's public key in that mode.

To apply a private key in Wireshark:
1. `Edit → Preferences → Protocols → TLS → RSA keys list`.
2. Add an entry specifying the IP address, port, protocol, and path to the key file.
3. Decryption proceeds automatically for matching sessions if the cipher suite is compatible.

### Why It Works at a Low Level

A TLS key log file records the actual symmetric key material (or the values needed to derive it) generated during the handshake, indexed by a random value exchanged in cleartext at the start of the handshake (the "client random"). Wireshark matches this random value against the recorded log entries to know which key applies to which captured session, then applies standard symmetric decryption (e.g., AES-GCM) to the recorded ciphertext. This works regardless of key exchange method, since it operates on the final derived session key rather than reconstructing it from the exchange itself.

A static private key, by contrast, only assists decryption in the small subset of key exchange methods where the session key (or a value needed to derive it) is itself transmitted encrypted under that public key during the handshake. [Inference] This is why modern TLS deployments favoring ephemeral key exchange are commonly described as providing "forward secrecy" — compromise of the long-term private key after the fact does not permit decryption of previously captured sessions using that key alone. I cannot verify the specifics of any single deployment's configuration beyond what is stated in a given challenge's provided files.

### Worked Example

1. Open the `.pcap`; confirm via protocol column or `tls.handshake` filter that the traffic is TLS.
2. Identify what decryption material was provided alongside the capture — inspect the challenge archive for a keylog or key file.
3. If a keylog file is present, load it via `Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename`.
4. Re-apply the `http` filter; if decryption succeeded, HTTP requests/responses now display normally instead of as `Application Data`.
5. Proceed with standard HTTP extraction technique (credential, file, or session analysis) on the now-decrypted stream.
6. If decryption does not succeed with a provided private key, check the negotiated cipher suite in the `Client Hello`/`Server Hello` exchange (`tls.handshake.ciphersuite`) — an ECDHE-based suite indicates the private key alone will not be sufficient, per the mechanism described above.

### Common Pitfall

[Inference] A frequent point of confusion is assuming any provided `.pem` or `.key` file will decrypt any TLS capture; whether it works depends entirely on the negotiated cipher suite, which must be checked in the handshake itself rather than assumed. This is a reasoning-based caution based on how TLS key exchange mechanisms are generally documented to function, not a claim about any specific challenge file.

### Correction Notice

Several claims in this section describe general TLS mechanics as commonly documented, but I cannot verify version-specific implementation details, exact library behaviors, or the configuration of any particular capture without direct access to that capture and its accompanying files. All such claims are labeled [Inference] or [Unverified] above accordingly.

**Related Topics**
- Identifying cipher suites and TLS versions from handshake fields
- Man-in-the-middle interception setups (mitmproxy, Burp) as a live alternative to post-hoc decryption
- JA3/JA3S fingerprinting for client/server identification without decryption
- Certificate chain analysis and validation within a capture
- SNI (Server Name Indication) extraction for identifying targets in encrypted traffic
- Detecting TLS version downgrade or misconfiguration as a vulnerability indicator