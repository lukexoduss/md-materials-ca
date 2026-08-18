## Credential and Session Extraction

### Overview

Once a stream is reassembled or a protocol is identified, the next common objective in a PCAP challenge is pulling authentication material out of it — usernames, passwords, session tokens, cookies, or hashes suitable for offline cracking. This category spans plaintext protocols where credentials are visible outright and encoded/hashed protocols where the capture yields material for an offline attack rather than a direct answer.

### File/Artifact Identification

**Key Points**

- The extraction method depends entirely on which protocol carried the authentication exchange — plaintext protocols need only a stream follow, while challenge-response protocols require recognizing a specific hash/challenge format.
- Distinguish "credential visible directly" from "credential material requiring offline cracking" early, since the second path needs a wordlist and a cracking tool, not just a stream export.

| Protocol | Credential Visibility | Identification Signal |
|---|---|---|
| FTP | Plaintext | `USER` / `PASS` commands in control stream |
| Telnet | Plaintext | Character-by-character stream, login prompt text |
| HTTP Basic Auth | Base64-encoded (trivially reversible) | `Authorization: Basic ` header |
| HTTP form login | Plaintext or app-defined | POST body with `username=`/`password=` fields |
| SMTP/POP3/IMAP (no TLS) | Plaintext or Base64 (AUTH LOGIN/PLAIN) | `AUTH LOGIN`, `AUTH PLAIN` commands |
| NTLM (SMB/HTTP) | Challenge-response hash | `NTLMSSP` string in stream, hash needs offline cracking |
| Kerberos | Encrypted ticket material | `AS-REQ`/`TGS-REQ` frames, needs `krb5` hash extraction (e.g., `hashcat` format) |
| WPA/WPA2 handshake (in a wireless capture) | 4-way handshake, needs offline cracking | EAPOL frames present |
| HTTPS/TLS | Encrypted, invisible without key | `Client Hello`/`Server Hello`, no visible payload |

### Decision Tree: Credential Extraction Path

If the protocol is a known cleartext protocol (FTP, Telnet, unencrypted SMTP/POP3/IMAP, HTTP without TLS) → follow the stream directly and grep for credential keywords; the answer is usually visible as-is.

If the protocol uses a trivially-reversible encoding (HTTP Basic Auth, SMTP `AUTH PLAIN`/`AUTH LOGIN`) → extract the Base64 blob and decode; this is not encryption and requires no cracking.

If the protocol uses a real challenge-response mechanism (NTLM, Kerberos, WPA handshake) → extract the hash/handshake material in the tool-specific format an offline cracker expects, then crack with a wordlist rather than searching for plaintext in the capture.

If traffic is TLS-encrypted with no key log file → credentials are not recoverable from this capture alone; look elsewhere (another file in the challenge bundle, a weak cipher suite, or a redirect to an unencrypted endpoint before the TLS session starts).

If a session token/cookie is found instead of a password → the goal may be session hijacking/replay rather than password recovery; check whether the challenge wants the token used directly against a service rather than cracked.

```mermaid
flowchart TD
    A[Identify auth-bearing stream] --> B{Protocol type?}
    B -- FTP/Telnet/plaintext HTTP form --> C[Follow stream, grep for USER/PASS/login fields]
    B -- HTTP Basic Auth / SMTP AUTH PLAIN-LOGIN --> D[Extract Base64 blob, decode directly]
    B -- NTLM / Kerberos / WPA handshake --> E[Extract hash in cracker-specific format]
    E --> F[hashcat / john with wordlist]
    B -- TLS/HTTPS, no key log --> G{Key log file available elsewhere?}
    G -- Yes --> H[Decrypt in Wireshark, then re-triage]
    G -- No --> I[Credentials not recoverable from this capture alone]
    C --> J[Credential found]
    D --> J
    F --> J
    H --> B
```

### Ordered Investigative Questions

1. **Is the protocol carrying auth traffic in cleartext, or is TLS involved?** This single check determines whether you're extracting or cracking.
2. **If cleartext, does the stream contain explicit protocol commands (`USER`, `PASS`, `AUTH`) or an application-level form POST?** Determines whether to grep protocol fields or parse HTTP body parameters.
3. **If encoded, is it Base64 (reversible) or a real cryptographic hash (needs cracking)?** Base64 blobs are short and decode instantly to readable text; hash material is fixed-length hex/binary and won't decode to plaintext directly.
4. **If a hash is present, which format does the cracking tool expect?** NTLM, Kerberos AS-REP/TGS-REP, and WPA handshakes each require different extraction commands and different `hashcat` mode numbers.
5. **Is there a wordlist available or expected (e.g., `rockyou.txt` conventionally assumed in CTF environments)?** Determines whether cracking is even feasible within competition time, or whether a smarter targeted wordlist is needed.
6. **Once a credential/token is recovered, does the challenge want the credential itself as the flag, or is it a means to access another service/stream?**

### Tool-and-Command Cheatsheet

```bash
# FTP: locate USER/PASS commands directly
tshark -r capture.pcap -Y "ftp.request.command==USER or ftp.request.command==PASS" -T fields -e ftp.request.arg

# Telnet: reconstruct character-by-character stream
tshark -r capture.pcap -q -z follow,tcp,ascii,<stream_index>

# HTTP Basic Auth: extract and decode
tshark -r capture.pcap -Y "http.authorization" -T fields -e http.authorization
echo "<base64_blob_after_Basic>" | base64 -d

# HTTP form login: grep POST body params
tshark -r capture.pcap -Y "http.request.method==POST" -T fields -e http.file_data

# SMTP/IMAP/POP3 AUTH: locate and decode
tshark -r capture.pcap -Y "smtp" -T fields -e smtp.req.parameter
echo "<base64_blob>" | base64 -d

# NTLM: extract hash for hashcat/john using dedicated extractor
python3 /path/to/ntlmv2-extractor.py -r capture.pcap
hashcat -m 5600 ntlm_hash.txt rockyou.txt      # NTLMv2
john --format=netntlmv2 ntlm_hash.txt --wordlist=rockyou.txt

# Kerberos: extract AS-REP/TGS-REP hash for cracking
# (typically requires a purpose-built extractor script; format must match hashcat's krb5 modes)
hashcat -m 18200 kerberos_hash.txt rockyou.txt  # AS-REP roasting format

# WPA/WPA2 handshake: convert and crack
aircrack-ng -w rockyou.txt capture.pcap
# or convert to hashcat format
hcxpcapngtool -o hash.hc22000 capture.pcap
hashcat -m 22000 hash.hc22000 rockyou.txt

# Cookies/session tokens: extract from HTTP headers
tshark -r capture.pcap -Y "http.cookie" -T fields -e http.cookie -e http.set_cookie
```

### Red Herrings and Misdiagnosis Traps

- Base64-looking strings are not always credentials — check the surrounding header/field context (`Authorization: Basic`, `AUTH PLAIN`) before assuming a random Base64 blob is auth material; it may just be a session ID or unrelated encoded payload.
- NTLM hashes captured over the wire (NTLMv2) are **not** directly usable to authenticate elsewhere without cracking or relay — don't mistake the hash string itself for "the credential," it typically still needs `hashcat`/`john` unless the challenge specifically wants pass-the-hash.
- A `Set-Cookie` header with a JWT-looking value may not need cracking at all — decode the JWT payload (Base64, not encryption, for the header/payload segments) before assuming a token needs brute-forcing; only the signature segment resists tampering.
- Multiple login attempts in a single capture (brute-force traffic) can bury the one *successful* login among many failures — filter for the response code/status (e.g., `230` for FTP success, `200`/`302` for HTTP success) rather than reading every attempt.
- WPA handshake cracking fails silently if all 4 EAPOL frames aren't present in the capture (e.g., only frames 1–2 or a retransmitted duplicate set) — verify handshake completeness with `aircrack-ng` or `cowpatty` before spending time on a large wordlist run.

### Getting Unstuck Checklist

- If `grep`-based searches for "password" or "login" find nothing, broaden to protocol-specific field names (`ftp.request.arg`, `smtp.req.parameter`) rather than raw string search, since the field may be embedded in binary framing.
- If a Base64 blob doesn't decode cleanly, check for URL-safe Base64 variant (`-`/`_` instead of `+`/`/`) or missing padding (`=`) before assuming it's not Base64 at all.
- If a hash format doesn't match any familiar `hashcat` mode, search the hash's structural pattern (length, delimiter characters, prefix like `$krb5`) against `hashcat`'s example-hash reference rather than guessing modes by trial and error.
- If cracking with `rockyou.txt` stalls, check the challenge context for a custom/smaller wordlist hint (e.g., a related string, company name, or theme word visible elsewhere in the capture) — competition passwords are rarely genuinely random.
- If a session token is recovered but using it fails, double-check whether it needs to be replayed alongside other headers/cookies from the same session (e.g., a CSRF token) rather than in isolation.
- Re-check for a second, easier auth channel in the same capture — challenges sometimes include a decoy encrypted exchange alongside a genuinely plaintext one elsewhere in the file.

### Related Topics

- Network Traffic Analysis — C2 Beacon Analysis and Periodicity Detection
- Web Exploitation — Authentication Bypass and Session Manipulation
- Cryptography — Hash Identification and Offline Cracking Strategy
- Machine/System Exploitation — Lateral Movement Using Captured Credentials