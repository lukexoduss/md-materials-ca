## SMB and Kerberos Traffic Analysis

### Underlying Concept

SMB (Server Message Block) is a network file-sharing protocol used predominantly in Windows environments for accessing files, printers, and named pipes over a network. Kerberos is a ticket-based authentication protocol that allows a client to prove its identity to a service without repeatedly transmitting a password, using symmetric-key cryptography and a trusted third party (the Key Distribution Center, or KDC).

In a Windows Active Directory environment, SMB is frequently the transport used to access shared resources, and Kerberos is the default authentication mechanism securing that access (as an alternative to the weaker NTLM protocol). A CTF traffic-analysis challenge combining both is testing whether you understand: (1) how Kerberos tickets are requested and exchanged before service access is granted, and (2) how SMB then carries the actual file operations once authenticated — plus how to extract credentials, tickets, or transferred files from the capture.

### How to Recognize the Challenge

Indicators in a packet capture:

- Traffic on TCP port 445 (SMB directly over TCP) or TCP/UDP port 139 (NetBIOS Session Service, legacy SMB transport).
- Traffic on TCP/UDP port 88 (Kerberos) showing AS-REQ/AS-REP (Authentication Service exchange) and TGS-REQ/TGS-REP (Ticket Granting Service exchange) message pairs.
- SMB2/SMB3 protocol negotiation packets (`Negotiate Protocol Request/Response`, `Session Setup Request/Response`) visible in Wireshark's protocol column.
- File names or challenge descriptions referencing "domain," "AD," "lateral movement," "file share," "ticket," "golden ticket," "kerberoasting."
- A `.pcap` alongside a `.kirbi` file (serialized Kerberos ticket format) or hash-dump-looking text blobs.

### Tools and Techniques

**Wireshark filtering**

Isolate each protocol layer separately before correlating them:

```
smb2 || smb
```

```
kerberos
```

Wireshark's Kerberos dissector breaks down the exchange into recognizable message types visible in the `Info` column: `AS-REQ`, `AS-REP`, `TGS-REQ`, `TGS-REP`, `AP-REQ`, `AP-REP`. Each corresponds to a distinct stage of the authentication flow.

**Understanding the Kerberos exchange stages**

1. **AS-REQ / AS-REP** — the client requests a Ticket Granting Ticket (TGT) from the KDC's Authentication Service, proving knowledge of a secret (typically derived from the user's password hash) by encrypting a timestamp.
2. **TGS-REQ / TGS-REP** — the client presents the TGT to the Ticket Granting Service to request a service ticket for a specific resource (e.g., the SMB server).
3. **AP-REQ / AP-REP** — the client presents the service ticket directly to the target service (the SMB server) to authenticate the session.

This staged handshake is why Kerberos traffic in a capture typically appears in pairs, and why a CTF challenge might isolate one stage (e.g., only capturing AS-REQ) to test whether you can extract a crackable hash from it.

**Extracting crackable hashes from Kerberos traffic**

The AS-REP message, if the target account has "Do not require Kerberos preauthentication" set, contains a portion encrypted with the user's password-derived key and can be extracted for offline cracking — this is the basis of "AS-REP Roasting." Similarly, the TGS-REP contains a service ticket encrypted with the service account's password hash, extractable for "Kerberoasting."

```
tshark -r capture.pcap -Y "kerberos.msg_type == 11" -V
```

- `-Y "kerberos.msg_type == 11"` filters specifically to AS-REP messages (message type 11 in the Kerberos protocol specification).
- `-V` shows full packet detail, including the encrypted ticket portion needed for hash extraction.

Tools like `Kerberoast` scripts or `impacket`'s `GetNPUsers.py`/`GetUserSPNs.py` are typically used live against a target, but in a CTF capture context you extract the equivalent encrypted blob directly from the pcap and reformat it into a crackable hash format (e.g., using a script or manually constructing the `$krb5asrep$` or `$krb5tgs$` hash format expected by `hashcat` or `john`).

```
hashcat -m 18200 hash.txt wordlist.txt
```

- `-m 18200` specifies the hash mode for Kerberos 5, etype 23, AS-REP responses in `hashcat`.
- `hash.txt` contains the extracted and properly formatted hash.
- `wordlist.txt` is the dictionary used for the cracking attempt.

[Unverified] The exact `hashcat` mode number should be confirmed against current `hashcat` documentation at the time of the challenge, since mode numbers and supported hash types can change between versions.

**SMB stream extraction**

Once Kerberos authentication is established, actual file activity happens over SMB. Wireshark can reassemble and export files transferred over SMB:

```
File → Export Objects → SMB/SMB2
```

This works because Wireshark's SMB2 dissector tracks `Create`, `Read`, `Write`, and `Close` requests/responses and can reconstruct the full file content from the sequence of read/write operations tied to a given file handle.

**tshark for SMB session details**

```
tshark -r capture.pcap -Y "smb2.cmd == 0" -V
```

- `smb2.cmd == 0` filters to SMB2 `Negotiate Protocol` commands (command code 0), useful for identifying which SMB dialect versions were offered/negotiated — relevant because dialect downgrade could be part of a challenge's attack narrative. [Inference] This is a plausible challenge design pattern but should not be assumed present without explicit evidence in the specific challenge.

**NTLM fallback detection**

If Kerberos negotiation fails or is bypassed, SMB may fall back to NTLM authentication, visible as `NTLMSSP` messages within the SMB `Session Setup` exchange. NTLM challenge/response pairs extracted from this exchange (Type 1/2/3 messages) can be reformatted into `NetNTLMv2` hash format for cracking with `hashcat -m 5600`. [Unverified] Confirm the current mode number against `hashcat` documentation before use.

### Why It Works at a Low Level

Kerberos's security model relies on the assumption that only a legitimate party possesses the correct password-derived encryption key. However, the protocol's own specification permits certain ticket components to be requested and returned without the requester having fully proven their identity first (this is the structural basis of AS-REP Roasting when preauthentication is disabled, and of Kerberoasting, since any authenticated user can request a service ticket for any service principal name, and that ticket is encrypted with the service account's own hash — not the requester's). Because these encrypted blobs travel in plaintext-visible packet fields (only the payload is encrypted, not the packet itself), a capture containing them provides everything needed for offline password guessing, since the attacker does not need network access to continue guessing once the encrypted blob is exfiltrated.

SMB, once authenticated, operates as a fairly transparent file-operation protocol at the packet level — read/write/create commands map closely to filesystem operations, which is why Wireshark can reconstruct transferred files directly from the command sequence without needing to understand file semantics beyond the protocol's own framing.

### Worked Example Pattern

```mermaid
flowchart TD
    A[Capture .pcap file] --> B{Kerberos traffic present?}
    B -- Yes --> C[Identify AS-REQ/AS-REP/TGS-REQ/TGS-REP pairs]
    B -- No --> D{NTLM in SMB Session Setup?}
    C --> E{Preauth disabled indicator or SPN ticket request?}
    E -- AS-REP Roasting pattern --> F[Extract AS-REP encrypted blob]
    E -- Kerberoasting pattern --> G[Extract TGS-REP encrypted blob]
    F --> H[Format as krb5asrep hash]
    G --> I[Format as krb5tgs hash]
    D -- Yes --> J[Extract NTLMSSP Type 2/3 messages]
    J --> K[Format as NetNTLMv2 hash]
    H --> L[Crack offline with hashcat/john]
    I --> L
    K --> L
    L --> M[Recovered credential]
    A --> N{SMB file operations present?}
    N -- Yes --> O[File to Export Objects to SMB2]
    O --> P[Recovered file / flag]
```

1. Filter the capture on `kerberos` and `smb2 || smb` separately to understand what authentication and file-access activity occurred.
2. Identify which Kerberos message types are present — a challenge isolating only AS-REP or only TGS-REP is signaling a roasting-style hash extraction task.
3. Extract the relevant encrypted ticket blob and convert it into the hash format expected by `hashcat` or `john`.
4. Run an offline dictionary or rule-based cracking attempt against the extracted hash.
5. Separately, check for SMB file transfer activity and use Wireshark's Export Objects feature to recover any transferred files.
6. Cross-reference recovered credentials against SMB session activity if the challenge narrative involves using cracked credentials to explain subsequent access.

### Key Points

- Kerberos authentication is staged: AS-REQ/AS-REP (TGT) → TGS-REQ/TGS-REP (service ticket) → AP-REQ/AP-REP (service authentication).
- AS-REP Roasting and Kerberoasting both exploit the fact that certain Kerberos ticket components are encrypted with a password-derived key but can be requested/observed without the requester proving that same key first.
- SMB typically rides on top of an established Kerberos (or NTLM fallback) authentication session; file operations are visible and reconstructible once decrypted/plaintext SMB2 commands are present in the capture.
- Wireshark's Export Objects feature reconstructs transferred files directly from SMB2 Create/Read/Write/Close command sequences.
- Hash mode numbers for `hashcat` (e.g., `18200`, `5600`) are version-dependent. [Unverified] — confirm against current documentation rather than assuming stability.
- Behavior of specific extraction scripts or challenge patterns described here is based on general protocol design, not a guarantee of what any specific challenge will contain. [Inference]

I cannot verify version-specific tool flag behavior (e.g., exact `hashcat` mode numbers, `impacket` script output formats) without access to the current documentation at the time this is read — this entire section should be treated as [Unverified] where specific version/mode details are concerned, and cross-checked before competition use.

### Related Topics

- NTLM relay attacks and their traffic-level signatures
- Pass-the-hash and pass-the-ticket detection in captures
- Active Directory enumeration traffic patterns (LDAP queries preceding Kerberos activity)
- Golden Ticket / Silver Ticket forgery indicators in Kerberos traffic
- SMB signing and its effect on traffic analysis feasibility