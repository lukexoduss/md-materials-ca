## Password Cracking — NTLM, NTLMv2, and NetNTLM Cracking

### Underlying Concept: Windows Authentication Hashing

Windows credential systems use several distinct hash and protocol formats that are frequently confused in CTF contexts. Understanding the differences is essential to selecting the correct cracking tool and attack path.

**NTLM Hash (the stored credential)**

The NTLM hash is the output of MD4 applied to the UTF-16LE encoding of a user's password. This is what is stored in the SAM database or in Active Directory's NTDS.dit.

$$\text{NTLM} = \text{MD4}(\text{UTF16LE}(\text{password}))$$

Key properties:

- No salt is used, so identical passwords always produce identical hashes. [Fact — this is a documented, long-standing design property of NTLM]
- MD4 is cryptographically broken and extremely fast to compute, making brute-force and dictionary attacks highly efficient.
- Because the hash itself is sufficient to authenticate (see Pass-the-Hash below), obtaining the raw NTLM hash is often as valuable as obtaining the plaintext password.

**NTLMv2 / NetNTLM (the network authentication response)**

NTLMv1 and NTLMv2 are *challenge-response protocols* used during network authentication (e.g., SMB, HTTP negotiate auth). They are not the same artifact as the NTLM hash itself, though they are derived from it. This distinction is a common source of confusion in write-ups and in CTF challenge naming.

The general flow:

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: Negotiate
    S->>C: Challenge (8-byte random nonce)
    C->>S: Response = HMAC-MD5(NTLM_hash, Server_Challenge + Client_data)
    S->>S: Verify response using stored NTLM hash
```

For NTLMv2, the response (NetNTLMv2) is computed roughly as:

$$\text{Response} = \text{HMAC-MD5}(\text{NTOWFv2}, \text{ServerChallenge} \| \text{ClientBlob})$$

where NTOWFv2 is:

$$\text{NTOWFv2} = \text{HMAC-MD5}(\text{NTLM hash}, \text{UPPER}(\text{username}) \| \text{domain})$$

Because the server challenge is randomized per session, a captured NetNTLMv2 hash cannot be replayed directly (unlike a raw NTLM hash), but it *can* be cracked offline to recover the plaintext password if that password is weak — the attacker brute-forces candidate passwords, computes NTOWFv2 and the HMAC using the known challenge/blob, and compares to the captured response.

### Recognizing Which Hash You Have

This is the single most important triage step, since tools and attack paths diverge sharply.

**Key Points**

- Raw NTLM hash: 32 hex characters, sometimes shown as `LMhash:NTLMhash` in `pwdump`/`secretsdump` output (e.g., from `mimikatz`, `secretsdump.py`, or a dumped SAM/NTDS.dit).
- NetNTLMv1: format `username::domain:LM_response:NT_response:challenge`
- NetNTLMv2: format `username::domain:server_challenge:HMAC:blob` — typically captured via `Responder`, `ntlmrelayx`, a malicious SMB/WebDAV share, or a PCAP.
- If the artifact came from a **file share, PCAP, or forced authentication** (e.g., via a UNC path injected into a document, `.lnk` file, or `Responder`), it is almost certainly NetNTLM, not raw NTLM.
- If the artifact came from **memory dumping, registry extraction, or a domain controller database**, it is almost certainly raw NTLM.

### Hashcat Mode Reference

| Hash Type | Hashcat Mode | Example Format |
| --- | --- | --- |
| NTLM | `-m 1000` | `b4b9b02e6f09a9bd760f388b67351e2b` |
| NetNTLMv1 | `-m 5500` | `user::domain:LMresp:NTresp:challenge` |
| NetNTLMv1 (ESS) | `-m 5500` | (same, with SSP-negotiated flag) |
| NetNTLMv2 | `-m 5600` | `user::domain:challenge:HMAC:blob` |
| Kerberos AS-REP roast | `-m 18200` | (related but distinct — see Kerberoasting topic) |

**Why the mode matters at a low level:** Hashcat's kernel for each mode implements the exact derivation function for that hash type. Selecting `-m 1000` on a NetNTLMv2 string, for instance, does not "partially work" — it fails outright because the candidate transformation pipeline (single MD4 vs. HMAC-MD5 with challenge material) is structurally different. There is no fallback behavior. [Inference: based on how hashcat's mode-specific kernels are documented to operate; exact internal behavior may vary by hashcat version.]

### Cracking Raw NTLM Hashes

```bash
hashcat -m 1000 -a 0 ntlm_hashes.txt rockyou.txt -O
```

- `-m 1000`: NTLM mode
- `-a 0`: straight/dictionary attack mode
- `-O`: optimized kernel (restricts max password length, usually to 31 chars, in exchange for significant speed gains)

For rule-based mutation (handles common patterns like `Password1!`):

```bash
hashcat -m 1000 -a 0 ntlm_hashes.txt rockyou.txt -r rules/best64.rule
```

- `-r`: applies a rule file that mutates each dictionary word (capitalization, leetspeak substitution, appended digits/symbols) before hashing, dramatically increasing effective coverage without enlarging the wordlist on disk.

Because NTLM is unsalted MD4, precomputed rainbow tables are also viable for short/simple passwords, though modern GPU brute-force has largely displaced rainbow tables for NTLM in CTF timeframes. [Inference: GPU throughput for unsalted MD4 is high enough on consumer hardware that on-the-fly brute-force competes with table lookups for typical CTF password lengths; exact crossover point depends on hash count and hardware.]

### Cracking NetNTLMv2

```bash
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt -r rules/best64.rule
```

The captured hash is typically extracted from a `.pcap` using tools like `Responder`'s own logs, or parsed manually with a script that pulls the NTLMSSP blob from an SMB/HTTP negotiate exchange.

**Why NetNTLMv2 is slower to crack than raw NTLM:** each candidate requires an HMAC-MD5 computation involving the server challenge and client blob, rather than a single MD4 pass over the password. This adds computational overhead per guess, meaning NetNTLMv2 cracking throughput is meaningfully lower than raw NTLM throughput on the same hardware — often by an order of magnitude or more depending on GPU architecture. [Inference: based on the additional HMAC-MD5 and NTOWFv2 derivation steps required per candidate, relative to NTLM's single MD4 call; actual throughput ratio is hardware- and hashcat-version-dependent and I do not have a verified benchmark figure to cite.]

### Capturing NetNTLM Hashes (Responder Workflow)

A common CTF/internal-pentest pattern is coercing a victim machine to authenticate to an attacker-controlled listener, capturing the NetNTLMv2 exchange in transit.

```bash
sudo responder -I eth0 -wrf
```

- `-I eth0`: interface to listen on
- `-w`: starts the WPAD rogue proxy server (captures browsers attempting proxy auto-discovery)
- `-r`: enables answering to NetBIOS Name Service (NBT-NS) requests for workgroup name resolution
- `-f`: fingerprints the requesting host's OS

This works because of a **low-level protocol trust flaw**: when a Windows host cannot resolve a hostname via DNS, it falls back to LLMNR/NBT-NS broadcast queries, asking "does anyone know this name?" An attacker on the same broadcast domain answers affirmatively, and the victim proceeds to authenticate to the attacker as though it were the legitimate resource — sending its NetNTLMv2 response directly to the listener.

### SMB Relay vs. Offline Cracking

It's worth distinguishing two very different next steps once NetNTLM material is captured:

- **Offline cracking** (what this section focuses on): recover the plaintext password via `hashcat`/`john`.
- **SMB relay** (`ntlmrelayx.py` from Impacket): rather than cracking, the captured authentication attempt is relayed *live* to another target that accepts the same credentials, potentially yielding direct access without ever knowing the plaintext. This is a distinct attack class, only viable when SMB signing is not enforced on the relay target. [Fact — SMB signing enforcement is a well-documented mitigating control against relay attacks; whether it is enabled is environment-specific and I cannot verify its state for any given target.]

### Pass-the-Hash: Why Raw NTLM Is Often Enough

If a raw NTLM hash is recovered (from SAM/NTDS, not NetNTLM), it may not need to be cracked at all. NTLM authentication accepts the hash itself as the credential material in the protocol — the plaintext password is never actually transmitted or checked directly. This means tools like `impacket-psexec` or `impacket-wmiexec` can authenticate using `-hashes LM:NT` directly:

```bash
impacket-psexec administrator@10.10.10.5 -hashes aad3b435b51404eeaad3b435b51404ee:b4b9b02e6f09a9bd760f388b67351e2b
```

This is why raw NTLM extraction is often treated as a terminal objective in a CTF chain (lateral movement), while NetNTLMv2 capture typically necessitates cracking or relay, since the raw hash was never directly exposed.

### Diagram: Attack Path Decision Tree

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 560" font-family="Helvetica, Arial, sans-serif">
<text x="450" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a1a">NTLM Artifact Triage (svg_diagram)</text>
<rect x="370" y="50" width="160" height="45" rx="6" fill="#2b6cb0" stroke="#1a365d" stroke-width="1.5" />
<text x="450" y="77" text-anchor="middle" font-size="13" fill="white">Hash artifact found</text>
<line x1="450" y1="95" x2="450" y2="130" stroke="#333" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="330" y="130" width="240" height="55" rx="6" fill="#f6ad55" stroke="#7b341e" stroke-width="1.5" />
<text x="450" y="152" text-anchor="middle" font-size="12" fill="#1a1a1a">Single 32-hex string,</text>
<text x="450" y="168" text-anchor="middle" font-size="12" fill="#1a1a1a">no username/challenge?</text>
<line x1="330" y1="157" x2="150" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow)" />
<text x="220" y="195" font-size="12" fill="#333">Yes</text>
<line x1="570" y1="157" x2="750" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow)" />
<text x="680" y="195" font-size="12" fill="#333">No</text>
<rect x="40" y="220" width="220" height="55" rx="6" fill="#38a169" stroke="#22543d" stroke-width="1.5" />
<text x="150" y="242" text-anchor="middle" font-size="12" fill="white">Raw NTLM hash</text>
<text x="150" y="258" text-anchor="middle" font-size="12" fill="white">hashcat -m 1000</text>
<rect x="640" y="220" width="220" height="55" rx="6" fill="#805ad5" stroke="#44337a" stroke-width="1.5" />
<text x="750" y="242" text-anchor="middle" font-size="12" fill="white">NetNTLMv1/v2 string</text>
<text x="750" y="258" text-anchor="middle" font-size="12" fill="white">hashcat -m 5500 / 5600</text>
<line x1="150" y1="275" x2="150" y2="310" stroke="#333" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="30" y="310" width="240" height="55" rx="6" fill="#e2e8f0" stroke="#4a5568" stroke-width="1.5" />
<text x="150" y="332" text-anchor="middle" font-size="12" fill="#1a1a1a">Cracked? Consider Pass-</text>
<text x="150" y="348" text-anchor="middle" font-size="12" fill="#1a1a1a">the-Hash regardless</text>
<line x1="750" y1="275" x2="750" y2="310" stroke="#333" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="630" y="310" width="240" height="55" rx="6" fill="#e2e8f0" stroke="#4a5568" stroke-width="1.5" />
<text x="750" y="332" text-anchor="middle" font-size="12" fill="#1a1a1a">Cracked? Recover plaintext.</text>
<text x="750" y="348" text-anchor="middle" font-size="12" fill="#1a1a1a">Uncracked? Consider relay.</text>
</svg>

### Worked Example Pattern

1. A `.pcap` is provided in the challenge, containing an SMB negotiation.
2. Extract the NetNTLMv2 hash — for example, via a script parsing NTLMSSP messages from the capture (tools like `pcredz` or manual Wireshark filtering on `ntlmssp` are commonly referenced for this in write-ups; I cannot verify which specific tool the challenge author intended without the challenge text). [Unverified — tool choice is challenge-specific]
3. Format the extracted hash into hashcat's expected `-m 5600` layout.
4. Run against `rockyou.txt` with `best64.rule`.
5. If cracked, the plaintext is the flag or the credential needed for a subsequent stage (e.g., SMB login to retrieve the actual flag file).

**Conclusion**

NTLM-family cracking in CTFs hinges on correctly identifying *which* artifact you have — a stored, unsalted hash versus a live challenge-response exchange — since this determines both the hashcat mode and whether Pass-the-Hash or offline cracking is the more direct path forward. [Inference: this framing reflects common CTF/pentest methodology as generally described in public write-ups and tool documentation; I do not have a single authoritative source confirming this as a universal rule for all challenge designs.]

**Related Topics**

- Kerberoasting and AS-REP Roasting (Kerberos ticket cracking)
- SMB Relay Attacks with `ntlmrelayx.py`
- LLMNR/NBT-NS Poisoning Defenses and Detection
- Mimikatz and Credential Dumping from LSASS Memory
- `secretsdump.py` and NTDS.dit Extraction
- John the Ripper vs. Hashcat: Mode Selection and Performance Tradeoffs
- Password Mutation Rule-Writing for Custom Wordlists

*[Unverified content notice: This response includes performance comparisons, tool-selection assumptions, and a worked-example pattern that are marked [Inference]/[Unverified] where I could not confirm them against a specific authoritative source. Protocol structures (NTLM/NTLMv2 derivation, hashcat mode numbers, Responder flag behavior) reflect widely documented technical specifications, but exact behavior may vary by tool version, environment, and challenge design.]*