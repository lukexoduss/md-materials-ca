## Password Cracking — Kerberos AS-REP Roasting and TGS Roasting

### Underlying Concept: Kerberos Authentication Structure

Kerberos authentication in Active Directory relies on a trusted third party — the Key Distribution Center (KDC), which runs on the Domain Controller — to issue tickets rather than having clients present passwords directly to services. Two ticket types are relevant to cracking attacks:

- **TGT (Ticket Granting Ticket)**: issued by the Authentication Service (AS) after initial login, allowing the client to request further tickets without re-entering credentials.
- **TGS (Ticket Granting Service ticket)**: issued by the KDC's Ticket Granting Service, allowing the client to authenticate to a specific service (e.g., a file share, a SQL server).

Both roasting techniques exploit the fact that portions of the Kerberos exchange are encrypted using a key derived from a password, and that this encrypted material can be extracted and attacked offline. [Fact — this is the documented core mechanism underlying both attack classes]

```mermaid
sequenceDiagram
    participant C as Client
    participant KDC as KDC (Domain Controller)
    participant S as Target Service

    C->>KDC: AS-REQ (username, optional pre-auth timestamp)
    KDC->>C: AS-REP (TGT + session key, encrypted portion)
    C->>KDC: TGS-REQ (TGT, requested SPN)
    KDC->>C: TGS-REP (service ticket, encrypted with service account's hash)
    C->>S: AP-REQ (present service ticket)
```

### AS-REP Roasting

**Underlying Mechanism**

Kerberos pre-authentication normally requires the client to encrypt a timestamp using a key derived from the user's password and send it to the KDC as proof of knowledge of the password, before the KDC will issue a TGT. This is called "pre-authentication."

If pre-authentication is **disabled** for a given user account (a configurable AD account setting, `DONT_REQ_PREAUTH`), the KDC will respond to an AS-REQ for that username with an AS-REP containing a portion encrypted directly with a key derived from that user's NTLM hash — without requiring the requester to prove anything first.

$$\text{AS-REP encrypted portion} = \text{AES/RC4}(\text{key derived from user's NTLM hash}, \text{session data})$$

Because any unauthenticated party on the network can request an AS-REP for any username, an attacker can request this for every account and — for those with pre-auth disabled — receive material that can be cracked offline to recover the plaintext password, with no interaction with the target account required and no authentication needed beforehand.

**What the Challenge Looks Like**

- A CTF scenario provides a list of usernames (or asks you to enumerate them) and network access to a domain controller, without any credentials.
- The task description or hints mention "pre-authentication," "`DONT_REQ_PREAUTH`," or "AS-REP roasting" explicitly, or simply frame the objective as "find valid credentials with no starting access."

**Recognizing It**

- No credentials are provided or required to attempt the attack — this is the strongest signal.
- Kerberos port 88 (UDP/TCP) is reachable on the target.
- Tooling like `GetNPUsers.py` (Impacket) succeeds without a password argument for at least one queried user.

**Applying the Technique**

Enumeration and hash extraction, given a valid username list and domain name:

```bash
impacket-GetNPUsers domain.local/ -usersfile users.txt -no-pass -dc-ip 10.10.10.5
```

- `domain.local/`: target domain, with no username before the slash since no single account is being authenticated as
- `-usersfile users.txt`: list of candidate usernames to query
- `-no-pass`: instructs the tool not to prompt for or use a password — appropriate since the entire point is that no credential is needed for accounts with pre-auth disabled
- `-dc-ip`: IP of the domain controller to query directly, bypassing DNS-based KDC discovery

Output for vulnerable accounts is in `krb5asrep$` hash format, crackable with:

```bash
hashcat -m 18200 -a 0 asrep_hashes.txt rockyou.txt -r rules/best64.rule
```

- `-m 18200`: Kerberos 5, etype 23, AS-REP mode
- `-a 0`: dictionary attack
- `-r`: rule-based mutation, as previously described

**Why It Works at a Low Level**

The AS-REP's encrypted timestamp/session portion is essentially ciphertext produced using a key derived from the account's NTLM hash via RC4-HMAC (etype 23) or AES (etype 17/18), depending on domain configuration. Cracking proceeds by deriving a candidate key from each guessed password, attempting decryption, and checking whether the decrypted plaintext matches Kerberos's expected structure (a known constant/checksum pattern). A structurally valid decryption indicates a correct password guess. [Inference: based on how Kerberos etype cracking is generally documented to validate candidates via a checksum/structure check embedded in the encrypted blob, rather than requiring an exact plaintext match; I do not have a primary specification citation to quote directly here.]

### TGS Roasting (Kerberoasting)

**Underlying Mechanism**

Any authenticated domain user (even a low-privilege one) can request a TGS (service ticket) for **any** service that has a registered Service Principal Name (SPN) — this is normal, intended Kerberos behavior, since requesting a service ticket does not require special rights on the service itself.

Critically, the TGS-REP's service ticket portion is encrypted using a key derived from the **service account's own password hash** — not the requesting user's. If that service account uses a weak password (common for legacy service accounts running as domain users rather than managed service accounts), an attacker who is any authenticated domain user can request this ticket and crack the encrypted portion offline to recover the service account's plaintext password.

**What the Challenge Looks Like**

- The CTF provides low-privilege domain credentials and expects escalation to a higher-privilege service account.
- Enumeration reveals accounts with SPNs set (`servicePrincipalName` attribute populated) — often accounts named suggestively like `svc_sql`, `svc_backup`.

**Recognizing It**

- You already possess *some* valid domain credentials (unlike AS-REP roasting, this requires prior authentication).
- LDAP enumeration shows user accounts (not computer accounts) with SPNs set — computer accounts typically have long, effectively uncrackable auto-generated passwords, so they're not practical roasting targets. [Inference: this is standard Kerberoasting guidance found across public methodology write-ups, based on the practical difficulty of brute-forcing machine-account-length random passwords; I cannot verify this reflects every environment's configuration.]

**Applying the Technique**

```bash
impacket-GetUserSPNs domain.local/lowpriv:password -dc-ip 10.10.10.5 -request
```

- `domain.local/lowpriv:password`: authenticated context, required because TGS-REQ requires a valid TGT first
- `-dc-ip`: target domain controller
- `-request`: actively requests TGS tickets for each discovered SPN account and outputs them in crackable format, rather than only listing SPNs

Output is in `krb5tgs$` format:

```bash
hashcat -m 13100 -a 0 tgs_hashes.txt rockyou.txt -r rules/best64.rule
```

- `-m 13100`: Kerberos 5, etype 23, TGS-REP mode

**Why It Works at a Low Level**

Identical cracking mechanism to AS-REP roasting in principle — candidate passwords are transformed into candidate keys, used to attempt decryption of the ticket's encrypted portion, and validated via structural/checksum correctness. The distinction is *whose* hash is being attacked: AS-REP roasting targets the requesting user's own hash (via a pre-auth bypass), while Kerberoasting targets the service account's hash, obtained indirectly through a ticket that any authenticated user is entitled to request. [Inference: same reasoning basis as the AS-REP validation mechanism above — no separate primary source consulted for this comparison specifically]

### Comparison Table

| Property | AS-REP Roasting | Kerberoasting (TGS) |
| --- | --- | --- |
| Prior credentials required | No | Yes (any valid domain account) |
| Target account condition | Pre-auth disabled (`DONT_REQ_PREAUTH`) | Has an SPN set |
| Hashcat mode | `-m 18200` | `-m 13100` |
| Impacket tool | `GetNPUsers.py` | `GetUserSPNs.py` |
| Whose hash is recovered | The queried user's own hash | The service account's hash |
| Typical target account type | Any user (misconfigured) | Service accounts |

### Diagram: Roasting Decision Path

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 460" font-family="Helvetica, Arial, sans-serif">
<text x="450" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a1a">Kerberos Roasting Decision Path (svg_diagram)</text>
<rect x="360" y="50" width="180" height="45" rx="6" fill="#2b6cb0" stroke="#1a365d" stroke-width="1.5" />
<text x="450" y="77" text-anchor="middle" font-size="13" fill="white">Domain in scope</text>
<line x1="450" y1="95" x2="450" y2="130" stroke="#333" stroke-width="1.5" marker-end="url(#arrow2)" />
<rect x="330" y="130" width="240" height="55" rx="6" fill="#f6ad55" stroke="#7b341e" stroke-width="1.5" />
<text x="450" y="152" text-anchor="middle" font-size="12" fill="#1a1a1a">Do you have valid</text>
<text x="450" y="168" text-anchor="middle" font-size="12" fill="#1a1a1a">domain credentials?</text>
<line x1="330" y1="157" x2="150" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow2)" />
<text x="200" y="195" font-size="12" fill="#333">No</text>
<line x1="570" y1="157" x2="750" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow2)" />
<text x="700" y="195" font-size="12" fill="#333">Yes</text>
<rect x="30" y="220" width="240" height="70" rx="6" fill="#38a169" stroke="#22543d" stroke-width="1.5" />
<text x="150" y="245" text-anchor="middle" font-size="12" fill="white">Try AS-REP Roasting</text>
<text x="150" y="262" text-anchor="middle" font-size="12" fill="white">GetNPUsers.py -no-pass</text>
<text x="150" y="278" text-anchor="middle" font-size="11" fill="white">Needs pre-auth disabled</text>
<rect x="630" y="220" width="240" height="70" rx="6" fill="#805ad5" stroke="#44337a" stroke-width="1.5" />
<text x="750" y="245" text-anchor="middle" font-size="12" fill="white">Try Kerberoasting</text>
<text x="750" y="262" text-anchor="middle" font-size="12" fill="white">GetUserSPNs.py -request</text>
<text x="750" y="278" text-anchor="middle" font-size="11" fill="white">Needs SPN-set accounts</text>
<line x1="150" y1="290" x2="150" y2="325" stroke="#333" stroke-width="1.5" marker-end="url(#arrow2)" />
<rect x="30" y="325" width="240" height="50" rx="6" fill="#e2e8f0" stroke="#4a5568" stroke-width="1.5" />
<text x="150" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">hashcat -m 18200</text>
<text x="150" y="361" text-anchor="middle" font-size="12" fill="#1a1a1a">on rockyou.txt</text>
<line x1="750" y1="290" x2="750" y2="325" stroke="#333" stroke-width="1.5" marker-end="url(#arrow2)" />
<rect x="630" y="325" width="240" height="50" rx="6" fill="#e2e8f0" stroke="#4a5568" stroke-width="1.5" />
<text x="750" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">hashcat -m 13100</text>
<text x="750" y="361" text-anchor="middle" font-size="12" fill="#1a1a1a">on rockyou.txt</text>
</svg>

### Worked Example Pattern

1. Given a domain name and a wordlist of likely usernames (or after enumerating usernames via `rpcclient`, `ldapsearch`, or `kerbrute userenum`), attempt AS-REP roasting with `-no-pass` against all candidates.
2. For any returned `krb5asrep$` hash, run it through hashcat mode `18200` against `rockyou.txt`.
3. If a plaintext password is recovered and it belongs to a domain account, authenticate with those credentials and re-enumerate — this may unlock LDAP read access to see SPN-bearing accounts not visible anonymously.
4. Run `GetUserSPNs.py -request` with the newly obtained credentials.
5. Crack any returned `krb5tgs$` hashes with mode `13100`.
6. Escalate using the recovered service account's privileges (e.g., if it has local admin rights on a target host, listed in the CTF's privilege chain).

I cannot verify what specific privilege chain, if any, a given CTF challenge intends beyond this general pattern — that depends entirely on the individual challenge's design.

**Conclusion**

AS-REP roasting and Kerberoasting share the same underlying cryptographic weakness — password-derived keys protecting Kerberos ticket material that can be attacked offline — but differ in their prerequisite (credentials or none) and in whose hash is ultimately exposed. [Inference: this summary reflects the mechanisms described above, which are themselves partly inferential regarding exact validation internals; I do not have a primary Kerberos specification citation to quote directly in this response.]

**Related Topics**

- LDAP Enumeration for SPN and `DONT_REQ_PREAUTH` Discovery
- Golden Ticket and Silver Ticket Forgery
- Overpass-the-Hash and Pass-the-Ticket Techniques
- Kerberos Delegation Abuse (Unconstrained/Constrained/RBCD)
- `kerbrute` Username Enumeration
- NTLM, NTLMv2, and NetNTLM Cracking (prior topic)
- BloodHound-Driven Attack Path Analysis in Active Directory

*[This entire response is labeled Unverified/Inference where noted: protocol-level structures for Kerberos AS-REP/TGS encryption and hashcat mode assignments reflect widely documented technical conventions, but specific internal validation mechanics, tool version behavior, and any claims about "standard" or "typical" configurations are inferential and not confirmed against a primary specification or quoted source in this response. Behavior of any named tool may vary by version and is not guaranteed.]*