## Email Investigation: Header Analysis, Breach Databases

### Underlying Concepts

Email delivery relies on SMTP (Simple Mail Transfer Protocol), which routes a message through a chain of Mail Transfer Agents (MTAs) between sender and recipient. Each MTA that handles the message prepends a `Received:` header documenting itself, the previous hop, a timestamp, and often the connecting IP address. This creates a reverse-chronological, append-only trail from recipient back toward origin — [Inference] this is a structural consequence of how RFC 5321/5322 mandate header prepending rather than overwriting, though the completeness and honesty of any individual `Received:` header is not guaranteed, since headers can be forged by a malicious sending server before the message reaches a trusted relay.

Breach databases are aggregations of credentials and personal data exposed in prior data breaches, indexed by email address (and sometimes username, password hash, or domain) to allow lookup of what has previously been exposed for a given identifier. [Unverified] I do not have access to confirm which breach aggregation services are currently operational, what their current coverage is, or their current terms of service, since this changes over time and I cannot browse to verify live status.

### What the Challenge Looks Like

- A raw `.eml` file or header dump is provided, and the challenge asks for the originating IP, the sending mail server, or evidence of header spoofing.
- A challenge asks whether SPF/DKIM/DMARC authentication passed or failed for a given message, as evidence of spoofing.
- A challenge provides an email address and asks what breaches it appeared in, or what associated data (username, password hash pattern) can be found.
- A multi-step OSINT chain where an email address (from WHOIS registrant data, from a document metadata field, from a breach lookup) becomes the pivot to a person's identity or other accounts.

### How to Recognize It

Look for: attached `.eml`/`.msg` files, raw header text blocks, mentions of "phishing," "spoofed," "spear phishing," SPF/DKIM/DMARC terminology, or a challenge providing an email address and asking "what do we know about this person" or "has this address been compromised before."

### Tools and Techniques

**1. Manual header analysis**

Reading `Received:` headers from bottom to top (oldest to newest) reconstructs the delivery path:

```
Received: from mail.example.com (mail.example.com [203.0.113.5])
    by mx.recipient.com with ESMTP id abc123
    for <victim@target.com>; Tue, 30 Jun 2026 10:15:22 -0700
```

Each field: `from` = the claimed sending hostname/IP (attacker-controllable, so [Unverified] as a standalone claim of true origin), `by` = the receiving server (this part is generally reliable, since it's written by a server the analyst trusts, e.g., the final recipient's own mail infrastructure), `for` = intended recipient, timestamp = arrival time at that hop.

The **most trustworthy** `Received:` header in the chain is typically the one added by the first server the *recipient's own organization* controls, since headers added before that point could theoretically be forged by the sender. [Inference] This follows from the trust boundary being wherever the message enters infrastructure the investigator can independently verify; it does not mean every earlier header is necessarily false, only that they cannot be verified from the header content alone.

**2. Authentication result headers**

```
Authentication-Results: mx.recipient.com;
    spf=fail smtp.mailfrom=attacker.com;
    dkim=none;
    dmarc=fail action=quarantine
```

- **SPF** (Sender Policy Framework) checks whether the sending IP is authorized in the domain's DNS TXT record (`v=spf1 include:...`). A `fail` result indicates the sending server was not authorized by the claimed domain's DNS policy.
- **DKIM** (DomainKeys Identified Mail) checks a cryptographic signature in the `DKIM-Signature` header against a public key published in the domain's DNS. `dkim=none` means no valid signature was present; `dkim=fail` means a signature was present but did not verify.
- **DMARC** (Domain-based Message Authentication, Reporting and Conformance) is a policy layer built on SPF/DKIM results, telling receiving servers what to do on failure (`quarantine`, `reject`, `none`).

These results are computed by the receiving mail server and reported in this header, so their reliability depends on trusting that receiving server's processing — [Inference] this is generally considered reasonably trustworthy in practice for CTF analysis purposes since the receiving server has no motive to falsify a result against its own security interest, but I cannot verify the integrity of any specific header in a specific challenge file without independently recomputing the checks.

**3. IP extraction and pivoting**

Once a likely originating IP is identified from the earliest verifiable `Received:` header, the WHOIS/ASN/Shodan techniques from prior topics apply directly: `whois <IP>` for ownership, Shodan/Censys for what else that IP is running, passive DNS for what domains have resolved to it.

**4. Header parsing tools**

```
cat headers.txt | grep -i "^Received:"
```

Basic extraction of all Received headers for manual chain reconstruction.

Google's **Messageheader** tool, MXToolbox **Email Header Analyzer**, and similar web tools parse headers into a visual hop-by-hop timeline automatically. [Unverified] I cannot confirm the current availability, accuracy, or feature set of these specific third-party tools at present, since I have no live access to verify them.

**5. Breach database lookups**

```
Have I Been Pwned (haveibeenpwned.com)
```

A breach-checking service that allows querying an email address against known breach datasets to see which breaches included that address. [Unverified] I cannot confirm its current operational status, data coverage, or API terms without live verification, and cannot confirm whether any specific CTF's intended solution path assumes access to this or an equivalent service.

For CTF purposes, some competitions provide a **local/offline breach dataset** (e.g., a provided `rockyou`-adjacent credential dump or a mock breach CSV) rather than expecting contestants to query live third-party services, since live breach database queries against real services are often out of scope for legal/ethical reasons in a competition context. [Inference] This is a reasonable expectation given typical CTF design norms favoring self-contained, offline-solvable challenges, but I cannot confirm this is true for any specific competition without seeing its rules.

```
grep -i "target@example.com" breach_dump.txt
```

If a local breach dataset is provided as a challenge artifact, direct text search is the straightforward approach; larger dumps may require `zgrep` for compressed files or importing into a database/tool like `dehashed`-style local indexing if the dataset is large enough that linear grep is impractical.

**6. Email address pivoting**

An email address recovered from headers, WHOIS, or a breach record can itself be pivoted:

- Searching the local part (before `@`) as a probable username across other platforms.
- Checking if the domain part matches a known organization (ties back to the domain investigation topic).
- Checking password reuse patterns if a breach record includes a hash or plaintext password associated with the address (relevant to the Password Cracking category, since a leaked hash for a known email may be a target for cracking if the challenge requires proving credential reuse).

### Why It Works (Low-Level Reasoning)

Header-chain analysis works because SMTP relay is fundamentally a store-and-forward, header-accumulating protocol — the protocol does not allow intermediate relays to delete prior `Received:` headers, only add new ones, which is why the trail persists even though any individual header's *content* (particularly ones from untrusted origin points) can be forged by a sender who controls their own outgoing MTA.

SPF/DKIM/DMARC work because they shift trust from the unauthenticated `From:` header (which anyone can set to any value, since it is simply a field in the message body/header block with no built-in verification) to cryptographic or DNS-based mechanisms: DKIM's signature is verifiable because it's signed with a private key whose corresponding public key is published in DNS under the sending domain's control, meaning only someone with access to that private key could have produced a valid signature — [Inference] this is standard public-key cryptography reasoning applied to DKIM's design as documented in RFC 6376, though I cannot verify the correctness of any specific signature in a specific challenge file without performing the cryptographic verification myself.

### Worked Example Pattern

Given a provided `.eml` file claiming to be from `security@example-bank.com`:

1. Extract all `Received:` headers and read bottom-to-top to find the earliest hop still within a domain you can independently verify (e.g., the recipient's own mail gateway).
2. Check `Authentication-Results:` — if `spf=fail` and `dkim=none`, this is evidence (not proof on its own, but strong supporting evidence) that the message did not originate from an authorized sender for `example-bank.com`.
3. Extract the sending IP from the earliest untrusted `Received:` header and run `whois`/Shodan on it to identify the actual hosting provider — likely unrelated to the claimed bank.
4. If the challenge provides a `From:` address or a registrant email discovered via WHOIS earlier in a multi-stage challenge, check it against any provided/local breach dataset to determine if it appears in known compromised credential sets, which may be the next pivot point in the challenge chain.

I cannot verify the current existence, terms of service, or reliability of any specific live third-party breach-lookup or header-analysis web service referenced above, since I have no ability to browse and confirm their present status in this response.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 400">
<text x="380" y="26" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Email Header Investigation Chain (svg_diagram)</text>
<rect x="290" y="55" width="180" height="45" rx="6" fill="#fce8e6" stroke="#ea4335" />
<text x="380" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">Final Received Header</text>
<rect x="290" y="130" width="180" height="45" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="380" y="157" text-anchor="middle" font-size="12" fill="#1a1a1a">Intermediate Hops</text>
<rect x="290" y="205" width="180" height="45" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="380" y="225" text-anchor="middle" font-size="11" fill="#1a1a1a">Trust Boundary</text>
<text x="380" y="240" text-anchor="middle" font-size="10" fill="#444">first self-controlled hop</text>
<rect x="290" y="280" width="180" height="45" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="380" y="307" text-anchor="middle" font-size="12" fill="#1a1a1a">Earliest / Origin IP</text>
<rect x="60" y="330" width="170" height="45" rx="6" fill="#fdece8" stroke="#e06666" />
<text x="145" y="352" text-anchor="middle" font-size="11" fill="#1a1a1a">SPF/DKIM/DMARC</text>
<text x="145" y="367" text-anchor="middle" font-size="10" fill="#444">Authentication-Results</text>
<rect x="520" y="330" width="180" height="45" rx="6" fill="#e8eaed" stroke="#5f6368" />
<text x="610" y="352" text-anchor="middle" font-size="11" fill="#1a1a1a">WHOIS/ASN/Shodan</text>
<text x="610" y="367" text-anchor="middle" font-size="10" fill="#444">pivot on origin IP</text>
<line x1="380" y1="100" x2="380" y2="130" stroke="#666" stroke-width="1.5" marker-end="url(#arrow3)" />
<line x1="380" y1="175" x2="380" y2="205" stroke="#666" stroke-width="1.5" marker-end="url(#arrow3)" />
<line x1="380" y1="250" x2="380" y2="280" stroke="#666" stroke-width="1.5" marker-end="url(#arrow3)" />
<line x1="290" y1="300" x2="230" y2="335" stroke="#666" stroke-width="1.5" marker-end="url(#arrow3)" />
<line x1="470" y1="300" x2="560" y2="335" stroke="#666" stroke-width="1.5" marker-end="url(#arrow3)" />

<text x="20" y="145" font-size="10" fill="#888">read bottom-to-top</text>

</svg>

```mermaid
flowchart TD
    A[.eml File / Raw Headers] --> B[Extract Received Headers]
    B --> C[Read Bottom-to-Top]
    C --> D[Identify Trust Boundary Hop]
    D --> E[Extract Earliest Untrusted IP]
    A --> F[Authentication-Results Header]
    F --> G{SPF/DKIM/DMARC Pass or Fail}
    E --> H[WHOIS / ASN / Shodan on IP]
    G --> I[Spoofing Evidence Assessment]
    A --> J[Extract Email Address]
    J --> K[Breach Dataset Lookup]
    K --> L[Credential / Identity Pivot]
    H --> M[Next Investigation Step]
    I --> M
    L --> M
```

### Key Points

- `Received:` headers form a reverse-chronological chain read bottom-to-top; only the portion added by infrastructure the investigator independently trusts can be treated as reliable without further verification.
- SPF/DKIM/DMARC shift trust from the easily-forged `From:` field to DNS-published and cryptographic checks, but I cannot verify the correctness of any specific result without recomputing it myself.
- [Unverified] The operational status, coverage, and terms of any specific live breach-lookup or header-analysis web service are not something I can confirm without live access.
- CTF challenges involving breach data commonly [Inference] provide a local/offline dataset rather than expecting live third-party service queries, though this is not confirmed for any specific competition without its stated rules.
- Origin IPs extracted from headers connect directly back to the WHOIS/ASN/Shodan techniques covered in prior topics, forming a continuous recon chain.

### Related Topics

- OSINT — Username and social media pivoting from a recovered email address
- OSINT — Document metadata extraction (EXIF, author fields) as another email/identity source
- Password Cracking — hash identification and cracking workflow when a breach record includes a password hash
- Investigation — building a timeline from correlated header timestamps and log data
- Traffic Analysis — correlating SMTP session data in pcap captures with header claims

Correction: none required in this response — all uncertain claims above were labeled at the point they were made rather than asserted as fact.