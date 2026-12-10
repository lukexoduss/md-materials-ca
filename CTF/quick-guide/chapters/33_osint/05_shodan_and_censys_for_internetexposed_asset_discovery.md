## Shodan and Censys for Internet-Exposed Asset Discovery

### Underlying Concepts

Shodan and Censys are internet-wide scanning search engines. Unlike traditional search engines that index web page content, both tools continuously scan the entire IPv4 address space (and portions of IPv6) on common and uncommon ports, capturing **service banners** — the raw response data a service sends when connected to (HTTP headers, SSH version strings, TLS certificate details, FTP welcome messages, industrial control protocol responses, etc.) — and indexing this metadata for search.

This works because most network services announce identifying information upon connection as part of protocol handshakes (e.g., HTTP `Server:` header, SSH `SSH-2.0-OpenSSH_8.9` banner). [Inference — this is standard protocol behavior for many common services, though not all services expose identifying banners, and some are deliberately obscured or spoofed.]

Both platforms maintain historical scan data, so a queried host can show past open ports/services even if the current configuration has changed. [Unverified — retention periods and historical query availability differ by subscription tier and have changed over time; verify current retention policy against each platform's documentation rather than assuming a fixed window.]

### What the Challenge Looks Like

- A challenge provides a company name, IP range, or partial banner string and asks you to find an exposed service (an admin panel, a misconfigured database, an old VPN endpoint) that isn't linked from the organization's public website.
- A challenge gives a distinctive string (e.g., a custom HTTP header, a unique favicon hash, a default credential banner) and asks which host(s) match it globally.
- A challenge asks for the TLS certificate details, open ports, or geolocation of a specific host.
- An "attack surface mapping" scenario: given an organization name, enumerate all its internet-facing assets as reconnaissance for a larger multi-stage OSINT/investigation challenge.

### How to Recognize It

Look for prompts mentioning: exposed devices/services, "unauthenticated," "misconfigured," a specific banner/header/certificate string, IoT or SCADA/ICS devices, "find this server," or organization-wide asset enumeration rather than a single known domain (which points more toward WHOIS/DNS techniques instead).

### Tools and Techniques

**1. Shodan — web interface and search filters**

Shodan's query syntax uses `filter:value` pairs combined with free-text search terms.

```
org:"Example Corp"
```

Restricts results to hosts whose WHOIS/organization field matches the given string — useful for organization-wide asset discovery.

```
hostname:example.com
```

Matches hosts whose reverse-DNS (PTR) or observed hostname contains the given string.

```
port:22 product:OpenSSH
```

Filters to hosts with port 22 open and a banner identified as OpenSSH; `product` relies on Shodan's own banner-parsing/fingerprinting, which may misclassify non-standard configurations. [Unverified — exact fingerprinting accuracy is not something I can confirm without access to Shodan's internal classification logic.]

```
ssl.cert.subject.cn:"example.com"
```

Searches by TLS certificate Common Name, useful for finding hosts serving a certificate for a domain even on non-standard IPs or ports (e.g., an internal server accidentally exposed with a corporate cert).

```
http.favicon.hash:<hash>
```

Matches by the MD5/murmur hash of a site's favicon — a common pivot technique when a specific admin panel or CMS has a distinctive icon; the hash can be computed from a known sample and searched globally to find other instances of the same panel.

**2. Shodan CLI**

```
shodan search "org:\"Example Corp\" port:443"
```

Runs the equivalent search from the command line, useful for scripting or when API credits are being tracked deliberately.

```
shodan host 8.8.8.8
```

Returns full known data (open ports, banners, historical entries if available on the account tier) for a single IP.

```
shodan count "product:MongoDB port:27017"
```

Returns only the result count, useful for scoping before spending query credits on the full result set (Shodan API usage is typically credit-limited per account tier). [Unverified — specific credit costs and limits depend on current Shodan account type at time of use.]

**3. Censys — search interface**

Censys indexes similarly but with a different query language (Censys Search 2.0 uses a Lucene-like syntax) and separate datasets for hosts and certificates.

```
services.port: 22 AND services.service_name: SSH
```

Structured field query for SSH-exposed hosts.

```
services.tls.certificates.leaf_data.subject.common_name: "example.com"
```

Certificate-based search analogous to Shodan's `ssl.cert.subject.cn` filter — useful for finding all hosts presenting a certificate tied to a target domain, independent of DNS.

```
autonomous_system.name: "Example Hosting"
```

Filters by ASN organization name, tying this technique directly back to ASN lookup from domain/IP investigation — Censys can enumerate all hosts within a given AS.

**4. Correlating with DNS/WHOIS findings**

A common CTF workflow chains techniques:

1. Domain → WHOIS/DNS → resolve current IP and ASN (as in the prior topic).
2. ASN → Shodan/Censys `org:` or `autonomous_system.name:` search → enumerate all IPs in that organization's infrastructure.
3. Cross-reference exposed services against known default credentials, outdated software versions (banner reveals version → CVE lookup), or unusual open ports not expected for that organization's stated business.

**5. Favicon and certificate pivoting (cross-tool technique)**

Because favicon hashes and certificate fields are stable, distinctive fingerprints, they allow pivoting *from* a known asset (e.g., the organization's main website) *to* other assets sharing the same fingerprint but hosted on different, undocumented IPs — a common technique for finding shadow IT or staging environments in CTF-style reconnaissance challenges. [Inference — this reasoning follows from how fingerprint-based search filters function; the actual presence of related shadow assets in any specific challenge is not something I can confirm without seeing the challenge data.]

### Why It Works (Low-Level Reasoning)

Internet-wide scanning is possible because the IPv4 address space (~4.3 billion addresses) is small enough to be fully scanned within hours using modern high-speed scanners (e.g., ZMap, Masscan), which these platforms run continuously. Services that respond to unauthenticated connection attempts (as most protocols do, by design, before authentication occurs) leak identifying banner data as an inherent property of the protocol handshake — this is not a vulnerability in the scanning tool but a consequence of protocols needing to announce capabilities/versions before negotiation. TLS certificates are particularly reliable pivot points because a certificate's Subject/SAN fields are cryptographically bound to the certificate and cannot be altered without reissuing, making certificate-based host correlation more durable than IP-based tracking (IPs get reused/reassigned; a specific cert's identity does not, until it expires or is revoked).

### Worked Example Pattern

Given a challenge stating: "Example Corp has an exposed database somewhere on their network — find it."

1. `whois` and ASN lookup on `example.com` (from prior topic) to identify the hosting ASN/organization name.
2. Shodan: `org:"Example Corp" product:MongoDB` or Censys: `autonomous_system.name:"Example Corp" AND services.service_name:"MONGODB"` to enumerate matching hosts.
3. Inspect returned banners for version strings, authentication status ("no authentication required" is sometimes directly indicated in the banner or documented by the scanner), and exposed database/collection names if the banner includes them.
4. Cross-reference the IP against DNS history (crt.sh, passive DNS) to see if it correlates with any known subdomain, confirming attribution to the target organization rather than a coincidental match.

I cannot verify the specific query syntax, filter availability, or account-tier restrictions currently in effect on either platform, since these details change over time and I do not have live access to confirm current documentation. Recommend cross-checking exact filter names against each platform's official search documentation before competition use.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 380">
<text x="380" y="26" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Shodan/Censys Asset Discovery Flow (svg_diagram)</text>
<rect x="30" y="60" width="170" height="50" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="115" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">Org / Domain Name</text>
<text x="115" y="98" text-anchor="middle" font-size="10" fill="#444">from WHOIS/DNS step</text>
<rect x="300" y="60" width="170" height="50" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="385" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">ASN / Org Name</text>
<rect x="570" y="60" width="170" height="50" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="655" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">Certificate CN/SAN</text>
<rect x="180" y="160" width="200" height="55" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="280" y="182" text-anchor="middle" font-size="12" fill="#1a1a1a">Shodan Search</text>
<text x="280" y="198" text-anchor="middle" font-size="10" fill="#444">org: / port: / product:</text>
<rect x="430" y="160" width="200" height="55" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="530" y="182" text-anchor="middle" font-size="12" fill="#1a1a1a">Censys Search</text>
<text x="530" y="198" text-anchor="middle" font-size="10" fill="#444">services.* / autonomous_system.*</text>
<rect x="280" y="260" width="230" height="55" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="395" y="282" text-anchor="middle" font-size="12" fill="#1a1a1a">Exposed Host List</text>
<text x="395" y="298" text-anchor="middle" font-size="10" fill="#444">banners, versions, ports</text>
<rect x="280" y="340" width="230" height="30" rx="6" fill="#fce8e6" stroke="#ea4335" />
<text x="395" y="360" text-anchor="middle" font-size="12" fill="#1a1a1a">Flag / Misconfigured Asset</text>
<line x1="115" y1="110" x2="115" y2="185" stroke="#666" stroke-width="1.5" />
<line x1="115" y1="185" x2="180" y2="185" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
<line x1="385" y1="110" x2="280" y2="160" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
<line x1="385" y1="110" x2="530" y2="160" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
<line x1="655" y1="110" x2="530" y2="160" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
<line x1="280" y1="215" x2="350" y2="260" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
<line x1="530" y1="215" x2="440" y2="260" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
<line x1="395" y1="315" x2="395" y2="340" stroke="#666" stroke-width="1.5" marker-end="url(#arrow2)" />
</svg>

```mermaid
flowchart TD
    A[Organization Name / Domain] --> B[Prior Step: WHOIS/DNS/ASN]
    B --> C[ASN or Org Filter]
    B --> D[Certificate CN/SAN Filter]
    C --> E[Shodan Search: org / port / product]
    C --> F[Censys Search: autonomous_system.name]
    D --> E
    D --> F
    E --> G[Candidate Exposed Hosts]
    F --> G
    G --> H[Banner/Version Inspection]
    H --> I[Flag or Misconfigured Asset]
```

### Key Points

- Shodan and Censys index service banners and certificates from continuous internet-wide scans, not web page content.
- Organization/ASN-based filters connect directly to prior WHOIS/ASN reconnaissance, forming a standard recon chain.
- TLS certificate fields (CN/SAN) and favicon hashes are durable pivot points because they are cryptographically or content-bound, unlike IP addresses which can be reassigned.
- [Unverified] Exact query syntax, filter names, credit costs, and historical data retention differ by platform and account tier; verify against current official documentation before relying on specific syntax in competition.
- [Inference] Shadow IT / staging environment discovery via fingerprint pivoting is a plausible technique given how these filters function, but its presence in any given challenge cannot be assumed without evidence from that challenge.

### Related Topics

- OSINT — Favicon hashing and CMS/panel fingerprinting techniques
- OSINT — Certificate Transparency log correlation with Shodan/Censys results
- Traffic Analysis — identifying scanning traffic (Shodan/Censys/ZMap/Masscan signatures) in pcap captures
- Investigation — banner-to-CVE version correlation workflow
- Machine Exploitation — turning an exposed-service finding into an initial access vector