## Domain and IP Investigation: WHOIS, DNS History, ASN Lookup

### Underlying Concepts

**WHOIS** is a query/response protocol (RFC 3912) used to look up registration records for domain names and IP address blocks. Registrars and Regional Internet Registries (RIRs — ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) maintain these databases. A WHOIS record typically contains registrant contact info (increasingly redacted post-GDPR), registrar name, creation/expiration/update dates, and nameservers.

**DNS** (Domain Name System) is a hierarchical, distributed naming system mapping domain names to IP addresses and other resource records (A, AAAA, MX, TXT, NS, CNAME, SOA). DNS records are cached by resolvers per their TTL (time-to-live), and historical records persist in third-party passive DNS databases even after the live record changes — this is the basis of "DNS history" lookups.

**ASN (Autonomous System Number)** identifies a network or group of networks under a single routing policy, used in BGP (Border Gateway Protocol) to exchange routing information between large networks (ISPs, cloud providers, organizations). Every IP address belongs to an IP block that is allocated to an ASN by an RIR, meaning ASN lookups can reveal which organization or hosting provider owns/controls a given IP.

### What the Challenge Looks Like

OSINT challenges in this category typically present:

- A domain name and ask for the registrant, registrar, or historical ownership
- An IP address and ask which organization/ASN it belongs to, or what other domains historically resolved to it
- A "pivot" scenario: given one artifact (domain, IP, email from WHOIS), find a related artifact (another domain owned by the same registrant, a subdomain, a historical IP)
- Subdomain enumeration challenges where the flag is hidden on an undocumented subdomain
- Infrastructure attribution challenges: "this phishing domain was hosted where, and by whom"

### How to Recognize It

Signals in the challenge prompt: mentions of a company, a suspicious domain, "who registered this," "find the original IP behind this CDN," "this server moved providers — find where," or artifacts containing a domain/IP with no further context. Flags are frequently embedded in TXT records, historical A records, or WHOIS registrant fields (organization name, email).

### Tools and Techniques

**1. WHOIS lookup**

```
whois example.com
```

- Queries the appropriate WHOIS server (auto-resolved via IANA's referral database) for registrar, registrant (if not redacted), creation/expiry dates, and nameservers.
- For IP addresses: `whois 8.8.8.8` queries the relevant RIR (ARIN for this example) and returns the allocated block (CIDR), the assigned organization, and abuse contact.
- Since 2018, most gTLD registrars redact personal registrant data under ICANN's GDPR-driven Temporary Specification; ccTLDs vary by jurisdiction. [Unverified — exact redaction policy varies by registrar and TLD at time of query; verify against current registrar practice rather than assuming full or partial disclosure.]

**2. DNS record enumeration**

```
dig example.com ANY
dig example.com MX
dig example.com TXT
dig +short NS example.com
```

- `dig` (Domain Information Groper) sends a DNS query directly to a nameserver and displays the full response, including the answer, authority, and additional sections.
- `ANY` requests all record types (many modern resolvers restrict or refuse ANY queries; querying specific types individually is more reliable).
- `TXT` records are commonly used in CTFs to hide flags, SPF records, or domain verification strings (e.g., `google-site-verification=...`).
- `+short` strips the verbose output, printing only the answer data.

```
host -t txt example.com
nslookup -type=txt example.com
```

Alternative tools producing similar output with different formatting; useful if `dig` is unavailable or output parsing needs to differ.

**3. Passive DNS / DNS history**

Live DNS queries only show the *current* record. To find what a domain historically pointed to (useful when infrastructure has since moved, or a phishing domain now resolves to a parking page), passive DNS databases are used:

- **crt.sh** — searches Certificate Transparency (CT) logs. Since CT logs record every publicly issued TLS certificate, querying a domain here reveals subdomains that have ever had a certificate issued, even if not currently live.

```
  https://crt.sh/?q=example.com
```

This works because CAs (Certificate Authorities) are required to log all issued certificates to public, append-only CT logs (RFC 6962) as an anti-fraud measure; the side effect is a historically complete list of hostnames.

- **VirusTotal** (Relations tab) — shows historical resolutions (passive DNS) for a domain or IP, along with associated malware samples if applicable.
- **SecurityTrails**, **RiskIQ/PassiveTotal**, **DNSDumpster** — commercial/free passive DNS aggregators; DNSDumpster is free and CTF-accessible without an account for basic lookups.
- **Wayback Machine (web.archive.org)** — not DNS history per se, but archived snapshots of a site can reveal old subdomains, IPs referenced in page source, or content since removed.

**4. ASN and IP block lookup**

```
whois -h whois.radb.net -- '-i origin AS15169'
```

Queries a routing registry for all prefixes originated by a given ASN (here, Google's AS15169).

```
whois 1.1.1.1
```

Returns the RIR-allocated block and organization (Cloudflare in this case).

- **bgp.he.net** (Hurricane Electric BGP Toolkit) — free web tool to look up an ASN, see all IP prefixes it announces, peering relationships, and reverse-search which ASN owns a given IP or range.
- **ipinfo.io** / **ipwhois.io** — API/web services returning ASN, organization, and geolocation for a given IP; useful for scripting.

```python
import requests
r = requests.get("https://ipinfo.io/8.8.8.8/json")
print(r.json())
```

Simple scripted ASN/org lookup, useful when a challenge provides many IPs to triage quickly (e.g., a log file of connections to classify by hosting provider).

**5. Subdomain enumeration**

Because CTF flags are sometimes hidden on subdomains not linked from the main site:

```
subfinder -d example.com -silent
```

`subfinder` aggregates results from multiple passive sources (CT logs, search engines, DNS aggregators) rather than brute-forcing, making it fast and low-noise.

```
amass enum -passive -d example.com
```

`-passive` restricts Amass to non-intrusive OSINT sources (no active DNS brute-force against the target), which is generally the correct mode for OSINT-category CTF challenges since active enumeration may not be in scope or may violate challenge rules.

### Why It Works (Low-Level Reasoning)

- WHOIS works because domain registration is a legally/contractually mandated public-record system (subject to redaction policies); the record is authoritative at the registrar/RIR level.
- Passive DNS and CT log lookups work because DNS resolution and TLS certificate issuance are both *logged by third parties independent of the domain owner's current configuration* — a domain owner can change their DNS records or take a server offline, but cannot retroactively erase historical CT log entries or archived passive DNS observations, since those logs are append-only and distributed.
- ASN lookups work because BGP routing requires public announcement of IP prefix ownership for internet-wide routability; this announcement data is aggregated by routing registries and route collectors (e.g., RouteViews, RIPE RIS), making "who owns this IP block" discoverable without the block owner's cooperation.

### Worked Example Pattern

Given a suspicious domain `ctf-phish-example.com` found in a phishing email header:

1. `whois ctf-phish-example.com` → check registrar, creation date (recently registered domains are a common phishing indicator [Inference] — not confirmed for this specific challenge without registrar data).
2. `dig ctf-phish-example.com A` → get current IP.
3. `whois <resulting_IP>` → identify hosting provider/ASN.
4. `https://crt.sh/?q=ctf-phish-example.com` → enumerate all subdomains ever issued a cert, potentially revealing a staging or admin subdomain with the flag.
5. Cross-reference the registrant email (if not redacted) or nameserver pattern against other domains via reverse WHOIS (e.g., searching the same email across other TLDs) to find a related infrastructure cluster — the pivot step common in multi-part OSINT chains.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 420">
<text x="380" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Domain/IP Investigation Pivot Flow (svg_diagram)</text>
<rect x="30" y="60" width="160" height="50" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="110" y="90" text-anchor="middle" font-size="12" fill="#1a1a1a">Domain Name</text>
<rect x="300" y="60" width="160" height="50" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="380" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">WHOIS</text>
<text x="380" y="98" text-anchor="middle" font-size="10" fill="#444">registrar, dates</text>
<rect x="570" y="60" width="160" height="50" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="650" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">Registrant Email</text>
<text x="650" y="98" text-anchor="middle" font-size="10" fill="#444">(if not redacted)</text>
<rect x="300" y="150" width="160" height="50" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="380" y="172" text-anchor="middle" font-size="12" fill="#1a1a1a">DNS (dig)</text>
<text x="380" y="188" text-anchor="middle" font-size="10" fill="#444">A / TXT / MX records</text>
<rect x="300" y="240" width="160" height="50" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="380" y="262" text-anchor="middle" font-size="12" fill="#1a1a1a">Current IP</text>
<rect x="30" y="240" width="160" height="50" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="110" y="262" text-anchor="middle" font-size="12" fill="#1a1a1a">crt.sh / CT Logs</text>
<text x="110" y="278" text-anchor="middle" font-size="10" fill="#444">subdomain history</text>
<rect x="570" y="240" width="160" height="50" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="650" y="262" text-anchor="middle" font-size="12" fill="#1a1a1a">whois / bgp.he.net</text>
<text x="650" y="278" text-anchor="middle" font-size="10" fill="#444">ASN, org, hosting</text>
<rect x="300" y="330" width="160" height="50" rx="6" fill="#fce8e6" stroke="#ea4335" />
<text x="380" y="352" text-anchor="middle" font-size="12" fill="#1a1a1a">Flag / Pivot Target</text>
<text x="380" y="368" text-anchor="middle" font-size="10" fill="#444">hidden subdomain, related asset</text>
<line x1="190" y1="85" x2="300" y2="85" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="460" y1="85" x2="570" y2="85" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="380" y1="110" x2="380" y2="150" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="380" y1="200" x2="380" y2="240" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="300" y1="265" x2="190" y2="265" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="460" y1="265" x2="570" y2="265" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="110" y1="290" x2="340" y2="335" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
<line x1="650" y1="290" x2="420" y2="335" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)" />
</svg>

```mermaid
flowchart LR
    A[Target Domain] --> B[WHOIS Lookup]
    A --> C[DNS Query: dig]
    C --> D[Current IP]
    D --> E[IP WHOIS / ASN Lookup]
    A --> F[crt.sh Certificate Transparency]
    F --> G[Subdomain List]
    B --> H[Registrant Email / Org]
    H --> I[Reverse WHOIS Pivot]
    G --> J[Flag on Hidden Subdomain]
    E --> K[Hosting Provider Attribution]
```

### Key Points

- WHOIS gives current registration metadata; it does not provide history — for that, passive DNS and CT logs are required.
- CT logs (crt.sh) are one of the most reliable free sources for subdomain enumeration in OSINT-category challenges because they cannot be retroactively scrubbed by the domain owner.
- ASN/IP WHOIS reveals infrastructure ownership even when domain WHOIS is redacted, making IP pivoting a common fallback technique.
- `-passive` flags on tools like Amass matter for staying within OSINT scope (no active probing of the target).

### Related Topics

- OSINT — Certificate Transparency log deep-dive and subdomain takeover implications
- OSINT — Reverse WHOIS and email/organization pivoting techniques
- OSINT — Wayback Machine and cached page analysis for removed content
- OSINT — Shodan/Censys for service and banner-based host discovery
- Traffic Analysis — correlating DNS queries in pcap files with passive DNS findings