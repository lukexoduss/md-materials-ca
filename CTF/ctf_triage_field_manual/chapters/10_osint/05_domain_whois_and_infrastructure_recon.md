## Domain WHOIS and Infrastructure Recon

### Overview and Triage Priority

Domain WHOIS and infrastructure reconnaissance covers extracting registration, hosting, and network-topology information about a domain or IP to build a picture of who controls an asset, where it's hosted, and what else shares its infrastructure. In CTF OSINT categories this is often the fastest route from a domain name to a person, organization, or a pivot toward related infrastructure (subdomains, sibling domains, historical ownership) that holds the actual flag.

**Key Points**
- WHOIS privacy protection is the default on most modern registrations — treat a privacy-redacted result as the starting assumption, not a dead end, and pivot to historical/passive data sources instead of stopping there.
- Passive DNS and certificate transparency logs frequently reveal more than live WHOIS/DNS queries, especially for infrastructure that's since been reconfigured or taken offline.
- Shared hosting infrastructure (same IP, same nameservers, same registrant details across multiple domains) is a high-value pivot for finding related assets tied to the same actor.

---

### Artifact Identification — What to Query First

**Ordered Investigative Questions**
1. Is WHOIS data for the domain public, privacy-protected, or does it return nothing (unregistered/expired)?
2. What registrar, nameservers, and creation/expiration dates are visible, and do they suggest a bulk-registration pattern (many domains registered same day, same registrar)?
3. What IP address(es) does the domain currently resolve to, and what other domains share that IP?
4. Does certificate transparency data reveal subdomains or sibling domains not found via direct DNS enumeration?
5. Does historical WHOIS/DNS data (before privacy protection was enabled, or before a hosting change) reveal information no longer visible live?

**Tool-and-Command Cheatsheet**

```bash
# Basic WHOIS lookup
whois example.com

# DNS record enumeration
dig example.com ANY
dig example.com MX
dig example.com TXT
dig example.com NS

# Reverse DNS on resolved IP
dig -x <ip_address>

# Certificate transparency log search for subdomains
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | sort -u

# Subdomain enumeration
amass enum -d example.com
subfinder -d example.com

# Shared-hosting/reverse-IP lookup (what else is on this IP)
# via passive DNS/reverse-IP web services, manual browser lookup typically required
```

**Common Red Herrings**
- A recently-changed WHOIS creation date doesn't necessarily mean the domain itself is new — a domain transfer between registrars or a WHOIS privacy-service change can reset the visible creation date field in some registrar displays; cross-check against historical WHOIS archives for the true original registration date.
- An IP address hosting hundreds of unrelated domains usually indicates shared/cloud hosting (CDN, shared web host) rather than a meaningful infrastructure link — treat "shares an IP with 200 other domains" as noise, while "shares an IP with 2-3 other domains" is a much stronger correlation signal.

---

### Decision Tree — Recon Path Selection

```mermaid
flowchart TD
    A[Domain or IP provided] --> B{WHOIS data public?}
    B -- Yes --> C[Direct registrant/contact branch]
    B -- No/Privacy-protected --> D[Historical WHOIS branch]
    C --> E{Registrant details reusable elsewhere?}
    E -- Yes --> F[Pivot to footprint-tracing using registrant identity]
    E -- No --> G[Move to infrastructure-level correlation]
    D --> G
    G --> H{Resolves to a shared/small-footprint IP?}
    H -- Yes --> I[Reverse-IP sibling domain branch]
    H -- No --> J{Certificate transparency reveals subdomains?}
    J -- Yes --> K[Subdomain enumeration branch]
    J -- No --> L[Check passive DNS history for prior resolutions]
```

---

### Direct Registrant/Contact Branch

#### Identification Signals
- WHOIS returns a named registrant, organization, email, or phone number without privacy redaction.

#### Ordered Investigative Questions
1. Is the registrant email/name a genuine personal identifier, or a generic organizational/hosting-provider placeholder?
2. Does the registrant's contact email match a pattern seen elsewhere in the challenge (same person across multiple artifacts)?
3. Does the organization field reveal a company name searchable for further context?

**Tool-and-Command Cheatsheet**

```bash
# Full WHOIS with all available fields
whois -H example.com   # -H suppresses legal disclaimer noise on some clients

# Extract just contact fields for quick scanning
whois example.com | grep -iE "registrant|admin|tech|email|organization"

# Cross-reference registrant email against footprint-tracing tools
holehe registrant@example.com
```

**Common Red Herrings**
- A registrant organization name matching a well-known hosting/proxy/privacy service (WhoisGuard, Domains By Proxy, Contact Privacy Inc.) is not a real registrant — this is the privacy-protection layer itself; treat it identically to a fully redacted WHOIS result and pivot to historical data instead of researching the privacy service's own corporate details.

---

### Historical WHOIS Branch

#### Identification Signals
- Current WHOIS is privacy-protected, but the domain may have had public registration data at an earlier point (common before privacy-by-default became standard, or right after initial registration before privacy was enabled).

#### Ordered Investigative Questions
1. Does a historical WHOIS archive show registration data from before privacy protection was applied?
2. Does the domain's earliest indexed snapshot (web archive) reveal contact information embedded in the site itself rather than WHOIS?
3. Is there a consistent registrant pattern visible in historical records even if current data is redacted?

**Tool-and-Command Cheatsheet**

```bash
# Historical WHOIS lookups typically require dedicated historical WHOIS
# database services (manual/web-based); no reliable free CLI equivalent
# for most TLDs

# Web archive check for the domain's own historical contact pages
curl -s "http://archive.org/wayback/available?url=example.com" | jq .

# Check archived contact/about pages directly for embedded emails/names
curl -s "https://web.archive.org/web/2020/http://example.com/contact" 
```

**Common Red Herrings**
- The earliest available Wayback Machine snapshot isn't always the true earliest state of the site — crawler coverage gaps mean the actual first live version may be missing; check the full snapshot calendar rather than assuming the first result shown is chronologically complete.

---

### Reverse-IP Sibling Domain Branch

#### Identification Signals
- The domain resolves to an IP shared with a small, distinctive set of other domains (not obviously mass shared hosting).

#### Ordered Investigative Questions
1. How many total domains share this IP, and does that count suggest dedicated/small-scale hosting versus shared/cloud infrastructure?
2. Do sibling domains share a naming pattern, registrant, or thematic connection suggesting common ownership?
3. Does pivoting to a sibling domain reveal information (open directories, different privacy settings, different content) not present on the original target?

**Tool-and-Command Cheatsheet**

```bash
# Resolve target IP
dig +short example.com

# Reverse DNS as a starting point (often limited/incomplete)
dig -x <ip_address>

# Reverse-IP/passive-DNS lookup for sibling domains
# (typically requires a passive-DNS or reverse-IP web service;
#  manual browser lookup is the practical approach for CTF speed)
```

**Common Red Herrings**
- Sibling domains found via reverse-IP lookup that share a hosting provider's default nameservers (not custom ones) are more likely coincidental shared-hosting neighbors than genuinely related infrastructure — weight custom/non-default nameserver matches far higher than default provider nameserver matches.

---

### Subdomain Enumeration Branch (Certificate Transparency)

#### Identification Signals
- Direct DNS brute-forcing yields few results, but the domain has an active TLS certificate history suggesting more subdomains exist than are DNS-guessable.

#### Ordered Investigative Questions
1. Does `crt.sh` or another CT log search reveal subdomains not found through wordlist-based brute-forcing?
2. Do any revealed subdomains suggest internal/staging/admin infrastructure (`dev.`, `staging.`, `admin.`, `internal.`) worth investigating directly?
3. Are any revealed subdomains no longer active but still resolvable to informative infrastructure (parked page, error revealing backend details)?

**Tool-and-Command Cheatsheet**

```bash
# Certificate transparency log search
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | sort -u

# Combine with active subdomain enumeration for coverage
subfinder -d example.com -all
amass enum -passive -d example.com

# Check each discovered subdomain for live response
for sub in $(cat subdomains.txt); do
  curl -s -o /dev/null -w "%{http_code} $sub\n" "https://$sub"
done
```

**Common Red Herrings**
- Certificate transparency logs include wildcard certificate entries (`*.example.com`) that don't represent an actual enumerated subdomain — filter these out before treating every CT log line as a confirmed live host, and verify each candidate resolves before investing further time.

---

### Getting Unstuck — Pivot Checklist

- [ ] If live WHOIS is fully redacted, check domain-adjacent TLDs (`.net`, `.org`, `.io` variants of the same name) for potentially less-protected registration data.
- [ ] Check DNS TXT records specifically — SPF/DKIM/verification TXT records sometimes leak third-party service usage (email providers, verification tokens) that hint at organizational identity.
- [ ] Re-run subdomain enumeration with a larger/different wordlist if the first pass returns few results — coverage varies significantly by wordlist source.
- [ ] Check MX records for the mail provider in use — this can reveal whether the organization uses a distinctive self-hosted mail server worth investigating further.
- [ ] Revisit whether a sibling domain found via reverse-IP has weaker privacy/security posture than the original target, making it a better pivot point.
- [ ] If infrastructure recon stalls entirely, check web archive snapshots for source code comments, exposed API endpoints, or contact details that were later removed from the live site.

---

### Related Topics
- OSINT — Social Media Footprint Tracing
- OSINT — Metadata Forensics for Provenance
- Network Traffic Analysis — PCAP Protocol Reconstruction
- Web Exploitation — API and GraphQL Endpoint Abuse (for pivoting from discovered subdomains into live application testing)
- Machine/System Exploitation — Service and Port Enumeration Strategy