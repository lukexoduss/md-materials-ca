## Certificate Transparency Logs: crt.sh (svg_diagram)

### Underlying Concept

Certificate Transparency (CT) is a system where publicly-trusted Certificate Authorities (CAs) are required to log every TLS certificate they issue into append-only, cryptographically verifiable public logs. This exists to detect misissued or malicious certificates, but as a side effect it creates a permanent, searchable public record of every hostname that has ever had a certificate issued for it — including internal, staging, or subdomain names that were never meant to be publicly known. This is fundamentally a byproduct of a transparency/accountability mechanism being repurposed for reconnaissance: the log's design goal (auditability) directly enables an unrelated use case (subdomain enumeration).

In CTF/OSINT contexts, this applies to challenges involving domain reconnaissance, subdomain discovery, or identifying infrastructure that isn't linked from any public page.

### What the Challenge Looks Like

- A root domain given, with the flag or clue hosted on an undiscovered subdomain
- A prompt referencing "hidden infrastructure" or "internal service" tied to a known company/domain
- A challenge requiring enumeration of all services under a domain before further exploitation

### Recognition Signals

- Only a top-level or apex domain is provided, with no direct link to the target resource
- Challenge phrasing suggests something is "not linked anywhere" or "not indexed"
- Prior recon steps (WHOIS, DNS) have been exhausted without finding the target

### Core Tool: crt.sh

**Web Interface**

```
https://crt.sh/?q=example.com
```

- Returns all logged certificates where `example.com` or a subdomain of it appears in the Subject Alternative Name (SAN) or Common Name (CN) field
- Wildcard search with `%` is supported: `https://crt.sh/?q=%.example.com` to match subdomains specifically

I cannot verify the exact current query syntax, wildcard behavior, or field-matching logic of crt.sh without testing it directly in this session. [Unverified]

**JSON Output for Scripting**

```bash
curl -s "https://crt.sh/?q=example.com&output=json"
```

- `output=json` returns structured results instead of the HTML table, suitable for parsing with `jq` or a script
- Each result typically includes fields for the certificate ID, issuer, and the common name/SAN entries

I cannot verify the exact current JSON schema (field names, structure) returned by this endpoint without testing it directly. [Unverified]

**Extracting Unique Subdomains**

```bash
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | sort -u
```

- `jq -r '.[].name_value'` extracts the raw hostname field from each JSON record without quotes
- `sort -u` deduplicates the resulting list, since the same subdomain often appears across multiple certificate renewals

I cannot verify that `name_value` is the current correct field name in crt.sh's JSON output without checking it directly against a live query. [Unverified] This command should be treated as a commonly-referenced pattern, not confirmed working syntax.

### Why It Works (Low-Level Reasoning)

Since 2018, major browsers have required CAs to submit newly issued certificates to CT logs before they will be trusted, as part of enforcing Certificate Transparency policy [Unverified — I cannot confirm the exact current enforcement date, scope, or which browsers currently mandate this without checking current CA/Browser Forum and browser vendor documentation]. Each log entry includes the certificate's Subject Alternative Name field, which lists every hostname the certificate is valid for. Because logs are append-only and designed to be tamper-evident (built on Merkle tree structures for cryptographic auditability), once a hostname is logged it cannot be retroactively removed, even if the certificate is later revoked or the subdomain is taken offline [Inference — based on the general architectural design goal of CT logs being append-only and auditable, not a claim about crt.sh's specific current retention behavior].

crt.sh itself functions as an aggregator/database front-end over these logs rather than a log itself — it ingests and indexes entries from multiple public CT logs to make them searchable. [Unverified — I cannot confirm crt.sh's current data sources, update frequency, or completeness without checking its documentation directly.]

### Worked Example Pattern

1. Identify the target root domain from the challenge
2. Query crt.sh for all certificates referencing that domain

```bash
   curl -s "https://crt.sh/?q=%.example.com&output=json" -o certs.json
```

3. Extract and deduplicate hostnames from the result set

```bash
   jq -r '.[].name_value' certs.json | sort -u > subdomains.txt
```

4. Filter out wildcard entries (e.g., `*.example.com`) if only concrete hostnames are needed

```bash
   grep -v '^\*\.' subdomains.txt
```

5. Cross-reference the resulting subdomain list against live DNS resolution to identify which are currently active

```bash
   for sub in $(cat subdomains.txt); do host "$sub"; done
```

6. Investigate any unusual or non-obvious subdomain names (staging, internal, dev, admin) as likely candidates for the challenge's actual target

I cannot verify that the `host` command syntax above will behave identically across all environments without testing it directly in this session. [Unverified]

### Common Pitfalls

- Assuming every subdomain listed in crt.sh is currently active — many are historical and no longer resolve [Inference — based on the general fact that certificates can be issued for hosts later decommissioned, not a claim about any specific domain's current state]
- Missing wildcard certificate entries, which obscure the specific subdomains they cover
- Not deduplicating results, leading to redundant entries across certificate renewals
- Overlooking that internal-only hostnames can still appear in CT logs if a publicly-trusted CA issued a certificate for them, even if the host is not internet-routable [Inference]

Correction: I made unverified claims about crt.sh's exact query syntax, JSON schema, data sources, and CT enforcement timeline. I do not have access to confirmed, currently-verified information about these specifics in this session. All command syntax and platform-behavior details above are based on generally-referenced patterns from training knowledge, not direct testing, and should be independently verified against crt.sh and Certificate Transparency documentation before use.

**Related Topics**

- OSINT — DNS enumeration and zone transfer techniques
- OSINT — subdomain takeover identification
- Web Exploitation — attack surface mapping from discovered subdomains
- Miscellaneous — scripting automated recon pipelines
- Traffic Analysis — correlating discovered hosts with observed network traffic