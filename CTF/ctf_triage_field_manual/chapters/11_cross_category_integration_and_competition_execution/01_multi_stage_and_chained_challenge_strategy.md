## Multi Stage and Chained Challenge Strategy

### Overview and Triage Priority

Multi-stage and chained challenges span two or more categories in sequence — a Stego flag feeds a Crypto key, a Forensics artifact reveals credentials for a Web login, an OSINT-discovered username unlocks a Binary Exploitation target. Triage priority shifts from single-category depth to cross-category pattern recognition: recognizing early that a challenge is chained, tracking intermediate artifacts rigorously, and avoiding the trap of treating each stage as fully isolated from what came before.

**Key Points**
- Assume chaining is possible by default in any challenge that feels "too easy" or produces an artifact that doesn't obviously look like a final flag.
- Every intermediate output (a string, a file, a credential, a decoded value) should be logged and treated as a potential input to the next stage, not discarded once its immediate purpose seems served.
- The category boundaries in this manual are organizational, not walls — a single chained challenge routinely moves through three or more of them in sequence.

---

### Artifact Identification — Recognizing You're in a Chain

**Ordered Investigative Questions**
1. Does the "flag" you found fail validation despite looking correctly formatted (wrong length, wrong character set, doesn't match the expected flag pattern)?
2. Does an artifact you extracted look like an intermediate value (a key, a password, a URL, a base64 blob) rather than a human-readable flag?
3. Does the challenge description hint at multiple steps ("find the hidden message," "use what you found to access...") even without explicit staging language?
4. Does solving the presented puzzle yield access to a *new* resource (a service, a file, a login) rather than a flag directly?
5. Are there unused artifacts from earlier in your investigation that never got consumed — a strong signal a later stage needs them?

**Tool-and-Command Cheatsheet**

```bash
# Maintain a running artifact log throughout the challenge - critical discipline
cat >> chain_log.md << 'EOF'
## Artifact: <short description>
- Source: <where found - file, service, decoded value>
- Format: <string/file/credential/URL>
- Status: <unused / consumed by stage X / dead end>
EOF

# Quick sanity check on a suspected flag format
echo "<candidate>" | grep -E '^flag\{.*\}$|^CTF\{.*\}$'

# If a candidate looks like an intermediate value, check its structure
file candidate_artifact
echo "<candidate>" | base64 -d 2>/dev/null | xxd | head
```

**Common Red Herrings**
- A string that superficially resembles a flag format (`word{random}`) can still be an intermediate artifact deliberately shaped to look like a decoy flag — always attempt submission if the format matches, but don't stop investigating other extracted artifacts just because one submission attempt is pending/failed.
- Spending excessive time perfecting a single stage's output (e.g., over-cleaning an extracted file) when the next stage would tolerate a rougher version wastes time — validate that the artifact is *usable* for the next step before polishing it further.

---

### Decision Tree — Chain Recognition and Routing

```mermaid
flowchart TD
    A[Artifact or partial solve obtained] --> B{Matches expected flag format?}
    B -- Yes --> C[Submit - likely final stage]
    B -- No --> D{Artifact type identifiable?}
    D -- Credential/login --> E[Route to Web/Machine Exploitation auth branch]
    D -- Encoded/encrypted blob --> F[Route to Cryptography identification branch]
    D -- File with embedded data --> G[Route to Steganography or Forensics branch]
    D -- URL or network endpoint --> H[Route to Web Exploitation or Network Analysis branch]
    D -- Username/identity fragment --> I[Route to OSINT correlation branch]
    D -- Binary or executable --> J[Route to Reverse Engineering or Binary Exploitation branch]
    E --> K[New artifact produced - return to A]
    F --> K
    G --> K
    H --> K
    I --> K
    J --> K
```

---

### Artifact Handoff Branch — Credential/Login Discovered

#### Identification Signals
- A decoded or extracted value looks like a username/password pair, API key, or token.

#### Ordered Investigative Questions
1. Is there an obvious service in the challenge scope (a web login, SSH, database) this credential is meant for?
2. Does the credential format (JWT, API key prefix, connection string) suggest a specific service type even without an explicit target named?
3. Has this exact credential already been tried against every enumerated service, not just the most obvious one?

**Tool-and-Command Cheatsheet**

```bash
# Quick credential-format identification
echo "<value>" | grep -E '^eyJ' && echo "Looks like a JWT"
echo "<value>" | grep -E '^AKIA' && echo "Looks like an AWS access key"
echo "<value>" | grep -E '^sk_|^pk_' && echo "Looks like a Stripe-style API key"

# Test against enumerated services broadly, not just the assumed target
curl -s -u "<user>:<pass>" http://target/api/
ssh <user>@target
mysql -h target -u <user> -p"<pass>"
```

---

### Artifact Handoff Branch — Encoded/Encrypted Blob

#### Identification Signals
- Extracted data is clearly non-plaintext but doesn't match a recognizable file signature.

#### Ordered Investigative Questions
1. Does the blob match a known encoding pattern (base64, hex, base32) checkable before assuming encryption?
2. If encrypted, is there a key/passphrase artifact from elsewhere in the chain that hasn't been tried yet?
3. Does the blob's length or character set suggest a specific cipher family (fixed-length suggests a hash or block cipher output; readable-but-scrambled suggests a classical cipher)?

**Tool-and-Command Cheatsheet**

```bash
# Encoding identification chain
echo "<blob>" | base64 -d 2>/dev/null | file -
echo "<blob>" | xxd -r -p 2>/dev/null | file -

# If a key artifact exists from earlier, try it directly
openssl enc -aes-256-cbc -d -in blob.bin -k "<found_key>" -out decoded.bin
echo "<blob>" | openssl enc -base64 -d -aes-256-cbc -k "<found_key>"
```

---

### Artifact Handoff Branch — File with Suspected Embedded Data

#### Identification Signals
- A file (image, audio, document) was provided or extracted and its size/entropy suggests hidden content beyond its visible payload.

#### Ordered Investigative Questions
1. Does the file's entropy profile suggest embedded compressed/encrypted data (see Steganography category triage for detailed entropy analysis)?
2. Does a password/passphrase artifact from earlier in the chain apply to a stego-extraction tool's password parameter?
3. Is the file itself a container format (zip-based) worth checking for appended or embedded data before deep stego analysis?

**Tool-and-Command Cheatsheet**

```bash
# Quick triage before full stego workup
binwalk file.jpg
steghide info file.jpg
# If a passphrase artifact exists from earlier stages:
steghide extract -sf file.jpg -p "<found_passphrase>"
```

---

### Getting Unstuck — Pivot Checklist

- [ ] Re-read every artifact log entry marked "unused" — chains frequently require an artifact found early to be applied several stages later, well after its original context has faded from memory.
- [ ] If a stage's output fails to advance the chain, re-verify it wasn't corrupted or truncated during extraction (re-extract cleanly rather than assuming the technique itself was wrong).
- [ ] Check whether two "dead end" artifacts from different categories are actually meant to be combined (a key from Stego applied to a blob from Forensics) rather than each being a separate dead end.
- [ ] If completely stuck, re-map the challenge's stated point value or category tags — a high point value or multi-category tag is a strong external signal that chaining is expected.
- [ ] Revisit the earliest stage of the chain for a detail dismissed as irrelevant — chained challenges sometimes plant a clue for stage four inside stage one's artifact.
- [ ] Time-box each individual stage; if a single stage consumes a disproportionate share of the clock, step back and confirm you're not over-solving a stage that only needed a partial/rough output to proceed.

---

### Reference Diagram — Cross-Category Chain Example (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 320">
  <text x="380" y="30" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a1a">Cross-Category Chain Example (svg_diagram)</text>

  <rect x="20" y="80" width="140" height="55" rx="6" fill="#e8f0fe" stroke="#3b5bdb" stroke-width="1.5" />
  <text x="90" y="103" text-anchor="middle" font-size="12" fill="#1a1a1a">Stego</text>
  <text x="90" y="120" text-anchor="middle" font-size="10" fill="#1a1a1a">LSB extract → key</text>

  <line x1="160" y1="107" x2="210" y2="107" stroke="#555" stroke-width="1.5" marker-end="url(#arrow6)" />

  <rect x="210" y="80" width="140" height="55" rx="6" fill="#d3f9d8" stroke="#2f9e44" stroke-width="1.5" />
  <text x="280" y="103" text-anchor="middle" font-size="12" fill="#1a1a1a">Crypto</text>
  <text x="280" y="120" text-anchor="middle" font-size="10" fill="#1a1a1a">decrypt → creds</text>

  <line x1="350" y1="107" x2="400" y2="107" stroke="#555" stroke-width="1.5" marker-end="url(#arrow6)" />

  <rect x="400" y="80" width="140" height="55" rx="6" fill="#fff3bf" stroke="#e8a33d" stroke-width="1.5" />
  <text x="470" y="103" text-anchor="middle" font-size="12" fill="#1a1a1a">Web Exploitation</text>
  <text x="470" y="120" text-anchor="middle" font-size="10" fill="#1a1a1a">login → API token</text>

  <line x1="540" y1="107" x2="590" y2="107" stroke="#555" stroke-width="1.5" marker-end="url(#arrow6)" />

  <rect x="590" y="80" width="140" height="55" rx="6" fill="#f3d9fa" stroke="#9c36b5" stroke-width="1.5" />
  <text x="660" y="103" text-anchor="middle" font-size="12" fill="#1a1a1a">Machine Exploit</text>
  <text x="660" y="120" text-anchor="middle" font-size="10" fill="#1a1a1a">privesc → flag</text>

  <line x1="90" y1="135" x2="90" y2="180" stroke="#555" stroke-width="1" stroke-dasharray="4,3" />
  <text x="90" y="200" text-anchor="middle" font-size="10" fill="#666">artifact log entry:</text>
  <text x="90" y="215" text-anchor="middle" font-size="10" fill="#666">"key" - consumed by Crypto</text>

  <line x1="280" y1="135" x2="280" y2="180" stroke="#555" stroke-width="1" stroke-dasharray="4,3" />
  <text x="280" y="200" text-anchor="middle" font-size="10" fill="#666">artifact log entry:</text>
  <text x="280" y="215" text-anchor="middle" font-size="10" fill="#666">"creds" - consumed by Web</text>

  <line x1="470" y1="135" x2="470" y2="180" stroke="#555" stroke-width="1" stroke-dasharray="4,3" />
  <text x="470" y="200" text-anchor="middle" font-size="10" fill="#666">artifact log entry:</text>
  <text x="470" y="215" text-anchor="middle" font-size="10" fill="#666">"token" - consumed by Machine</text>

  </svg>

---

### Related Topics
- Forensics — File Carving and Recovery
- Cryptography — Encoding Chain Identification
- Steganography — Image LSB and Hidden Data Detection
- Web Exploitation — API and GraphQL Endpoint Abuse
- Machine/System Exploitation — Credential Harvesting on Compromised Hosts