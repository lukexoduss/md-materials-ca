## Social Media Footprint Tracing

### Overview and Triage Priority

Social media footprint tracing challenges provide a starting anchor — a username, email, real name, phone number, or a single profile — and require building out a broader picture of the target's online presence to find a hidden flag, answer a specific fact, or identify a linked account. Triage priority is establishing the strongest unique identifier first (the one least likely to be shared by coincidence) and pivoting outward from there, since starting from a weak/common identifier (a first name alone) produces unmanageable noise.

**Key Points**
- Username correlation across platforms is usually the fastest pivot — people reuse handles far more than they reuse profile photos or bios.
- Treat every discovered data point as a new pivot candidate, not just supporting evidence — an email found on one platform becomes the next platform's search input.
- Respect platform terms of service and avoid any technique that crosses into account compromise, harassment-enabling, or stalking-facilitating territory — CTF footprint challenges are designed around publicly available information only.

---

### Artifact Identification — Classifying the Starting Anchor

**Ordered Investigative Questions**
1. What type of identifier do you have — username/handle, email address, phone number, real name, or an image?
2. Is the identifier unique/uncommon enough for direct search, or does it require narrowing with additional context first?
3. Does the starting platform's profile reveal any secondary identifiers (linked accounts, bio text, website links) that provide an immediate pivot?
4. Is there a consistent username pattern (same handle, or a predictable variation) likely reused across platforms?
5. Does the challenge context suggest a specific platform ecosystem to prioritize (gaming platforms, professional networks, developer platforms)?

**Tool-and-Command Cheatsheet**

```bash
# Username enumeration across platforms
sherlock <username>
python3 maigret.py <username> --html

# Email-based breach/registration correlation
holehe <email>

# Manual direct search patterns (search engine, not scripted)
# site:github.com "<username>"
# site:linkedin.com "<full name>"
# "<email>" -site:excludeddomain.com

# Reverse search a profile photo (see also OSINT reverse image search practices)
# manual upload to reverse image search engines
```

**Common Red Herrings**
- A username that returns "taken" on a platform via Sherlock/Maigret doesn't guarantee it's the *same* person — common short handles collide by chance; always visually/contextually confirm the profile content matches other known facts about the target before treating a hit as confirmed.
- Bio text or profile links that look auto-generated (default platform placeholder text) can be mistaken for genuine personal disclosure — compare against the platform's known default/template bio format before treating it as a real clue.

---

### Decision Tree — Pivot Strategy by Starting Point

```mermaid
flowchart TD
    A[Starting identifier acquired] --> B{Type of identifier?}
    B -- Username/handle --> C[Cross-platform username enumeration branch]
    B -- Email address --> D[Email correlation branch]
    B -- Real name --> E[Name-based narrowing branch]
    B -- Profile image --> F[Reverse image + visual correlation branch]
    C --> G{Consistent hits across platforms?}
    G -- Yes --> H[Build profile map, extract secondary identifiers]
    G -- No --> I[Try common handle variations - numbers, underscores, platform-specific formatting]
    D --> J{Email registered on breach/service lookup?}
    J -- Yes --> H
    J -- No --> K[Try email as username directly, or local-part as handle]
    E --> L{Name common or unique?}
    L -- Unique --> H
    L -- Common --> M[Add narrowing context - location, employer, interest from challenge brief]
    F --> N{Reverse search yields matches?}
    N -- Yes --> H
    N -- No --> O[Manual visual feature correlation across candidate profiles]
```

---

### Cross-Platform Username Enumeration Branch

#### Identification Signals
- A single confirmed username/handle from one platform, with the hypothesis that it's reused elsewhere.

#### Ordered Investigative Questions
1. Does the exact handle exist on other major platforms (GitHub, Reddit, Twitter/X, Instagram, forums)?
2. If the exact handle is taken by an unrelated account, does a predictable variation (added numbers, underscores, platform-specific suffixes) match?
3. Do platform-specific profile details (join date, activity pattern, linked content) corroborate that multiple hits belong to the same person?

**Tool-and-Command Cheatsheet**

```bash
# Broad automated sweep
sherlock <username> --print-found
maigret <username> --html --pdf

# Manual variation testing
for suffix in "" "1" "01" "_official" "dev" "_"; do
  echo "Checking: <username>${suffix}"
done

# GitHub-specific deep dive (often reveals real name, email in commit history)
curl -s https://api.github.com/users/<username> | jq '.name, .email, .bio, .blog'
curl -s https://api.github.com/users/<username>/events/public | jq '.[].repo.name'
```

**Common Red Herrings**
- GitHub commit author emails can be a noreply/privacy-protected address (`username@users.noreply.github.com`) — don't assume this is a dead end; check individual repo commits for older commits made before the privacy feature was enabled, which sometimes retain a real email address.

---

### Email Correlation Branch

#### Identification Signals
- A confirmed email address, potentially requiring correlation to find associated accounts or a real identity.

#### Ordered Investigative Questions
1. Is the email registered on any service that publicly confirms registration status (password reset "account exists" style checks, used carefully and only where explicitly permitted by challenge scope)?
2. Does the email's local-part (before the `@`) match or resemble a username pattern found elsewhere?
3. Does the domain of the email (if not a major provider) itself reveal an organization or personal website worth investigating?

**Tool-and-Command Cheatsheet**

```bash
# Breach/registration correlation
holehe <email>

# Domain-level investigation if custom domain
whois <domain>
dig <domain> ANY

# Local-part as pivot username
echo "<email>" | cut -d'@' -f1
```

**Common Red Herrings**
- A "yes this email is registered" result from an account-existence check is not proof of platform activity or that the account belongs to the specific target of the challenge if the email itself is a common personal address shared incidentally — corroborate with content, not registration status alone.

---

### Name-Based Narrowing Branch

#### Identification Signals
- Only a real name is available, requiring additional context from the challenge brief to narrow search results to a manageable set.

#### Ordered Investigative Questions
1. What additional context does the challenge provide (location, employer, school, hobby, event) to combine with the name search?
2. Does combining the name with a narrowing term in search operators reduce results to a small, reviewable set?
3. Does a professional network profile (if found) reveal a linked personal handle or portfolio site?

**Tool-and-Command Cheatsheet**

```bash
# Search operator combinations (manual, via browser)
# "<full name>" "<employer or location from brief>"
# "<full name>" site:linkedin.com
# "<full name>" filetype:pdf  (resumes, papers, conference bios)
```

**Common Red Herrings**
- A common name combined with a broad narrowing term (a large city, a common employer) still yields dozens of plausible matches — push for the most specific available narrowing term in the challenge brief (a niche hobby, an uncommon school, an exact job title) rather than settling for the first plausible-looking match.

---

### Reverse Image and Visual Correlation Branch

#### Identification Signals
- A profile photo or personal image is available as the starting anchor, with no useful text-based identifier yet.

#### Ordered Investigative Questions
1. Does reverse image search return the same photo used on other platforms under a different or matching username?
2. Are there distinguishing visual features (background details, accessories, tattoos, consistent editing style/filter) usable to manually correlate profiles even without an exact reverse-search hit?
3. Does EXIF/metadata on the source image file (if downloadable, not just viewable) provide a device or location clue (cross-reference with the Metadata Forensics triage path)?

**Tool-and-Command Cheatsheet**

```bash
# Metadata check on the source image if a file is obtainable
exiftool profile_photo.jpg

# Reverse image search - manual, via browser upload to search engines
# (no reliable unauthenticated CLI equivalent for most engines)
```

**Common Red Herrings**
- Profile photos are frequently stock images, filtered/cropped variants, or AI-generated avatars in CTF-constructed personas — a failed reverse-image match doesn't mean the investigation is stuck, it may mean the photo itself isn't a useful anchor and effort should shift to text-based identifiers instead.

---

### Getting Unstuck — Pivot Checklist

- [ ] Re-check every discovered profile's bio, pinned content, and linked "website" field — these are the most commonly overlooked secondary pivot points.
- [ ] Try the identifier with common leetspeak or number substitutions (`o`→`0`, appended birth year) if direct matches fail.
- [ ] Check platform-specific archived/cached versions of profiles (search engine cache, Wayback Machine) if a profile appears to have been deleted or altered.
- [ ] Cross-reference activity timestamps across platforms — consistent posting-time patterns can help confirm or refute that two accounts belong to the same person.
- [ ] Revisit the original challenge brief for a narrowing detail that was set aside early on but becomes relevant once initial broad searches stall.
- [ ] If a professional network profile is found but locked/limited, check for a cached or export version, or a personal portfolio site linked from it instead.

---

### Related Topics
- OSINT — Image Geolocation from Visual Clues
- OSINT — Metadata Forensics for Provenance
- OSINT — Reverse Image Search Strategy
- Forensics — Metadata Extraction and Analysis
- Cryptography — Encoding Chain Identification (for obfuscated usernames/handles sometimes encountered mid-trace)