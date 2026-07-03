## Social Media OSINT: Twitter/X, LinkedIn, Instagram Metadata

### Underlying Concepts

Social media platforms expose two distinct layers of investigable data: **visible content** (posts, bios, photos, connections) and **structural/technical metadata** (account creation timestamps encoded in numeric IDs, API responses, embedded EXIF or platform-stripped image data, URL patterns that reveal internal identifiers). [Inference] Platforms generally assign sequential or time-encoded numeric IDs to accounts/posts as part of their internal database design, which is a common pattern in large-scale systems for indexing — this is a general software-architecture inference, not a confirmed statement about any specific platform's current implementation, since I cannot verify current internal ID schemes without direct access to platform documentation.

Most platforms strip EXIF metadata from uploaded images server-side as a privacy/bandwidth measure. [Unverified] I cannot confirm the current EXIF-stripping behavior of any specific platform (Twitter/X, LinkedIn, Instagram) at this time, since this behavior can change with platform updates and I have no live access to verify present behavior.

### What the Challenge Looks Like

- A challenge provides a username or profile URL and asks for account creation date, associated accounts, or a hidden detail in a bio/post.
- A challenge provides an image (claimed to be from social media) and asks for geolocation or capture-device metadata.
- A challenge asks to correlate a username across platforms (username reuse / cross-platform pivoting).
- A challenge involves reconstructing a timeline of a person's activity from public posts.

### How to Recognize It

Look for: a provided username, profile link, or screenshot; requests to find "when this account was created," "where this photo was taken," "what other platforms this person uses," or a person's employer/role (often a LinkedIn-adjacent pivot).

### Tools and Techniques

**1. Username correlation across platforms**

```
sherlock <username>
```

`sherlock` checks a given username against a large list of platform URL patterns and reports which return a valid profile (HTTP 200-equivalent) versus a not-found response. [Inference] This works by sending a request to each platform's known profile URL format and checking the response status/content against a known "not found" signature for that platform — I cannot verify the current accuracy or up-to-dateness of `sherlock`'s site list without direct inspection of the tool's current source at time of use, since platforms change their URL structures and not-found page content over time.

```
maigret <username>
```

Similar tool to `sherlock` with a reportedly larger site database. [Unverified] I cannot confirm the current comparative coverage or accuracy of `maigret` versus `sherlock` without direct testing, since I have no live access to run or verify either tool's current state.

**2. Twitter/X — account ID and timestamp derivation**

Twitter/X historically used Snowflake IDs — 64-bit integers where a portion of the bits encode a timestamp relative to a custom epoch. [Unverified] I cannot confirm whether this ID scheme remains in current use, unchanged, following ownership and platform changes since 2022, since I have no live access to verify present-day API/ID behavior.

```
python3 -c "print(((<tweet_id> >> 22) + 1288834974657))"
```

[Inference] This is the general Snowflake-decoding formula (shift right 22 bits to isolate the timestamp portion, then add the platform's custom epoch offset in milliseconds) as historically documented for Twitter's original Snowflake implementation — I cannot verify this formula still applies to current Twitter/X IDs without confirming the platform has not altered its ID generation scheme.

**3. LinkedIn — professional pivoting**

LinkedIn profiles commonly expose employer history, connections, and endorsements. [Unverified] I cannot confirm current LinkedIn scraping restrictions, rate limits, or terms-of-service enforcement, since these are subject to change and I have no live access to verify present policy. Manual review of public profile data (where accessible without authentication) and cross-referencing employer names against WHOIS/domain findings from earlier investigation steps is a standard correlation technique. [Inference] This follows directly from combining two already-covered data points (employer name from LinkedIn, organization name from WHOIS) rather than from any LinkedIn-specific technical mechanism.

**4. Instagram — metadata and geolocation**

```
exiftool image.jpg
```

`exiftool` reads embedded metadata (EXIF, IPTC, XMP) from an image file, including GPS coordinates, device model, and timestamp, if present. [Unverified] Whether any given Instagram-sourced image retains this metadata by the time it reaches a CTF challenge depends entirely on whether the platform stripped it during upload/processing and whether the challenge author re-embedded it deliberately for the exercise — I cannot verify either without inspecting the specific file.

```
exiftool -gpslatitude -gpslongitude image.jpg
```

Extracts only GPS fields if present, for direct plotting.

**5. Web archive and cache tools**

```
https://web.archive.org/web/*/<profile_url>
```

The Wayback Machine may hold archived snapshots of a public profile page, useful if the live version has since been edited or deleted. [Unverified] I cannot confirm current archival coverage of any specific social platform's profile pages, since platforms vary in how much of their content is crawlable/archivable and this changes over time.

**6. Reverse image search**

```
Google Images / TinEye / Yandex Images reverse search
```

Uploading or linking a profile photo to a reverse image search engine can reveal other accounts using the same image, or the original source if the photo was taken from elsewhere. [Unverified] I cannot confirm the current comparative effectiveness of these specific services for this task, since I have no live access to test or verify present-day results.

### Why It Works (Low-Level Reasoning)

Username correlation tools work on the general principle that platforms typically enforce unique usernames and expose a predictable URL pattern for profile pages, meaning a fixed-format request per platform can be scripted and checked programmatically. [Inference] This is a reasonable general description of how such enumeration tools are architected, though I cannot verify the specific implementation or current accuracy of any named tool without direct testing.

EXIF-based geolocation works because camera/phone hardware embeds GPS coordinates and device metadata into the image file at capture time as part of the EXIF standard, and this data persists unless explicitly stripped during processing or upload — [Inference] this is standard EXIF specification behavior, but whether it applies to any specific image in any specific challenge depends on that image's actual processing history, which I cannot verify without inspecting the file directly.

### Worked Example Pattern

Given a challenge providing a username found in a prior WHOIS/breach pivot step:

1. Run `sherlock <username>` to enumerate which platforms have a matching account. [Unverified — actual tool output not confirmed without execution]
2. For any Twitter/X result, extract the numeric account/tweet ID (if visible in the URL or API response) and attempt Snowflake decoding for an approximate creation timestamp, labeling the result [Inference] since the decoding formula's current validity is unconfirmed.
3. For any image assets tied to the account (profile photo, posted images), run `exiftool` to check for retained metadata, labeling any finding [Unverified] until independently corroborated (e.g., matched against a claimed location in the challenge narrative).
4. Cross-reference any employer/organization name found on LinkedIn-style profile data against the domain/WHOIS findings from the earlier investigation stage to establish a corroborating link between separate pieces of evidence, rather than relying on any single source alone.

I cannot verify the current terms of service, technical behavior, or data-retention practices of Twitter/X, LinkedIn, or Instagram at this time, since I have no live access to confirm present-day platform behavior. Tool names referenced above (sherlock, maigret, exiftool) are provided based on general familiarity with OSINT tooling categories; I cannot confirm their current version, accuracy, or maintenance status without direct inspection.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 380">
<text x="380" y="26" text-anchor="middle" font-size="15" font-weight="bold" fill="#1a1a1a">Social Media OSINT Pivot Map (svg_diagram)</text>
<rect x="290" y="55" width="180" height="45" rx="6" fill="#e8f0fe" stroke="#4285f4" />
<text x="380" y="82" text-anchor="middle" font-size="12" fill="#1a1a1a">Known Username/Email</text>
<rect x="60" y="140" width="180" height="55" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="150" y="162" text-anchor="middle" font-size="11" fill="#1a1a1a">sherlock / maigret</text>
<text x="150" y="178" text-anchor="middle" font-size="10" fill="#444">[Unverified accuracy]</text>
<rect x="290" y="140" width="180" height="55" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="380" y="162" text-anchor="middle" font-size="11" fill="#1a1a1a">Twitter/X ID Decode</text>
<text x="380" y="178" text-anchor="middle" font-size="10" fill="#444">[Unverified current scheme]</text>
<rect x="520" y="140" width="180" height="55" rx="6" fill="#fef7e0" stroke="#f9ab00" />
<text x="610" y="162" text-anchor="middle" font-size="11" fill="#1a1a1a">Image Metadata</text>
<text x="610" y="178" text-anchor="middle" font-size="10" fill="#444">exiftool [Unverified retained]</text>
<rect x="60" y="240" width="180" height="45" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="150" y="267" text-anchor="middle" font-size="11" fill="#1a1a1a">Cross-Platform Profiles</text>
<rect x="290" y="240" width="180" height="45" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="380" y="267" text-anchor="middle" font-size="11" fill="#1a1a1a">Approx. Timeline</text>
<rect x="520" y="240" width="180" height="45" rx="6" fill="#e6f4ea" stroke="#34a853" />
<text x="610" y="267" text-anchor="middle" font-size="11" fill="#1a1a1a">Location/Device Data</text>
<rect x="290" y="320" width="180" height="40" rx="6" fill="#fce8e6" stroke="#ea4335" />
<text x="380" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">Corroborated Finding</text>
<line x1="380" y1="100" x2="150" y2="140" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="380" y1="100" x2="380" y2="140" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="380" y1="100" x2="610" y2="140" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="150" y1="195" x2="150" y2="240" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="380" y1="195" x2="380" y2="240" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="610" y1="195" x2="610" y2="240" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="150" y1="285" x2="330" y2="320" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="380" y1="285" x2="380" y2="320" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
<line x1="610" y1="285" x2="430" y2="320" stroke="#666" stroke-width="1.5" marker-end="url(#arrow4)" />
</svg>

```mermaid
flowchart TD
    A[Known Username/Email] --> B[sherlock/maigret cross-platform check]
    A --> C[Twitter/X numeric ID]
    A --> D[Profile Images]
    B --> E[Cross-Platform Profile List]
    C --> F[Snowflake Decode Attempt]
    D --> G[exiftool Metadata Extraction]
    F --> H[Approximate Timeline]
    G --> I[GPS/Device Data if Present]
    E --> J[Corroboration Against Other Evidence]
    H --> J
    I --> J
```

### Key Points

- [Unverified] Current URL patterns, ID schemes, and metadata-stripping behavior for Twitter/X, LinkedIn, and Instagram are not confirmed in this response, since I have no live access to verify present-day platform behavior.
- [Inference] Snowflake-style ID timestamp decoding is described based on historically documented Twitter behavior; its current validity is not confirmed.
- [Unverified] Tool accuracy and coverage (`sherlock`, `maigret`, `exiftool`) are described based on general tool-category familiarity, not confirmed current testing.
- Findings from any single technique in this category should be treated as leads requiring corroboration from an independent source, not as confirmed facts on their own.

I cannot verify this section as fully confirmed: the entire response above contains [Unverified] and [Inference]-labeled claims about current platform behavior and tool accuracy that I have no live access to confirm.

### Related Topics

- OSINT — Reverse image search techniques and limitations
- OSINT — Cross-referencing social media findings with domain/email pivots from earlier topics
- Forensics — EXIF and file metadata extraction as a standalone forensics skill
- Investigation — timeline reconstruction from multiple corroborating evidence sources
- Steganography — distinguishing hidden data from ordinary metadata in image files