## Wayback Machine and Web Archive Investigation (svg_diagram)

### Underlying Concept

Web archiving works by periodically crawling and storing snapshots of web pages, preserving HTML, linked assets, and sometimes headers at the time of capture. This creates a time-series of a resource's state, which is useful because live web content is mutable — pages get edited, deleted, or taken down, but archived copies persist independently of the origin server. Investigation using archives is fundamentally a diffing problem: comparing snapshots across time to recover information the current live version no longer exposes, or to establish when specific content existed.

In CTF/OSINT contexts, this applies whenever a challenge references a URL, domain, or piece of web content that may have changed or been removed, and the flag or clue depends on historical state.

### What the Challenge Looks Like

- A URL or domain given as a clue, where the live page no longer contains relevant content
- A prompt referencing "an old version of this site" or "this page used to say"
- A challenge requiring proof that specific content existed at a specific time
- Deleted social media posts, GitHub repositories, or forum threads referenced obliquely

### Recognition Signals

- Domain or URL provided with no corresponding content on the live site
- Challenge text uses past tense ("this page previously contained...")
- 404 or redirect on the direct URL, suggesting the target has moved or been removed
- References to specific dates or version numbers of a resource

### Core Tools and Techniques

**Wayback Machine (web.archive.org)**

```
https://web.archive.org/web/*/example.com
```

- The `*` wildcard in the timestamp position returns a calendar view of all captures for that URL [Unverified — based on documented Wayback Machine URL syntax, not independently re-confirmed here]
- Specific snapshot retrieval uses a 14-digit timestamp format: `YYYYMMDDhhmmss`

```
https://web.archive.org/web/20200101000000/example.com
```

- This requests the snapshot closest to the given timestamp; the Wayback Machine will redirect to the nearest actual capture if an exact match does not exist [Unverified]

**CDX API (programmatic snapshot listing)**

```bash
curl "http://web.archive.org/cdx/search/cdx?url=example.com&output=json"
```

- `url=` specifies the target domain or path
- `output=json` returns structured results instead of plain text, easier to parse in scripts
- Additional parameters like `matchType=domain` or `matchType=prefix` broaden the query to subdomains or path prefixes [Unverified — parameter behavior should be checked against current API documentation rather than assumed]
- Useful for bulk-scanning many snapshots without manually paging through the calendar UI

**Wayback Machine Downloader / wayback-machine-downloader tools**

- Command-line utilities exist to bulk-download all archived versions of a site for offline analysis [Unverified — specific tool names and current functionality change over time]
- Useful when a challenge requires searching across many snapshots for a specific string or file

**Other Archive Services**

- Archive.today (archive.ph / archive.is) — user-submitted, on-demand snapshots, often used for pages Wayback Machine has not captured
- Common Crawl — large-scale web crawl dataset, useful for bulk historical analysis rather than single-page lookups
- Google Cache — historically available but largely deprecated as a standalone feature [Unverified — current availability should be checked directly rather than assumed]

### Why It Works (Low-Level Reasoning)

Archive crawlers operate independently of the origin server's access controls once content has been publicly served — a page fetched by a crawler bot before removal exists as a static, stored copy regardless of later changes to the live server. This is analogous to a filesystem snapshot: the archive is a point-in-time copy decoupled from the live, mutable "filesystem" (the current website). Because HTTP is stateless and crawlers do not require authentication for public pages, any publicly accessible page at crawl time can, in principle, be captured [Inference — dependent on crawler visit timing and site robots.txt configuration, not guaranteed for every page].

`robots.txt` directives can influence whether a crawler indexes a site at all, and some sites have historically been excluded from archiving as a result [Unverified — policy enforcement around robots.txt for archival crawlers has changed over time and should be checked against current documentation].

### Worked Example Pattern

1. Take the target URL provided in the challenge
2. Query the CDX API to list all available snapshots and their timestamps

```bash
   curl "http://web.archive.org/cdx/search/cdx?url=target.com&output=json&limit=50"
```

3. Identify snapshots before and after a suspected change (e.g., before a flag was removed)
4. Retrieve each candidate snapshot directly via its timestamped URL
5. Diff the HTML source between snapshots (`diff` command or manual comparison) to locate the specific change

```bash
   diff snapshot_old.html snapshot_new.html
```

6. Extract the flag or clue from the differing content
7. If the direct page is not archived, check archive.today and Common Crawl as alternate sources

### Common Pitfalls

- Assuming a page was never archived just because the default Wayback calendar view shows no results — checking the CDX API directly can surface captures not shown in the UI [Inference]
- Treating a single snapshot as authoritative without checking surrounding timestamps for a more complete picture of changes
- Forgetting that archived pages may reference archived-but-broken assets (images, scripts) hosted at different snapshot times, causing rendering inconsistencies unrelated to the actual content sought

**Related Topics**

- OSINT — deleted content recovery via cache and archive cross-referencing
- OSINT — domain and WHOIS history investigation
- OSINT — social media archival and deleted post recovery
- Forensics — file metadata and timestamp correlation
- Miscellaneous — scripting bulk data retrieval and diffing workflows

I cannot verify the exact current behavior, parameters, or availability of the specific third-party tools and API endpoints referenced above, since I did not query live documentation or test them in this session. This entire response should be treated as [Unverified] except where general web-archiving principles are stated as [Inference].