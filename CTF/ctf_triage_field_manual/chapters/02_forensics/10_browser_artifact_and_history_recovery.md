## Browser Artifact and History Recovery

### Overview

Browser artifact challenges reconstruct a user's web activity from local storage databases rather than live network capture — history, downloads, cached page content, cookies, autofill data, and session/local storage. Chromium and Firefox use fundamentally different storage engines (SQLite variants with different schemas), and the flag typically sits in a deleted-but-recoverable SQLite record, a cached resource that was never re-requested, or a browser extension's local storage.

### File/Artifact Identification

**Key Points**
- Both major browser families store most metadata in SQLite databases — identification means locating the right file and confirming schema, not decoding a proprietary binary format.
- Cache storage differs sharply: Chromium uses a custom block-file cache format; Firefox uses `cache2` with per-entry files.

**Location / signature table**

| Browser | Artifact | Path (typical) | Format |
|---|---|---|---|
| Chrome/Chromium | History, Downloads | `.../Default/History` | SQLite3 |
| Chrome/Chromium | Cookies | `.../Default/Cookies` | SQLite3 |
| Chrome/Chromium | Login data | `.../Default/Login Data` | SQLite3 |
| Chrome/Chromium | Cache | `.../Default/Cache/Cache_Data/` | Custom block-file format |
| Chrome/Chromium | Local Storage | `.../Default/Local Storage/leveldb/` | LevelDB |
| Chrome/Chromium | Session data | `.../Default/Sessions/` | SNSS binary |
| Firefox | History/Bookmarks | `places.sqlite` | SQLite3 |
| Firefox | Cookies | `cookies.sqlite` | SQLite3 |
| Firefox | Cache | `cache2/entries/` | Per-file, hashed filenames |
| Firefox | Local Storage | `storage/default/.../ls/` | SQLite3 (`data.sqlite`) or LevelDB depending on version |
| Firefox | Form history | `formhistory.sqlite` | SQLite3 |

**Command cheatsheet**
```bash
file History Cookies places.sqlite
sqlite3 History ".tables"                 # confirm expected schema
sqlite3 places.sqlite ".schema moz_places"
find . -iname "*.sqlite" -o -iname "History" -o -iname "Cookies"
```

### Decision Tree

```mermaid
flowchart TD
    A[Browser profile directory provided] --> B{Chromium-based or Firefox-based structure?}
    B -- History/Cookies files, no .sqlite ext --> C[Chromium family]
    B -- places.sqlite/cookies.sqlite present --> D[Firefox family]

    C --> E{Is History file locked/in-use error from sqlite3?}
    E -- Yes --> F[Copy file first: browser holds exclusive lock while running]
    E -- No --> G[Query urls/downloads/visits tables directly]

    D --> H{places.sqlite opens cleanly?}
    H -- Yes --> I[Query moz_places/moz_historyvisits/moz_bookmarks]
    H -- No, locked or corrupt --> J{-wal or -shm files present alongside?}
    J -- Yes --> K[WAL not yet checkpointed: merge with sqlite3 or copy all 3 files together]
    J -- No --> L[Attempt SQLite repair / manual page carving]

    F --> G
    G --> M{Target data in visible/undeleted rows?}
    I --> M
    K --> M

    M -- Yes --> N[Direct query sufficient]
    M -- No, suspect deleted rows --> O[Carve SQLite free pages / WAL history for deleted records]

    O --> P{Cache directory also relevant?}
    N --> P
    P -- Yes --> Q[Extract cached resource by URL hash/key]
    P -- No --> R[Check Local Storage / IndexedDB for app-level persisted data]
```

### Investigative Question Sequence

1. **Chromium-family or Firefox-family profile structure?** — Determines schema/table names for every subsequent query; the two are not interchangeable.
2. **Is the database file locked or does it open cleanly with `sqlite3`?** — Live-copied profiles (browser was running during acquisition) commonly have exclusive locks or pending WAL data.
3. **Do `-wal`/`-shm` sidecar files exist next to the main database?** — Recent writes may live only in the WAL file until checkpointed; querying the main `.sqlite`/`History` file alone can miss the most recent (often most relevant) records.
4. **Does the visible history/download table already contain the target evidence?** — Check the obvious path before assuming deletion/carving is needed.
5. **If records appear deleted, does the SQLite file's unallocated page space still hold the row?** — SQLite doesn't always immediately overwrite deleted row data, similar to filesystem slack space.
6. **Is the resource of interest cached locally, independent of history?** — A page can be cached even if its history entry was cleared, or vice versa.
7. **Does a browser extension's local storage or IndexedDB hold relevant application data?** — Increasingly common for challenges involving web-app-like extensions rather than plain page browsing.

### Tool-and-Command Cheatsheet

**Key Points**

*Chromium History/Downloads/Cookies*
```bash
cp History History_copy                          # always copy before querying (avoid lock issues)
sqlite3 History_copy "SELECT url, title, datetime(last_visit_time/1000000-11644473600,'unixepoch') FROM urls ORDER BY last_visit_time DESC;"
sqlite3 History_copy "SELECT * FROM downloads;"
sqlite3 Cookies_copy "SELECT host_key, name, value FROM cookies;"    # value often encrypted on modern Chrome
sqlite3 "Login Data_copy" "SELECT origin_url, username_value FROM logins;"
```
Chromium timestamps are **WebKit/Chrome epoch**: microseconds since 1601-01-01 — subtract `11644473600` after converting to seconds, as shown above.

*Firefox places/cookies/forms*
```bash
cp places.sqlite places_copy.sqlite
sqlite3 places_copy.sqlite "SELECT url, title, datetime(last_visit_date/1000000,'unixepoch') FROM moz_places;"
sqlite3 places_copy.sqlite "SELECT * FROM moz_historyvisits ORDER BY visit_date DESC;"
sqlite3 cookies_copy.sqlite "SELECT host, name, value FROM moz_cookies;"
sqlite3 formhistory_copy.sqlite "SELECT fieldname, value FROM moz_formhistory;"
```
Firefox `last_visit_date` is **microseconds since Unix epoch** — no offset needed, unlike Chrome.

*WAL/deleted record recovery*
```bash
# If -wal file present, ensure it's included so sqlite3 auto-merges on open
ls History History-wal History-shm            # Chromium naming
ls places.sqlite places.sqlite-wal places.sqlite-shm   # Firefox naming
sqlite3 History_copy "PRAGMA wal_checkpoint(FULL);"    # force merge WAL into main file

# Recover deleted rows from SQLite free pages
strings History | grep -i "http"                # brute string search, catches unindexed deleted URLs
sqlparse/sqlite_dissect (Python library)         # structured deleted-record recovery
python3 -c "
from sqlite_dissect.interface import carve_freelist_pages
# library-specific usage - carves unallocated/freelist pages for recoverable records
"
```

*Cache extraction*
```bash
# Chromium cache (block-file format) - use dedicated parser
hindsight.py -i /path/to/profile -o output/    # comprehensive Chrome forensics tool, history+cache+downloads combined
chromagnon (alternative all-in-one Chrome parser)

# Firefox cache2 - files named by SHA1 hash of cache key, semi-readable directly
find cache2/entries -type f -exec file {} \;
python3 -c "
# cache2 entries have a binary header followed by raw content; simplest is often direct extraction of trailing bytes
data = open('cache2/entries/<hash>','rb').read()
"
```

*Local Storage / IndexedDB*
```bash
# Chromium LevelDB-based Local Storage
python3 -c "
import plyvel
db = plyvel.DB('Default/Local Storage/leveldb/', create_if_missing=False)
for key, value in db:
    print(key, value)
"
strings Default/Local\ Storage/leveldb/*.ldb | grep -i "flag"   # quick brute alternative

# Firefox Local Storage (SQLite in newer versions)
sqlite3 storage/default/*/ls/data.sqlite "SELECT * FROM data;"
```

### Timestamp Epoch Conversion Branch

**Key Points**
- Getting the epoch wrong silently produces plausible-but-wrong dates rather than an obvious error — always verify against a known reference event in the challenge narrative.

```mermaid
flowchart TD
    A[Raw timestamp integer extracted] --> B{Which browser/table is it from?}
    B -- Chrome urls.last_visit_time --> C[WebKit epoch: microseconds since 1601-01-01, subtract 11644473600 after /1000000]
    B -- Chrome downloads.start_time --> C
    B -- Firefox moz_places.last_visit_date --> D[Unix epoch: microseconds since 1970-01-01, just /1000000]
    B -- Firefox moz_cookies.creationTime --> D
    B -- Cookie expiry fields --unclear source --> E[Verify: could be seconds OR microseconds - sanity check against present-day date]
```

```bash
# Sanity-check conversion both ways when epoch type is uncertain
python3 -c "
import datetime
raw = 13350000000000000
print('If WebKit:', datetime.datetime(1601,1,1) + datetime.timedelta(microseconds=raw))
print('If Unix us:', datetime.datetime(1970,1,1) + datetime.timedelta(microseconds=raw))
"
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Querying a locked database in place**: opening `History` or `places.sqlite` directly while the browser (or an emulated live environment) still holds it open causes lock errors or silently stale reads — always copy first.
- **Forgetting the WAL file entirely**: if only the main `.sqlite`/`History` file is provided/copied without its `-wal` sidecar, the most recent activity (often exactly what a challenge wants) is invisibly missing rather than erroring out.
- **Mixing up epoch formats between browsers**: applying Chrome's WebKit-epoch conversion to a Firefox timestamp (or vice versa) produces a *plausible-looking but wrong* date rather than an obvious failure — always confirm which browser/table you're converting for.
- **Assuming cookie `value` fields are plaintext**: modern Chrome encrypts cookie values at rest using OS-level keys (DPAPI on Windows, Keychain on macOS) — a raw SQLite query returning binary garbage for `value` is expected behavior, not corruption, and needs OS-specific decryption, not a different query.
- **Overlooking `Sessions`/session-restore data**: Chromium's SNSS session files can contain tab URLs and even form data from a crashed/closed session that never made it into permanent history.
- **Treating cache misses as dead ends**: a resource not found in cache may still be reconstructable from Local Storage, IndexedDB, or Service Worker cache storage (`Service Worker/CacheStorage/`) if the site is a modern web app.
- **Ignoring extension-specific storage**: browser extensions each get their own Local Storage/IndexedDB partition under a unique extension ID directory — easy to miss if only the main profile's storage is checked.

### Getting Unstuck Checklist

- Always run `PRAGMA wal_checkpoint(FULL);` (or ensure `-wal`/`-shm` files are present) before concluding a query result is complete.
- Try `strings` across the raw database file directly, ignoring schema entirely — deleted rows not yet vacuumed often still appear as readable text fragments even when SQL queries against the live schema don't return them.
- Run a comprehensive parser (`hindsight.py` for Chrome-family, or manually cross-reference `places.sqlite` + `cookies.sqlite` + `formhistory.sqlite` together for Firefox) rather than querying one table in isolation — cross-table correlation (e.g., a download tied to a specific visit) often resolves ambiguity.
- If timestamps look implausible (far future/past), first suspect an epoch-conversion mismatch before suspecting data corruption.
- Check for multiple browser profiles (`Default`, `Profile 1`, `Profile 2` for Chrome; multiple `.default-release` folders for Firefox) — evidence may be split across or hidden in a non-default profile.
- Extract and inspect the Cache directory even if history looks complete — cached resource bodies can contain content (e.g., an API response) that never appears in the history/URL tables at all.
- For encrypted cookie/password values, check whether the challenge provides the OS key material (DPAPI blob, Keychain export) separately — decryption is often a distinct, intentional sub-step rather than a dead end.

**Related Topics**
- Forensics — Filesystem Timeline and Journal Analysis
- Forensics — Memory Dump (RAM) Analysis
- Network — PCAP Protocol Reconstruction (correlating browser activity with captured traffic)
- Web Exploitation — Client-Side Storage Exploitation (LocalStorage/IndexedDB abuse)
- OSINT — Social-Footprint Tracing