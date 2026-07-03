## Browser Artifact Analysis: History, Cookies, Cache

### Underlying Concept

Modern browsers persist nearly everything about a browsing session to disk in structured, queryable formats — primarily SQLite databases, with supplementary flat files for cache and session storage. This is a deliberate engineering choice: SQLite gives the browser fast indexed lookups (autocomplete, history search) without needing to parse plaintext files at startup. For a forensic investigator, this means the databases are self-describing (schema is inspectable) and directly queryable with standard SQL — no custom parser is strictly required, though purpose-built tools exist to save time and handle edge cases like write-ahead-log (WAL) files.

The forensic value comes from browsers logging both **what the user did** (history, downloads, form autofill) and **what the server sent back** (cookies, cached resources) — meaning browser artifacts can reveal both attacker reconnaissance behavior (if the browser belongs to the attacker) and evidence of session state or credentials (if the browser belongs to a compromised victim).

### What the Challenge Looks Like

- A copied browser profile directory (`~/.mozilla/firefox/<profile>/` or `~/.config/google-chrome/Default/`) provided as a zip or embedded in a disk image.
- A single extracted file — most often `places.sqlite` (Firefox history/bookmarks), `History` (Chrome, no extension), or `Cookies` — with a prompt like "what site did the attacker visit" or "recover the session token."
- A cache directory requiring extraction of a specific cached file (an image, a JS payload, an API response containing the flag).
- A challenge requiring correlation between cookie expiry/creation timestamps and other artifacts (e.g., syslog timestamps from earlier topics) to build a timeline.

### How to Recognize It

- Files or directories named `places.sqlite`, `History`, `Cookies`, `Cache`, `Cache2`, `Local Storage`, `Session Storage`, or a full browser profile folder structure.
- `file` identifies the artifact as `SQLite 3.x database` — this is the strongest single indicator, since both Chrome's `History` and Firefox's `places.sqlite` share this underlying format despite different filenames and schemas.
- Challenge description referencing "what did the user search for," "recover the cookie," "find the visited URL," or "extract the cached file."

### Firefox Artifact Structure

| File | Content |
|---|---|
| `places.sqlite` | Browsing history, bookmarks, visit counts and timestamps |
| `cookies.sqlite` | All stored cookies: name, value, domain, expiry, secure/httponly flags |
| `formhistory.sqlite` | Autofill data from form fields |
| `downloads.sqlite` (older) / integrated into `places.sqlite` (newer) | Download history and source URLs |
| `cache2/` | Cached resources, stored as individual files with internal binary headers, not human-readable filenames |
| `sessionstore.jsonlz4` | LZ4-compressed JSON snapshot of open tabs/windows at last save — reveals what was open, not just visited |

### Chrome/Chromium Artifact Structure

| File | Content |
|---|---|
| `History` | Combined visit history and download records |
| `Cookies` | Stored cookies (SQLite, same conceptual structure as Firefox's) |
| `Web Data` | Autofill and form data |
| `Login Data` | Saved credentials — encrypted, not plaintext (see below) |
| `Cache/` (or `Cache_Data/` in newer versions using the Simple Cache backend) | Cached resources with an internal index, not filesystem-visible filenames |
| `Sessions/` and `Current Session`/`Current Tabs` | Snapshot of tab/session state using a custom binary format (SNSS) |

### Technique: Querying History Databases

Both `places.sqlite` and Chrome's `History` are directly queryable with the `sqlite3` CLI, but the schema differs.

**Firefox** — the core table is `moz_places` (URLs and visit metadata) joined against `moz_historyvisits` (individual visit events):

```bash
sqlite3 places.sqlite "SELECT url, visit_count, datetime(last_visit_date/1000000,'unixepoch') FROM moz_places ORDER BY last_visit_date DESC LIMIT 50;"
```

`last_visit_date` is stored as microseconds since the Unix epoch (not seconds), so dividing by `1000000` before passing to `datetime(...,'unixepoch')` is required to get a correct human-readable timestamp — omitting this division produces a nonsensical date far in the future. `ORDER BY ... DESC LIMIT 50` surfaces the most recent 50 visited URLs, a reasonable starting point before narrowing with a `WHERE` clause.

**Chrome** — the core table is `urls`, joined against `visits` for per-visit timestamps:

```bash
sqlite3 History "SELECT url, visit_count, datetime(last_visit_time/1000000-11644473600,'unixepoch') FROM urls ORDER BY last_visit_time DESC LIMIT 50;"
```

Chrome uses the WebKit/Chrome epoch (microseconds since January 1, 1601, not 1970) for `last_visit_time`. The subtraction of `11644473600` converts from the 1601 epoch to the Unix 1970 epoch (the number of seconds between those two dates) before the division and `unixepoch` conversion — a detail specific to Chrome's timestamp format that trips up analysts unfamiliar with it. [Inference: this epoch-offset constant is a widely documented Chrome/WebKit timestamp convention; I have not independently verified it against a live artifact in this conversation, since none has been provided.]

If the `History` file is locked (Chrome holds an exclusive lock while running, and a copied file may retain associated `-wal`/`-shm` sidecar files that must be merged), copy all three files (`History`, `History-wal`, `History-shm`) together and query the base file — SQLite will automatically incorporate the write-ahead log content if present in the same directory. Omitting the `-wal` file can silently produce stale results, since recent writes may exist only in the WAL and not yet be checkpointed into the main database file.

### Technique: Cookie Extraction

```bash
sqlite3 cookies.sqlite "SELECT host, name, value, datetime(expiry,'unixepoch') FROM moz_cookies;"
```

Firefox stores `expiry` as standard Unix seconds (unlike `last_visit_date`), so no division is needed here — a common source of error is applying the same microsecond-division logic used for history timestamps to cookie timestamps, which use a different unit. [Inference: based on documented Firefox cookie schema conventions; verify field units against the actual schema of the artifact in question using `.schema moz_cookies` before trusting output at face value.]

```bash
sqlite3 Cookies "SELECT host_key, name, encrypted_value, datetime(expires_utc/1000000-11644473600,'unixepoch') FROM cookies;"
```

Chrome's `Cookies` table uses the same 1601-epoch convention as `History`. Critically, Chrome's `encrypted_value` column is **not plaintext** — it's encrypted using a key derived from OS-level credential storage (DPAPI on Windows, Keychain on macOS, or a key stored via `libsecret`/`kwallet` on Linux, itself often protected by the user's login password or an unencrypted fallback depending on desktop environment). Recovering the actual cookie value requires access to that OS-level key material, which may or may not be present in a given CTF artifact. [Unverified — whether a specific artifact includes the necessary key material to decrypt Chrome cookie values is challenge-specific and cannot be assumed; check for an accompanying `Local State` file, which stores the encrypted master key, as a first step.]

### Technique: Chrome's Local State and Master Key

```bash
cat "Local State" | python3 -m json.tool | grep -A2 "encrypted_key"
```

Chrome's `Local State` file (JSON, located in the browser's user data root rather than the profile subdirectory) contains an `os_crypt.encrypted_key` field — the AES master key used to encrypt cookie/password values, itself wrapped by the OS credential store. On Linux specifically, if no OS keyring is available (common in headless or stripped-down environments sometimes used to build CTF artifacts), Chrome falls back to a hardcoded, well-known encryption key rather than OS-backed protection — a detail that is version- and build-dependent. [Unverified: whether this fallback applies to any specific artifact depends on the Chrome version and Linux environment used to generate it; I cannot confirm this without direct inspection of that artifact, which has not been provided in this conversation.]

### Technique: Cache Extraction

Firefox's `cache2/` stores each cached resource as an individual file, named by a hash of the request rather than anything human-readable, with a binary header preceding the raw resource body:

```bash
python3 -c "
import sys
data = open(sys.argv[1],'rb').read()
# header format varies by Firefox version; body typically follows a fixed-offset metadata block
print(data[:200])
" cache2/entries/<hash>
```

Because the header format is version-specific and not guaranteed stable, purpose-built extraction is more reliable than manual offset-guessing:

```bash
strings cache2/entries/<hash> | less
```

For text-based cached resources (HTML, JS, JSON), `strings` alone is often sufficient to recover readable content even without correctly parsing the binary header, since the resource body itself remains printable ASCII/UTF-8 even if the surrounding metadata is binary.

Chrome's newer "Simple Cache" backend stores entries across `Cache/index-dir/` and numbered data blocks referenced by an index — extraction is more reliably done with a dedicated parser (e.g., the `hindsight` or `chrome-cache-forensics` community tools) than manual parsing, given the added indirection layer. [Inference: general guidance based on documented Simple Cache architecture; I have not tested extraction against a specific artifact in this conversation.]

### Technique: Session Restoration Artifacts

Firefox's `sessionstore.jsonlz4` requires LZ4 decompression before it's readable — it is not raw JSON despite the extension implying JSON:

```bash
python3 -c "
import lz4.block
with open('sessionstore.jsonlz4','rb') as f:
    f.read(8)  # skip Mozilla's 8-byte magic header before the LZ4 stream
    data = lz4.block.decompress(f.read())
    print(data.decode('utf-8', errors='replace'))
"
```

The 8-byte magic header (`mozLz40\0`) precedes the actual LZ4-compressed block and must be skipped before calling `lz4.block.decompress`, since standard LZ4 tooling expects to start directly at the compressed stream. Once decompressed, the result is a JSON structure listing every open tab's URL, title, and scroll/form state at the time of last save — valuable for reconstructing what the user was actively doing, distinct from full history which shows everything ever visited.

### Why It Works at a Low Level

Browsers use SQLite specifically because it supports transactional writes with minimal overhead for a single-process, single-file embedded database — ideal for a client application that needs durability without running a separate database server. This same design choice is what makes browser artifacts so forensically tractable: SQLite's schema is stored inline in the file itself (queryable via `.schema` in the `sqlite3` CLI), so an investigator does not need external documentation to discover column names and types, only to correctly interpret their *semantics* (units, epoch, encoding) — which is where most analysis errors occur, as shown by the epoch and unit mismatches above.

Cookie encryption exists because cookies frequently carry session tokens or authentication material, and storing them in cleartext on disk would make any local file read (malware, another user on a shared machine) sufficient to hijack an active session. The OS-keyring dependency ties decryption to the same trust boundary as OS login — meaning that in a forensic context, cookie values are only as recoverable as the surrounding OS credential material also captured in the artifact.

### Worked Example Pattern

1. **Identify the browser and file types**: `file` every extracted artifact to distinguish SQLite databases from binary cache/session files before choosing a toolchain.
2. **Query history first**: broad `SELECT` across `moz_places`/`urls` ordered by visit time, watching for the correct epoch/unit conversion for that specific browser.
3. **Correlate with cookies**: for any suspicious domain found in history, query the corresponding `cookies.sqlite`/`Cookies` entry for that host to check for session tokens or flags stored directly as cookie values (common in "recover the flag from the cookie" challenges, especially with Firefox where values are stored in plaintext by default).
4. **Check for encryption barriers**: if working with Chrome cookies/passwords, locate `Local State` and determine whether OS-keyring material is present in the artifact before assuming decryption is possible.
5. **Extract cache contents** for any resource URL of interest identified from history, using `strings` as a fast first pass before resorting to a dedicated cache parser.
6. **Cross-reference session/tab-restore artifacts** to distinguish long-past history entries from what was actually open near the time of artifact capture, which often narrows down the relevant timeframe faster than scanning the full history table.

I do not have access to any specific artifact in this conversation, so all schema field names, epoch conventions, and encryption behaviors described above reflect documented browser internals rather than verified output against a real file — confirm each against the actual artifact's schema (`.schema <table>`) before relying on query results as fact.

**Related Topics**
- Forensics: Bash history and shell artifact recovery (prior topic)
- Forensics: Memory forensics — recovering in-memory session tokens and decrypted cookie values via Volatility
- OSINT: Correlating browser history URLs with public reconnaissance timelines
- Password Cracking: OS keyring and browser master-key extraction techniques
- Investigation: Timeline correlation across browser, filesystem, and log artifacts
- Traffic Analysis: Matching cached/cookie session tokens against captured HTTP traffic