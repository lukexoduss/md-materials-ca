## Building and Maintaining a Personal Cheat Sheet Library

### Why a Personal Library Beats Generic Resources

A cheat sheet pulled together from your own solved challenges encodes decisions you already made under time pressure — which tool won, which flag order actually worked, which red herring cost you twenty minutes. Generic online cheat sheets give you commands; a personal library gives you commands plus the judgment calls that surround them. The library's real value compounds over multiple competitions: each event adds edge cases, each edge case tightens your triage instinct.

**Key Points**
- The library is a triage accelerant, not a knowledge substitute — it should shorten the "which branch am I on" decision, not replace understanding
- Entries should be write-once, refine-forever: you add during competitions (fast, rough) and clean up afterward (slow, careful)
- Structure matters more than volume — a 200-entry unsearchable wall of notes is worse than 40 well-tagged entries

### Organizing Principles

Organize by **diagnostic signal**, not by tool name. You rarely walk into a challenge already knowing "I need `binwalk`" — you walk in with a file and a `file` output, and the library needs to route you from that signal to the right branch. A structure organized around symptoms (magic bytes, entropy readings, response headers, error strings) mirrors how you actually approach a fresh file, while a structure organized around tool names mirrors how you'd approach it if you already knew the answer.

A workable hierarchy:

```
/cheatsheet
  /forensics
    disk-image.md
    memory-dump.md
    file-carving.md
    metadata.md
    archive-recovery.md
  /crypto
    classical.md
    rsa.md
    xor.md
    hash-length-extension.md
    encoding-chains.md
  /stego
    image-lsb.md
    audio-spectrogram.md
    polyglot.md
    whitespace.md
  /re
    static.md
    dynamic.md
    packed-obfuscated.md
    anti-debug.md
  /pwn
    stack-overflow.md
    format-string.md
    heap.md
    rop-ret2libc.md
  /network
    pcap-protocol.md
    credential-extraction.md
    c2-beacon.md
  /web
    sqli.md
    xss.md
    ssrf.md
    auth-bypass.md
    deserialization.md
    idor.md
  /host
    service-enum.md
    privesc.md
    lateral-movement.md
  /osint
    geolocation.md
    metadata-forensics.md
    social-footprint.md
    reverse-image.md
  /_index.md          # cross-category signal router
  /_oneliners.md       # grep-able flat list of every command, tagged
```

Each per-subtype file follows a fixed internal template so your eyes don't have to re-parse structure under stress:

```
## <Subtype Name>

### Fingerprint
(magic bytes / headers / entropy / string signatures that put you here)

### First Three Commands
(the commands you run before thinking, in order)

### Decision Branches
(if X -> section Y)

### Gotchas
(things that wasted your time before)

### Solved Examples
(challenge name, competition, one-line summary of the winning move)
```

The fixed template is what makes the library skimmable in 15 seconds instead of readable in 3 minutes — under competition pressure you're pattern-matching against a known layout, not reading prose.

### The Cross-Category Index

The single highest-leverage file in the library is `_index.md` — a flat, ruthlessly compressed router from raw signal to subtype file, spanning all categories at once. This is the file you open first when a challenge doesn't announce its category (a common jeopardy pattern: a file named `challenge` with no extension and a description that just says "figure it out").

```mermaid
flowchart TD
    A[Unknown artifact] --> B{file / magic bytes}
    B -->|ELF/PE/Mach-O| C[re/static.md]
    B -->|PNG/JPEG/BMP/WAV| D[stego/image-lsb.md or audio-spectrogram.md]
    B -->|PCAP/PCAPNG| E[network/pcap-protocol.md]
    B -->|ZIP/RAR/7z/TAR| F[forensics/archive-recovery.md]
    B -->|ASCII text, base64-ish| G[crypto/encoding-chains.md]
    B -->|no clean match, high entropy| H[forensics/file-carving.md]
    B -->|URL/service given, no file| I{HTTP response headers}
    I -->|Server header present| J[web/_index.md]
    I -->|SSH/FTP/custom port| K[host/service-enum.md]
    C --> C1{packed / high entropy sections?}
    C1 -->|yes| C2[re/packed-obfuscated.md]
    C1 -->|no| C3[re/static.md continue]
    H --> H1{binwalk / foremost hits?}
    H1 -->|yes| F
    H1 -->|no| H2[stego/whitespace.md or polyglot.md]
```

Every arrow in that diagram should correspond to a real decision you've made in a past challenge — if you find yourself drawing a branch you've never actually hit, that's a sign to leave it as a stub rather than invent detail you haven't verified.

### Entry Format for Individual Techniques

Below the subtype level, individual technique entries should be terse enough to paste directly into a terminal. The failure mode to avoid is writing entries as explanations when you need them as executables.

Weak entry (explanation-first):
```
To extract hidden data from a PNG using LSB steganography, you can use
zsteg, which is a Ruby tool that checks various bit-planes and color
channel combinations for hidden data...
```

Strong entry (command-first, explanation as trailing comment):
```
zsteg -a suspect.png              # all methods, all channels
zsteg -E b1,r,lsb,xy suspect.png  # extract specific: bit1, red, lsb, row-major
stegsolve.jar                     # GUI fallback if zsteg finds nothing
```

Command-first entries let you scan the block, find the line matching your situation, and run it — no re-reading required. Save the explanation for a `Gotchas` line if it's the kind of thing you forget between competitions (e.g., "zsteg's default order checks LSB first; if you know it's MSB, use `-a` to avoid missing it").

### What Belongs in an Entry vs. What Doesn't

**Key Points**
- Include: exact flag syntax you've verified works, the specific error message that told you which branch to take, the one-liner that saved you, tool version caveats that bit you before
- Exclude: general concept explanations available in any textbook, theory you understand well enough to not need notes on, anything you'd have to re-verify before trusting it mid-competition

A useful filter: if you'd have to test the entry before relying on it during a live event, it isn't ready for the library — either verify it now, during calm post-competition cleanup, or mark it `[Unverified]` explicitly so future-you knows to sanity-check before trusting it.

### The Oneliner Flat File

Alongside the structured per-subtype files, maintain one flat file — `_oneliners.md` — containing every command from every subtype, tagged with its source category, searchable with a single `grep` or editor search. This exists because structured navigation is fast when you know your category but slow when you only remember a fragment ("there was some jq one-liner for parsing a JSON blob of base64 chunks...").

```
[crypto/encoding-chains] echo "$B64" | base64 -d | xxd | head
[crypto/encoding-chains] python3 -c "import base64,codecs;print(codecs.decode(base64.b64decode('$B64'),'zlib'))"
[forensics/metadata] exiftool -a -G1 -s file.jpg
[forensics/archive-recovery] zip2john locked.zip > hash.txt && john hash.txt
[network/credential-extraction] tshark -r cap.pcapng -Y "http.request" -T fields -e http.file_data
[web/sqli] sqlmap -u "$URL" --batch --dbs --level=3 --risk=2
[host/privesc] find / -perm -4000 -type f 2>/dev/null
[re/dynamic] gdb -q -ex "b *0x401136" -ex run --args ./chal
```

A flat grep-able file trades structure for recall speed on partial memories — exactly the retrieval pattern that happens most often mid-competition, when you remember *shape* of a command before you remember its category.

### Update Discipline: Capture During, Refine After

**Key Points**
- During competition: append raw, unstructured notes to a scratch file — do not stop to format
- Within 48 hours post-competition: convert scratch notes into structured entries while memory is fresh
- Quarterly (or after every 3-4 events): prune entries that never got reused, since an entry that's fired zero times in a year is either too niche or superseded

The capture-during / refine-after split exists because formatting discipline and solving speed are in direct tension. Trying to write a clean `Gotchas` section mid-challenge costs you clock time you don't have; trying to remember the exact wording of a red herring three weeks later costs you accuracy you can't recover. Capture ugly, refine clean, on a lag.

A minimal scratch template used live:
```
## SCRATCH - <event> - <challenge name>
signal: <what file/file output/response told you the category>
tried: <things that didn't work, in order>
worked: <the actual solve, command + why>
time-sink: <what wasted the most time>
```

That last line — `time-sink` — is the single field most worth preserving, because it directly feeds the `Gotchas` section of the permanent entry, and gotchas are what actually compound your speed over time; the commands themselves you can always look up again.

### Versioning and Tool-Drift Awareness

Security tools change flag behavior, output format, and default settings between versions more often than general-purpose CLI tools, because the tooling ecosystem is smaller and less committed to long-term backward compatibility. [Inference] An entry that worked with `zsteg 0.2.x` may silently behave differently on `0.2.y` if a default bit-order or channel-check changed — this class of drift is a known risk in fast-moving security tooling generally, though the specific behavior of any given version pair should be checked against that tool's changelog rather than assumed. Tag entries with the tool version you verified them against when the tool is known to be actively developed, and re-verify stale entries at the quarterly prune rather than trusting them indefinitely.

**Gotchas**
- An entry silently going stale is worse than an entry that was never written — a wrong command wastes competition time faster than no command
- Tool output format changes (e.g., JSON key renames) can break a documented one-liner without changing its exit code, so it fails silently rather than loudly
- Pin exact versions in entries for tools you've been burned by before; skip version-pinning for stable POSIX utilities where it adds noise without value

### Team-Shared vs. Personal Layers

If you compete on a team, keep two layers: a personal library (fast, opinionated, encodes your specific habits) and a team-shared library (slower to update, consensus-vetted, used for onboarding new members and standardizing team-wide triage language). Merging them prematurely tends to dilute both — personal notes get sanitized into blandness for team consumption, and team notes accumulate individual quirks that confuse other members.

```mermaid
flowchart LR
    A[Live competition note] --> B[Personal scratch file]
    B --> C{Reused 2+ times by you?}
    C -->|yes| D[Personal structured entry]
    C -->|no| E[Discard or leave in scratch]
    D --> F{Reused by 2+ teammates?}
    F -->|yes| G[Promote to team-shared library]
    F -->|no| H[Stays personal]
```

This promotion pipeline — scratch to personal to team-shared, gated by actual reuse rather than by how "generally useful" something feels — keeps the team library from bloating with entries that sound good but never fire in practice.

### Sample Library Health Diagram

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 380">
  <text x="360" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Cheat Sheet Library Health Cycle (svg_diagram)</text>

  <rect x="30" y="60" width="150" height="70" rx="8" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="105" y="88" text-anchor="middle" font-size="13" fill="#1a1a1a">Live Capture</text>
  <text x="105" y="106" text-anchor="middle" font-size="11" fill="#555">raw scratch notes</text>

  <rect x="280" y="60" width="150" height="70" rx="8" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="355" y="88" text-anchor="middle" font-size="13" fill="#1a1a1a">Post-Event Refine</text>
  <text x="355" y="106" text-anchor="middle" font-size="11" fill="#555">structured entry</text>

  <rect x="530" y="60" width="150" height="70" rx="8" fill="#fef7e0" stroke="#fbbc04" stroke-width="2" />
  <text x="605" y="88" text-anchor="middle" font-size="13" fill="#1a1a1a">Reuse Tracking</text>
  <text x="605" y="106" text-anchor="middle" font-size="11" fill="#555">fired next event?</text>

  <rect x="280" y="220" width="150" height="70" rx="8" fill="#fce8e6" stroke="#ea4335" stroke-width="2" />
  <text x="355" y="248" text-anchor="middle" font-size="13" fill="#1a1a1a">Quarterly Prune</text>
  <text x="355" y="266" text-anchor="middle" font-size="11" fill="#555">drop unused / stale</text>

  <rect x="30" y="220" width="150" height="70" rx="8" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="105" y="248" text-anchor="middle" font-size="13" fill="#1a1a1a">Version Re-check</text>
  <text x="105" y="266" text-anchor="middle" font-size="11" fill="#555">tool drift audit</text>

  <rect x="530" y="220" width="150" height="70" rx="8" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="605" y="248" text-anchor="middle" font-size="13" fill="#1a1a1a">Team Promotion</text>
  <text x="605" y="266" text-anchor="middle" font-size="11" fill="#555">if reused by others</text>

  <line x1="180" y1="95" x2="280" y2="95" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
  <line x1="430" y1="95" x2="530" y2="95" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
  <line x1="605" y1="130" x2="605" y2="220" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
  <line x1="530" y1="255" x2="430" y2="255" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
  <line x1="280" y1="255" x2="180" y2="255" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
  <line x1="105" y1="220" x2="105" y2="130" stroke="#333" stroke-width="2" stroke-dasharray="4,3" marker-end="url(#arrow)" />

  <text x="355" y="330" text-anchor="middle" font-size="12" fill="#555">Dashed line: version re-check feeds back into live capture readiness for next event</text>

  </svg>

### Measuring Whether the Library Is Actually Working

A library that isn't measurably reducing your triage time is either poorly organized or poorly maintained — track it, don't assume it.

$$\text{Triage Efficiency} = \frac{T_{no\_library}-T_{with\_library}}{T_{no\_library}}$$

Where $T_{no\_library}$ is your historical time-to-first-solid-lead on a subtype without notes, and $T_{with\_library}$ is the same measurement once that subtype has a mature entry. [Inference] Tracking this ratio per subtype over several competitions is a reasonable way to surface which sections of the library are earning their maintenance cost and which are dead weight, though any single competition's numbers will be noisy given variable challenge difficulty. A subtype library entry that shows no efficiency gain after 2-3 real uses is a candidate for rewrite or removal rather than continued incremental editing.

### Getting Unstuck: When the Library Itself Is the Bottleneck

**Getting Unstuck Checklist**
- If you're spending more time searching the library than the fresh triage would take, your organization scheme has failed for that signal type — note it in scratch and fix the index post-event, don't fix it live
- If an entry gives you a command that doesn't work, don't debug the entry mid-competition — fall back to first-principles triage and flag the entry as stale afterward
- If you can't find an entry because you don't know what category the artifact belongs to, that's exactly what `_index.md`'s signal-based (not tool-based) routing exists to solve — if it still fails you, the index needs a new branch, not a longer search
- If the library has grown large enough that skimming it costs real time, that's the quarterly-prune signal firing early — don't wait for the calendar

### Related Topics

- Post-Mortem Writeups: Converting a Solved Challenge into a Reusable Entry
- Time-Boxing and the Abandon Threshold for Stuck Branches
- Building a Personal Tool Version-Pinning and Environment Snapshot (Docker/venv) for Competition Day
- Team Role Assignment and Signal Handoff Protocols During Live Events
- Automating Cheat Sheet Search with Local Grep/fzf Tooling for Sub-Second Recall