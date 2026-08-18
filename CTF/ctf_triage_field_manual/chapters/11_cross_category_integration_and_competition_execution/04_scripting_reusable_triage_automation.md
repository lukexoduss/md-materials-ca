## Scripting Reusable Triage Automation

### Why Automate Triage Specifically

Triage is the highest-frequency, lowest-variance part of a CTF workflow — every challenge starts with roughly the same handful of identification steps regardless of category, and those steps rarely require judgment. That combination (high frequency, low judgment requirement) is exactly the profile of work worth automating, whereas the exploit-construction step that comes after triage resists automation because it depends on findings that differ challenge to challenge. Automating triage doesn't replace your decision-making — it removes the typing and waiting that precedes it, so the first real decision point arrives faster.

**Key Points**
- Automate the *identification* phase (what am I looking at) aggressively; automate the *exploitation* phase (what do I do about it) only for well-defined, repeatable sub-steps
- A triage script's job is to produce a signal report, not a solve — resist the urge to make it "smart" enough to guess exploits
- Scripts should degrade gracefully: a missing tool should skip that check and continue, never crash the whole run

### The Core Design Principle: Report, Don't Decide

The most common failure mode in triage automation is building a script that tries to branch on its own findings and pick a category for you. This fails because jeopardy challenges are deliberately designed to produce ambiguous or misleading initial signals — a script confident enough to auto-branch is a script confident enough to send you down a red herring without you noticing. The correct division of labor: the script gathers every cheap signal it can and prints them in one scannable block; you make the branching decision using the `_index.md` router from your cheat sheet library.

```mermaid
flowchart TD
    A[Run triage script on artifact] --> B[Script collects signals]
    B --> C[file / magic bytes]
    B --> D[entropy]
    B --> E[strings sample]
    B --> F[embedded file check]
    B --> G[metadata]
    C --> H[Single printed report]
    D --> H
    E --> H
    F --> H
    G --> H
    H --> I{Human reads report}
    I --> J[Human picks branch via _index.md]
    J --> K[Category-specific deep-dive script or manual command]
```

### A Baseline File Triage Script

The following script is a reasonable starting skeleton for a generic "first contact with an unknown file" triage automation. It intentionally does nothing category-specific — it exists to shorten the gap between "I have a file" and "I know which cheat sheet section to open."

```bash
#!/usr/bin/env bash
# triage.sh - first-contact file identification, report-only
set -uo pipefail

TARGET="${1:?usage: triage.sh <file>}"

echo "=== FILE ==="
file "$TARGET"

echo -e "\n=== SIZE ==="
ls -lh "$TARGET" | awk '{print $5}'

echo -e "\n=== HEX HEADER (first 32 bytes) ==="
xxd -l 32 "$TARGET"

echo -e "\n=== ENTROPY (via ent, if present) ==="
if command -v ent &>/dev/null; then
    ent "$TARGET" | grep -E "Entropy|Chi"
else
    echo "ent not installed - skipping"
fi

echo -e "\n=== STRINGS SAMPLE (top 20 printable, len>=6) ==="
strings -n 6 "$TARGET" | head -20

echo -e "\n=== EMBEDDED FILE CHECK (binwalk, if present) ==="
if command -v binwalk &>/dev/null; then
    binwalk "$TARGET"
else
    echo "binwalk not installed - skipping"
fi

echo -e "\n=== METADATA (exiftool, if present) ==="
if command -v exiftool &>/dev/null; then
    exiftool "$TARGET" 2>/dev/null | head -20
else
    echo "exiftool not installed - skipping"
fi

echo -e "\n=== CHECKSUMS ==="
md5sum "$TARGET"
sha256sum "$TARGET"

echo -e "\n=== TRIAGE COMPLETE — cross-reference against _index.md ==="
```

**Gotchas**
- `set -e` is deliberately omitted here — a strict-fail script would abort the entire report the first time an optional tool is missing, which defeats the "degrade gracefully" goal
- The report order matters: cheapest/fastest checks first (`file`, size, hex header) so you get *something* useful even if you kill the script early on a huge file before binwalk finishes
- Piping `strings` output through `head` caps runaway output on large binaries, but for small files a low line-count can hide the one interesting string near the bottom — treat the cap as a first pass, not the full picture

### Category-Specific Automation: Where It Pays Off

Once a triage report points you toward a category, a second tier of automation — narrower, more opinionated — is worth scripting for the sub-steps that are mechanical *within* that category. These differ from the baseline script in that they assume you've already made the category decision; they exist to save keystrokes on known-good command sequences, not to make more decisions for you.

**PCAP protocol reconstruction quick-pass**
```bash
#!/usr/bin/env bash
# pcap_triage.sh - report-only pass over a pcap
CAP="${1:?usage: pcap_triage.sh <capfile>}"

echo "=== PROTOCOL HIERARCHY ==="
tshark -r "$CAP" -q -z io,phs

echo -e "\n=== TOP TALKERS ==="
tshark -r "$CAP" -q -z endpoints,ip | head -20

echo -e "\n=== HTTP OBJECTS ==="
tshark -r "$CAP" -Y "http.request" -T fields -e http.host -e http.request.uri 2>/dev/null | head -20

echo -e "\n=== CREDENTIALS PATTERN SCAN (FTP/HTTP Basic/plaintext forms) ==="
tshark -r "$CAP" -Y "ftp.request.command==USER or ftp.request.command==PASS or http.authorization" \
    -T fields -e frame.number -e ftp.request.command -e ftp.request.arg -e http.authorization 2>/dev/null

echo -e "\n=== DNS QUERIES (possible C2 / exfil signal) ==="
tshark -r "$CAP" -Y "dns.flags.response==0" -T fields -e dns.qry.name 2>/dev/null | sort -u | head -30
```

**Web endpoint quick-recon**
```bash
#!/usr/bin/env bash
# web_triage.sh - report-only pass over a target URL
URL="${1:?usage: web_triage.sh <url>}"

echo "=== HEADERS ==="
curl -sI "$URL"

echo -e "\n=== ROBOTS/SITEMAP ==="
curl -s "$URL/robots.txt"
curl -s "$URL/sitemap.xml" | head -20

echo -e "\n=== COMMON PATHS (light, non-intrusive) ==="
for path in admin login api .git/HEAD .env backup; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "$URL/$path")
    echo "$path -> $code"
done

echo -e "\n=== COOKIE/SESSION SIGNALS ==="
curl -sI "$URL" | grep -i "set-cookie"
```

Notice both scripts follow the same shape as the baseline: cheap and fast checks first, everything wrapped so a missing tool or closed port doesn't halt the run, and no attempt to auto-fire an exploit. The `admin`/`login`/`.git/HEAD` probe list is intentionally short and non-intrusive — a full wordlist scan belongs in a dedicated `gobuster`/`ffuf` invocation you run deliberately once triage narrows the target, not in a first-contact script.

### Wrapping Category Scripts Behind a Single Dispatcher

As your category-specific scripts accumulate, a thin dispatcher keeps you from having to remember filenames under time pressure. This is the automation-layer equivalent of the `_index.md` router: one entry point, signal-based routing to the correct sub-script.

```bash
#!/usr/bin/env bash
# ctf-triage - dispatcher
# usage: ctf-triage <file-or-url> [--force-category=web|pcap|generic]

INPUT="${1:?usage: ctf-triage <target> [--force-category=...]}"
FORCE="${2:-}"

if [[ "$FORCE" == "--force-category=web" ]] || [[ "$INPUT" =~ ^https?:// ]]; then
    ./web_triage.sh "$INPUT"
elif [[ "$FORCE" == "--force-category=pcap" ]] || file "$INPUT" 2>/dev/null | grep -qi "pcap"; then
    ./pcap_triage.sh "$INPUT"
else
    ./triage.sh "$INPUT"
fi
```

**Key Points**
- The dispatcher's auto-detection is a convenience default, not a decision — the `--force-category` override exists precisely because auto-detection will occasionally guess wrong, and you should never fight the script to get the report you actually want
- Keep the dispatcher itself trivial; all real logic stays in the individual category scripts so a bug in the router never breaks a working sub-script

### What Not to Automate

**Gotchas**
- Anything that sends payloads to a remote service beyond passive/light-touch recon (auth bypass attempts, injection probes, brute-force) — scripting this risks tripping challenge-side rate limits or lockouts before you've even confirmed the vulnerability class
- Anything where the "right" next step depends on reading and interpreting output, not just running a command — e.g. auto-piping `binwalk` output into an auto-extractor and auto-recursing is tempting but tends to bury the one interesting embedded file inside a pile of auto-extracted noise from routine PNG/zlib chunks
- Flag-format-specific guessing or brute-forcing — competition flag formats vary enough that a generic "try to construct the flag" script wastes more time building and debugging than it would ever save
- Anything you haven't personally run manually and verified at least once — an automated step you don't understand is a liability the moment it produces unexpected output mid-competition and you have no manual fallback

### Testing and Verifying Scripts Before Competition Day

A triage script is only trustworthy if it's been exercised against real, varied inputs before you need it live. [Inference] Building a small local corpus of past-challenge files (or intentionally crafted test files covering each magic-byte type your script handles) and running the full script suite against that corpus periodically is a reasonable way to catch breakage from tool upgrades or shell environment drift, though the specific cadence that's worth it depends on how often your toolchain actually changes.

```
test-corpus/
  sample.pcap          # known-good multi-protocol capture
  sample.png            # clean PNG, no payload
  sample_lsb.png        # PNG with known LSB payload for zsteg sanity-check
  sample.zip            # unencrypted zip
  sample_locked.zip     # password-protected zip
  sample_elf            # small unstripped ELF
  sample_elf_stripped   # same binary, stripped
```

Run the full script suite against this corpus after any environment change (new machine, tool upgrade, OS reinstall) rather than waiting to discover a broken dependency mid-competition, when there's no time to debug a shell script.

### Environment Portability

**Getting Unstuck Checklist**
- If a script fails on competition-day infrastructure because a tool isn't installed, that's a packaging gap, not a script bug — fix it by adding the tool to your environment snapshot, not by patching around it live
- If two competitions use different provided environments (local VM vs. remote Kali instance vs. Docker container), keep scripts dependency-light and check tool availability explicitly (as shown above) rather than assuming a fixed toolset
- If a script depends on a tool version with a known-different default (see tool-drift discussion in the cheat sheet library topic), pin behavior explicitly with flags in the script rather than relying on defaults that may have shifted
- Maintain a single `bootstrap.sh` that installs/checks for every tool your scripts reference, so a fresh environment can be brought up to parity in one pass rather than discovering gaps one missing binary at a time

### Sample Automation Layer Diagram

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 340">
  <text x="360" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Triage Automation Layers (svg_diagram)</text>

  <rect x="270" y="55" width="180" height="60" rx="8" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="360" y="82" text-anchor="middle" font-size="13" fill="#1a1a1a">Dispatcher</text>
  <text x="360" y="99" text-anchor="middle" font-size="10" fill="#555">ctf-triage &lt;target&gt;</text>

  <rect x="40" y="170" width="170" height="60" rx="8" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="125" y="197" text-anchor="middle" font-size="13" fill="#1a1a1a">triage.sh</text>
  <text x="125" y="214" text-anchor="middle" font-size="10" fill="#555">generic first-contact</text>

  <rect x="275" y="170" width="170" height="60" rx="8" fill="#fef7e0" stroke="#fbbc04" stroke-width="2" />
  <text x="360" y="197" text-anchor="middle" font-size="13" fill="#1a1a1a">pcap_triage.sh</text>
  <text x="360" y="214" text-anchor="middle" font-size="10" fill="#555">protocol recon</text>

  <rect x="510" y="170" width="170" height="60" rx="8" fill="#fce8e6" stroke="#ea4335" stroke-width="2" />
  <text x="595" y="197" text-anchor="middle" font-size="13" fill="#1a1a1a">web_triage.sh</text>
  <text x="595" y="214" text-anchor="middle" font-size="10" fill="#555">endpoint recon</text>

  <rect x="180" y="280" width="360" height="45" rx="8" fill="#f1f3f4" stroke="#5f6368" stroke-width="2" />
  <text x="360" y="307" text-anchor="middle" font-size="12" fill="#1a1a1a">Human decision (using cheat sheet _index.md)</text>

  <line x1="360" y1="115" x2="125" y2="170" stroke="#333" stroke-width="2" marker-end="url(#arrow2)" />
  <line x1="360" y1="115" x2="360" y2="170" stroke="#333" stroke-width="2" marker-end="url(#arrow2)" />
  <line x1="360" y1="115" x2="595" y2="170" stroke="#333" stroke-width="2" marker-end="url(#arrow2)" />

  <line x1="125" y1="230" x2="300" y2="280" stroke="#333" stroke-width="2" marker-end="url(#arrow2)" />
  <line x1="360" y1="230" x2="360" y2="280" stroke="#333" stroke-width="2" marker-end="url(#arrow2)" />
  <line x1="595" y1="230" x2="420" y2="280" stroke="#333" stroke-width="2" marker-end="url(#arrow2)" />

  </svg>

### Measuring Automation Payoff

As with the cheat sheet library, a triage script only earns its maintenance cost if it measurably shortens time-to-first-lead over doing the same steps by hand.

$$\text{Script Value} = \frac{T_{manual}-T_{script}}{T_{setup}+T_{maintenance}}$$

Where $T_{manual}$ is the time to run the same check sequence by hand, $T_{script}$ is the time to run the script and read its output, and $T_{setup}+T_{maintenance}$ is the amortized cost of having built and kept the script working. [Speculation] A script with a very short, low-variance manual equivalent (e.g., a single `file` command) may not clear this bar at all, while a script wrapping many small checks (like the baseline triage script above) more reliably does, though this will vary by how many tools you personally remember to run consistently without automation.

### Related Topics

- Building a Personal Tool Version-Pinning and Environment Snapshot (Docker/venv) for Competition Day
- Automating Cheat Sheet Search with Local Grep/fzf Tooling for Sub-Second Recall
- Writing Non-Destructive Recon Scripts for Web Targets Under Rate-Limit Constraints
- Post-Mortem Writeups: Converting a Solved Challenge into a Reusable Entry
- Designing a bootstrap.sh for Rapid Environment Parity Across Competition Infrastructure