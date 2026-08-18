## Competition Day Environment Checklist

### Why Environment Prep Is a Distinct Discipline from Skill Prep

A solver with strong triage instincts and a well-maintained cheat sheet library can still lose significant time on competition day to problems that have nothing to do with skill — a missing tool, a VPN that won't connect, a Python version mismatch that breaks a working script. These failures are especially costly because they strike in the first minutes of the event, before any momentum has built, and because they're entirely preventable with preparation done calmly in advance rather than solved under pressure. Environment prep is a checklist problem, not a skill problem — the goal is to convert every "does this work" question into a "yes" answered days before the event, not during it.

**Key Points**
- Environment failures are disproportionately costly because they occur at the start of the event, when momentum matters most and there's no partial progress to fall back on
- The checklist should be run and verified with time to fix problems — not the morning of, when a broken dependency has no recovery window
- A checklist that lives only in memory isn't a checklist — write it down once, reuse it every event, and update it after each event based on what actually went wrong

### Pre-Event Verification Checklist

```mermaid
flowchart TD
    A[Days before event] --> B[Verify core toolchain installed]
    B --> C[Verify network access: VPN/portal/scoreboard]
    C --> D[Run bootstrap.sh on fresh environment]
    D --> E[Run triage script suite against test corpus]
    E --> F[Confirm cheat sheet library is current and accessible]
    F --> G[Confirm team communication channel and shared storage]
    G --> H{All green?}
    H -->|No| I[Fix now - has recovery time]
    H -->|Yes| J[Day-of: light smoke test only]
    I --> D
```

### Core Toolchain Verification

The baseline expectation is that every tool referenced anywhere in your cheat sheet library and automation scripts is installed, on PATH, and has been run at least once recently enough that you'd notice if it broke. A tool that's "probably installed" is not verified — run it.

**Forensics/general**
```
file --version
binwalk --help
exiftool -ver
foremost -V
strings --version
xxd -v
ent (no version flag - run against a test file to confirm output)
```

**Crypto**
```
python3 --version
python3 -c "import Crypto; print(Crypto.__version__)"   # pycryptodome
sage --version                    # if used
openssl version
```

**Stego**
```
zsteg --version
steghide --version
stegsolve.jar (confirm java -version works, jar launches)
```

**RE/Pwn**
```
gdb -v
gdb -q -ex "python import pwn; print(pwn.__version__)" -ex quit   # pwntools via gdb-python check
python3 -c "import pwn; print(pwn.__version__)"
objdump --version
radare2 -v   # or r2, if used
ghidra (confirm launches - GUI tools are easy to forget until launch fails)
checksec --version
ropper --version    # or ROPgadget --version
```

**Network**
```
tshark --version
tcpdump --version
nmap --version
```

**Web**
```
curl --version
sqlmap --version
gobuster version   # or ffuf -V
burpsuite (confirm launches, license/activation current if applicable)
```

**Host/privesc**
```
linpeas.sh (confirm a current copy is on hand, not fetched live during the event)
ssh -V
```

**OSINT**
```
exiftool -ver    # already covered above, reused here
python3 -c "import geopy"   # if used for coordinate work
```

**Gotchas**
- GUI tools (Ghidra, Burp Suite, stegsolve) are the most commonly forgotten in a "does it work" check because they're not invoked by a quick `--version` flag — actually launch them, don't just confirm the binary exists
- License/activation-gated tools (Burp Pro, IDA Pro) should be checked for current activation status specifically, since an expired license silently degrades functionality rather than failing loudly
- A tool that works standalone but is invoked through a script (e.g., `pwntools` inside a Python solve script) should be verified through the actual invocation path, not just `import`ed in isolation — version mismatches between a script's assumptions and the installed library surface exactly here

### Network and Access Verification

Competition infrastructure access is a common day-one failure point precisely because it's usually untested until the event itself provides the credentials or VPN config — and that's often only hours before start.

**Getting Unstuck Checklist**
- If VPN credentials arrive close to event start, test the connection the moment they arrive rather than waiting — a broken VPN config discovered at T-minus-5-minutes has no recovery path
- If the scoreboard/challenge portal requires registration separate from VPN access, confirm both independently — they fail independently
- If competition infrastructure requires a specific client version (some VPN setups pin to older OpenVPN/WireGuard builds), verify that version is installed before assuming your system's current client will work
- If remote infrastructure (a provided Kali VM, cloud jump box) is part of the competition setup, log in once before the event to confirm credentials work and note what's pre-installed there versus what you'll need to bring

### Bootstrap Script: Automating the Toolchain Check

Rather than manually running every version check above by hand each time, a `bootstrap.sh` — referenced in the triage automation topic — should encode this list once and be re-run after any environment change.

```bash
#!/usr/bin/env bash
# bootstrap.sh - environment parity check, report-only
set -uo pipefail

TOOLS=(file binwalk exiftool foremost strings xxd python3 openssl \
       gdb objdump checksec tshark tcpdump nmap curl sqlmap gobuster \
       ssh zsteg steghide)

echo "=== TOOL AVAILABILITY ==="
for t in "${TOOLS[@]}"; do
    if command -v "$t" &>/dev/null; then
        echo "[OK]      $t"
    else
        echo "[MISSING] $t"
    fi
done

echo -e "\n=== PYTHON LIBRARIES ==="
for lib in pwn Crypto requests pycryptodome; do
    python3 -c "import $lib" 2>/dev/null && echo "[OK]      python3:$lib" || echo "[MISSING] python3:$lib"
done

echo -e "\n=== GUI TOOLS (manual launch required to confirm) ==="
echo "Remember to manually launch: Ghidra, Burp Suite, stegsolve.jar"

echo -e "\n=== TEST CORPUS ==="
if [[ -d "./test-corpus" ]]; then
    echo "[OK] test-corpus present ($(ls ./test-corpus | wc -l) files)"
else
    echo "[MISSING] test-corpus directory not found"
fi
```

**Key Points**
- The bootstrap script's job is reporting gaps, not silently fixing them — auto-installing missing tools without review risks pulling in version drift you haven't verified against your cheat sheet entries
- Re-run this after any environment-affecting event: new machine, OS update, tool upgrade, or switching between local and provided competition infrastructure
- Keep the tool list in the script in sync with what your cheat sheet library actually references — an entry citing a tool the bootstrap script doesn't check for is a gap in the safety net

### Physical and Logistical Checklist

Environment readiness isn't purely software — the following categories cause real lost time when overlooked, and are easy to deprioritize while focused on tooling.

**Key Points**
- Power: charger/cable for the actual competition duration, not just a partial charge; a power bank if the venue has limited outlets
- Network redundancy: mobile hotspot as fallback if venue wifi or provided network proves unreliable — a dead network mid-challenge with no fallback is a full stop, not a slowdown
- Local copies over live fetches: wordlists, linpeas/winpeas, common exploit scripts stored locally rather than fetched from the internet during the event, since competition network conditions or venue wifi restrictions are exactly the situation where a live `curl` to GitHub is most likely to fail
- Snacks/water/basic comfort logistics — fatigue-driven mistakes late in long events are a real cost, and this is the cheapest category of preparation to get right
- Screen/seating ergonomics for multi-hour sessions, if venue-based rather than remote

### Test Corpus Smoke Test

The test corpus introduced in the triage automation topic doubles as an environment smoke test — running the full triage script suite against known-good sample files confirms not just that tools are installed, but that they actually produce expected output end to end.

```bash
#!/usr/bin/env bash
# smoke_test.sh - run triage scripts against test corpus, flag unexpected output
for f in ./test-corpus/*; do
    echo "=== Testing: $f ==="
    ./triage.sh "$f" > "/tmp/smoke_$(basename "$f").log" 2>&1
    if grep -qi "not installed\|command not found\|error" "/tmp/smoke_$(basename "$f").log"; then
        echo "[FLAG] Possible issue - review /tmp/smoke_$(basename "$f").log"
    else
        echo "[OK]"
    fi
done
```

**Gotchas**
- A smoke test that only checks for the word "error" in output can miss silent failures — a tool that runs successfully but produces wrong or empty results (e.g., zsteg finding nothing in a file with a known LSB payload) won't trip this grep, so periodically eyeball actual output against expected results for at least the LSB/RSA/locked-zip sanity-check files
- Run the smoke test on the actual machine and OS image you'll use during competition, not just wherever it's convenient — a script that passes on a daily-driver machine can still fail on a fresh VM image due to a dependency that was installed manually months ago and forgotten

### Day-Of: What to Actually Do the Morning Of

By competition morning, the goal is confirmation, not discovery — everything above should already be known-good from earlier verification, so the day-of pass should be short and light.

```
[ ] Confirm VPN/network connects (light check, not full re-verification)
[ ] Confirm scoreboard/portal login works
[ ] Confirm shared team channel and storage are accessible
[ ] Confirm laptop charge/power setup is ready
[ ] Open cheat sheet library and triage scripts - confirm paths still resolve
[ ] Do NOT run a full bootstrap.sh/smoke_test.sh from scratch - if it was verified days ago and nothing changed, re-verifying everything burns pre-event time for no new information
```

**Getting Unstuck Checklist**
- If something fails during the day-of light check that passed during full verification days earlier, that's a signal something changed (OS auto-update, expired credential, network config drift) — don't assume it's a fluke, investigate immediately since this is still inside the recovery window
- If there's no time before start to fix a day-of failure, fall back to a known-working alternative (secondary machine, teammate's verified environment, manual workaround) rather than losing the first block of competition time debugging
- If this is a recurring day-of surprise across multiple events, add that specific check to the pre-event checklist permanently rather than treating each occurrence as a one-off

### Post-Event: Feeding Failures Back Into the Checklist

**Key Points**
- Any environment failure encountered during competition — a tool that misbehaved, a missing dependency, a VPN quirk — should be added to the pre-event checklist immediately after the event, while the specifics are still fresh, following the same capture-during/refine-after discipline used for the cheat sheet library
- The checklist should grow from real failures, not from speculative "what if" additions — a checklist bloated with unlikely hypothetical checks takes longer to run and trains you to skim past items carelessly
- Track recurring categories of failure (e.g., "GUI tool licensing" showing up twice across two events) as a signal that category deserves a permanent, prominent line item rather than being buried among one-off checks

### Sample Pre-Event Timeline Diagram

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 320">
  <text x="360" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Environment Verification Timeline (svg_diagram)</text>

  <line x1="60" y1="160" x2="660" y2="160" stroke="#5f6368" stroke-width="3" />

  <circle cx="100" cy="160" r="8" fill="#4285f4" />
  <text x="100" y="130" text-anchor="middle" font-size="11" fill="#1a1a1a">T-7 days</text>
  <text x="100" y="185" text-anchor="middle" font-size="10" fill="#555">Toolchain</text>
  <text x="100" y="200" text-anchor="middle" font-size="10" fill="#555">verification</text>

  <circle cx="260" cy="160" r="8" fill="#34a853" />
  <text x="260" y="130" text-anchor="middle" font-size="11" fill="#1a1a1a">T-5 days</text>
  <text x="260" y="185" text-anchor="middle" font-size="10" fill="#555">bootstrap.sh</text>
  <text x="260" y="200" text-anchor="middle" font-size="10" fill="#555">+ smoke test</text>

  <circle cx="420" cy="160" r="8" fill="#fbbc04" />
  <text x="420" y="130" text-anchor="middle" font-size="11" fill="#1a1a1a">T-2 days</text>
  <text x="420" y="185" text-anchor="middle" font-size="10" fill="#555">Network/VPN</text>
  <text x="420" y="200" text-anchor="middle" font-size="10" fill="#555">verified</text>

  <circle cx="560" cy="160" r="8" fill="#ea4335" />
  <text x="560" y="130" text-anchor="middle" font-size="11" fill="#1a1a1a">T-0 morning</text>
  <text x="560" y="185" text-anchor="middle" font-size="10" fill="#555">Light</text>
  <text x="560" y="200" text-anchor="middle" font-size="10" fill="#555">confirmation only</text>

  <rect x="40" y="240" width="640" height="55" rx="8" fill="#f1f3f4" stroke="#5f6368" stroke-width="2" />
  <text x="360" y="262" text-anchor="middle" font-size="12" fill="#1a1a1a">Recovery window shrinks left to right</text>
  <text x="360" y="280" text-anchor="middle" font-size="11" fill="#555">Fix problems early, when there's time - not day-of, when there isn't</text>

  </svg>

### Related Topics

- Designing a bootstrap.sh for Rapid Environment Parity Across Competition Infrastructure
- Building a Personal Tool Version-Pinning and Environment Snapshot (Docker/venv) for Competition Day
- Post-Mortem Writeups: Converting a Solved Challenge into a Reusable Entry
- Onboarding New Team Members Into Shared Cheat Sheet and Handoff Conventions
- Offline-First Resource Packs: Local Wordlists, Scripts, and Reference Tools for Unreliable Venue Networks