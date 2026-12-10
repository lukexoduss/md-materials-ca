## CTF Resource Aggregation: CTFtime, GitHub Repos, Discord Communities

---

### Underlying Concept: The CTF Knowledge Ecosystem

CTF preparation is not just technical skill acquisition — it is navigation of a distributed knowledge network. Resources are scattered across competition platforms, version-controlled repositories, real-time chat communities, and individual team blogs. Understanding the structure of this ecosystem lets you extract signal efficiently rather than consuming resources passively.

The ecosystem has three distinct temporal layers:

- **Archival layer** — Past competition writeups, challenge repositories, tool codebases. High signal density, asynchronous access. CTFtime, GitHub.
- **Coordination layer** — Team communication, event announcements, live competition chat. Discord, IRC (legacy), team wikis.
- **Live layer** — Active competition scoreboards, real-time hint releases, first-blood announcements. CTFtime event pages, competition-specific platforms (CTFd, rCTF, ICTF).

Effective CTF players operate across all three layers simultaneously, using each for its appropriate purpose.

---

### CTFtime: The Central Registry

CTFtime (ctftime.org) is the authoritative aggregator for the global CTF competition calendar. Understanding its data model helps you extract maximum value.

#### Event Rating System

CTFtime uses a weighted rating system to score teams across competitions. Understanding it helps you select competitions strategically.

Each competition is assigned a **weight** (0–100) based on prestige, difficulty, and organization quality. Your team earns CTFtime rating points by:

$$\text{rating\_points} = \text{weight} \times f(\text{placement}, \text{team\_count})$$

where $f$ is a placement function that rewards higher finishes more steeply. [The exact formula is not publicly documented; this is an approximation based on observed behavior.]

**Practical implication:** A top-10 finish in a weight-25 competition earns more rating than a top-50 finish in a weight-100 competition. For skill development, weight is less relevant than challenge quality.

#### Reading the CTFtime Event Page

Each event listing contains fields that inform your participation decision:

| Field | What It Tells You |
|---|---|
| Format | Jeopardy, Attack-Defence, or mixed |
| Weight | Prestige and competition history |
| Restrictions | Open, university-only, regional, invited-only |
| Duration | 24h, 48h, 72h — affects team stamina planning |
| Onsite/Online | Onsite finals are separate from online qualifiers |
| Organizer | Recurring organizers have predictable challenge styles |

#### CTFtime Writeup Archive

The writeup section is CTFtime's most underutilized feature for preparation.

```
https://ctftime.org/writeups
https://ctftime.org/event/[event_id]/tasks/   ← per-competition task list with writeup links
```

**Filtering strategy for skill development:**

- Filter by category (if available) to survey how a specific technique appears across competitions
- Sort by rating to find community-vetted high-quality writeups
- Filter by team to study how top teams (perfect blue, Shellphish, DiceGang, HITCON) approach specific categories

#### CTFtime Team and Player Pages

Team pages expose historical performance data useful for benchmarking:

```
https://ctftime.org/team/[team_id]
```

Study the competition history of teams one tier above yours. Identify which competitions they perform well in, which categories dominate their solves, and how their rating trajectory developed. [Inference: teams that improve rapidly tend to participate consistently in medium-weight events rather than exclusively targeting top-tier competitions.]

#### CTFtime API

CTFtime exposes a public API for programmatic access to event and team data:

```bash
# Upcoming events (next 30 days)
curl "https://ctftime.org/api/v1/events/?limit=10&start=$(date +%s)&finish=$(($(date +%s) + 2592000))" \
  | python3 -m json.tool

# Team info by ID
curl "https://ctftime.org/api/v1/teams/[team_id]/" | python3 -m json.tool

# Top teams overall
curl "https://ctftime.org/api/v1/top/" | python3 -m json.tool
```

`date +%s` — outputs current Unix timestamp.  
`$(($(date +%s) + 2592000))` — adds 30 days in seconds (30 × 86400) to get the end window.  
`python3 -m json.tool` — pretty-prints JSON output for readability.

Build a simple event monitor script:

```python
#!/usr/bin/env python3
# ~/ctf/tools/custom/upcoming_events.py
# Fetch and display upcoming CTF events with key metadata

import requests
import time
from datetime import datetime

def fetch_upcoming(days=14, min_weight=10):
    now = int(time.time())
    end = now + (days * 86400)
    url = f"https://ctftime.org/api/v1/events/?limit=50&start={now}&finish={end}"
    headers = {"User-Agent": "CTF-Planner/1.0"}  # CTFtime requires a User-Agent
    
    resp = requests.get(url, headers=headers)
    events = resp.json()
    
    filtered = [e for e in events if e.get("weight", 0) >= min_weight]
    
    for e in sorted(filtered, key=lambda x: x["start"]):
        start = datetime.fromisoformat(e["start"].replace("Z", "+00:00"))
        print(f"[{e['weight']:>5.1f}] {e['title']:<40} {start.strftime('%Y-%m-%d')} | {e['format']}")

if __name__ == "__main__":
    fetch_upcoming(days=30, min_weight=15)
```

---

### GitHub: The Tool and Challenge Repository Layer

GitHub is the primary distribution mechanism for CTF tools, challenge archives, and team writeup collections. Knowing how to search and navigate it efficiently matters.

#### High-Value Repository Categories

**Tool repositories** — maintained utilities for specific challenge types:

| Tool | Repo | Primary Use |
|---|---|---|
| pwntools | `Gallopsled/pwntools` | Binary exploitation framework |
| pwndbg | `pwndbg/pwndbg` | GDB enhancement for pwn |
| ROPgadget | `JonathanSalwan/ROPgadget` | ROP chain construction |
| angr | `angr/angr` | Binary analysis / symbolic execution |
| CyberChef | `gchq/CyberChef` | Encoding/decoding/transformation |
| Volatility3 | `volatilityfoundation/volatility3` | Memory forensics |
| impacket | `fortra/impacket` | Windows/AD protocol exploitation |
| RsaCtfTool | `RsaCtfTool/RsaCtfTool` | RSA attack automation |
| xortool | `hellman/xortool` | XOR key analysis |
| stegoveritas | `bannsec/stegoveritas` | Steganography analysis |
| binwalk | `ReFirmLabs/binwalk` | Firmware/file carving |
| PEDA | `longld/peda` | GDB exploit development |

**Challenge archive repositories** — past competitions with files intact:

```
# Search pattern on GitHub
ctf challenges 2024
picoctf problems
[competition name] challenges site:github.com
```

Notable archive repos:

- `picoCTF` official repos — educational challenges with source
- `pwn.college` — structured pwn curriculum with challenge binaries
- `cryptopals` — canonical crypto challenge sets (not CTF but foundational)
- Team repos following pattern `[teamname]/ctf-[year]` or `[teamname]/writeups`

#### GitHub Search Operators for CTF

```bash
# Find writeup repos for a specific competition
# Search: googlectf 2024 writeup

# Find challenge files
# Search: filename:Dockerfile ctf pwn challenge

# Find exploit scripts
# Search: from pwn import extension:py

# Find tools for a specific technique
# Search: padding oracle python exploit
```

In the GitHub search UI, use these operators:

```
language:python topic:ctf
topic:writeup topic:ctf pushed:>2024-01-01
org:google filename:challenge.py
```

`pushed:>2024-01-01` — filters to repos updated after January 2024, useful for finding active maintained tools.  
`topic:ctf` — GitHub topic tag filtering; many tool repos self-tag.

#### Watching and Starring Strategy

Do not use stars as a bookmarking system — the list becomes unmanageable. Instead:

```
Stars    → tools you actively use or reference
Watch    → repos you want update notifications for (active tool development)
Fork     → tools you intend to modify or contribute to
```

For challenge archive repos you only want to search, avoid starring — use GitHub's search directly or maintain your own reference list in `~/ctf/reference/`.

#### Setting Up Git-Based Writeup Publishing

```bash
# Initialize a writeup repository
mkdir ~/ctf/writeups && cd ~/ctf/writeups
git init
git remote add origin git@github.com:[username]/ctf-writeups.git

# Consistent commit message format
git add competitions/2024-googlectf/web-challenge.md
git commit -m "writeup: GoogleCTF 2024 - web/challenge-name [500pts, 7 solves]"
git push origin main
```

A consistent commit message format makes your writeup repo searchable and readable as a changelog of your CTF history.

#### GitHub Actions for Automatic Writeup Indexing

```yaml
# .github/workflows/index.yml
# Automatically generate a README index of all writeups

name: Index Writeups
on:
  push:
    paths:
      - 'competitions/**/*.md'

jobs:
  index:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Generate index
        run: |
          echo "# CTF Writeup Index" > README.md
          echo "" >> README.md
          # Find all writeup markdown files and list them with competition context
          find competitions -name "*.md" | sort | while read f; do
            comp=$(echo $f | cut -d/ -f2)
            cat=$(echo $f | cut -d/ -f3)
            name=$(basename $f .md)
            echo "- [$name]($f) — $comp / $cat" >> README.md
          done
      - name: Commit index
        run: |
          git config user.email "actions@github.com"
          git config user.name "GitHub Actions"
          git add README.md
          git diff --quiet && git diff --staged --quiet || git commit -m "auto: update writeup index"
          git push
```

---

### Discord Communities

Discord has largely replaced IRC as the real-time coordination layer for CTF communities. The key distinction from GitHub and CTFtime is that Discord is primarily a learning and networking environment, not an archival one. Information velocity is high but retention is poor — important information disappears into scrollback.

#### High-Value CTF Discord Servers

**General CTF communities:**

- **CTF Community (official CTFtime Discord)** — Event announcements, team recruitment, category-specific help channels
- **pwn.college** — Structured binary exploitation learning, active mentorship, challenge discussion
- **CryptoHack** — Cryptography-focused, challenge discussion, technique sharing
- **TryHackMe / HackTheBox** — More beginner-oriented but high activity; not pure CTF but overlapping skill set

**Category-specific:**

- **Reversing.Kr community** — Reverse engineering focus
- **pwnable.kr / pwnable.tw communities** — Binary exploitation practice
- **CSAW CTF server** — Major university competition with year-round community

**Top team public servers** — Several top CTF teams maintain public Discord servers for community engagement. Finding these requires either direct invitation, CTFtime team page links, or being active in the general community.

#### Discord Search as a Knowledge Tool

Discord's search (`Ctrl+F` in channel, or the global search) is underutilized. In high-activity CTF servers, challenge-specific discussions accumulate over time and are searchable:

```
# Search patterns in CTF Discord servers
from:@username challenge-name
in:#web-exploitation padding oracle
has:link writeup googlectf
before:2024-06-01 mentions:@role-name
```

`has:link` — filters to messages containing URLs, useful for finding shared writeups or tools.  
`from:@username` — filters to messages from specific community members (useful for following known experts).

#### Effective Discord Participation

Discord behavior in CTF communities has established norms:

**During competition:** Most major CTF servers have a `#during-competition` or `#no-spoilers` channel. Sharing solutions or heavy hints during active competition is a community norm violation, even in private servers. Wait for the competition to end or use team-private channels.

**Asking for help:** The quality of responses you receive scales directly with the quality of your question. The pattern:

```
"I'm working on [challenge name] from [competition].
Category: [web/pwn/crypto/etc]
What I've tried: [specific steps]
What I observed: [specific output or behavior]
Where I'm stuck: [specific question]"
```

dramatically outperforms "how do I solve X challenge." The former demonstrates effort and surfaces the actual knowledge gap; the latter signals you want the answer, not understanding.

**After competition:** Post-competition discussion channels are where the real learning happens. Engage with "how did you approach the [specific step]" questions rather than just reading solutions.

#### CTF Team Recruitment via Discord

If you are looking to join a team or recruit members, Discord is the primary venue. CTFtime's team search is stale; Discord is live.

Effective recruitment signals:

- Active participation in challenge discussion channels (demonstrates engagement)
- Public writeup repository linked in your profile (demonstrates output)
- Specific category expertise stated clearly ("strong in web and crypto, learning pwn")
- Time zone and availability communicated explicitly (critical for competition planning)

---

### Aggregating Across Platforms: A Personal Intelligence System

The real skill is synthesizing information across all three layers into a coherent preparation and competition workflow.

```mermaid
graph LR
    A[CTFtime] -->|Event calendar\nWriteup links\nTeam ratings| D[Personal CTF\nKnowledge Base]
    B[GitHub] -->|Tool updates\nChallenge archives\nWriteup repos| D
    C[Discord] -->|Live hints\nTechnique discussion\nTeam coordination| D
    D -->|Competition prep\nTool selection\nPatternrecognition| E[Competition Performance]
    E -->|Writeup output| B
    E -->|Rating update| A
```

#### Personal Aggregation Tooling

A simple RSS/notification pipeline reduces the friction of monitoring multiple platforms:

```bash
# Monitor CTFtime for new events via RSS
# CTFtime provides RSS at: https://ctftime.org/event/list/upcoming/rss/

# Add to your RSS reader (newsboat on Arch is excellent)
# ~/.config/newsboat/urls
https://ctftime.org/event/list/upcoming/rss/  CTF "~CTFtime Upcoming"

# Monitor GitHub repos for releases
# GitHub provides per-repo RSS:
# https://github.com/[user]/[repo]/releases.atom

# Example: monitor pwntools releases
https://github.com/Gallopsled/pwntools/releases.atom  tools "~pwntools releases"
```

```bash
# newsboat keybindings reference
# r     — refresh selected feed
# R     — refresh all feeds
# Enter — open item
# o     — open in browser
```

#### Weekly CTF Preparation Routine

A structured weekly rhythm extracts more value from the resource ecosystem than ad-hoc browsing:

```
Monday    : CTFtime review — upcoming events in next 30 days, decide participation targets
Tuesday   : Writeup reading — 2-3 writeups from last weekend's competitions, technique extraction
Wednesday : Tool/skill practice — pwn.college, CryptoHack, or challenge from archive repo
Thursday  : Writeup reading continued + Discord engagement in category channels
Friday    : Pre-competition prep if weekend event — environment check, team coordination
Weekend   : Active competition or challenge practice
```

---

### Platform-Specific Quality Signals

Not all resources are equal. Develop filters for quality:

**CTFtime writeup quality signals:**
- High community rating (shown as stars)
- From teams ranked in top 50 globally
- Includes challenge files or reproduction steps
- Contains failed attempts section
- Published within 48 hours of competition end (memory intact)

**GitHub repo quality signals:**
- Recent commit activity (within 6 months for tools)
- Open issues being responded to
- Stars from accounts with CTF-relevant profiles
- README includes usage examples, not just installation
- Has a test suite or example challenge folder

**Discord community quality signals:**
- Pinned resources are maintained and current
- Moderators are active CTF practitioners (check CTFtime profiles)
- Channels are category-organized, not a single `#general`
- Post-competition discussion is substantive, not just flag sharing
- New members are onboarded with resource links, not ignored

---

### Offline Archiving for Competition Reliability

Competition infrastructure sometimes goes down. Critical resources should be locally cached:

```bash
# Archive key writeup repos locally
git clone --depth=1 https://github.com/danielmiessler/SecLists ~/ctf/reference/SecLists
git clone --depth=1 https://github.com/swisskyrepo/PayloadsAllTheThings ~/ctf/reference/PayloadsAllTheThings
git clone --depth=1 https://github.com/nicowillis/CTF-Cheatsheet ~/ctf/reference/CTF-Cheatsheet

# Keep them updated
# Add to a weekly cron or systemd timer:
find ~/ctf/reference -maxdepth 1 -type d -name "*.git" -prune -o \
     -maxdepth 1 -mindepth 1 -type d -print | \
     xargs -I{} git -C {} pull --ff-only
```

`--depth=1` — shallow clone saves significant disk space and time when you only need current state, not full history.  
`--ff-only` — only fast-forward updates; prevents merge commits on pull, fails cleanly if the remote diverged.  
`-C {}` — runs git in the specified directory, allowing `xargs` to iterate over multiple repos.

---

**Related Topics:**

- Building a personal CTF wiki with Obsidian or flat-file Markdown
- Automated competition monitoring with CTFtime API and notification bots
- Team communication infrastructure: Discord bots, shared notepads, CTFd self-hosting
- Following specific CTF researchers and practitioners on GitHub and blogs
- pwn.college and CryptoHack as structured skill-building platforms
- Tracking technique exposure: building a personal challenge taxonomy
- Contributing to open-source CTF tools as community participation
- CTF blog aggregation: 0xdf, LiveOverflow, Trail of Bits, Google Project Zero