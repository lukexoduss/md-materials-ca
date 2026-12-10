## CTF Platform Familiarity: PicoCTF, CTFd, rCTF, ICTF

---

### Overview

CTF competitions are hosted on platforms that standardize how challenges are presented, flags are submitted, and scoreboards are managed. Understanding the quirks, features, and infrastructure of each platform accelerates your setup time during a live competition and prevents wasted effort on platform-specific friction rather than actual challenge solving.

Platforms differ in three critical dimensions: **flag format**, **challenge delivery mechanism** (static file, dynamic instance, netcat endpoint), and **scoring model** (static vs. dynamic). Knowing these ahead of time means you spend zero time during competition reading documentation.

---

### Flag Formats and Why They Matter

Every platform enforces a flag format that your submission must match exactly. String comparison is case-sensitive on all major platforms. Trailing whitespace, newline characters from `cat`-ing a file, or encoding artifacts will cause a correct flag to be rejected.

| Platform | Typical Format | Example |
|---|---|---|
| PicoCTF | `picoCTF{...}` | `picoCTF{th1s_1s_4_fl4g}` |
| CTFd (default) | Configurable by organizer | `CTF{...}`, `flag{...}` |
| rCTF | `<ctfname>{...}` | `corctf{...}` |
| ICTF | `ictf{...}` | `ictf{example_flag}` |

**Key Points**
- Strip newlines before submitting: `cat flag.txt | tr -d '\n'`
- Flags extracted from binary files may have surrounding null bytes — use `strings` or `xxd` to inspect
- Some CTFd instances use regex validation; the flag format shown in the UI may be a hint about expected structure
- rCTF derives its prefix from the competition's configured name — always check the event's welcome challenge or rules page to confirm the exact prefix

---

### PicoCTF

#### Platform Purpose and Audience

PicoCTF is maintained by Carnegie Mellon University and targets beginners through intermediate players. It runs year-round as picoGym (a persistent practice environment) and as timed competitions. The platform is pedagogically designed — challenges include hints and point to learning resources.

#### Architecture and Access

PicoCTF runs its own custom frontend backed by challenge instances managed through their infrastructure. Challenges requiring a remote connection provide a `nc` address or a web URL directly in the challenge description.

```
nc mercury.picoctf.net 22342
```

- `nc` — netcat, opens a raw TCP connection
- `mercury.picoctf.net` — the competition's challenge server
- `22342` — the port assigned to this specific challenge instance

#### Scoring Model

Static scoring — each challenge has a fixed point value regardless of how many teams solve it. This means the scoreboard reflects raw challenge completion count weighted by difficulty, not solver count.

#### Features Relevant to CTF Players

- **Hints system**: Hints cost points (deducted from your score). In a competitive event, avoid hints unless you are completely stuck, because the deduction is permanent. In picoGym practice, use hints freely — no competitive consequence.
- **Webshell**: PicoCTF provides an in-browser Linux shell. [Inference] This is likely a containerized environment per-user. Useful if your local tooling is unavailable, but your own Arch+BlackArch setup is superior — use the webshell only to fetch files to your local machine when direct download is unavailable.
- **Challenge instance system**: Some challenges say "Launch Instance" — this spins up a per-user Docker container. The instance has a timeout; if it expires, relaunch it. Your progress inside the container is not saved between launches.

#### Navigating the Challenge Browser

Challenges are categorized: General Skills, Cryptography, Web Exploitation, Reverse Engineering, Forensics, Binary Exploitation. During timed competition, sort by point value ascending and scan all categories before committing to any single challenge. Low-point challenges are often solvable in minutes.

#### Flag Submission Pitfalls

- Flags in PicoCTF challenges are sometimes embedded in files, sometimes printed by a remote service, and sometimes constructed from multiple pieces across a challenge series.
- Challenge series (e.g., "format string 0, 1, 2, 3") share a narrative — solving earlier ones teaches the technique for later ones. Do not skip series members.

---

### CTFd

#### What CTFd Is

CTFd is an open-source CTF framework written in Python (Flask). It is the most widely deployed CTF platform — the majority of independent CTF competitions (DEF CON CTF qualifiers, many university CTFs, corporate CTFs) run on CTFd or a fork of it. Understanding CTFd's structure means you understand most competitions you will encounter.

**Repository**: `https://github.com/CTFd/CTFd`

#### Challenge Types in CTFd

CTFd supports multiple challenge type plugins:

| Type | Behavior |
|---|---|
| Standard | Submit a static flag string |
| Dynamic | Flag is generated per-team (prevents flag sharing) |
| Multiple choice | Select from options (rare in serious CTFs) |
| Manual | Organizer grades submission (common for pwn/RE with writeup requirement) |

Dynamic flags are per-team tokens — a flag you find in a writeup from another team will not work for you. Recognize this when a flag looks like a UUID or random hash.

#### Scoring Models

**Static scoring**: Fixed point value. Simple, but discourages attempting hard challenges if you are unlikely to finish.

**Dynamic scoring (decay model)**: The challenge starts at a maximum point value (e.g., 500) and decays toward a minimum (e.g., 100) as more teams solve it. The decay function is typically:

$$
\text{points} = \max\left(\text{min\_pts}, \left\lfloor \frac{\text{max\_pts} - \text{min\_pts}}{1 + \left(\frac{N-1}{d}\right)^2} + \text{min\_pts} \right\rfloor\right)
$$

Where $N$ is the number of solves and $d$ is a decay constant set by organizers.

**CTF competition implication**: In dynamic scoring events, first blood (first solve) on a hard challenge earns maximum points. Second and third solves earn nearly the same. Once 20–30 teams solve a challenge, the points drop sharply. Prioritize novel or hard challenges early.

#### API Endpoints

CTFd exposes a REST API. [Inference] Most CTFd instances do not restrict authenticated API access, meaning you can script interactions.

```bash
# Retrieve challenge list (authenticated session cookie required)
curl -s https://ctf.example.com/api/v1/challenges \
  -H "Authorization: Token YOUR_API_TOKEN" \
  | jq '.data[] | {id, name, category, value, solves}'
```

- `-s` — silent mode, suppresses curl progress output
- `-H "Authorization: Token ..."` — passes your CTFd API token (found in your profile settings)
- `jq '.data[] | {id, name, category, value, solves}'` — extracts specific fields from each challenge object in the JSON response

**Why this matters**: You can build a local dashboard, auto-track unsolved challenges, or monitor first-blood opportunities without repeatedly reloading the browser.

#### File Downloads and Challenge Assets

CTFd serves challenge files from `/files/` paths. Files are often UUID-namespaced to prevent enumeration, but the URL is visible in the challenge detail API response. Download all challenge files immediately when a competition starts — organizers sometimes take challenges offline or modify files mid-competition.

```bash
# Bulk download all challenge files using the API
curl -s https://ctf.example.com/api/v1/challenges \
  -H "Authorization: Token YOUR_TOKEN" | \
  jq -r '.data[].files[]?' | \
  xargs -I{} curl -sO "https://ctf.example.com{}"
```

#### CTFd Admin Panel (If You Are Organizing)

Understanding the admin side helps you recognize challenge structure when competing:
- Challenges can have **prerequisites** (challenge A unlocks challenge B)
- **Visibility** can be timed (challenge appears at a specific time during the CTF)
- **Max attempts** limits flag submission tries — brute-forcing flag variations is not viable when max attempts is set to 5

---

### rCTF

#### What rCTF Is

rCTF is an open-source CTF platform developed by redpwn, a prominent competitive CTF team. It was built specifically to handle high-load competitions with performance as a primary concern. Competitions using rCTF include redpwnCTF and corCTF.

**Repository**: `https://github.com/redpwn/rCTF`

#### Architectural Differences from CTFd

rCTF is built on a Node.js backend with a React frontend. Challenge instances are managed through rCTF's integration with **rCDS** (redpwn CTF Deployment System), which orchestrates per-team Docker containers at scale.

```
Challenge: baby-pwn
Instance: https://baby-pwn-<team-token>.chal.corctf.com
```

Per-team subdomains are generated from a team token — your instance URL is unique to your team. This makes it impossible to share instances across teams (intentional — prevents collaboration on pwn challenges).

#### Flag Format Specifics

The flag prefix in rCTF is the competition's `ctfName` configuration field. Always verify by checking:
1. The competition's rules/about page
2. The welcome/sanity-check challenge (almost every CTF has one with an obvious flag)

**Never assume the prefix.** Submitting `flag{...}` when the correct prefix is `corctf{...}` wastes attempts if max-attempt limits are set.

#### Scoring

rCTF uses dynamic scoring by default with a similar decay model to CTFd. The specific formula [Unverified — implementation may vary by competition configuration]:

$$
\text{points} = \left\lfloor \frac{500}{\left(1 + \frac{\max(0, N-1)}{d}\right)} \right\rfloor
$$

Where $N$ is solver count and $d$ is the decay factor. First solve always earns maximum configured points.

#### rCTF-Specific Features

- **Team token system**: Instead of passwords, rCTF generates a persistent team token. Guard this token — anyone with it can submit flags as your team.
- **Upload size limits**: rCTF has configurable file size limits. Large binary challenges may be hosted externally (Google Drive, direct server link) rather than through rCTF's file storage.
- **Leaderboard graph**: rCTF shows a score-over-time graph for each team. During competition, this graph reveals when rival teams are making breakthroughs — a sudden score jump at 3 AM suggests they solved a hard challenge you have not.

---

### ICTF (International CTF)

#### What ICTF Is

ICTF (iCTF in historical references) is hosted by UC Santa Barbara's security lab (SecLab) and is one of the longest-running academic CTFs. It operates as an **Attack-Defense CTF** rather than a Jeopardy-style competition. This is a fundamentally different format.

#### Attack-Defense Format

In Attack-Defense CTFs, each team receives an identical vulnerable server (a "vulnbox"). Teams must:
1. **Defend** their own vulnbox by patching vulnerabilities
2. **Attack** other teams' vulnboxes by exploiting the same vulnerabilities
3. **Submit flags** stolen from other teams' running services

Flags are rotated by the game server at regular intervals (tick-based). A flag stolen from Team B's service is only valid for the current tick — stale flags are rejected.

```
Game Server → Distributes flags to all team vulnboxes every N minutes (tick)
Your Team  → Attack other vulnboxes → Steal their current flags → Submit to game server
           → Defend your vulnbox → Prevent others from stealing your flags
```

#### ICTF Infrastructure Understanding

- **Vulnbox**: A VM or container running intentionally vulnerable services. You access yours via VPN or SSH.
- **Tick**: The time interval (commonly 2–5 minutes) between flag rotations. Your exploit must be fast and automated.
- **SLA (Service Level Agreement)**: If your own service goes down (you patched too aggressively and broke it), you lose SLA points. You cannot simply firewall everything — the game server checks service availability.

#### Attack-Defense CTF Strategy (Distinct from Jeopardy)

**Jeopardy mindset** — solve challenges in isolation, submit once, done.

**Attack-Defense mindset** — develop automated exploit pipelines that run every tick:

```python
# Conceptual exploit loop structure
while competition_running:
    for team in get_active_teams():
        flag = exploit_service(team.ip, team.port)
        if flag and is_current_tick(flag):
            submit_flag(flag)
    sleep(tick_interval)
```

**Key Points**
- Patch your service first (get stable SLA), then attack
- Exploits must be idempotent and handle network failures gracefully
- Flag format: `ictf{...}` but the flag content is team-and-tick-specific — do not hardcode expected flag values
- Store all stolen flags with timestamps; game servers sometimes accept late submissions with point penalties

#### Networking in ICTF

You connect to the ICTF network via OpenVPN. All team vulnboxes are on the same internal network. Lateral movement between services is expected and intended.

```bash
# Connect to ICTF VPN
sudo openvpn --config ictf_team.ovpn
# --config: specifies the .ovpn file provided by organizers

# Scan all vulnboxes for a specific service port
nmap -p 8080 10.60.0.0/16 --open -oG vulnboxes.txt
# -p 8080: scan only port 8080 (the target service port)
# 10.60.0.0/16: the internal CTF network range (verify with organizers)
# --open: only show hosts with the port open
# -oG: output in grepable format for scripting
```

---

### Cross-Platform Operational Habits

#### First 15 Minutes of Any Competition

Regardless of platform, execute this checklist before touching any challenge:

1. **Read the rules** — flag format, allowed tools, disallowed actions (DoS, bruteforcing competition infrastructure)
2. **Submit the sanity/welcome challenge** — confirms your flag format assumption and verifies submission is working
3. **Download all visible challenge files immediately** — before any challenges go offline or get modified
4. **Map the scoreboard** — identify how many teams are competing, which categories exist, and the scoring model
5. **Set up your working directory structure**:

```bash
mkdir -p ctf_name/{web,crypto,re,pwn,forensics,misc}
cd ctf_name
```

#### Avoiding Platform-Specific Submission Errors

```bash
# Safe flag submission — strip whitespace and newlines before manual copy
flag=$(cat flag.txt | tr -d '[:space:]')
echo "Submit: $flag"

# Verify flag matches expected format with grep
echo "$flag" | grep -E '^picoCTF\{[^\}]+\}$'
# -E: extended regex
# ^picoCTF\{: flag must start with picoCTF{
# [^\}]+: one or more characters that are not }
# \}$: must end with }
```

#### Browser Setup for Web-Based Platforms

- Use Firefox with these extensions during CTFs: **FoxyProxy** (quick proxy switching to Burp), **Cookie-Editor** (manual cookie manipulation), **Wappalyzer** (technology fingerprinting)
- Keep Burp Suite running with intercept off — all traffic is logged in HTTP history even without active interception
- Open the platform in a separate Firefox profile from your daily browsing — prevents cookie conflicts and allows clean session management

---

### Platform Comparison Summary

| Feature | PicoCTF | CTFd | rCTF | ICTF |
|---|---|---|---|---|
| Format | Jeopardy | Jeopardy | Jeopardy | Attack-Defense |
| Scoring | Static | Static or Dynamic | Dynamic | SLA + Attack points |
| Instances | Per-user | Per-team (plugin) | Per-team (rCDS) | Per-team vulnbox |
| API | Limited | Full REST API | REST API | Game server API |
| Primary Audience | Beginners–Intermediate | All levels | Intermediate–Advanced | Advanced/Academic |
| Flag sharing risk | Low (static) | High (use dynamic flags) | Low (per-team) | N/A (tick-rotated) |

---

**Related Topics**
- CTF team coordination tools: CTFNote, HedgeDoc, shared tmux sessions
- Setting up a competition workspace: directory structure, tool aliases, VPN configuration
- Scoreboard analysis and strategic challenge selection
- Writing automated flag submission scripts with Python `requests`
- Attack-Defense CTF exploit automation with pwntools and asyncio
- CTFd API scripting for competition monitoring
- rCDS and Docker-based challenge instance architecture
- Flag format regex patterns across major competitions
- picoGym as a training ground: structured practice path