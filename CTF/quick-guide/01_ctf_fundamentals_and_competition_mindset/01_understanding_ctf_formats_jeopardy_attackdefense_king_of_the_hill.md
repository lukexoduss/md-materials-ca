## Understanding CTF Formats: Jeopardy, Attack-Defense, King of the Hill

CTF competitions are structured around distinct formats that reward different skill profiles. Before optimizing your preparation, you need to understand what each format demands mechanically — not just strategically.

---

### Jeopardy Format

#### Underlying Model

Jeopardy CTFs are discrete, static challenge sets. Each challenge is an independent puzzle with a hidden string (the flag) embedded in a binary, service, file, or protocol. Solving it yields the flag; submitting the flag awards points. There is no interaction between teams.

The format mirrors a constraint satisfaction problem: given an artifact and limited context, recover a specific string.

#### Structure

- Challenges are grouped by category (Web, Crypto, Rev, Pwn, Forensics, Misc, etc.)
- Each challenge has a fixed point value, or dynamic scoring where value decreases as more teams solve it
- Flags follow a known format: `CTF{...}`, `flag{...}`, or competition-specific patterns
- Time-boxed: typically 24–72 hours

#### Dynamic Scoring

Most modern platforms (CTFd, rCTF) use dynamic scoring:

$$\text{points}(n) = \max\left(\text{min\_pts},\ \text{max\_pts} - \lfloor k \cdot (n - 1) \rfloor\right)$$

where $n$ is the number of solves and $k$ is the decay constant. Early solves on hard challenges carry disproportionate value.

**Key Points**
- First Blood (first solve) is prestigious but not always worth the time cost
- Unsolved challenges ("zeroes") at competition end are common targets for writeups
- Flag format regex is useful for scripting: `grep -oP 'CTF\{[^}]+\}'`

#### Recognizing What's Being Tested

Each category maps to a CS subdomain:

| Category  | Core Concept                                  |
| --------- | --------------------------------------------- |
| Web       | HTTP, trust boundaries, input sanitization    |
| Crypto    | Number theory, protocol design, entropy       |
| Rev       | Compiler output, ISA semantics, control flow  |
| Pwn       | Memory layout, privilege separation, ABI      |
| Forensics | File formats, filesystem structures, metadata |
| Stego     | Signal encoding, LSB, carrier media           |
| OSINT     | Information theory, data aggregation          |

#### Practical CTF Application

A common beginner error is treating all challenges as equally solvable. Triage matters:

1. Read all challenge titles and descriptions first
2. Identify quick wins (encoding challenges, low-point web, sanity checks)
3. Assign challenges to team members by specialization
4. Time-box: if no progress in 45–60 minutes, rotate

**Example**

A challenge titled *"Warmup"* provides a file `flag.txt.enc` and a Python script. The script XORs the flag with a single byte key. Recognizing this as a single-byte XOR (brute-forceable in 256 iterations) and knowing the flag prefix `CTF{` is enough to recover the key:

```python
ciphertext = open("flag.txt.enc", "rb").read()
known = b"CTF{"
for key in range(256):
    if ciphertext[0] ^ key == known[0]:
        print(key, bytes(b ^ key for b in ciphertext))
```

**Key Points**
- The known plaintext attack works here because flag format is predictable
- This pattern (known prefix, single-byte key) recurs frequently in Jeopardy crypto

#### Platforms

- **CTFd** — most common, open source, used by hundreds of competitions
- **rCTF** — RedpwnCTF's platform, also open source
- **picoCTF** — educational, persistent challenges, beginner-friendly
- **ASIS CTF, pwn.college, HackTheBox CTF events** — varied difficulty

---

### Attack-Defense Format

#### Underlying Model

Attack-Defense is a game-theoretic format. Each team receives an identical VM or network environment running a set of vulnerable services. Teams simultaneously:

1. **Attack** opponent services to steal flags
2. **Defend** their own services to prevent flag theft
3. **Keep services alive** (SLA checks — service availability is scored)

This models real adversarial security: patch your systems while exploiting others. It requires understanding vulnerability classes deeply enough to both exploit and remediate them.

#### Scoring Model

Scoring varies by organizer, but the common model:

$$\text{score} = \text{attack\_points} + \text{defense\_points} - \text{SLA\_penalties}$$

- **Attack points**: earned per flag stolen from an opponent's service
- **Defense points**: earned when opponents fail to steal your flag (i.e., you successfully defended)
- **SLA penalty**: deducted when your service is down or returns wrong output during automated checks

[Inference] Patching aggressively without testing can trigger SLA failures, costing more than the defense was worth.

```
Round N:
  - Automated checker hits your service → must respond correctly
  - You submit stolen flags to the game server → earn attack points
  - Opponents submit flags from your service → you lose defense points
```

#### The Service Lifecycle

```mermaid
flowchart LR
    A[Round Start] --> B[Checker Bot Tests Your Service]
    B --> C{Service OK?}
    C -- Yes --> D[Defense Points Earned]
    C -- No --> E[SLA Penalty Applied]
    A --> F[You Attack Opponent Services]
    F --> G[Steal Flags]
    G --> H[Submit to Scoreboard]
    H --> I[Attack Points Earned]
```

#### Recognizing the Skills Tested

Attack-Defense demands a different skill profile than Jeopardy:

- **Speed over depth**: you need working exploits within minutes, not hours
- **Patch engineering**: understand the vulnerability well enough to fix it without breaking functionality
- **Network operations**: traffic analysis, exploit scripting, flag exfiltration at scale
- **Automation**: manually exploiting 10+ teams per round is infeasible — you write exploit scripts that loop

#### Common Vulnerability Classes in A-D

These recur because they're patchable without full rewrites:

- SQL injection with string concatenation → parameterize queries
- Command injection via `os.system(user_input)` → sanitize or use `subprocess` with list args
- Insecure deserialization → validate before deserializing
- Hardcoded credentials or predictable tokens → rotate per-team flag tokens

#### Exploit Automation Pattern

```python
import requests
import sys

TARGET = sys.argv[1]  # team IP, iterated in outer loop

def exploit(target):
    # e.g., SQLi to dump current flag token
    payload = "' UNION SELECT flag FROM flags-- "
    r = requests.get(f"http://{target}:8080/search", params={"q": payload})
    return extract_flag(r.text)

# Submit to game server
def submit(flag):
    requests.post("http://gameserver/flags", json={"flag": flag})
```

[Inference] Most A-D flag stores rotate flags per round (every 2–5 minutes), so stale flags are rejected. Your exploit loop needs to run continuously.

#### Defense Patterns

Defensive actions fall into three tiers:

**Tier 1 — Immediate (minutes)**
- Change default credentials
- Identify and disable unused endpoints
- Add input length limits

**Tier 2 — Surgical patch (10–30 min)**
- Fix the specific vulnerable code path
- Test against the checker bot's expected behavior
- Deploy without restarting unnecessarily

**Tier 3 — Hardening (if time permits)**
- Add WAF-style filtering at the reverse proxy layer
- Rotate secrets
- Log all incoming requests for forensic replay

**Key Points**
- Never patch in a way that changes the service's external behavior (breaks SLA)
- Patching faster than your opponents creates a scoring delta — they lose attack points against you while you gain them against everyone else

#### Notable A-D Competitions

- **iCTF (UCSB)** — the original, runs annually
- **DEFCON CTF Finals** — the most prestigious, uses A-D or hybrid formats
- **CyberChallenge.IT** — Italian national competition, A-D format
- **RuCTF** — Russian national, classic A-D structure

---

### King of the Hill Format

#### Underlying Model

King of the Hill (KotH) introduces a shared resource that all teams contest. One flag or set of flags exists on a single machine; owning it means planting your own identifier and preventing others from displacing it. Unlike A-D, there's no "your server" — it's a shared battlefield.

The CS analog is a mutex under adversarial contention: you hold the lock, others try to preempt you.

#### Scoring Model

Points accumulate over time based on ownership duration:

$$\text{score} = \sum_{t} \mathbb{1}[\text{your\_id on machine at time } t] \cdot w_t$$

where $w_t$ may be constant or decay as more teams gain access. The key insight: **holding longer is worth more than getting there first**.

#### Structure

- A vulnerable machine is made available to all teams simultaneously
- Teams exploit it, escalate privileges, and write their team ID to a specific location (e.g., `/root/king.txt`)
- A scoring daemon reads that file every N seconds
- Other teams attempt to overwrite it or lock you out

```mermaid
flowchart TD
    A[Machine Goes Live] --> B[All Teams Attempt Initial Exploit]
    B --> C[First Team Gains Shell]
    C --> D[Write Team ID to king.txt]
    D --> E[Scoring Daemon Awards Points]
    E --> F{Other Teams Attacking?}
    F -- Yes --> G[Persistence & Lockout Techniques]
    G --> E
    F -- No --> E
```

#### Recognizing the Skills Tested

KotH tests a uniquely operational skill set:

- **Rapid exploitation**: initial foothold in minutes
- **Privilege escalation**: almost always required to reach the scoring file
- **Persistence**: maintaining access under active adversarial conditions
- **Anti-forensics / lockout**: techniques to prevent others from replicating your access
- **Situational awareness**: monitoring who else is on the machine

#### Exploitation Phase

The machine will have one or more known vulnerability classes. Common KotH patterns:

- Web app with RCE → reverse shell → privesc
- SSH service with weak credentials or known CVE
- Misconfigured SUID binary → local root
- Kernel exploit (less common, machine-specific)

#### Persistence Techniques

Once you have root, persistence is the differentiator:

```bash
# Add SSH authorized key (survives session loss)
echo "ssh-rsa AAAA...your_key..." >> /root/.ssh/authorized_keys

# Cron job to rewrite king file
echo "* * * * * echo 'TEAM_ID' > /root/king.txt" | crontab -

# Remove other teams' cron jobs
crontab -l | grep -v "OTHERTEAM" | crontab -

# Lock out others by restricting SSH (risky — may lock yourself out)
# [Inference] Organizers often have reset mechanisms; aggressive lockout may trigger intervention
```

**Key Points**
- `crontab` persistence is detectable and can be overwritten by others with root
- Deeper persistence (init scripts, systemd units, kernel modules) is harder to evict but riskier
- Monitoring `/root/king.txt` with `inotifywait` lets you detect when you've been displaced

#### Privilege Escalation Reference

[Inference] The following are common privesc vectors in KotH machines based on historical patterns; actual challenge configuration varies.

```bash
# SUID binaries — check for unusual entries
find / -perm -4000 -type f 2>/dev/null

# Writable cron directories
ls -la /etc/cron*

# Sudo misconfigurations
sudo -l

# World-writable scripts called by root processes
ps aux | grep root
# then inspect those binaries for writable paths

# Kernel version check for public exploits
uname -r
```

#### Defensive Play in KotH

You're not just attacking; you're holding:

- **Audit active sessions**: `who`, `w`, `last` — know who else is logged in
- **Kill competitor processes**: `ps aux`, `kill` their shells
- **Firewall rules**: `iptables` to block competitor IPs (if known), though this escalates quickly into a firewall war
- **File immutability**: `chattr +i /root/king.txt` — [Inference] organizers may prohibit this; check rules before using it, as it can also block the scoring daemon

#### Monitoring Loop Pattern

```bash
# Watch the king file and alert when displaced
while true; do
    content=$(cat /root/king.txt)
    if [[ "$content" != "YOUR_TEAM_ID" ]]; then
        echo "DISPLACED at $(date)" >> /tmp/alerts.log
        echo "YOUR_TEAM_ID" > /root/king.txt
    fi
    sleep 5
done
```

[Inference] Whether this is allowed or effective depends on the specific KotH rules and whether the scoring daemon has locks on the file. Behavior is not guaranteed.

#### Notable KotH Competitions and Platforms

- **HackTheBox King of the Hill** — persistent platform, accessible anytime
- **TryHackMe KotH rooms** — beginner-friendly versions
- **CSAW CTF** — has run KotH rounds historically

---

### Format Comparison

| Dimension | Jeopardy | Attack-Defense | King of the Hill |
|---|---|---|---|
| Interaction | None | Team vs. Team | All vs. All |
| Time pressure | Moderate | Extreme | Extreme |
| Primary skill | Deep analysis | Speed + automation | Exploitation + ops |
| Persistence needed | No | Yes (exploit loop) | Yes (machine holdout) |
| Team size | Any | 5–15 | 3–8 |
| Beginner-friendly | Yes | No | Moderate |
| Closest real-world analog | Bug bounty/audit | Red vs. Blue ops | Active compromise |

---

### Developing Format Intuition

The most common mistake is applying Jeopardy thinking to A-D or KotH: treating each vulnerability as a puzzle to fully understand before acting. In A-D and KotH, a working exploit that you understand 60% is worth more than a perfect exploit you never finish.

Conversely, in Jeopardy, patience and depth pay off — an hour on a hard crypto challenge can yield more points than four quick web solves.

**Key Points**
- Match your decision-making tempo to the format
- In Jeopardy: optimize for coverage then depth
- In A-D: optimize for automation and SLA stability
- In KotH: optimize for foothold speed then persistence durability

---

**Related Topics**

- CTFd platform internals and flag submission APIs
- Scoreboard strategy: when to solve vs. when to pivot
- Building a team exploit framework for A-D automation
- Privesc methodology for KotH (LinPEAS, pspy, SUID abuse)
- Persistence techniques: cron, systemd, PAM modules, SSH keys
- Flag format detection and automated grep patterns
- Time management and triage frameworks for 24-hour Jeopardy events
- Network segmentation in A-D: understanding the game network topology
- Writing CTF writeups for learning consolidation