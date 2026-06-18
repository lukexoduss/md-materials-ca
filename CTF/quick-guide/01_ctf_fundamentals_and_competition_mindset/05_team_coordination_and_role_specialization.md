## Team Coordination and Role Specialization

---

### Overview

A CTF team is not a collection of individuals solving challenges independently — it is a system where specialization, communication, and shared state determine throughput. The ceiling on any solo player is cognitive bandwidth and domain breadth. A well-coordinated team of four outperforms four uncoordinated experts because it parallelizes across challenge categories, shares partial discoveries across challenges, and maintains momentum when individuals are blocked.

This section covers how to structure roles, maintain shared knowledge state, coordinate in real time, and avoid the coordination failures that cost teams points even when they have the technical skill to win.

---

### Why Coordination Fails in Practice

Before prescribing solutions, identify the failure modes that appear repeatedly in CTF teams:

| Failure Mode | Symptom | Cost |
|---|---|---|
| Duplicate work | Two members independently solve the same challenge | Lost person-hours |
| Knowledge silos | One member has a critical insight; others don't know | Blocked progress elsewhere |
| No ownership | A challenge sits in "someone should look at this" state | Never gets attempted |
| Over-collaboration | Four people crowd around one challenge | Three people's time wasted |
| Communication lag | Member finishes a challenge; others don't know for 20 minutes | Delayed pivot decisions |
| Skill mismatch | Wrong person assigned to a challenge | Slower solve, demoralized member |
| No progress visibility | Team lead cannot assess which challenges need help | Poor triage decisions |

Each of these is a systems failure, not a skills failure. Technical excellence does not prevent them.

---

### Role Structures

#### The Specialist-Generalist Model

The most effective small CTF teams (4–6 members) use a **specialist-generalist** structure: each member has one or two categories where they are the team's deepest expert, but all members can contribute to adjacent categories.

```
Member      Specialist          Generalist backup
─────────────────────────────────────────────────
Alice       Cryptography        Forensics, Misc
Bob         Binary Exploitation Reverse Engineering
Carol       Web Exploitation    Misc, OSINT
Dan         Reverse Engineering Binary Exploitation
Eve         Forensics           Steganography, OSINT
```

**Key Points**
- The specialist has first-pick rights on challenges in their category — they decide whether to take a challenge or pass it to a generalist backup
- Generalist backup activates when the specialist is occupied or explicitly passes
- No challenge should sit unassigned for more than 5 minutes after the competition opens

#### The Coordinator Role

In teams of 4+, designate one member as **coordinator** for the first 2 hours of the competition. The coordinator does not solve challenges during this window. Their responsibilities:

- Conduct the first sweep and populate the shared challenge tracker
- Assign initial challenges to specialists
- Monitor progress and trigger rotations when members are blocked
- Watch the scoreboard for solve count changes that indicate tractable challenges
- Manage communication channels

[Inference] The coordinator role feels wasteful to competitive players who want to start solving immediately, but the organizational leverage in the first two hours — when challenge assignments happen and the team's overall strategy gets set — typically outweighs the lost solving time of one person.

After the initial setup phase, the coordinator resumes solving and the team self-coordinates.

#### Role Ownership vs. Role Rigidity

Role assignment is a default, not a constraint. A specialist passes a challenge when:
- They have been on it past their time box with no progress
- Another member has directly relevant experience with a specific technique
- The challenge turns out to be in a different category than initially categorized (e.g., a "web" challenge that requires crypto knowledge)

Never let role pride prevent reassignment. The explicit norm should be: **passing a challenge to a more suitable person is the highest-value action available, not a sign of weakness.**

---

### Shared State Infrastructure

The most critical coordination tool is a single source of truth for challenge state that every team member reads and updates in real time. Without this, the team operates on inconsistent information.

#### Minimum Viable Tracker

At minimum, a shared markdown document with this structure:

```markdown
# [CTF Name] — [Date]
**Flag format**: ctf{...}
**Scoreboard**: https://ctf.example.com
**Team score**: [update manually]

---

## UNSOLVED

### web — jwt_bypass [200pts, 47 solves]
- **Owner**: Carol
- **Status**: IN PROGRESS
- **Findings**: JWT uses HS256, secret appears weak
- **Next step**: hashcat on captured token
- **Time box**: 45min (started 10:15)

### crypto — baby_rsa [100pts, 312 solves]
- **Owner**: Alice
- **Status**: INVESTIGATING
- **Findings**: None yet
- **Time box**: 20min (started 10:05)

---

## SOLVED

### misc — sanity_check [1pt]
- **Solver**: Dan — 10:02
- **Method**: Flag in rules page
- **Flag**: ctf{welc0me}
```

Every member updates their own challenge entry. The coordinator reviews the tracker every 30 minutes and triggers interventions.

#### CTFNote

CTFNote is an open-source collaborative CTF management tool. It provides structured challenge tracking with built-in task assignment, notes per challenge, and a solve log. It runs as a self-hosted web app.

**Repository**: `https://github.com/TFNS/CTFNote`

Features relevant to coordination:
- Per-challenge notes visible to all members simultaneously
- Task assignment with status tracking
- File attachment per challenge (no more "where did you put that binary?")
- CTF timeline view

[Inference] For teams that compete regularly, CTFNote's persistent history across competitions allows you to reference how you solved similar challenges in past CTFs — a meaningful advantage when you encounter the same technique again.

#### HedgeDoc / HackMD

For teams that prefer a lighter setup, HedgeDoc (self-hosted) or HackMD (hosted) provides real-time collaborative markdown. Lower overhead than CTFNote but requires manual structure discipline.

```bash
# Self-host HedgeDoc quickly with Docker
docker run -d -p 3000:3000 quay.io/hedgedoc/hedgedoc:latest
# -d: detached mode (background)
# -p 3000:3000: maps container port 3000 to host port 3000
```

#### Shared tmux Session for Real-Time Pairing

When two members need to work on the same challenge simultaneously, a shared tmux session provides a live terminal view without screen sharing latency.

```bash
# Member A: create a shared session
tmux new-session -s ctf_shared
# -s ctf_shared: names the session

# Member B: attach to the same session (on the same machine or via SSH)
tmux attach-session -t ctf_shared
# -t ctf_shared: target session name
```

Both members see and control the same terminal. For remote access:

```bash
# Member A: start tmux on a shared server and expose via SSH
ssh user@ctf-team-server -t tmux new-session -s shared

# Member B: SSH to the same server and attach
ssh user@ctf-team-server -t tmux attach-session -t shared
```

**Key Points**
- Both members have full control — coordinate verbally or via a side chat to avoid conflicting inputs
- `tmux`'s `set-option -g mouse on` enables mouse scrollback for both participants
- For read-only observation (a third member watching), use `tmux attach-session -t shared -r` where `-r` sets read-only mode

---

### Communication Channels

#### Synchronous vs. Asynchronous Communication

Not all communication has equal urgency. Misrouting communication (treating asynchronous updates as synchronous interruptions) is a major coordination tax.

| Communication type | Channel | Urgency |
|---|---|---|
| "I solved it, flag is X" | Team chat, immediate | High — others may be blocked waiting |
| "I found a potential vulnerability in challenge Y" | Challenge notes | Medium — update and continue |
| "I'm stuck, need a second opinion" | Direct message to specific person | Medium — target the right person |
| "This challenge might be broken" | Team chat | High — prevents wasted effort |
| "Here is my analysis of the binary" | Challenge notes | Low — async, members read when available |

#### Discord as a CTF Operations Center

Most competitive CTF teams use Discord. Structure your server for competition use:

```
Server structure:
├── #announcements      ← Competition organizer updates (read-only)
├── #general            ← Team discussion, morale, non-challenge chat
├── #triage             ← Challenge status updates only (no discussion)
├── #crypto             ← Category-specific working channel
├── #web
├── #pwn-re
├── #forensics-stego
├── #misc-osint
└── #solved             ← Flag confirmation and method summary
```

The `#triage` channel uses a strict format — status updates only, no discussion. This makes it scannable in 10 seconds:

```
[10:22] Alice: baby_rsa SOLVED — fermat factorization, 100pts
[10:31] Carol: jwt_bypass IN PROGRESS — hashcat running on token
[10:45] Bob: heap_of_trouble BLOCKED — no leak gadget found, needs help
[10:46] Dan: heap_of_trouble — on it, joining Bob
```

#### The Help Request Protocol

Unstructured help requests ("I'm stuck on the web challenge") force the recipient to ask multiple clarifying questions before they can contribute. A structured help request gets faster, higher-quality assistance:

```
CHALLENGE: heap_of_trouble
CATEGORY: Pwn, 500pts
WHAT I KNOW: tcache poisoning, using libc 2.35, found UAF in free()
WHAT I TRIED: House of botcake — cannot find a reliable heap leak
WHAT I NEED: Second pair of eyes on the leak primitive; Bob is sharing 
             the binary in #pwn-re
TIME REMAINING ON MY BOX: 40 minutes
```

This format: names the challenge, gives category context, summarizes current state, states the specific blocker, and sets time expectations.

---

### Pairing Patterns

#### Driver-Navigator Model

Adapted from pair programming: one member (driver) controls the keyboard and executes; the other (navigator) thinks at a higher level, suggests approaches, and catches errors.

**Effective for**:
- Binary exploitation — the navigator tracks the heap/stack state while the driver runs GDB commands
- Reverse engineering — navigator reads decompiled code while driver traces dynamic execution
- Crypto implementation — navigator verifies math while driver codes the attack

Rotate driver/navigator every 30–45 minutes to prevent fatigue asymmetry.

#### The Fresh Eyes Rule

When a member has been on a challenge for more than their time box, they must present the challenge to a fresh team member from scratch — not hand over their notes, but explain it verbally as if the listener knows nothing.

This serves two functions:
1. The explanation forces the blocked member to re-examine their assumptions sequentially
2. The fresh member hears the problem without inherited cognitive bias

[Inference] A significant fraction of CTF solves come from this moment — the explanation itself surfaces the error or the overlooked detail, without the fresh member needing to do any work.

#### Asynchronous Handoff

When a member needs to sleep or take a break, they write a handoff note before stepping away:

```markdown
## HANDOFF — heap_of_trouble — Bob → Dan
**Time**: 02:30
**Current state**: 
- Identified UAF in free() at offset 0x1234
- tcache bins confirmed with heapinspect
- Attempted House of botcake twice — segfaults at malloc(0x420)
- GDB script saved at ~/ctf/pwn/heap_of_trouble/exploit.py
- Libc base is leaking correctly (confirmed in debug build)

**Hypothesis**: The chunk size constraint is preventing alignment — 
               try 0x418 instead of 0x420

**What I need**: Fix the size alignment and retry House of botcake.
               If that fails, look for an alternate heap primitive.

**Resources**: 
- https://github.com/shellphish/how2heap/
- GDB session: tmux attach -t heap_shared on ctf-server
```

A complete handoff allows work to continue across sleep cycles in a 48-hour CTF — one of the highest-leverage coordination behaviors available.

---

### Specialization Depth vs. Breadth

#### Building T-Shaped Expertise

Each team member benefits from a **T-shaped** skill profile:
- **Vertical bar**: Deep expertise in 1–2 categories (can solve hard challenges here)
- **Horizontal bar**: Working knowledge of all categories (can solve easy–medium challenges anywhere, can assist specialists)

The horizontal bar prevents situations where a trivial challenge in an unfamiliar category sits unsolved because "that's not my area."

#### Cross-Training Habits

Between competitions:
- Every team member solves at least one challenge outside their specialty per practice session
- Post-CTF retrospectives include the solver explaining their method to the full team
- Hard challenges get a team walkthrough — not just the flag, but the entire reasoning chain

This compounds over competitions. A team that has done 10 CTFs together has cross-trained on 50–100 techniques across all categories.

#### Recognizing Skill Gaps

After a competition, tally challenges by category:

```
Category        Attempted  Solved  Unsolved  Avg time to solve
──────────────────────────────────────────────────────────────
Cryptography    8          7       1         22 min
Web             6          5       1         35 min
Binary Exploit  5          2       3         140 min
Reverse Eng     4          3       1         55 min
Forensics       7          7       0         18 min
```

Binary exploitation has the lowest solve rate and highest time cost — this is where training investment has the highest marginal return. Use this data to assign practice challenges before the next competition.

---

### Coordination Anti-Patterns in Detail

#### The Crowding Effect

More than two people working on the same challenge simultaneously is almost always net-negative. The third person's presence creates coordination overhead (synchronizing on what each person is doing) that exceeds their marginal contribution. The correct response to a hard blocked challenge is to assign exactly one fresh person, not assemble the whole team.

**Exception**: Final 30 minutes of competition. If one challenge is the difference between placements, all-hands is justified.

#### The Silent Solver

A member who finds something interesting but does not communicate it because "they want to finish first" is a coordination liability. In a team competition, there is no individual credit — the team's score is all that matters. Any partial discovery should be in the challenge notes within minutes of being found.

#### The Premature Pivot

Rotating off a challenge too early — before investing sufficient time to form a well-grounded hypothesis about the vulnerability — means the replacement person starts from zero and takes the same initial time to reach the same dead end. Establish a minimum investigation period (15–20 minutes) before any rotation.

#### Status Update Debt

If the shared tracker has not been updated in 2+ hours for an actively worked challenge, the team is operating blind. Enforce a norm: any time you form a new hypothesis or discover a new finding, the tracker gets an update. Even "no progress, still trying X" is valuable information.

---

### Worked Example: Coordination Flow for a 4-Person Team

**Scenario**: 6 hours into a 48-hour CTF, 4 members, 12 challenges remaining (3 solved).

```
10:00 — Competition opens
10:00–10:20 — [Coordinator: Dan] Full sweep, populate tracker, assign challenges
  Alice → crypto/baby_rsa (100pts, 200 solves)
  Alice → crypto/discrete_log (350pts, 12 solves)
  Bob   → pwn/ret2libc (200pts, 89 solves)
  Bob   → pwn/heap_0 (400pts, 8 solves)
  Carol → web/ssrf_me (150pts, 134 solves)
  Carol → web/graphql_injection (300pts, 23 solves)
  Dan   → [coordinator role, no challenge yet]
  Eve   → forensics/pcap_1 (100pts, 201 solves)
  Eve   → forensics/carved_it (250pts, 44 solves)

10:22 — Alice: baby_rsa SOLVED (fermat factorization), moves to discrete_log
10:35 — Eve: pcap_1 SOLVED (HTTP basic auth in cleartext), moves to carved_it
10:40 — Dan: [coordinator role ending] picks up misc/encoding_hell (150pts)
10:50 — Carol: ssrf_me SOLVED, moves to graphql_injection

11:15 — Bob posts BLOCKED on heap_0 (no leak primitive)
11:16 — Dan: finishes encoding_hell SOLVED, joins Bob on heap_0 (driver/nav)
11:18 — Alice: still on discrete_log — posts finding: "using pohlig-hellman, 
         order is smooth, almost there"

12:00 — [Scoreboard check: discrete_log still 12 solves, graphql_injection 
         now 45 solves — decaying, lower priority]
12:05 — Alice: discrete_log SOLVED
12:10 — Eve: BLOCKED on carved_it — posts handoff, takes 20min break
12:10 — Alice: picks up carved_it (fresh eyes)
12:25 — Alice: carved_it SOLVED (zip file hidden in PNG, password in EXIF)
12:30 — Eve returns, resumes with stego/hidden_channel

[Pattern continues — status updates every ~20 min, rotations triggered by 
 time box expiry or explicit BLOCKED status]
```

This flow demonstrates: clear initial assignment, coordinator role transitioning to solver, immediate communication on solves and blocks, fresh eyes applied to blockers, and continuous tracker updates.

---

**Related Topics**
- CTFNote deployment and configuration for persistent team tracking
- Shared server setup: SSH, tmux, and tool synchronization for distributed teams
- Post-CTF retrospective structure: measuring team performance systematically
- Building a team knowledge base from past CTF writeups
- Discord bot automation for CTF scoreboard monitoring
- Practice CTF schedules and inter-competition training regimens
- Solo CTF strategy: adapting team techniques for individual competition
- Specialization paths: cryptography, binary exploitation, web — depth roadmaps
- Remote team coordination across time zones in 48-hour CTFs