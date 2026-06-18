## Writeup Culture: Reading and Writing Post-Mortems

---

### What Is a CTF Writeup?

A CTF writeup is a post-mortem document that reconstructs the full solution path for a challenge after the competition ends. It serves as both a knowledge artifact and a communication tool — explaining not just *what* you did, but *why* each step was taken, what failed, and what insight finally unlocked the solution.

Writeups are the primary medium through which the CTF community transfers tacit knowledge. Reading them builds pattern recognition. Writing them consolidates understanding and sharpens your ability to articulate technical reasoning under pressure.

---

### Why Writeup Culture Matters in CTF

The CTF ecosystem operates on a knowledge commons. Top teams publish writeups after major competitions (DEF CON CTF, Google CTF, PlaidCTF, picoCTF), and this corpus represents one of the densest concentrations of applied offensive security knowledge available anywhere.

**From a competitive standpoint:**

- Reading writeups exposes you to attack patterns you have never encountered before
- Writing writeups forces you to fully understand your own solution — gaps in understanding become immediately visible
- A backlog of your own writeups becomes a personal reference during future competitions
- Strong public writeups build team reputation, which matters for CTF invitations and recruiting

---

### Anatomy of a High-Quality Writeup

Not all writeups are equal. Understanding the structure of a strong writeup helps both in reading efficiently and writing effectively.

#### Challenge Metadata Block

Every writeup should open with a metadata block identifying the competition, challenge name, category, point value, and number of solves. Solve count is critical context — a 3-solve challenge with 500 points demands different depth than a 200-solve introductory challenge.

```
Competition : Google CTF 2024
Challenge   : XXXXXXXXX
Category    : Web Exploitation
Points       : 500
Solves       : 7
```

#### Challenge Description and Initial Observations

Reproduce the original challenge prompt verbatim or near-verbatim. Then record your first impressions: what category signals were present, what tools you immediately reached for, and what your initial hypothesis was — even if it turned out to be wrong.

This section is where many writeups fail by being written backwards: the author already knows the answer and unconsciously skips the confusion phase. The confusion phase is the most valuable part for readers.

#### Reconnaissance and Enumeration

For each category, this section looks different:

- **Web:** Source inspection, endpoint discovery, cookie analysis, header examination
- **Crypto:** Identifying the cipher or protocol, spotting parameter relationships, checking for weak key generation
- **Rev:** File type identification, string extraction, decompiler output, function naming hypotheses
- **Pwn:** Checksec output, binary behavior baseline, crash reproduction
- **Forensics/Stego:** File metadata, binwalk output, entropy analysis, tool triage

Document what you *looked at*, not just what was relevant. False leads are instructive.

#### The Insight Moment

Every challenge has a hinge — the single observation or deduction that made the solution path clear. Isolate this explicitly. Name it. Explain *why* it was the key insight and what prior knowledge or pattern recognition led you to it.

This is the section that distinguishes a technical log from a genuinely useful writeup.

#### Exploitation or Solution Path

Walk through each step in sequence. For every tool invocation, explain:

1. Why this tool was chosen
2. What the specific flags or arguments mean
3. What the output told you
4. How that output informed the next step

Avoid pasting raw tool output without annotation. A wall of gobbledygook followed by "and then I got the flag" is noise, not signal.

#### Failed Attempts

Include what did not work and why. This is the section most commonly omitted and most commonly needed by readers who are stuck in the same dead ends you were.

#### Flag and Verification

State the flag format and the final flag (post-competition). Confirm that the solution is reproducible.

#### Takeaways

One to three sentences on what this challenge taught you or what technique it exemplifies. This section has disproportionate value for readers doing category surveys.

---

### Reading Writeups Effectively

Reading a writeup passively is low-yield. The following approach extracts significantly more value.

#### Active Reconstruction

Before reading past the challenge description, attempt the challenge yourself — even briefly. Even 15 minutes of genuine effort before reading makes the writeup dramatically more instructive. You will recognize the stuck points, understand why certain paths failed, and internalize the insight moment more deeply.

#### Categorize the Core Technique

Every writeup demonstrates a technique. As you read, explicitly name it:

- "This is a padding oracle attack"
- "This is a format string arbitrary write"
- "This is IDOR through IDOR through sequential ID enumeration"
- "This is LSB steganography with a non-standard bit order"

Building a personal taxonomy of techniques, indexed by writeup, creates a searchable mental model for competition.

#### Extract the Reusable Pattern

After reading, ask: *what is the generalizable pattern here?* Not "this specific challenge used RSA with e=3 and small plaintext" but "broadcast attack applies when the same message is encrypted under multiple keys with small public exponent." The generalized version is what transfers.

#### Build a Writeup Reference System

Maintain a local directory or Obsidian vault of writeup notes. A minimal schema:

```
## Challenge Name
- Competition:
- Category:
- Core technique:
- Tools used:
- Key insight:
- Source URL:
- Notes / variations to watch for:
```

Over time this becomes a personal CTF knowledge base searchable by technique, tool, or category.

#### Sources Worth Reading Systematically

- **CTFtime.org** — Aggregates writeups by competition; filter by rating and category
- **GitHub searches** — `site:github.com CTF writeup [competition name]`
- **Team blogs** — 0xdf, LiveOverflow (video format), pwn.college authors, Cryptohack community writeups
- **challenge.md repos** — Many top teams (e.g., Shellphish, HITCON, DiceGang) maintain public GitHub repos with challenge files and solutions

---

### Writing Writeups Effectively

#### Write During the Competition, Not After

The most common failure mode is attempting to reconstruct a writeup from memory hours or days after solving. Critical detail — the wrong paths, the specific error messages that triggered insight, the exact sequence of commands — evaporates quickly.

Maintain a running scratch document during the competition:

```
[timestamp] Hypothesis: JWT secret is weak, trying jwt_tool
[timestamp] jwt_tool -C -d rockyou.txt — no result
[timestamp] Noticed alg header accepts "none" — trying alg:none bypass
[timestamp] Worked. Token accepted. Got /admin access.
[timestamp] Flag in page source: CTF{...}
```

This log becomes the skeleton of the writeup. Fleshing it out post-competition takes 20 minutes instead of 2 hours.

#### Tone and Voice

Writeups exist on a spectrum from terse technical logs to narrative walkthroughs. Neither is universally correct. Match depth to challenge difficulty and novelty:

- A standard SQLi challenge warrants a short, reference-style writeup
- A novel crypto attack or a 0-day-adjacent technique warrants a full narrative with mathematical exposition

Avoid false modesty ("I just got lucky") and false confidence ("obviously the solution was"). Both obscure the actual reasoning.

#### Annotate Your Commands

Every command you include should have at minimum an inline comment or a following sentence explaining what it does. Consider this pattern:

Instead of:

```bash
python3 exploit.py 10.10.10.45 4444
```

Write:

```bash
# Connect to the target at 10.10.10.45, open reverse shell listener on local port 4444
python3 exploit.py 10.10.10.45 4444
```

Or explain in prose: "The script takes the target IP and a local port as arguments, spawning a reverse shell via the stack buffer overflow triggered in the `handle_request()` function."

#### Diagrams and Visuals

For complex attack chains, protocol flows, or memory layouts, a diagram is worth several paragraphs. In Markdown writeups:

- Mermaid diagrams for attack flows and decision trees
- ASCII art for memory layouts and stack diagrams (widely compatible)
- Annotated screenshots for web challenges (with sensitive data redacted)

**Example — a simple web attack flow in Mermaid:**

```mermaid
graph TD
    A[Recon: Source Review] --> B{JWT present?}
    B -- Yes --> C[Decode JWT header]
    C --> D{alg field?}
    D -- RS256 --> E[Try key confusion RS256 to HS256]
    D -- none accepted --> F[Forge token with alg:none]
    F --> G[Access /admin endpoint]
    G --> H[Flag]
```

#### Publishing and Formatting

Standard platforms for writeup publication:

- **GitHub / GitHub Pages** — Markdown-native, version-controlled, easily searchable
- **Medium / personal blog** — Better discoverability for non-technical readers
- **CTFtime writeup submissions** — Links directly from the event page, high visibility
- **HackMD** — Collaborative Markdown with real-time preview, good for team writeups

Regardless of platform, ensure:

- Code blocks use syntax highlighting with language labels
- Long outputs are collapsed (using `<details>` HTML tags in GitHub Markdown if needed)
- The flag is present but clearly marked as the post-competition spoiler
- The challenge files or a link to them are included where permitted

---

### Common Writeup Anti-Patterns

| Anti-Pattern | Why It Fails | Better Approach |
|---|---|---|
| Solution-first narration | Hides the actual reasoning process | Write chronologically, including wrong turns |
| Unexplained tool output | Reader cannot distinguish signal from noise | Annotate every non-trivial output line |
| Missing failed attempts | Reader hits same dead ends without warning | Dedicate a section to what did not work |
| "It was easy" framing | Discourages less experienced readers | Describe what made it non-obvious |
| No takeaway section | Challenge knowledge stays siloed | Always abstract the generalizable technique |
| Writing from memory | Critical detail is lost | Log during competition, flesh out after |

---

### Writeup as Deliberate Practice

Treat writeup writing as a distinct skill with its own deliberate practice loop:

1. **Solve** the challenge
2. **Log** every step in real time
3. **Write** the full writeup within 24 hours while memory is intact
4. **Review** a published writeup for the same challenge (if available) and diff your approach
5. **Update** your personal technique taxonomy with any new patterns

The diff step is particularly powerful. When your solution path diverges from another team's, that divergence reveals assumptions you hold that they did not, or tools they knew that you did not. Both directions are instructive.

---

### CTF-Specific Writeup Conventions

Several conventions are widely observed in the CTF writeup community:

- **Spoiler tagging:** Many platforms use `<details><summary>Flag</summary>CTF{...}</details>` to hide flags behind a click, preventing accidental spoilers
- **Source file links:** Attaching challenge binaries, source files, or Docker configs makes writeups reproducible and far more useful
- **Timing context:** Noting when during competition you solved (first blood, near end, post-competition) provides useful difficulty calibration
- **Team attribution:** When multiple teammates contributed, credit specific contributions — this is both accurate and good community practice
- **No gatekeeping:** The norm is to publish writeups for all difficulties, not just advanced challenges. Beginner writeups are disproportionately high-value to the community

---

**Related Topics:**

- CTF team dynamics and role specialization
- Building a personal CTF knowledge base (Obsidian, Notion, or flat-file systems)
- Time management and triage strategies during live competitions
- Setting up a reproducible CTF environment (Docker, VMs, tooling dotfiles)
- Category-specific reconnaissance checklists
- Contributing to open-source CTF tooling as skill development
- Reading academic papers behind modern CTF crypto challenges