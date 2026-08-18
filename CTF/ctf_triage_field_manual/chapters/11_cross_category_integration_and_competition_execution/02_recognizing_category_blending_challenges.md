## Recognizing Category Blending Challenges

### Overview and Triage Priority

Category-blending challenges deliberately combine techniques from two or more CTF domains within a *single* challenge stage, rather than chaining them across sequential stages. A "Crypto" challenge might actually require stego extraction first to obtain the ciphertext; a "Web" challenge might hinge on a reverse-engineered client-side binary. Triage priority is resisting the category label on the challenge scoreboard as a hard constraint, and instead reading the actual artifact in front of you for what it structurally is, since misplaced trust in the stated category is one of the most time-costly misdiagnosis traps in competitive CTF.

**Key Points**
- The scoreboard category tells you where points are counted, not which single toolset will solve the challenge — treat it as a weak prior, not ground truth.
- Blended challenges usually have one "primary" domain doing the heavy lifting and one or more "supporting" domains gatekeeping access to the primary puzzle.
- The fastest tell that a challenge is blended is when the expected toolset for the stated category stalls completely despite correct technique — that stall is itself diagnostic information.

---

### Artifact Identification — Spotting the Blend Early

**Ordered Investigative Questions**
1. Does the provided file or artifact type mismatch the stated category (e.g., a "Crypto" challenge providing a `.png` instead of a text/ciphertext file)?
2. Does correct, competent technique in the stated category produce a result that's clearly not yet a flag (an encrypted blob from a "Forensics" challenge, a binary from a "Web" challenge)?
3. Does the challenge description use language that hints at a second domain even while filed under the first (e.g., a "Reverse Engineering" challenge whose description mentions "the server checks your answer")?
4. Are there multiple distinct file types in a single challenge download bundle, suggesting more than one domain's tools will be needed?
5. Does the point value seem unusually high for the apparent surface-level difficulty of the stated category alone?

**Tool-and-Command Cheatsheet**

```bash
# Always verify true file type regardless of stated category or extension
file challenge_file
xxd challenge_file | head -5

# Check for multiple embedded/appended file types (blend indicator)
binwalk challenge_file

# If a bundle is provided, inventory every file type before committing to one toolset
find . -type f -exec file {} \;
```

**Common Red Herrings**
- A category label chosen by challenge authors sometimes reflects the *intended* solve path's final step rather than its entirety — a challenge scored under "Crypto" may spend 80% of the solve time in Forensics/Stego extraction before the actual cryptographic step even begins; don't discount early non-Crypto work as "off track" just because the category label says Crypto.
- Multiple file types in a bundle don't always indicate blending — sometimes one file is a red herring or simply supporting documentation (a README, a sample output) rather than a second domain's required artifact; verify each file's relevance rather than assuming all are load-bearing.

---

### Decision Tree — Diagnosing a Blend

```mermaid
flowchart TD
    A[Challenge received under stated category] --> B{Provided artifact type matches expected category?}
    B -- No --> C[Blend likely - identify true artifact type first]
    B -- Yes --> D[Apply stated-category technique]
    D --> E{Technique produces a valid flag?}
    E -- Yes --> F[Solved - no blend]
    E -- No --> G{Output is a new artifact type - not a flag?}
    G -- Yes --> H[Blend confirmed - route new artifact to its native category]
    G -- No --> I{Technique stalls despite correctness?}
    I -- Yes --> J[Re-examine for a supporting-domain gate - auth, encoding, obfuscation]
    C --> H
```

---

### Mismatched-Artifact Blend Branch

#### Identification Signals
- The file type or format provided doesn't match what the stated category would normally require (e.g., an executable binary in a "Web Exploitation" challenge, a PCAP in a "Cryptography" challenge).

#### Ordered Investigative Questions
1. What category does the *actual* file type natively belong to, and does that category's triage path make more sense as the starting point?
2. Does the stated category's technique apply *after* the natural-category technique extracts something usable (e.g., extract ciphertext from the binary first, then apply Crypto)?
3. Is there a clear reason the challenge author chose this scoring category despite the artifact mismatch (perhaps the final flag-producing step genuinely is in the stated category)?

**Tool-and-Command Cheatsheet**

```bash
# Confirm actual file type before choosing a toolset
file challenge_file
exiftool challenge_file 2>/dev/null

# If it's a binary in a non-RE category, do a fast RE triage pass first
strings challenge_file | grep -iE "flag|key|password"
checksec --file=challenge_file
```

**Common Red Herrings**
- Don't assume the mismatched artifact type is itself a red herring just because it's unfamiliar for the stated category — in blended challenges, the "wrong-looking" file is very often the actual first stage, not a distraction.

---

### Gated-Access Blend Branch

#### Identification Signals
- The stated-category technique is correctly applied but stalls at a specific point that looks like an authentication, encoding, or obfuscation barrier belonging to a different domain.

#### Ordered Investigative Questions
1. Does the stall point look like a login screen, an API auth requirement, or a network-layer restriction (suggests a Web/Network gate on a non-Web-labeled challenge)?
2. Does the stall point look like an encoded/compressed blob (suggests a Crypto/Stego gate on a non-Crypto-labeled challenge)?
3. Does the stall point look like anti-debugging or obfuscation resistance (suggests an RE gate on a non-RE-labeled challenge)?

**Tool-and-Command Cheatsheet**

```bash
# Quick gate-type identification at a stall point
curl -sI <stalled_endpoint>          # auth/web gate check
echo "<stalled_blob>" | file -       # encoding/format gate check
strings <stalled_binary> | grep -i "ptrace\|debugger"   # anti-debug gate check
```

**Common Red Herrings**
- A stall that looks like "the technique just isn't working" is frequently mistaken for a tooling problem when it's actually a legitimate second-domain gate — before troubleshooting your primary-category tool further, spend a few minutes checking whether the stall point itself has different-domain characteristics.

---

### Multi-File Bundle Blend Branch

#### Identification Signals
- Challenge download contains more than one distinct, load-bearing file type (e.g., an image and a binary, or a PCAP and a document).

#### Ordered Investigative Questions
1. Does one file clearly reference or depend on the other (a binary that reads a specific filename, a document mentioning an attached image)?
2. Is there a natural solve order suggested by the files' relationship, or do they need to be investigated independently and combined later?
3. Is any file in the bundle actually irrelevant (decoy or supporting context only), and how confidently can that be determined before deprioritizing it?

**Tool-and-Command Cheatsheet**

```bash
# Inventory and cross-reference bundle contents
ls -la
file *
strings binary_file | grep -iE "\.jpg|\.png|\.txt|\.dat"   # check if binary references other bundle files
```

---

### Getting Unstuck — Pivot Checklist

- [ ] Re-run `file` and `binwalk` on every artifact in the challenge, even ones already "solved" in isolation — a second embedded layer is easy to miss on a first pass.
- [ ] If the stated-category toolset stalls, deliberately switch mental framing and ask "if I ignore the category label entirely, what domain does this artifact actually belong to?"
- [ ] Check the challenge description text again for domain-crossing language that was skimmed past on first read (mentions of "the server," "hidden," "encoded," "protected" each hint at a different domain).
- [ ] If a bundle has multiple files, explicitly test the hypothesis that they're unrelated before investing heavily in combining them.
- [ ] Revisit point value and challenge author naming conventions from earlier in the competition — authors are often consistent in how aggressively they blend categories across their challenge set.
- [ ] If genuinely stuck, treat the current artifact as an entry point into this manual's full category list and run through each category's fast identification checklist against it rather than staying anchored to the original stated category.

---

### Related Topics
- Machine/System Exploitation — Multi Stage and Chained Challenge Strategy
- Forensics — File Carving and Recovery
- Reverse Engineering — Static Disassembly Fundamentals
- Cryptography — Encoding Chain Identification
- Web Exploitation — API and GraphQL Endpoint Abuse