## Post Solve Write Up and Pattern Logging

### Why Writeups Are the Actual Training Mechanism

Solving a challenge produces a flag; writing it up produces skill. The value described throughout this manual — fast pattern recognition, a repeatable triage instinct — is built almost entirely in the post-solve phase, not the solve itself. Skipping the writeup because the flag is already captured discards the compounding return: without deliberate review, the same category of challenge will feel unfamiliar again next time instead of getting faster.

### Core Writeup Framework

1. Capture the writeup within the same session or immediately after, while the path is still fresh — delayed writeups lose the specific dead-ends that are the most instructive part.
2. Separate the **actual solve path** from the **eventual clean path** — record both, since the clean path is what gets memorized but the actual path is what teaches rabbit-hole avoidance.
3. Name the generalizable pattern explicitly (e.g., "PNG trailing data after IEND" rather than just "found the flag in the image") so it's searchable later by pattern, not by challenge name.
4. Note the specific signal that should have triggered faster recognition next time — the tell you'd want to notice in under a minute if you saw this pattern again.
5. Log time-to-solve and where time was actually spent (triage vs. exploitation vs. rabbit holes) to calibrate future time-boxing estimates.

### Tool-and-Command Cheatsheet

```
# Minimal writeup scaffold, generated from the same-session notes file
cat > writeups/$CHALLENGE_NAME.md << 'EOF'
# [challenge name] - [category] - [points]

## Pattern
[one-line generalizable pattern, e.g. "PNG trailing data after IEND chunk"]

## Trigger Signal
[what should be noticed within the first minute next time]

## Actual Path
[what was really tried, including dead ends, pulled from notes.md]

## Clean Path
[the minimal correct sequence, for quick future reference]

## Time Breakdown
- Triage:
- Exploitation:
- Rabbit holes:
- Total:
EOF

# Tag writeups by pattern for future grep-based recall
grep -rl "trailing data" writeups/
grep -rl "XOR key reuse" writeups/
```

### Branching Decision Tree

```mermaid
flowchart TD
    A[Challenge solved, flag submitted] --> B{Writeup captured same session?}
    B -- Yes --> C[Pull directly from live notes - path still fresh]
    B -- No, delayed --> D[Reconstruct from notes.md - accept some dead-end detail loss]
    C --> E[Separate actual path from clean path]
    D --> E
    E --> F[Name the generalizable pattern explicitly]
    F --> G[Identify the trigger signal for faster future recognition]
    G --> H[Log time breakdown across triage/exploitation/rabbit holes]
    H --> I{Pattern already exists in writeup archive?}
    I -- Yes --> J[Merge/cross-reference rather than duplicate]
    I -- No --> K[File as new pattern, tag for future grep recall]
```

### Investigative Question Order

1. Am I writing this up now, while the dead ends are still remembered, or am I deferring until they're already forgotten?
2. What is the generalizable pattern here, independent of this specific challenge's flavor text and filenames?
3. What single signal, if I'd noticed it in the first minute, would have skipped the detour I actually took?
4. Where did time actually go — and does that match my time-boxing estimate for this category, or should the estimate be recalibrated?
5. Does this pattern already exist in my archive under a different name, and should it be merged rather than duplicated?

### Common Red Herrings and Misdiagnosis Traps

- Writing up only the clean path, which reads well but teaches nothing about rabbit-hole avoidance — the dead ends are the actual training data.
- Naming the writeup after the challenge title instead of the pattern, making it unsearchable the next time a structurally similar (but differently-themed) challenge appears.
- Skipping writeups for challenges that felt "easy," when easy solves often contain the fastest-recognizable patterns worth reinforcing precisely because they're common.
- Treating writeup time as optional overhead to skip when the competition is still running — same-session capture during a multi-day event is still worth the few minutes it costs.
- Logging time breakdown inaccurately from memory days later instead of from the timestamped notes file, undermining future time-boxing calibration.

### Getting Unstuck Checklist

- If unsure how to name a pattern generally, ask "what would I search for if I saw this exact situation again in a different skin" — that phrase is the pattern name.
- Cross-reference against the existing writeup archive before filing as new — a personal pattern library is only useful if duplicates are merged, not scattered under inconsistent names.
- If time was heavily lost to a rabbit hole, cross-link the writeup to the general rabbit-hole-recognition patterns it exemplifies, not just the category-specific technique.
- Periodically review the full writeup archive (not just add to it) — recognizing patterns *across* past writeups is where the highest-level triage instinct actually forms.
- For team competitions, share writeups across the team immediately rather than batching them post-event — a teammate's next challenge may match a pattern just solved minutes ago.

**Related Topics**
- Building a Searchable Personal Pattern Library
- Time-Boxing Calibration From Historical Solve Data
- Team-Wide Writeup Sharing During Live Competition
- Cross-Referencing Rabbit-Hole Patterns With Category-Specific Techniques
- Long-Term Skill Progression Tracking Across Competitions