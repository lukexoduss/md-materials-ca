## Evidence Tracking and Note Taking Under Pressure

### Why Note-Taking Is a Force Multiplier, Not Overhead

Under time pressure it's tempting to treat note-taking as a tax on solving speed. In practice, the opposite is true past the first few minutes of any non-trivial challenge: every decoded layer, tried password, ruled-out hypothesis, and discovered offset is a fact that either you or a teammate will need again — and re-deriving it costs more time than writing it down once did. The discipline is keeping notes lightweight enough not to interrupt flow while structured enough to be useful mid-crisis, not just in a post-competition writeup.

### Core Note-Taking Framework

1. One scratch file per challenge, created the moment you commit to it — not retroactively once you've made progress worth recording.
2. Log every command that produced a meaningful result (success or informative failure), not just the final working command.
3. Record ruled-out hypotheses explicitly — "tried X, did not work, because Y" prevents you or a teammate from re-trying the same dead end.
4. Track intermediate artifacts (decoded strings, extracted files, candidate keys) with enough context to know where each came from.
5. Timestamp major pivots so a post-competition review can reconstruct the actual path taken, not just the final answer.

### Tool-and-Command Cheatsheet

```
# Minimal per-challenge scratch file scaffold
mkdir -p ctf_notes/$CHALLENGE_NAME
cat > ctf_notes/$CHALLENGE_NAME/notes.md << 'EOF'
# [challenge name] - [points] pts - [category]

## Prompt
[paste verbatim]

## Files
[list attached files + initial `file`/hash output]

## Timeline
- [HH:MM] started
EOF

# Fast timestamped append during work
echo "- [$(date +%H:%M)] <what you tried and result>" >> ctf_notes/$CHALLENGE_NAME/notes.md

# Keep a running hash log of every artifact touched (avoids re-analyzing duplicates)
sha256sum * >> ctf_notes/$CHALLENGE_NAME/hashes.txt
```

### Branching Decision Tree

```mermaid
flowchart TD
    A[Commit to a challenge] --> B[Create scratch file immediately]
    B --> C[Paste prompt verbatim + initial file identification]
    C --> D{Command produces meaningful result?}
    D -- Success --> E[Log command + output + timestamp]
    D -- Informative failure --> F[Log command + why it failed/what it ruled out]
    D -- Uninformative --> G[Skip logging, continue working]
    E --> H{New artifact produced?}
    F --> H
    H -- Yes --> I[Hash and record artifact provenance]
    H -- No --> J[Continue working]
    I --> J
    J --> K{Pivoting to different challenge or hypothesis?}
    K -- Yes --> L[Timestamp the pivot and current stopping state]
    K -- No --> D
```

### Investigative Question Order

1. Have I created a scratch file for this challenge yet, or am I working purely in scrollback that will vanish?
2. Did the last command produce a result worth being able to find again later — success or informative failure?
3. If this is a new artifact (decoded file, extracted string, candidate key), do I know and record where it came from?
4. Am I about to try something a note would tell me I already tried?
5. If I'm pivoting away from this challenge right now, have I recorded enough state that resuming costs seconds, not minutes?

### Common Red Herrings and Misdiagnosis Traps

- Only logging the final successful command chain, losing the ruled-out paths that would prevent a teammate (or future you) from repeating them.
- Writing notes so terse they're unusable later ("tried stuff, didn't work") — the note needs to specify what was tried and why it failed, not just that an attempt occurred.
- Keeping notes purely in shell scrollback/terminal history, which is lost on session close or buried under hundreds of subsequent commands.
- Over-investing in note formatting/polish during active competition time — the goal is capture speed, not a clean writeup (that comes after).
- Failing to record artifact provenance, leading to confusion later about which decoded string or extracted file came from which step.

### Getting Unstuck Checklist

- If stuck, re-read your own notes from the start of the challenge — the answer is sometimes an overlooked detail from an early, half-attended step.
- Check whether a ruled-out hypothesis was actually tested correctly, or dismissed after an incomplete attempt logged as a full failure.
- Search your notes for any artifact hash that matches something from a different challenge — reused files/keys across challenges in the same set are a known author pattern.
- If working in a team, confirm notes are actually shared/visible in real time, not just local — a teammate re-solving something you already ruled out is a pure time loss.
- Use the timestamped pivot log to identify whether you've been thrashing between hypotheses without committing enough time to any single one (cross-reference with time-boxing discipline).

**Related Topics**
- Shared Team Note Repositories and Real-Time Sync Tools
- Artifact Provenance Chains for Multi-Layer Encoding Challenges
- Post-Competition Writeup Construction From Raw Notes
- Hash-Based Deduplication Across Challenge Files
- Timestamped Pivot Logs for Time-Boxing Cross-Analysis