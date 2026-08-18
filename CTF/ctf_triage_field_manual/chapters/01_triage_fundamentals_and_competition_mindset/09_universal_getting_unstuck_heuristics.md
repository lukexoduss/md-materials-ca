## Universal Getting Unstuck Heuristics

### The Purpose of a Universal Unstuck Protocol

Every prior topic in this manual has category- and situation-specific "getting unstuck" checklists. This one is different: it's the fallback protocol for when none of those apply — when you're stalled and don't even know which category of stuck you're in. It exists as the last resort before a full pivot away from the challenge, and it's designed to be run mechanically, without requiring fresh insight, because fresh insight is exactly what's in short supply when you're actually stuck.

### Core Heuristic Set

1. **Re-derive from zero** — mentally discard everything tried so far and re-read the prompt and initial file as if seeing them for the first time.
2. **Invert the question** — instead of "how do I get the flag out," ask "how would I have hidden the flag if I were the author," and work backward.
3. **Check the boring explanation first** — before suspecting an exotic technique, verify the mundane one (wrong encoding, off-by-one, case sensitivity, wrong file entirely) has been fully ruled out.
4. **Change the input, not the technique** — if a technique seems right but isn't working, test it against a known-good sample to confirm the technique itself works before doubting the theory.
5. **Externalize** — explain the problem out loud or in writing to someone else (even without them responding) — the act of articulation frequently surfaces the gap.
6. **Search the exact error/artifact string** — a literal, verbatim search for an unusual string, error message, or magic number often surfaces the exact known technique instantly.

### Tool-and-Command Cheatsheet

```
# Verify a technique against a known-good sample before doubting it
echo -n "test" | base64                     # confirm encoding works as expected
python3 -c "from Crypto.Cipher import AES; print('lib loads fine')"   # confirm library sanity

# Verbatim search for unusual strings/errors
# (search engine query - construct exact-phrase query from artifact text)

# Quick case/whitespace sanity check often overlooked
cat -A suspect_output | head          # reveals trailing whitespace, CRLF, hidden chars
```

### Branching Decision Tree

```mermaid
flowchart TD
    A[Fully stuck, no category-specific checklist applies] --> B[Re-read prompt and file from zero]
    B --> C{New detail noticed on re-read?}
    C -- Yes --> D[Pursue new detail immediately]
    C -- No --> E[Check boring explanation: encoding/case/whitespace/wrong file]
    E --> F{Boring explanation ruled out cleanly?}
    F -- No, found the issue --> G[Fix and resume - was not actually stuck on technique]
    F -- Yes, genuinely ruled out --> H[Test technique against known-good sample]
    H --> I{Technique works on known-good sample?}
    I -- No --> J[Technique implementation itself is broken - fix tooling, not theory]
    I -- Yes --> K[Technique is sound - problem is elsewhere - invert the question]
    K --> L{Inversion produces new hypothesis?}
    L -- Yes --> D
    L -- No --> M[Externalize problem in writing/aloud, then verbatim-search unusual artifacts]
    M --> N{Any of the above produced a lead?}
    N -- Yes --> D
    N -- No --> O[Time-box has likely expired - formally pivot per time-boxing protocol]
```

### Investigative Question Order

1. If I read the prompt and initial file right now with zero prior context, what would I notice first?
2. Have I actually ruled out the boring explanations, or only assumed I did?
3. Does my chosen technique work at all, verified against a sample where I already know the answer?
4. If the technique is sound, is the actual gap in *how the author hid it* rather than *how I'm looking for it* — and does thinking from the author's side change anything?
5. Is there an exact, unusual string, error, or number in front of me that I haven't tried searching verbatim yet?

### Common Red Herrings and Misdiagnosis Traps

- Assuming "I already checked the basics" without actually re-verifying — memory of having checked something is not the same as having checked it correctly.
- Treating a failed technique attempt as proof the technique is wrong, when the implementation (script, flag, tool version) was actually broken.
- Skipping the "invert the question" step because it feels unproductive compared to continuing forward momentum, even when forward momentum has stalled.
- Searching paraphrased rather than verbatim strings, missing an exact match to a known writeup, tool error, or technique name.
- Treating this universal checklist as a replacement for category-specific checklists rather than a fallback — always exhaust the specific one first, since it's faster when applicable.

### Getting Unstuck Checklist (Meta)

- If this checklist itself isn't producing movement within a few minutes, that is the time-box expiry signal — stop applying heuristics and pivot per the time-boxing protocol rather than heuristic-hopping indefinitely.
- Confirm every "ruled out" item on this list was actually tested, not just considered.
- Prioritize the cheapest tests first (known-good sample check, verbatim search) before the more effortful ones (full re-derivation, externalizing to a teammate).
- If a teammate is available, use them for the externalization step specifically — a second person's zero-context re-read is more powerful than your own, since you can't fully un-know what you already tried.
- Keep this heuristic list itself in your toolkit notes so it's available even when panic makes structured thinking harder to access on demand.

**Related Topics**
- Known-Good Sample Testing for Technique Verification
- Author-Perspective Inversion as a Diagnostic Technique
- Verbatim Search Strategies for Error Strings and Artifacts
- Integrating Universal Heuristics With Category-Specific Checklists
- Time-Boxing Protocol Interaction With Unstuck Heuristics