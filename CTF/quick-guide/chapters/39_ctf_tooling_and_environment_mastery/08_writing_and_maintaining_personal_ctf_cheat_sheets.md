## Writing and Maintaining Personal CTF Cheat Sheets

### Conceptual Foundation

A cheat sheet is an external memory index, not a knowledge substitute. The underlying computer science concept is the same one behind caching: retrieval speed matters more than storage completeness when the working set (commands you actually reuse under time pressure) is small relative to the full space of possible commands. A CTF cheat sheet's value is measured by lookup latency during competition, not by how comprehensive it looks when written. [Inference] A cheat sheet that requires scrolling through unrelated categories to find one command likely costs more time than it saves during a live competition — I cannot verify this with a controlled measurement, but it follows from basic information-retrieval reasoning about lookup cost scaling with document size.

### Recognizing the Failure Mode of Most Cheat Sheets

The common failure pattern is copy-pasting entire tool manuals or `--help` output verbatim. This produces a document that is comprehensive but not searchable-by-intuition — during a competition, you don't remember flag names, you remember *symptoms* ("output is base64-looking but doesn't decode cleanly"). A cheat sheet organized by tool name fails at the moment you need it, because you rarely start a challenge already knowing which tool applies. A cheat sheet organized by **symptom → tool → command** is retrievable under the actual cognitive conditions of a CTF.

### Structural Approach: Symptom-Indexed Entries

Each entry should map an observable signal to a diagnostic action, not just a command:

```markdown
## Symptom: String looks like base64 but fails to decode
- Check for URL-safe base64 (- and _ instead of + and /)
  `echo "$STR" | tr '_-' '/+' | base64 -d`
- Check for missing padding
  `echo "$STR" | sed 's/$/===/' | base64 -d 2>/dev/null | head -c 100`
- Check for multiple encoding layers (base64 of base64, base64 of hex)
```

`tr '_-' '/+'` performs the URL-safe-to-standard-base64 alphabet substitution character-by-character, since RFC 4648 URL-safe base64 replaces the two symbol characters used by standard base64. Appending `===` and truncating with `2>/dev/null` suppresses the "invalid padding" error so the command doesn't halt on wrong padding-length guesses, allowing you to test multiple padding lengths without editing the command each time.

This differs from a tool-indexed entry like "base64: use `-d` to decode," which assumes you've already correctly diagnosed the encoding — the harder half of the problem.

### Layered Cheat Sheet Architecture

A single flat file scales poorly past roughly 100 entries [Unverified — I have no measured threshold for this, it is a working estimate based on typical single-file readability limits, not a confirmed number]. A three-layer structure separates concerns by retrieval frequency:

1. **Hot sheet** — one page, only the commands you run in nearly every CTF (nmap scan template, gdb breakpoint setup, common Python one-liners). Kept short enough to scan in under 10 seconds.
2. **Category sheets** — one file per domain (web, crypto, pwn, forensics), containing symptom-indexed entries as above.
3. **Deep reference** — links to official docs, man pages, or your own prior writeups, for cases the first two layers don't cover.

```mermaid
flowchart TD
    A["Challenge Symptom Observed (svg_diagram)"] --> B{"Matches hot sheet entry?"}
    B -->|Yes| C["Run command directly"]
    B -->|No| D{"Matches category sheet symptom?"}
    D -->|Yes| E["Apply mapped tool/technique"]
    D -->|No| F["Consult deep reference or prior writeup"]
    F --> G["If solved: add new symptom entry to category sheet"]
    E --> G
```

### Maintenance as a Retrieval-System Problem

A cheat sheet that is never updated decays in usefulness as tools change flags, get deprecated, or get replaced by newer alternatives. The maintenance discipline that keeps a cheat sheet accurate is **write-after-use**, not write-in-advance: add an entry only after you've personally used a command successfully in a real challenge, not when you read about it. This has two effects: it guarantees every entry is verified to work in practice at least once, and it naturally filters out commands that looked useful in theory but were never actually needed.

```bash
# Immediately after solving a challenge, before context is lost:
echo "## $(date +%F) - <challenge name>
Symptom: <what you observed>
Solution: \`<command that worked>\`
Why: <one-line mechanism>" >> ~/ctf-notes/inbox.md
```

This appends a timestamped raw entry to an unsorted inbox file rather than editing the polished category sheet directly during a live competition — editing a structured document under time pressure risks corrupting its formatting. `date +%F` outputs ISO 8601 date format (YYYY-MM-DD), which sorts correctly as plain text without needing a date-parsing tool later.

Periodically (weekly or post-competition), the inbox is triaged: entries are moved into the correct category sheet, near-duplicate entries are merged, and stale entries (tool no longer available, flag renamed in a newer version) are corrected or removed.

### Using Adrian's Existing SyllaBot Format Conventions for Personal Notes

[Unverified] I do not have direct access to confirm the current internal structure of your SyllaBot output format beyond what has been described in this conversation history; the following is an application of the general symptom-indexed principle above, not a claim about SyllaBot's actual internal implementation. Using accuracy markers (`[Inference]`, `[Unverified]`) directly inside your own cheat sheet entries is itself a useful practice, since cheat sheet entries written from memory during a busy period are exactly the kind of content prone to unverified claims — marking your own uncertain notes prevents a half-remembered flag or address from being treated as confirmed later.

```markdown
## Symptom: ROP chain gadget not found by ropper default search
- Try `ropper --search "pop rdi"` explicitly rather than relying on default gadget listing
- [Unverified] Some versions of ropper may not include gadgets that cross function boundaries by default — verify against your specific ropper version's behavior before relying on this.
```

### Version Control for Cheat Sheets

Storing the cheat sheet repository in git (not just an Obsidian vault) allows tracking which entries were added around which competitions, which is useful for identifying which categories are under-documented over time.

```bash
git log --since="3 months ago" --name-only -- ctf-notes/ | grep -c '\.md$'
```

`--since` filters commit history to a time window; `--name-only` lists changed filenames per commit instead of diff content; piping through `grep -c` counts matching markdown files, giving a rough signal for how actively a given notes directory has been maintained. [Inference] A consistently low count across categories over several months would suggest which domains are being under-practiced relative to others, though this is an indirect signal and could also reflect fewer challenges of that type being encountered, not necessarily less skill.

### Common Pitfalls

- Treating the cheat sheet as a substitute for understanding the underlying mechanism — a command copied without knowing why it works fails silently when the challenge varies slightly from the exact case the entry was written for.
- Over-generalizing a single successful case into a rule. One challenge solved with a specific flag combination does not confirm that combination as the general solution; label single-case entries accordingly rather than stating them as settled techniques.
- Keeping outdated entries after a tool's interface changes; an unmaintained cheat sheet can actively cost time if a stale flag no longer exists in the current tool version and this isn't caught until mid-competition.

**Next Steps**

- Post-Competition Writeup Practices and Knowledge Retention
- Building a Searchable Personal CTF Knowledge Base (indexing writeups by technique)
- Encoding and Decoding Recognition Patterns (Miscellaneous category deep dive)
- Rapid Triage Workflow for Unknown Challenge Categories
- Version-Controlling Exploit and Script Templates