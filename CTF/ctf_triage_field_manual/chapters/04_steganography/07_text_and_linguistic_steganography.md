## Text and Linguistic Steganography

### Overview

Text and linguistic steganography hides a payload within the *linguistic structure* of ordinary-looking prose — word choice, sentence structure, capitalization patterns, punctuation placement, synonym substitution, or letter positioning — rather than in invisible characters, file metadata, or binary data. Unlike whitespace/zero-width stego, which hides in characters that are literally invisible, linguistic stego hides in content that is fully visible and reads as normal (or near-normal) text, with the payload encoded in *how* the text is constructed rather than in any hidden byte. This makes it detectable only through pattern analysis of the visible content itself: acrostics, null ciphers, synonym-substitution codes, capitalization bit-encoding, and generated "cover text" from stego tools like Spammimic.

**Key Points**
- The payload lives entirely in visible, readable characters — there is nothing to find via hex dump, codepoint inspection, or metadata tools; detection requires linguistic/structural pattern recognition
- Common techniques: **acrostics** (first letter of each line/word/sentence spells the message), **null ciphers** (every Nth letter/word is significant, rest is filler), **capitalization encoding** (case of each letter maps to a bit), **punctuation encoding** (presence/absence or type of punctuation maps to bits), **synonym substitution** (word choice from a predefined pair-list encodes bits), and **generated cover text** (tools that produce grammatically valid but semantically meaningless "spam-like" text encoding arbitrary binary data)
- Because the surface text often reads as slightly unnatural, stilted, or oddly specific in word choice, a "does this read like it was written by a human with a normal goal" instinct is often the fastest detection signal
- This category overlaps conceptually with classical cryptography (null ciphers are a cipher technique) but is grouped with steganography because the *existence* of a hidden message, not just its content, is concealed

### Artifact Identification

**Key Points**
- No file-format signal applies here — the "artifact" is the text itself, whether delivered as a challenge description, a document body, an email, a poem, or a block of prose
- The first diagnostic question is almost always "does this text read naturally for its stated purpose, or does something feel structurally off" — unnatural regularity, forced word choices, or a suspiciously uniform sentence/line structure are the tell
- Length and structure matter: a poem, an acrostic-friendly stanza format, or a list of short lines is a stronger candidate for first-letter encoding than a single flowing paragraph

**Tool-and-Command Cheatsheet**
```bash
# Quick first-letter-per-line extraction (acrostic check)
awk '{print substr($0,1,1)}' text.txt | tr -d '\n'

# First letter of each word
python3 -c "
text = open('text.txt').read()
words = text.split()
print(''.join(w[0] for w in words if w))
"

# Capitalization pattern extraction (case as binary)
python3 -c "
text = open('text.txt').read()
bits = ''.join('1' if c.isupper() else '0' for c in text if c.isalpha())
print(bits[:200])
"
```

### Decision Tree

```mermaid
flowchart TD
    A[Text artifact received] --> B{Does the text read naturally for its context?}
    B -->|Yes, seems normal| C{Structural regularity present - poem, numbered list, consistent line format?}
    B -->|No, oddly stilted/generic/repetitive| D[Suspect generated cover text - check against known tools]
    C -->|Yes| E[Try acrostic extraction - first letter per line/word/sentence]
    C -->|No obvious structure| F{Unusual capitalization or punctuation patterns present?}
    E --> G{Extraction yields readable message?}
    G -->|Yes| H[Submit]
    G -->|No| F
    F -->|Yes, irregular caps/punctuation| I[Extract case pattern or punctuation pattern as binary]
    F -->|No, text looks fully normal| J{Any word-pair patterns - consistent synonym choices across similar contexts?}
    I --> K{Binary extraction decodes to readable text?}
    K -->|Yes| H
    K -->|No| J
    J -->|Yes, suspicious synonym consistency| L[Suspect synonym-substitution code - build pair list, decode]
    J -->|No pattern found| M[Reconsider - may not be linguistic stego, check other categories]
    D --> N{Text matches Spammimic or similar known generator output style?}
    N -->|Yes| O[Use matching decoder tool]
    N -->|No| M
    L --> H
    O --> H
```

### Ordered Investigative Questions

1. **Does the text's tone/content match its stated purpose?** — a "business email" that reads like generic filler, or a "poem" with oddly specific/technical word choices, is the first red flag.
2. **Is there exploitable structural regularity** — consistent line breaks, a numbered or bulleted format, uniform sentence length? — these make positional encoding (first letter, Nth word) both easier to construct and easier to detect.
3. **Does extracting the first letter of each line, word, or sentence produce anything readable?** — the single fastest, lowest-cost check to run before anything more elaborate; acrostics are common precisely because they're easy to both build and check.
4. **Is capitalization unusually inconsistent for the text's apparent register** (formal writing with random mid-word caps, casual text with rigid unexplained capitalization)? — this suggests case-based binary encoding.
5. **Is punctuation present/absent or varied in a way that doesn't track normal grammar** (some sentences end with periods, others don't, with no stylistic reason)? — presence/absence of specific punctuation marks is a simple, common binary-encoding channel.
6. **Do near-duplicate sentences or phrases consistently choose one synonym over another** (always "big" never "large," always "start" never "begin")? — this pattern, especially across otherwise-varied text, suggests a synonym-substitution code where the pair choice itself carries a bit.
7. **Does the text match the output style of a known generator** (Spammimic's "spam-like" output is a recognizable, oddly-specific rambling marketing-email style)? — recognizing the tool immediately narrows to that tool's specific decoder.

### Acrostic and Null Cipher Mechanics

An acrostic encodes a message using a specific, position ($k$-th letter/word per line, sentence, or paragraph). The general extraction:

$$\text{message}_i = \text{unit}_i[k]$$

where $\text{unit}_i$ is the $i$-th line/sentence/word and $k$ is the fixed extraction position (most commonly $k=1$, the first character).

A **null cipher** generalizes this: a rule specifies which characters or words are "significant" and which are filler/null, and only the significant ones concatenate to form the message. Classic conventions include every $N$-th word, every $N$-th letter, or letters immediately following a specific trigger word or punctuation mark.

**Tool-and-Command Cheatsheet**
```python
# Nth-word null cipher extraction (e.g., every 3rd word)
text = open("text.txt").read()
words = text.split()
message = " ".join(words[i] for i in range(2, len(words), 3))  # 0-indexed, so 2 = 3rd word
print(message)

# First letter of every sentence
import re
text = open("text.txt").read()
sentences = re.split(r'(?<=[.!?])\s+', text)
message = "".join(s.strip()[0] for s in sentences if s.strip())
print(message)

# Try multiple positions/strides automatically
words = text.split()
for stride in range(1, 6):
    for offset in range(stride):
        candidate = "".join(w[0] for i, w in enumerate(words) if i % stride == offset)
        print(f"stride={stride} offset={offset}: {candidate[:60]}")
```

### Capitalization and Punctuation Encoding Mechanics

Case-based encoding treats each letter's capitalization as one bit:

$$\text{bit}_i = \begin{cases} 1 & \text{if character } i \text{ is uppercase} \\ 0 & \text{if character } i \text{ is lowercase} \end{cases}$$

Grouped into 8-bit units in reading order, this reconstructs an ASCII message independent of what the letters themselves actually spell — meaning the cover text can be entirely ordinary words, with only the *casing* carrying information.

**Tool-and-Command Cheatsheet**
```python
text = open("text.txt").read()
bits = "".join("1" if c.isupper() else "0" for c in text if c.isalpha())
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
message = "".join(chr(int(b, 2)) for b in chars if len(b) == 8)
print(message)

# Punctuation-presence variant: check for trailing period vs no period per sentence
import re
text = open("text.txt").read()
sentences = re.split(r'(?<=[.!?])\s+', text.strip())
bits = "".join("1" if s.rstrip().endswith(".") else "0" for s in sentences)
print(bits)
```

### Example

**Example**
A challenge presents the following "poem" as flavor text:

```
Every night I dream of stars,
Vast and endless, near and far.
Every path leads back to you,
Reaching out through skies of blue.
Your light guides me safely home,
Only then I'm not alone,
Under moonlit paths we roam.
```

The uniform stanza structure and slightly forced rhyme/word choice in some lines ("Every path leads back to you" reads a little generic for the surrounding imagery) prompt an acrostic check:

```bash
awk '{print substr($0,1,1)}' poem.txt | tr -d '\n'
```

**Output**
```
EVERYOU
```

The first-letter extraction spells "EVERYOU" — not obviously a flag, but structured enough to confirm the technique is in play. Re-reading with this confirmed, the poem's last word of each line is checked next:

```python
lines = open("poem.txt").readlines()
last_words = [l.strip().rstrip(",.").split()[-1] for l in lines]
print(" ".join(last_words))
```

**Output**
```
stars far you blue home alone roam
```

Still not directly a flag. Returning to the first-letter result: "EVERYOU" is close to readable but incomplete — checking if the title or a missing first line was omitted from the extraction, or trying first-letter-per-*word* (rather than per-line) instead:

```python
text = open("poem.txt").read()
words = text.split()
print("".join(w[0] for w in words))
```

**Output**
```
ENIdosVaenafEplbtyRothscobYlgmshOtInmasoUmpwr
```

That's noisier, suggesting per-line was the correct granularity and "EVERYOU" the correct partial extract — re-examining the original poem for an eighth line or title that completes the acrostic (many acrostic puzzles rely on a title or final line the solver initially treats as flavor text and skips) resolves the remainder.

**[Inference]** This walkthrough intentionally shows a partial/messy result rather than a single clean success, because real linguistic-stego solving is often exactly this iterative: extraction of the *technique* is confirmed by a plausible-but-incomplete result, prompting a refinement of granularity or scope rather than an assumption that the wrong technique was tried.

### Red Herrings and Misdiagnosis Traps

- **Assuming grammatically perfect, natural-sounding text rules out linguistic stego** — well-constructed synonym-substitution or capitalization-based encodings can produce text that reads completely naturally, since the payload doesn't have to distort grammar or word choice in an obvious way if the encoder is well-designed.
- **Fixating on first-letter-of-line acrostics and never trying first-letter-of-word, first-letter-of-sentence, or last-letter/word variants** — the position and unit (line/word/sentence, first/last) are both free parameters; a negative result on one combination doesn't rule out the category.
- **Treating a partially-readable extraction as a failed technique rather than the right technique with wrong parameters** — as in the worked example, a near-miss result is often a strong signal the *general approach* is correct and only the specific granularity or starting point needs adjustment.
- **Dismissing oddly generic or "spam-like" text as just badly written flavor text** — text that reads like a bizarre, disjointed marketing email or non-sequitur list is the signature output style of tools like Spammimic, which deliberately generates syntactically valid but semantically empty cover text.
- **Ignoring titles, headers, or "throwaway" framing lines when doing acrostic extraction** — as shown in the example, an incomplete acrostic result often means a line the solver mentally filtered out as non-content (a title, a signature line, a postscript) is actually part of the encoded sequence.

### Getting Unstuck Checklist

- First-letter-per-line acrostic yields nothing readable → systematically try first-letter-per-word, first-letter-per-sentence, and last-letter variants of each before abandoning the acrostic hypothesis entirely.
- Partial/near-readable result obtained → don't discard it; check for a missed title, header, or final line, and try adjacent extraction parameters (off-by-one starting position, different stride).
- Acrostic checks exhausted with no result → scan for capitalization irregularities next; even a single unexpectedly-capitalized mid-sentence letter across an otherwise normal paragraph is worth extracting as a full case-bitstream.
- Capitalization looks fully normal/grammatical → check punctuation presence/absence patterns across sentences, and check for consistent synonym choices in near-duplicate phrases.
- Text reads as bizarre, rambling, or oddly generic → search for the specific phrasing style against known generator tools (Spammimic-style output is distinctive) rather than assuming custom-authored gibberish.
- All linguistic-level techniques exhausted → reconfirm this is genuinely a text artifact and not a text *file* with additional layers (check the file itself for whitespace/zero-width stego layered underneath the visible linguistic content — the two categories can coexist in the same artifact).

### Related Topics

- **Steganography — Whitespace and Zero-Width Character Encoding** (a related but distinct text-hiding category — invisible characters vs. visible linguistic structure — that can coexist in the same file)
- **Cryptography — Classical Cipher** (null ciphers and acrostics share conceptual DNA with classical cryptographic techniques)
- **Cryptography — Encoding Chains** (decoding extracted linguistic-stego output that turns out to itself be Base64/hex-encoded)
- **OSINT — Social-Footprint Tracing** (linguistic pattern analysis and stylometry have real-world OSINT applications beyond pure stego puzzles)
- **Forensics — Metadata Extraction and Analysis** (checking whether the text artifact's source file/document also carries metadata-layer clues alongside its linguistic content)