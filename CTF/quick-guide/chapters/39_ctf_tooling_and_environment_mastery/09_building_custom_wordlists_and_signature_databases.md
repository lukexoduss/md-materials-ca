## Building Custom Wordlists and Signature Databases

### Conceptual Foundation

A wordlist is a search-space reduction technique. Brute force over an unconstrained keyspace (e.g., all 8-character alphanumeric strings) is computationally infeasible within a competition timeframe for most hash types on typical hardware; a wordlist instead searches only the strings a human is statistically likely to have chosen, trading completeness for tractability. The same principle underlies signature databases (used in forensics, steganography detection, and file-carving): rather than parsing every byte structurally, a signature database matches known byte patterns (magic numbers, headers) against unknown data to identify file types quickly. Both are instances of the same underlying idea — precomputed, targeted search replacing exhaustive search.

[Inference] The practical value of a *custom* (as opposed to generic, downloaded) wordlist comes from conditioning the search space on context specific to the target — a challenge author's naming conventions, a company's terminology, or a specific CMS's default strings. This is a reasoned inference from how search-space reduction works, not a confirmed measured result, since I do not have benchmark data comparing custom vs. generic wordlist success rates across CTF competitions.

### Recognizing When a Generic Wordlist Is Insufficient

Generic wordlists (rockyou.txt, SecLists) are indexed by popularity across large real-world breach corpora. They fail specifically when the target string is:

- Derived from in-challenge context (a character name, a theme word from the challenge description, a value embedded elsewhere in the binary/webpage).
- A pattern-based password (a name + year + symbol) not present verbatim in any breach corpus.
- Domain-specific jargon (internal tool names, a company's product line) absent from general-purpose corpora.

The recognizable symptom is: a generic wordlist attack completes with no match, but the challenge is solvable (implying a discoverable but non-generic answer). This is the trigger condition for building a custom list rather than switching tools.

### Scraping Challenge Context into a Wordlist

`CeWL` builds a wordlist by crawling a given URL and extracting words that appear on the page, on the reasoning that challenge-relevant vocabulary (character names, theme terms, product names) is likely to appear in visible page text, alt attributes, or metadata.

```bash
cewl -d 2 -m 5 -w custom_words.txt https://target.example
```

`-d 2` limits crawl depth to two link-levels from the start URL, bounding runtime against deeply linked sites; `-m 5` discards words shorter than five characters, filtering common short filler words (`the`, `and`) that add noise without narrowing the search meaningfully; `-w` writes output to the specified file rather than printing to stdout.

[Unverified] I cannot verify CeWL's current exact default behavior regarding HTML comment parsing or JavaScript-rendered content without checking the current tool documentation directly — behavior may differ from older documented versions, and single-page-application targets may require a headless-browser-based scraper instead.

### Rule-Based Wordlist Mutation

Real passwords frequently follow predictable transformation patterns from a base word (capitalization, leetspeak substitution, appended digits/symbols). Rather than storing every mutated variant explicitly, `hashcat` and `John the Ripper` apply mutation rules at runtime against a base wordlist, which is a form of on-the-fly search-space expansion rather than precomputed storage.

```bash
hashcat -a 0 -r rules/best64.rule hash.txt custom_words.txt
```

`-a 0` selects straight/dictionary attack mode, meaning each wordlist entry (optionally mutated) is tried as a direct candidate rather than combined with another list; `-r rules/best64.rule` applies a rule file — a set of text transformation instructions (e.g., "capitalize first letter," "append digit 1") — to each wordlist entry before hashing and comparing. The rule file's value comes from being derived from analysis of real leaked password sets; [Unverified] I cannot verify the current specific transformation count or exact derivation methodology of the `best64.rule` file without inspecting its source directly, and its effectiveness against any specific target is not something I can confirm in advance.

A custom rule targeting a specific observed pattern (e.g., "this organization appends the current year to every default password") can be written manually:

```
$2$0$2$6
```

Each `$X` in hashcat rule syntax appends the literal character `X` to the current candidate word; chained together, this appends the literal string `2026` to every base word. This is a manually authored, hypothesis-driven rule — its inclusion should be justified by an observed or stated pattern from the specific target, not applied speculatively.

### Combining and Permuting Multiple Word Sources

Challenge-relevant terms often need to be combined (username + separator + word) rather than tried individually.

```bash
hashcat -a 1 usernames.txt suffixes.txt
```

`-a 1` selects combinator mode, concatenating each entry from the first list with each entry from the second list, producing the cartesian product of the two sets as candidates. This is useful specifically when the target format is known to be a concatenation (e.g., `firstname.year`) but the individual components must each be enumerated separately.

### File Signature Databases for Forensics and Carving

File type identification relies on comparing the first bytes of a file against a database of known magic numbers, because file extensions are unreliable (renamable, spoofable) while structural headers embedded by the originating application are not trivially alterable without corrupting the file.

```bash
xxd -l 16 unknown_file
```

`-l 16` limits output to the first 16 bytes in hex+ASCII form — sufficient to check against most common magic number signatures (e.g., PNG begins `89 50 4E 47`, ZIP-based formats begin `50 4B 03 04`).

`binwalk` automates this comparison against a built-in signature database to identify and optionally extract embedded files within a larger blob:

```bash
binwalk -e suspicious.bin
```

`-e` triggers extraction of any identified embedded file, writing carved-out files to a subdirectory. This is the standard first move against forensics/stego challenges presenting a single opaque binary blob, since it tests the hypothesis "there is a fully-formed second file hidden inside this one" before attempting more complex steganographic analysis.

Custom signature entries can be added to binwalk's signature database when a challenge uses a non-standard or custom file format:

```
0	string	CTFMAGIC	Custom CTF container format
```

This follows the same three-column structure as Unix `file` command magic files: byte offset, data type to interpret at that offset, and the string/pattern to match, followed by a description. Adding a custom signature is only useful when you have independently confirmed the target file format's actual header bytes (e.g., by hex-dumping a known-good sample) — writing a signature based on a guessed pattern before confirmation risks false-positive matches.

### Diagram: Wordlist Construction Decision Path

```mermaid
flowchart TD
    A["Generic wordlist attack fails (svg_diagram)"] --> B{"Is context available (page text, binary strings, theme)?"}
    B -->|Yes| C["Scrape context with CeWL or manual extraction"]
    B -->|No| D{"Is a base pattern hypothesis available (org naming convention, known format)?"}
    C --> E["Apply mutation rules based on observed patterns"]
    D -->|Yes| F["Write targeted hashcat rule for hypothesis"]
    D -->|No| G["Reassess: may not be a wordlist-solvable challenge"]
    E --> H["Run attack against target hash or auth endpoint"]
    F --> H
```

### Maintenance and Reuse Discipline

Custom wordlists built during one competition frequently generalize partially to future ones (organization-specific term lists, common CTF-author naming patterns observed across events). [Inference] Retaining and organizing per-competition custom wordlists in a version-controlled directory, tagged by source context, is likely to reduce reconstruction effort in future events with a similarly themed challenge author or platform — this is a reasoned extrapolation from general knowledge-reuse principles, not a confirmed measured outcome, and I do not have data on how frequently such reuse actually succeeds across events.

### Common Pitfalls

- Treating a mutation rule's success on one target as evidence it will generalize; a rule's effectiveness is specific to the password-generation habits of whoever set the target, and I cannot state that any given rule set will succeed against a new target.
- Building signature entries from a single guessed byte pattern without confirming against verified sample data, producing unreliable matches.
- Conflating a large wordlist with a *good* wordlist — an oversized, unfiltered list increases attack runtime without necessarily increasing match probability if it isn't conditioned on the target's actual context.

**Next Steps**

- Password Cracking Fundamentals: Hash Identification and Attack Mode Selection
- File Carving and Forensics Deep Dive (binwalk, foremost, photorec)
- OSINT Techniques for Building Target-Specific Context
- Regular Expressions and Text Processing for Wordlist Filtering
- Steganography Detection Beyond File-in-File Carving