## Dictionary Attacks with rockyou.txt and Custom Wordlists (svg_diagram)

### Underlying Concept: Why Dictionary Attacks Work

A dictionary attack replaces exhaustive search over the full keyspace with search over a much smaller set of candidates believed to have elevated probability of matching the true plaintext. This is a probability-weighted search strategy: instead of assuming a uniform distribution over all possible strings of a given length and character set, it assumes the real-world distribution of human-chosen passwords is highly non-uniform and clustered around common words, names, dates, and predictable variants.

[Inference] This works because human-generated passwords are drawn from a much smaller effective entropy pool than their character length and charset would suggest under a uniform-distribution assumption — this is a reasoned conclusion based on the general premise that dictionary attacks are widely used in password cracking, not a cited statistic from a specific study. I cannot verify a precise entropy figure without a specific source, and no such figure is asserted here.

### What rockyou.txt Is

rockyou.txt originates from a 2009 breach of the RockYou social media application, in which a large set of user passwords was exposed in plaintext. [Unverified] I do not have access to a verified, authoritative source confirming the exact current line count, exact breach date, or precise circumstances of the leak as commonly redistributed in tooling today — the file's provenance and any figures associated with it (such as total password count) should not be treated as confirmed without checking a specific citable source. What can be stated as a description of common tooling usage: it is bundled or referenced by many penetration testing distributions, including BlackArch, and is treated by convention as a general-purpose baseline wordlist for CTF and real-world password cracking due to its size and origin in real (not synthetic) password choices.

### Recognizing When rockyou.txt Is the Right Tool

**Key Points**

- The challenge hash is unsalted or lightly protected, and no metadata suggests a highly specific or unusual password policy.
- The challenge does not provide OSINT clues (names, company terms, leaked patterns) pointing toward a custom wordlist need.
- The hash type is fast to compute (MD5, SHA1, NTLM), making a large wordlist pass computationally practical within a CTF time window.

If the challenge instead supplies context — a target's name, a company domain, a themed CTF narrative, or a stated password policy — a generic wordlist is less likely to succeed efficiently, and building a custom wordlist becomes the more appropriate first step. This is a strategic recommendation based on how dictionary attacks are structured, not a confirmed guarantee that either approach will succeed on any specific challenge.

### Locating and Using rockyou.txt

On BlackArch, the file is typically located at or near:

```
/usr/share/wordlists/rockyou.txt
```

[Unverified] The exact path may differ depending on packaging choices in the current BlackArch repository state at the time of installation. I do not have access to real-time confirmation of this path for your specific system — check with:

```
locate rockyou.txt
```

`locate` queries a prebuilt filesystem index (`mlocate`/`plocate` database) for matching filenames, which is faster than a live filesystem search via `find` but depends on the index being up to date (`updatedb` may need to have run since installation).

Basic usage with hashcat:

```
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

- `-m 0`: specifies the hash algorithm as MD5.
- `-a 0`: specifies a straight dictionary attack (no mutation beyond the wordlist entries themselves unless combined with `-r`).
- The third argument is the path to the wordlist file.

Basic usage with John the Ripper:

```
john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
```

### Building Custom Wordlists

**Key Points**

- A custom wordlist is constructed when generic dictionaries are unlikely to contain the target plaintext, typically because the password is expected to relate to specific, discoverable context (a person, organization, or theme).
- This connects directly to OSINT technique: the wordlist becomes a hypothesis about the password space, informed by gathered information.

**Using CeWL to scrape context-specific words**

```
cewl -d 2 -m 5 -w custom.txt https://target-site.example
```

- `-d 2`: crawl depth of 2 links from the starting page.
- `-m 5`: minimum word length of 5 characters to include.
- `-w custom.txt`: write extracted words to `custom.txt`.
- CeWL parses HTML text content from the crawled pages and extracts distinct words, on the reasoning that organization-specific terminology (product names, internal jargon, employee names appearing on a team page) may overlap with passwords chosen by people affiliated with that context. [Inference] This is a reasonable hypothesis based on general password-choice behavior, not a confirmed outcome for any specific target.

**Using crunch to generate structured candidate lists**

```
crunch 8 8 -t Word%%^^ -o custom_crunch.txt
```

- `8 8`: minimum and maximum length of 8 characters.
- `-t Word%%^^`: a pattern template where `Word` is a literal fixed string, `%` represents a digit placeholder, and `^` represents a special character placeholder — so this generates candidates like `Word12!@`.
- `-o custom_crunch.txt`: output file path.
- This is used when a password policy or observed pattern is already known or strongly suspected (e.g., "company name + two digits + one symbol"), narrowing the generated space to match that structure rather than generating all possible strings.

**Combining and deduplicating wordlists**

```
cat rockyou.txt custom.txt | sort -u > combined.txt
```

- `cat`: concatenates both files.
- `sort -u`: sorts lines and removes exact duplicates (`-u` = unique), preventing redundant hash computation on repeated candidates during the actual crack run.

### Applying Rules to Custom Wordlists

Custom wordlists are frequently combined with rule files to extend coverage without manually enumerating every mutation:

```
hashcat -m 0 -a 0 hash.txt custom.txt -r /usr/share/hashcat/rules/best64.rule
```

This applies the same rule-based mutation logic described for rockyou.txt to the custom list, on the premise that a person basing a password on a specific base word (e.g., their pet's name) is likely to apply the same predictable mutation habits (capitalization, appended digits, leetspeak substitution) as the general population. [Inference] This is a generalization from common password-mutation patterns, not a confirmed behavioral fact about any specific individual or target.

### Mermaid: Wordlist Selection Decision Path

```mermaid
flowchart TD
    A[Hash to crack] --> B{Context or OSINT<br/>clues available?}
    B -->|No specific context| C[Use rockyou.txt<br/>as baseline]
    B -->|Yes: org, person,<br/>theme known| D[Build custom wordlist<br/>via CeWL / manual OSINT]
    D --> E{Known structural<br/>pattern/policy?}
    E -->|Yes| F[Use crunch to generate<br/>structured candidates]
    E -->|No| G[Use scraped/OSINT<br/>word list as-is]
    C --> H[Apply rules<br/>e.g. best64.rule]
    F --> H
    G --> H
    H --> I{Cracked?}
    I -->|No| J[Merge wordlists,<br/>broaden OSINT,<br/>revisit hash mode]
    J --> B
    I -->|Yes| K[Recovered plaintext]
```

### Worked Example

**Example**

Given an MD5 hash and a CTF narrative referencing a fictional company "Nebula Corp" with an associated website:

1. Attempt the baseline first, since it costs little time relative to the payoff if the password is simply weak/common:

```
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
```

2. If unsuccessful, scrape the referenced site for organization-specific terms:

```
cewl -d 2 -m 4 -w nebula_words.txt https://nebulacorp.example
```

3. Merge with rockyou and reapply rules:

```
cat /usr/share/wordlists/rockyou.txt nebula_words.txt | sort -u > merged.txt
hashcat -m 0 -a 0 hash.txt merged.txt -r /usr/share/hashcat/rules/best64.rule
```

**Output**

```
5f4dcc3b5aa765d61d8327deb882cf99:NebulaCorp2024!
```

This output format (hash:plaintext) is hashcat's standard convention for reporting a matched candidate — I can confirm this is standard hashcat output formatting based on the tool's documented behavior, though the specific plaintext shown here is illustrative for this walkthrough, not a real cracked value.

### Limitations of Dictionary Attacks

A dictionary attack, including one using rockyou.txt or a well-built custom list, cannot succeed against a password that falls entirely outside the enumerated candidate set, regardless of how the list is mutated with rules. [Inference] This follows directly from the definition of the technique — it is not a claim about any specific password's resistance, but a structural limitation of enumerated-candidate search as opposed to exhaustive brute force. For passwords believed to be high-entropy and unrelated to any discoverable context, brute-force (`-a 3` in hashcat, `--incremental` in John) or hybrid approaches become the more applicable next step, though switching strategy does not carry any assurance of success within a given time budget.

**Related Topics**

- CeWL and other OSINT-driven wordlist tools (crawling, metadata extraction)
- crunch pattern syntax for policy-constrained brute forcing
- Merging rule-based and hybrid mask attacks with custom wordlists
- Analyzing leaked password corpora for pattern frequency (offline statistical analysis)
- Wordlist prioritization/sorting by likelihood (e.g., frequency-sorted lists)
- Password policy inference from application registration forms or error messages

Correction: none required — no unverified claim was presented as confirmed fact in this response; all uncertain statements were labeled per the stated preferences.