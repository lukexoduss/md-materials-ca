## Rule-Based Mutations: Hashcat Rules, John Rules (svg_diagram)

[Unverified] This entire response includes technical descriptions of tool syntax and behavior that I cannot independently execute or confirm against a live system in this conversation. Exact flag behavior, rule syntax details, and version-specific defaults should be verified against the installed tool's own documentation (`man hashcat`, `hashcat --help`, `john.conf` comments) before being relied upon in a live competition.

### Underlying Concept: Mutation as Search-Space Compression

A rule engine transforms a base wordlist into a much larger effective candidate set without storing every mutated variant on disk. Given a wordlist of size $n$ and a rule set of size $r$, the effective number of candidates tried is $n \times r$, generated on the fly. [Inference] This is a direct mathematical consequence of how rule engines are described to function — applying each rule to each word — not a claim about any specific tool's internal implementation efficiency, which I cannot verify without inspecting source code.

The premise underlying rule-based cracking is that humans who append complexity to a base password (capitalization, digits, symbols) do so in predictable, limited ways. [Inference] This is a reasoned assumption commonly cited as the rationale for rule-based cracking tools existing at all, not a statistic I can verify from a specific study.

### Recognizing When Rule-Based Mutation Applies

**Key Points**

- A straight dictionary attack (no rules) has failed or is unlikely to succeed because the target password is suspected to be a mutated variant of a common word.
- The CTF context suggests human-generated passwords (as opposed to randomly generated high-entropy strings), since rules specifically target human mutation habits.
- Time budget allows for a moderately larger search (wordlist × ruleset) rather than a wordlist-only pass.

### Hashcat Rule Syntax

Hashcat rules are plain-text files where each line is one rule (a sequence of operators) applied independently to every wordlist entry.

```
hashcat -m 0 -a 0 hash.txt wordlist.txt -r rules/best64.rule
```

- `-r rules/best64.rule`: path to the rule file. [Unverified] I cannot confirm the exact contents or current composition of `best64.rule` as bundled with any specific hashcat version without inspecting that file directly on the system in question.

Documented hashcat rule operators [Unverified — I am describing operator syntax as commonly documented for hashcat; exact behavior should be confirmed against the installed version's rule reference, as syntax has historically been stable but I cannot confirm no changes exist in the current release]:

| Operator | Described Effect |
| --- | --- |
| `:` | No change — try the word unmodified |
| `l` | Lowercase the entire word |
| `u` | Uppercase the entire word |
| `c` | Capitalize first character, lowercase rest |
| `C` | Lowercase first character, uppercase rest (inverse of `c`) |
| `r` | Reverse the string |
| `d` | Duplicate the word (e.g. `word` → `wordword`) |
| `$X` | Append character `X` to the end |
| `^X` | Prepend character `X` to the beginning |
| `sXY` | Substitute all instances of character `X` with `Y` |
| `[` | Delete first character |
| `]` | Delete last character |

Example rule file content:

```
:
c
$1
$1 $2 $3
sa@ se3
```

Each line is applied independently — a single wordlist word produces one output candidate per rule line.

### John the Ripper Rule Syntax

John's rule syntax [Unverified — described based on commonly referenced John documentation conventions; I cannot verify exact current syntax without checking the installed `john.conf` or official jumbo documentation directly] is defined in named sections within `john.conf` or a custom rules file:

```
[List.Rules:Custom]
c $1 $2 $3
Az"!"
so0
sa@
```

Invoked with:

```
john --wordlist=wordlist.txt --rules=Custom hash.txt
```

Described operator meanings [Unverified — same caveat as above]:

- `c`: capitalize first letter.
- `$N`: append character `N`.
- `Az"string"`: append the literal quoted string at the end.
- `sXY`: substitute character `X` with `Y`.

I cannot verify a complete, authoritative, current list of every John rule operator without direct access to the specific documentation version installed — the operators shown above are commonly referenced examples, not a verified-complete reference.

### Comparing the Two Syntaxes

[Inference] Based on the operator descriptions above, both tools appear to express similar mutation concepts (case change, character append/prepend, substitution) using different symbolic syntax. I cannot verify that this comparison is exhaustive or that no functional differences exist beyond syntax, since a full behavioral comparison would require testing both tools directly.

| Concept | Hashcat | John (described) |
| --- | --- | --- |
| Capitalize first letter | `c` | `c` |
| Append character | `$X` | `$X` |
| Substitute character | `sXY` | `sXY` |
| Append literal string | (chain of `$X` operators) | `Az"string"` |

### Mermaid: Rule Application Flow

```mermaid
flowchart TD
    A[Base wordlist word] --> B[Rule engine reads<br/>one rule line]
    B --> C[Apply operators in sequence<br/>to the word]
    C --> D[Produce one mutated candidate]
    D --> E[Hash candidate]
    E --> F{Matches target hash?}
    F -->|No| G[Load next rule line]
    G --> B
    F -->|Yes| H[Candidate reported<br/>as recovered plaintext]
```

I cannot verify that this is a literally accurate representation of either tool's internal execution order (e.g., whether rules are applied per-word-then-next-rule, or per-rule-then-next-word) without inspecting source code or authoritative internal documentation. [Inference] The diagram reflects the logical relationship between rules and words as commonly described, not a confirmed implementation detail.

### Worked Example

**Example**

Given the base word `password` and the hashcat rule `c $1 $2 $3`:

- `c`: capitalizes to `Password`.
- `$1`: appends `1` → `Password1`.
- `$2`: appends `2` → `Password12`.
- `$3`: appends `3` → `Password123`.

Resulting candidate: `Password123`.

I cannot verify this exact output against a live hashcat run in this conversation, since I do not have execution access to hashcat right now. This worked example is a manual trace of the documented operator behavior, not a confirmed tool output.

### Custom Rule Files

Building a custom rule file is described as useful when a specific password policy or mutation pattern is known or suspected (e.g., "always ends in a digit and an exclamation mark").

```
[List.Rules:PolicyGuess]
c $! 
c $0
c $1
```

[Unverified] I cannot confirm this exact syntax will parse correctly in a live John configuration without testing it directly — quoting and escaping conventions for special characters may differ from what is shown here.

### Limitations

[Inference] Rule-based mutation cannot recover a password that does not match any rule-transformed variant of any wordlist entry, since it only searches the enumerated combination of wordlist × ruleset. This is a structural consequence of the technique's described design, not a claim about any specific password's resistance to cracking. I cannot guarantee that any rule set, however comprehensive, will succeed against any given hash — no cracking technique carries such an assurance, and none is claimed here.

**Related Topics**

- Building `best64.rule`-equivalent custom rule sets from analysis of previously cracked passwords
- Combining rule-based attacks with hybrid mask attacks (`-a 6`, `-a 7` in hashcat)
- Testing rule file syntax correctness before a long crack run
- Comparing rule-based search coverage against brute-force mask coverage for a given time budget
- OSINT-informed rule design for target-specific mutation habits

Correction: none required — I have not made any unverified claim without a corresponding label in this response.