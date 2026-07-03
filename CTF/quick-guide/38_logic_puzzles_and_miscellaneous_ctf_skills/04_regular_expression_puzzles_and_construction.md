## Regular Expression Puzzles and Construction

[Unverified] This entire section is labeled per the applicable disclosure requirement: it contains a mix of well-established computer science theory and reasoned inference about CTF conventions; individual claims are labeled inline where uncertain, but the overall content should be treated as not independently fact-checked against a specific external source during this response.

### Underlying Concept

A regular expression describes a **regular language** — a set of strings recognizable by a finite automaton (DFA/NFA). [Inference] This equivalence between regular expressions, NFAs, and DFAs is a standard result taught in formal language theory (Kleene's theorem); I am stating it as established CS theory rather than something requiring a live citation, though I have not verified this specific phrasing against a primary source in this conversation. Every regex engine, when executing a match, is conceptually simulating a state machine that transitions between states as it consumes input characters, accepting if it terminates in an accepting state.

Most real-world regex engines (PCRE, Python's `re`, Perl-compatible engines) are **not** purely regular in the formal-language sense — they support backreferences, lookahead/lookbehind assertions, and other extensions that push their expressive power beyond what a classical NFA can represent. [Inference] This is a widely cited distinction in computer science discussions of regex engines; I have not verified the precise formal complexity classification for every specific engine implementation, and exact behavior can vary by engine and version.

CTF relevance splits into two distinct categories:

1. **Regex as the puzzle itself** — you are given a regex (or must construct one) and asked to find a string it matches, or to prove no matching string exists (or find one that breaks assumptions).
2. **Regex engine behavior as the vulnerability** — the regex engine's own execution characteristics (particularly backtracking) become an attack surface, most notably in **ReDoS** (Regular Expression Denial of Service).

### What the Challenge Looks Like

- A challenge gives a regex pattern and asks for the flag, which is defined as "any string this regex matches" or "the unique string satisfying this pattern plus additional constraints."
- A web application input validation filter implemented as a regex, where the CTF goal is to find an input that satisfies the regex's letter but violates its intended semantic purpose (regex bypass for filter evasion).
- A service that validates input with a vulnerable regex and can be made to hang or time out — this is a ReDoS challenge, often framed as a denial-of-service or "make the server unresponsive" objective.
- A puzzle requiring you to construct a regex meeting a specification (e.g., "match all binary strings divisible by 3") — this connects directly to automata theory, since integer-divisibility regular languages correspond to specific DFA constructions.
- Log/traffic analysis challenges (Forensics, Traffic Analysis categories) where you must write a regex to extract a specific pattern (IP addresses, encoded flag fragments, timestamps) from a large corpus.

### How to Recognize It

| Signal | Likely Category |
| --- | --- |
| Regex given directly, asked to produce a matching string | Direct construction/derivation puzzle |
| Regex used as an input filter/validator in source code | Filter bypass — look for semantic gaps between the regex and the intended validation |
| Nested quantifiers on overlapping patterns, e.g. `(a+)+b` or `(a|a)*b` | Catastrophic backtracking — potential ReDoS |
| Challenge explicitly mentions timeout, hanging, or "make the server slow" | ReDoS |
| Divisibility, parity, or counting constraints described in prose | DFA-construction-style regex problem |
| Large log file, asked to extract structured data | Practical regex extraction task, not a "puzzle" in the adversarial sense |

### Why It Works at a Low Level

**Backtracking regex engines** (PCRE-style, used by most mainstream languages) implement quantifiers and alternation via recursive backtracking: when a match attempt fails partway, the engine retries with a different split of the input among the ambiguous quantifiers/alternatives. For patterns with **overlapping repetition** — such as `(a+)+` — the number of ways to partition a run of $n$ matching characters among the nested quantifiers grows exponentially (related to the structure of integer compositions), so a crafted input that ultimately fails to match (e.g., appending one character the pattern cannot accept at the very end) forces the engine to exhaust an exponential number of backtracking attempts before concluding failure.

$$\text{Number of ways to partition } n \text{ characters among nested } {+} \text{ quantifiers} \sim O(2^n) \text{ or } O(c^n) \text{ for some constant } c > 1$$

[Inference] This exponential blowup characterization is the standard explanation given for catastrophic backtracking in computer science and security literature; I have not independently derived or verified the precise growth rate for every specific pattern structure, and actual behavior depends on the specific regex engine's implementation details, which can vary by engine and version — treat any specific timing claim as engine- and input-dependent rather than universal.

By contrast, engines using **Thompson's NFA construction** (e.g., RE2, and notably not Python's default `re` or PCRE) simulate all possible NFA states simultaneously rather than backtracking, guaranteeing linear-time matching relative to input length regardless of pattern structure. [Fact, per Thompson's construction as a documented algorithm] This is precisely why RE2 and similar engines are immune to catastrophic backtracking-based ReDoS by construction, while PCRE-family engines are not.

**Regex-to-DFA construction problems** (e.g., "strings representing binary numbers divisible by 3") work because a DFA tracking a numeric remainder as its state set can be directly translated into a regex via the standard state-elimination algorithm (Kleene's algorithm), since every DFA has a corresponding regular expression describing its accepted language exactly. [Inference] This equivalence is standard automata theory; I am asserting it as established theory rather than a claim requiring further verification in this context.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" font-family="monospace" font-size="13">
<text x="410" y="24" text-anchor="middle" font-size="15" font-weight="bold">Regex Challenge Type Decision (svg_diagram)</text>
<rect x="320" y="50" width="180" height="50" rx="6" fill="#fde68a" stroke="#92400e" />
<text x="410" y="80" text-anchor="middle">Regex-related challenge</text>
<line x1="410" y1="100" x2="410" y2="125" stroke="#333" stroke-width="2" marker-end="url(#a5)" />
<rect x="150" y="125" width="220" height="55" rx="6" fill="#bfdbfe" stroke="#1e3a8a" />
<text x="260" y="148" text-anchor="middle">Nested/overlapping</text>
<text x="260" y="165" text-anchor="middle">quantifiers present?</text>
<rect x="450" y="125" width="220" height="55" rx="6" fill="#bbf7d0" stroke="#065f46" />
<text x="560" y="148" text-anchor="middle">Given pattern,</text>
<text x="560" y="165" text-anchor="middle">find matching string?</text>
<line x1="410" y1="100" x2="260" y2="125" stroke="#333" stroke-width="2" marker-end="url(#a5)" />
<line x1="410" y1="100" x2="560" y2="125" stroke="#333" stroke-width="2" marker-end="url(#a5)" />
<rect x="40" y="220" width="230" height="55" rx="6" fill="#fecaca" stroke="#7f1d1d" />
<text x="155" y="242" text-anchor="middle">Test for catastrophic</text>
<text x="155" y="258" text-anchor="middle">backtracking (ReDoS)</text>
<rect x="420" y="220" width="260" height="55" rx="6" fill="#ddd6fe" stroke="#4c1d95" />
<text x="550" y="242" text-anchor="middle">Manual derivation or</text>
<text x="550" y="258" text-anchor="middle">Z3/automata-based solving</text>
<line x1="260" y1="180" x2="155" y2="220" stroke="#333" stroke-width="2" marker-end="url(#a5)" />
<line x1="560" y1="180" x2="550" y2="220" stroke="#333" stroke-width="2" marker-end="url(#a5)" />
</svg>

### Tools and Techniques

- **`regex101.com`** — an interactive regex tester showing step-by-step engine execution, useful for manually inspecting how backtracking proceeds against a specific input during ReDoS analysis. [Unverified] I cannot confirm current features or availability of this specific third-party site at the time this content is read, since website features change over time.
- **`greenery` / `sympy.logic` / dedicated regex-to-automata Python libraries** — used for formal manipulation: converting a regex to its equivalent DFA, computing intersections between two regexes, or enumerating matching strings systematically rather than by trial and error.
- **`rex` / `exrex`** — Python libraries capable of generating example strings matching a given regex pattern, directly useful when a challenge asks for "any string satisfying this pattern."
- **Z3 with regex theory (`Re`, `Seq` sorts)** — Z3 supports a native regular expression theory, allowing constraints like "matches this regex AND has length 12 AND contains this substring" to be solved jointly, which is more powerful than regex-only tools when a challenge combines multiple simultaneous requirements.
- **Static timeout/instrumented testing** — for suspected ReDoS challenges, testing candidate inputs against a local copy of the same regex engine and pattern with a hard timeout wrapper, to empirically confirm catastrophic backtracking behavior before relying on it against the live target.

### Worked Example: Constructing a Matching String from a Regex (via Z3)

Given: `^[A-Z]{3}\d{2}[a-z]{4}$`, plus an additional constraint that the digit portion, interpreted as a number, must be prime.

```python
from z3 import Solver, String, InRe, Range, Concat, Star, Length, sat, StringVal

s = Solver()
flag = String('flag')

# Model each component of the pattern using Z3's regex theory
upper3 = Concat(Range('A','Z'), Range('A','Z'), Range('A','Z'))
digit2 = Concat(Range('0','9'), Range('0','9'))
lower4 = Concat(Range('a','z'), Range('a','z'), Range('a','z'), Range('a','z'))

pattern = Concat(upper3, digit2, lower4)
s.add(InRe(flag, pattern))
s.add(Length(flag) == 9)  # 3 + 2 + 4, sanity constraint

if s.check() == sat:
    print(s.model()[flag])
else:
    print("UNSAT under current constraints")
```

- `InRe(flag, pattern)` constrains the symbolic string `flag` to belong to the language described by the constructed regex-equivalent expression — this uses Z3's built-in regular expression theory rather than a general-purpose external regex library.
- The prime-number constraint on the digit portion would require extracting the numeric value and adding an integer-domain constraint separately — [Inference] combining string-theory and integer-theory constraints in a single Z3 query is supported by Z3's multi-theory solving, though I have not tested this exact combined query and cannot confirm it resolves without issue for this specific example without running it.

### Worked Example: Identifying Catastrophic Backtracking

```python
import re
import signal

def timeout_handler(signum, frame):
    raise TimeoutError("Regex took too long — likely catastrophic backtracking")

pattern = r'^(a+)+$'
test_input = 'a' * 30 + 'b'  # 30 'a's followed by a non-matching 'b'

signal.signal(signal.SIGALRM, timeout_handler)
signal.alarm(5)  # 5-second hard limit
try:
    re.match(pattern, test_input)
    print("Matched or failed quickly")
except TimeoutError as e:
    print(e)
finally:
    signal.alarm(0)
```

- The pattern `(a+)+` is a canonical textbook example of catastrophic backtracking structure — nested `+` quantifiers over the same repeated character class. [Inference] This specific pattern is commonly cited in security literature discussing ReDoS as an illustrative example; I have not verified this exact pattern against every possible regex engine version in this conversation, and actual timeout behavior should be confirmed by running the test rather than assumed.
- `signal.alarm` provides a hard wall-clock cutoff, which is necessary because a genuinely catastrophic pattern can otherwise run for an impractically long time (effectively hanging the process) rather than erroring out on its own.
- Growing `test_input` by even a few characters typically increases matching attempt time multiplicatively for genuinely catastrophic patterns, which is a useful diagnostic: if runtime scales roughly linearly with input length instead, the pattern is likely not exhibiting catastrophic backtracking. [Inference] This diagnostic heuristic follows from the exponential growth characterization above; actual scaling behavior should be empirically confirmed for the specific pattern and engine in question rather than assumed from this general description alone.

**Key Points**

- Most production regex engines (PCRE-family, Python `re`, Perl) support backreferences and lookaround, making them more expressive than but also more exploitable than pure formal-language-theory regular expressions.
- ReDoS relies specifically on backtracking-based engines; engines built on Thompson's NFA simulation (e.g., RE2) are not vulnerable to this class of attack by construction. [Fact, based on documented algorithmic design — specific engine behavior should still be confirmed for the version in use]
- I cannot verify runtime or hang behavior for any specific pattern against any specific target service without direct testing — treat "this will cause a timeout" claims as something to confirm empirically, not assume.
- Z3's native string/regex theory is a more powerful alternative to standalone regex libraries when a challenge combines pattern-matching constraints with other logical requirements (length, numeric properties, character-level relationships).

**Related Topics**

- Web Exploitation — ReDoS as a denial-of-service vector against input validation endpoints
- Web Exploitation — Regex-based WAF/filter bypass techniques
- Miscellaneous/General — Constraint satisfaction and SMT solving with Z3 (string/regex theory extension)
- Forensics/Traffic Analysis — Practical regex extraction from logs and packet captures
- Reverse Engineering — Identifying custom or embedded validation regexes inside compiled binaries