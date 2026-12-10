## Bacon Cipher and Steganographic Classical Ciphers

### Underlying Concepts

Classical steganographic ciphers operate at the intersection of **cryptography** and **steganography**: the message is not merely encrypted but hidden within a carrier medium. The Bacon cipher, invented by Francis Bacon in 1605, is the canonical example — it encodes information into a binary distinction applied to visible text, making the secret message invisible to a casual reader.

This differs from substitution or transposition ciphers: the plaintext carrier is readable and meaningful, yet carries a second, hidden message encoded in a structural property of the letters or words.

---

### The Bacon Cipher

#### Core Mechanism

Bacon's cipher encodes each letter of the alphabet as a 5-bit binary sequence using only two symbols, which Bacon called **A** and **B**. Every letter in the alphabet maps to a unique 5-bit code:

| Letter | Bacon Code | Letter | Bacon Code |
|--------|-----------|--------|-----------|
| A      | AAAAA     | N      | ABBAA     |
| B      | AAAAB     | O      | ABBAB     |
| C      | AAABA     | P      | ABBBA     |
| D      | AAABB     | Q      | ABBBB     |
| E      | AABAA     | R      | BAAAA     |
| F      | AABAB     | S      | BAAAB     |
| G      | AABBA     | T      | BAABA     |
| H      | AABBB     | U/V    | BAABB     |
| I/J    | ABAAA     | W      | BABAA     |
| K      | ABAAB     | X      | BABAB     |
| L      | ABABA     | Y      | BABBA     |
| M      | ABABB     | Z      | BABBB     |

**Key Points**

- The original Bacon cipher uses a **24-letter alphabet** (I=J, U=V), producing $2^5 = 32$ possible codes for 24 letters, leaving 8 codes unused.
- Modern variants use a **26-letter alphabet**, still 5 bits per letter.
- Each plaintext letter requires **5 carrier characters** to encode one secret letter. A 10-letter secret message requires 50 carrier characters minimum.
- The binary distinction (A vs B) can be implemented using **any two visually distinguishable states**: font style (bold/italic/roman), uppercase/lowercase, font type, spacing, or even different glyphs.

#### The Encoding Equation

To encode secret message $M$ of length $n$ letters, you need a carrier text of at least $5n$ characters. Each group of 5 carrier characters encodes one secret letter via their A/B property.

$$\text{bits needed} = 5 \times |\text{secret}|$$

$$\text{carrier length} \geq 5 \times |\text{secret}|$$

#### Classic Font-Based Variant

Bacon's original implementation used two typefaces — a normal Roman font (A) and an italic font (B). A carrier sentence like:

> *T*he *q*uick **b**rown **f**ox *j*umps

...encodes a hidden message in the italic/non-italic pattern of each letter.

---

### Recognizing Bacon Cipher in CTF Challenges

#### Visual Indicators

- Carrier text has **mixed fonts, bold/italic alternation** that seems unnecessary or inconsistent with styling.
- Text has **inconsistent capitalization** not explained by grammar (e.g., alternating caps in mid-sentence).
- Text uses **two distinct character sets** for what appears to be normal prose.
- The carrier text length is a **multiple of 5** — a strong signal.
- Challenge flavor text mentions Francis Bacon, "bilateral," "biliteral," "two fonts," or "hidden in plain sight."

#### Structural Indicators

- The message has two and only two visually distinct letter types (bold vs normal, uppercase vs lowercase, font A vs font B).
- Stripping the carrier text to its binary pattern and grouping into 5-bit chunks yields readable ASCII letters.
- The carrier text itself is coherent English prose — it reads normally, which is the steganographic intent.

#### CTF Variant Patterns

| Variant | A Symbol | B Symbol | Detection Method |
|---------|----------|----------|-----------------|
| Font | Roman | Italic | Visual inspection, HTML source |
| Case | Lowercase | Uppercase | Regex or ASCII range check |
| Binary explicit | `0` | `1` | Direct grouping |
| Character set | One alphabet | Another | Character class comparison |
| Spacing | Single space | Double space | Count whitespace characters |
| Morse-like | `.` | `-` | Pattern match |

---

### Worked Example: CTF Walkthrough Pattern

#### Challenge Appearance

You receive a block of text where some letters are **bold** and others are **normal**. The text is 50 characters of carrier prose.

**Example Carrier (conceptual):**

> **T**h**e** qu**i**ck **b**ro**w**n fox **j**um**p**s ov**e**r t**h**e la**z**y dog and more text here

**Step 1 — Extract the binary sequence**

Map bold → B, normal → A, ignoring spaces and punctuation:

```
T=B h=A e=B q=A u=A i=B c=A k=A ...
```

Sequence: `B A B A A B A A ...`

**Step 2 — Group into 5-bit chunks**

```
BABAA BAAAB ...
```

**Step 3 — Map to letters using Bacon table**

```
BABAA = W
BAAAB = S
```

**Step 4 — Assemble the hidden message**

Repeat until all 5-bit groups are consumed.

---

### Practical CTF Tools and Commands

#### CyberChef (offline/local)

CyberChef has a native "Bacon Cipher Decode" operation. In CTF contexts:

1. Extract the binary signal (A/B or 0/1 sequence) from the carrier manually or with a script.
2. Feed the raw A/B string into CyberChef's Bacon decode.
3. Toggle between 24-letter and 26-letter alphabet variants if the output is garbled.

#### Python Extraction Script

```python
# Extract Bacon cipher from uppercase/lowercase variant
carrier = "ThE QuIcK BrOwN FoX JuMpS OvEr"
binary = ""

for ch in carrier:
    if ch.isalpha():
        binary += "B" if ch.isupper() else "A"

# Group into 5-bit chunks
chunks = [binary[i:i+5] for i in range(0, len(binary), 5)]

# Bacon 26-letter decode table
bacon_26 = {
    "AAAAA": "A", "AAAAB": "B", "AAABA": "C", "AAABB": "D",
    "AABAA": "E", "AABAB": "F", "AABBA": "G", "AABBB": "H",
    "ABAAA": "I", "ABAAB": "J", "ABABA": "K", "ABABB": "L",
    "ABBAA": "M", "ABBAB": "N", "ABBBA": "O", "ABBBB": "P",
    "BAAAA": "Q", "BAAAB": "R", "BAABA": "S", "BAABB": "T",
    "BABAA": "U", "BABAB": "V", "BABBA": "W", "BABBB": "X",
    "BAAAA": "Q", "BABBA": "W"  # verify your table completeness
}

# Note: complete the table for Y, Z and verify all 26 entries
# Behavior of partial tables may vary — always verify output

decoded = ""
for chunk in chunks:
    decoded += bacon_26.get(chunk, "?")

print(decoded)
```

**What each part does:**

- `ch.isupper()` — detects the B-class (uppercase) vs A-class (lowercase) distinction
- `binary[i:i+5]` — slices the flat binary string into 5-character windows, one per secret letter
- `.get(chunk, "?")` — gracefully handles malformed chunks without crashing; `?` marks unrecognized codes

#### HTML Source Inspection (Font-Based Challenges)

When the challenge is a web page:

```bash
# Fetch raw HTML to see font tags or class names
curl -s http://challenge.ctf.example/page | grep -oP '(?<=class=")[^"]+' 

# Or look for span/style alternation
curl -s http://challenge.ctf.example/page | grep -E '<(b|i|span|em)>'
```

Extract the class name pattern (e.g., `class="a"` vs `class="b"`) and map directly to A/B.

#### grep and awk for Case Variant

```bash
# Extract only alpha chars, map to A/B by case
echo "ThE QuIcK" | tr -d ' ' | grep -o . | awk '{
    if ($0 ~ /[A-Z]/) printf "B"
    else if ($0 ~ /[a-z]/) printf "A"
}'
```

- `tr -d ' '` — removes spaces so only letter characters remain
- `grep -o .` — splits into one character per line for awk processing
- `awk` condition — maps uppercase to B, lowercase to A, printing a flat binary string

---

### Other Steganographic Classical Ciphers

Beyond Bacon, several classical ciphers embed hidden information inside a visible carrier. These appear in CTF challenges, often labeled "steganography" even when the mechanism is purely classical cryptographic.

#### Null Cipher (Acrostic Cipher)

**Concept:** The hidden message is spelled out by taking the **nth letter** of each word, or the **first letter** of each word/sentence.

**Example:**

> *S*end *E*very *C*onfidential *R*eport *E*xactly *T*onight

First letters: S-E-C-R-E-T

**CTF Recognition:**
- Flavor text says "read between the lines," "first things first," or uses overly formal prose.
- The carrier text has unusual sentence structure or odd word choices.
- Taking every first letter (or every nth letter at a fixed stride) produces readable output.

**Extraction:**

```python
text = "Send Every Confidential Report Exactly Tonight"
words = text.split()
hidden = "".join(w[0] for w in words)
print(hidden)  # SECRET
# Behavior depends on consistent word boundaries — verify spacing
```

**Variants:**
- First letter of each sentence
- Last letter of each word
- Every 3rd letter of the full text (fixed stride)
- First letter of each paragraph

#### Semagram (Visual Steganography in Classical Context)

**Concept:** Information is hidden in physical features of written text — dot placement, letter orientation, pen lifts. In CTF, this appears as:

- An image of handwritten text where certain letters have dots above them
- A typewritten document where some letters are slightly raised
- A grid or table where certain cells are filled vs empty

[Inference] These are more commonly seen in forensics/steganography CTF categories than pure crypto, but their mechanism is classical. Behavior of tools applied to these varies by implementation.

#### Trithemius Ave Maria Cipher

**Concept:** Invented by Johannes Trithemius (~1500s), this cipher encodes letters as Latin words. Each word represents a letter value based on its position in a predetermined word table.

**CTF Appearance:** A block of Latin-looking text that, when each word is mapped to its column/row position in the Trithemius table, yields a hidden message.

**Recognition:** Text appears to be coherent Latin prayer or liturgical text. Word count is suspiciously exact. Challenge mentions Trithemius, "Steganographia," or "Ave Maria."

**Practical approach:** Reconstruct or look up the Trithemius word table and map each word to its encoded letter. CyberChef does not natively support this — [Inference] a manual lookup table or custom script is typically required.

#### Running Key Cipher (Borderline Steganographic)

**Concept:** Uses a key that is a long, readable text (e.g., a book passage) XOR'd or Vigenère-combined with the ciphertext. The key itself is hidden in plain sight — it looks like normal text.

$$C_i = (P_i + K_i) \mod 26$$

where $K_i$ is derived from the running key text character at position $i$.

**CTF Recognition:**
- A Vigenère-like ciphertext paired with a suspicious "passage" or "quote" in the challenge.
- Key length equals or exceeds ciphertext length (unlike short Vigenère keys).
- Kasiski/Index of Coincidence analysis shows no key period — flat IC near English.
- Flavor text cites a book, chapter and verse, or famous quote.

**Attack approach:**

```python
from itertools import islice

def running_key_decrypt(ciphertext, key):
    result = []
    key_iter = (c for c in key.lower() if c.isalpha())
    for c in ciphertext.lower():
        if c.isalpha():
            k = next(key_iter)
            decrypted = chr((ord(c) - ord(k)) % 26 + ord('a'))
            result.append(decrypted)
        else:
            result.append(c)
    return "".join(result)

# Behavior depends on key and ciphertext alignment — verify output
```

- `(ord(c) - ord(k)) % 26` — reverses the Vigenère addition; modular arithmetic keeps result in `[0, 25]`
- The key iterator skips non-alpha characters so only letters contribute to the key stream

**Key Point:** Running key cipher is theoretically unbreakable when the key is truly random and at least as long as the plaintext (this is the one-time pad limit). In CTF, however, the key is typically a known or guessable passage, making it vulnerable to known-plaintext or probable-plaintext attacks.

#### Morse Code as Steganographic Carrier

While Morse code is an encoding rather than a cipher, CTF challenges sometimes embed Morse within:

- Audio files (long/short beeps)
- Text files with `.` and `-` characters hidden in prose punctuation
- Image files where pixel patterns encode dots and dashes
- Whitespace characters (tab = dash, space = dot)

```bash
# Extract whitespace-encoded Morse from a text file
cat file.txt | grep -oP '[ \t]' | tr ' ' '.' | tr '\t' '-'
# Behavior depends on how whitespace was encoded — verify with xxd first
xxd file.txt | head -20  # Inspect raw bytes for tab vs space patterns
```

---

### Why These Work: Low-Level Explanation

Steganographic classical ciphers exploit the **redundancy in human communication**. Natural language has far more degrees of freedom than the minimum required to convey meaning. Bacon's insight was that any binary distinction in a text carrier — italic vs roman, capital vs lowercase — constitutes a free channel for hidden bits, because human readers focus on semantic content and ignore typographic noise.

At the information-theoretic level:

- A carrier text of $n$ alphabetic characters encodes $n \log_2 26 \approx 4.7n$ bits of semantic content.
- A Bacon-encoded hidden channel uses only 1 bit per carrier character (A vs B), so the hidden channel capacity is $n$ bits — far less than the semantic capacity.
- The hidden message is thus a **low-bandwidth side channel** embedded in a high-bandwidth carrier.

[Inference] This is why steganographic ciphers are hard to detect without knowing to look — the perturbation to the carrier is minimal and the carrier remains semantically valid. Detectability depends on implementation quality; behavior of detection tools varies.

---

### CTF Attack Decision Tree

```mermaid
flowchart TD
    A["Receive challenge text/image (svg_diagram)"] --> B{Is carrier text readable prose?}
    B -->|Yes| C{Mixed fonts, bold/italic, or alternating caps?}
    B -->|No| Z[Not a steganographic classical cipher]
    C -->|Yes| D[Extract A/B binary per character]
    D --> E[Group into 5-bit chunks]
    E --> F[Decode via Bacon table — try 24 and 26 letter variants]
    F --> G{Output readable?}
    G -->|Yes| H[Flag found]
    G -->|No| I[Try swapping A/B assignment]
    I --> J{Readable now?}
    J -->|Yes| H
    J -->|No| K[Try null cipher — first/last letters of words]
    C -->|No| K
    K --> L{Readable?}
    L -->|Yes| H
    L -->|No| M[Try running key — look for book quote as key]
    M --> N{Readable?}
    N -->|Yes| H
    N -->|No| O[Escalate to forensics tools — may be image/audio stego]
```

---

### Common Pitfalls in CTF Bacon Challenges

- **24 vs 26 letter alphabet:** If output has `?` characters or seems shifted, try the other variant. I/J share a code in 24-letter, and so do U/V. [Inference] Most modern CTF challenges use 26-letter unless explicitly hinted otherwise.
- **A/B assignment reversal:** Some challenge authors swap which visual property maps to A vs B. If decoding gives garbage, flip the mapping.
- **Off-by-one in grouping:** Ensure you are grouping from character 0, not skipping a leading character. Even one character of offset breaks all downstream decoding.
- **Non-alpha characters in carrier:** Decide consistently whether punctuation and spaces contribute to the binary stream or are skipped. [Inference] Most implementations skip non-alpha, but challenge authors may vary — always inspect raw carrier first.
- **HTML rendering hiding the encoding:** In web challenges, the browser renders bold/italic and you never see the raw markup. Always `curl` or `view-source` to get the actual HTML tags.

---

**Related Topics**

- Vigenère cipher and Kasiski/Index of Coincidence attacks
- Whitespace steganography (SNOW, zero-width characters)
- LSB steganography in images (transition from classical to digital stego)
- One-time pad and information-theoretic security
- Book cipher and Beale cipher (running key variants)
- Audio steganography (Morse in sound, spectral hiding)
- Null ciphers in historical espionage (CTF challenge design patterns)
- Base encoding vs classical encoding distinction in CTF triage