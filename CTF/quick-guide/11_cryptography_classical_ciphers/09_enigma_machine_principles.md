## Enigma Machine Principles

### Underlying Concepts

The Enigma machine is a **polyalphabetic, electro-mechanical rotor cipher** developed in the early 20th century and used extensively by Nazi Germany during World War II. Understanding it requires combining three concepts from classical cryptography and electrical engineering: **substitution**, **permutation composition**, and **state machines**.

At its core, Enigma is a **keyed substitution cipher where the substitution changes with every keypress** — making it a polyalphabetic cipher with an astronomically large key space by the standards of its era. The breaking of Enigma by Polish mathematicians and later Bletchley Park (notably Alan Turing and Gordon Welchman) is one of the foundational stories of modern computer science and cryptanalysis.

In CTF contexts, Enigma appears in cryptography challenges either as a direct simulation, a partial reimplementation with weakened settings, or as inspiration for a custom rotor-based cipher that must be reverse-engineered.

---

### Physical Architecture

Before the math, understand the hardware. The Enigma machine consists of:

```mermaid
flowchart LR
    KB["Keyboard (svg_diagram)
26 keys"] --> PB
    PB["Plugboard
Plugs swap letter pairs
before and after rotors"] --> R3
    R3["Right Rotor
Fastest stepping
Full substitution + rotation"] --> R2
    R2["Middle Rotor
Steps when right notch
passes turnover point"] --> R1
    R1["Left Rotor
Steps least frequently"] --> RF
    RF["Reflector
Fixed permutation
No letter maps to itself
Forces reciprocal encryption"] --> R1
    R1 --> R2
    R2 --> R3
    R3 --> PB
    PB --> LB["Lampboard
Lights up encrypted letter"]
```

**Key Points**

- Signal travels **right to left** through the rotors, hits the reflector, then travels **left to right** back through the same rotors (in reverse).
- The reflector's property of **never mapping a letter to itself** is both a security feature and its critical cryptanalytic weakness — a plaintext letter can never encrypt to itself.
- The plugboard (Steckerbrett) swaps pairs of letters before and after rotor processing, multiplying the key space significantly.

---

### The Rotor: Permutation as Wiring

Each rotor implements a **fixed permutation** of the 26-letter alphabet. Electrically, this is a set of 26 wires crossing between the input face and output face of the rotor disk.

**Example rotor wiring (Rotor I, historical):**

```
Input:  A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
Output: E K M F L G D Q V Z N T O W Y H X U S P A I B R C J
```

This is simply a substitution: $A \to E$, $B \to K$, $C \to M$, etc.

Mathematically, a rotor is a **bijection** $\sigma: \mathbb{Z}_{26} \to \mathbb{Z}_{26}$, i.e., a permutation of $\{0, 1, \ldots, 25\}$.

The **inverse permutation** $\sigma^{-1}$ is used on the return pass (right-to-left after the reflector).

#### Rotor Rotation and Offset

When a rotor steps, its **ring shifts by one position**, which changes the effective permutation. If the rotor has stepped by $r$ positions, the substitution applied is:

$$\sigma_r(x) = \sigma\bigl((x + r) \bmod 26\bigr) - r \pmod{26}$$

where $x$ is the input letter index (0–25) and $r$ is the current rotor offset (also 0–25). This accounts for the physical rotation shifting which wire aligns with which contact.

**Key Point:** The rotor stepping means that after each keypress, at least the rightmost rotor advances by one, changing the substitution for the next character. This is what makes Enigma polyalphabetic.

---

### The Stepping Mechanism

This is the most mechanically subtle part of Enigma and the source of one famous cryptanalytic weakness.

#### Normal Stepping

- The **right rotor** steps with **every keypress**.
- The **middle rotor** steps when the right rotor passes its **notch position** (turnover point).
- The **left rotor** steps when the middle rotor passes its notch.

Each rotor has one or two notch positions depending on the model.

#### The Double-Stepping Anomaly

The middle rotor steps **twice** in two consecutive keypresses when it is at its own notch position. This is a mechanical artifact of the pawl-and-ratchet mechanism — not a design intent.

**Example sequence (conceptual, middle rotor at notch):**

```
Step 1: Right steps.        Middle at notch → Middle steps.  Left unchanged.
Step 2: Right steps again.  Middle steps again (double-step). Left steps too.
```

[Inference] The double-stepping anomaly was likely known to German operators but considered negligible for security. It was, however, useful for cryptanalysts as it constrained the state space at certain positions. Behavior of specific Enigma models may vary.

```mermaid
flowchart TD
    A["Keypress occurs (svg_diagram)"] --> B{Is right rotor
at its notch?}
    B -->|Yes| C[Middle rotor steps]
    B -->|No| D{Is middle rotor
at its notch?}
    C --> E{Is middle rotor
also at its notch?}
    E -->|Yes| F[Left rotor also steps]
    E -->|No| G[Only middle stepped]
    D -->|Yes| H[Middle AND left both step
— double-step anomaly]
    D -->|No| I[Only right rotor steps]
    F --> J[Right rotor steps]
    G --> J
    H --> J
    I --> J
    J --> K[Signal now passes through
new rotor configuration]
```

---

### Signal Path: Full Encryption of One Letter

Let's trace the encryption of one letter step by step. Assume:
- Three rotors with permutations $\sigma_1$ (left), $\sigma_2$ (middle), $\sigma_3$ (right)
- Plugboard permutation $\pi$
- Reflector permutation $\rho$
- Current rotor offsets $r_1, r_2, r_3$

For input letter $x$:

$$x' = \pi(x)$$

$$\text{after right rotor (forward):} \quad a = \sigma_3^{r_3}(x')$$

$$\text{after middle rotor (forward):} \quad b = \sigma_2^{r_2}(a)$$

$$\text{after left rotor (forward):} \quad c = \sigma_1^{r_1}(b)$$

$$\text{after reflector:} \quad d = \rho(c)$$

$$\text{after left rotor (reverse):} \quad e = (\sigma_1^{r_1})^{-1}(d)$$

$$\text{after middle rotor (reverse):} \quad f = (\sigma_2^{r_2})^{-1}(e)$$

$$\text{after right rotor (reverse):} \quad g = (\sigma_3^{r_3})^{-1}(f)$$

$$\text{final output:} \quad y = \pi(g)$$

The total transformation for one character is:

$$y = \pi \circ (\sigma_3^{r_3})^{-1} \circ (\sigma_2^{r_2})^{-1} \circ (\sigma_1^{r_1})^{-1} \circ \rho \circ \sigma_1^{r_1} \circ \sigma_2^{r_2} \circ \sigma_3^{r_3} \circ \pi (x)$$

**Key Point:** Because the reflector $\rho$ satisfies $\rho = \rho^{-1}$ (it is an involution — $\rho(\rho(x)) = x$) and $\rho(x) \neq x$ for all $x$, the entire encryption operation is **self-reciprocal**: encrypting ciphertext with the same settings yields the original plaintext. This is why Enigma operators could use the same machine for both encryption and decryption without mode switching — and it is also why a letter can never encrypt to itself.

---

### Key Space Calculation

The theoretical Enigma key space (for the 3-rotor Wehrmacht Enigma):

| Component | Choices | Calculation |
|-----------|---------|-------------|
| Rotor selection (3 from 5) | 60 | $P(5,3) = 5 \times 4 \times 3$ |
| Rotor starting positions | 17,576 | $26^3$ |
| Ring settings | 17,576 | $26^3$ |
| Plugboard (10 pairs from 26) | ~150 trillion | $\frac{26!}{6! \cdot 10! \cdot 2^{10}}$ |

**Total approximate key space:**

$$60 \times 26^3 \times 26^3 \times \frac{26!}{6! \cdot 10! \cdot 2^{10}} \approx 1.07 \times 10^{23}$$

This is the raw combinatorial space. Brute force was computationally infeasible in 1940. Cryptanalytic attacks reduced the effective search space dramatically.

---

### Cryptanalytic Weaknesses (CTF Relevance)

Understanding why Enigma was broken is as important as understanding how it worked, because CTF challenges based on Enigma-like systems typically exploit the same structural weaknesses.

#### Weakness 1: No Letter Encrypts to Itself

$$\forall x: E(x) \neq x$$

This follows from the reflector's self-reciprocal nature and the condition $\rho(x) \neq x$.

**CTF application:** If you have a suspected plaintext (crib), you can immediately rule out any alignment position where a crib letter would align with the same letter in the ciphertext. This is the **crib dragging** technique.

```python
def crib_drag(ciphertext, crib):
    """
    Find positions where crib could align with ciphertext.
    Enigma constraint: no letter encrypts to itself.
    Returns valid starting positions.
    Behavior depends on crib accuracy — verify results.
    """
    crib = crib.upper()
    ciphertext = ciphertext.upper()
    valid_positions = []

    for i in range(len(ciphertext) - len(crib) + 1):
        segment = ciphertext[i:i+len(crib)]
        # No position may have crib[j] == ciphertext[i+j]
        if all(crib[j] != segment[j] for j in range(len(crib))):
            valid_positions.append(i)

    return valid_positions

ct = "BDZGOWCXLTKSBTMCDLPBMUQOFXYHCXTGYJFLINHNXSHIUNTHEOI"
crib = "WEATHER"
print(crib_drag(ct, crib))
# Returns only positions where no letter of crib matches ciphertext
```

- `all(crib[j] != segment[j] ...)` — enforces the no-self-encryption constraint; any position violating it is immediately eliminated

#### Weakness 2: Known Plaintext (Crib) Attacks

German message discipline was poor. Common cribs included:

- `WETTER` (weather report headers)
- `KEINE BESONDEREN EREIGNISSE` (nothing to report)
- `HEIL HITLER` (sign-offs)
- Repeated message indicators

A known plaintext at a known position dramatically reduces the search space.

#### Weakness 3: Operator Errors and Message Indicators

- **Repeated keys:** Operators were required to transmit the message key twice at the start (later dropped). This repetition was exploited by the Polish Biuro Szyfrów to deduce rotor settings.
- **Predictable starting positions:** Operators often chose lazy starting positions (AAA, ABC, their girlfriend's initials), clustering the key space.
- **Same-day keys for multiple messages:** All messages in a given day used the same base key, making multiple-message analysis possible.

#### Weakness 4: The Plugboard Is Not a Permutation Amplifier

The plugboard adds ~$10^{14}$ combinations, but since it applies the same fixed swap before and after the rotors, and since it was implemented with reciprocal pairs only ($A \leftrightarrow B$ means $B \leftrightarrow A$), it is a fixed involution. The Bombe machine could test plugboard settings in parallel with rotor settings rather than multiplying the search space.

#### Weakness 5: The Reflector Creates a Symmetric Cipher

Because the entire machine is self-reciprocal (a consequence of the reflector), the mapping at any given rotor state is an **involution on the 26-letter alphabet**. An involution partitions the alphabet into 13 fixed swap pairs — far more constrained than a general permutation of $26!$ possibilities.

---

### The Bombe: Mechanized Cryptanalysis

The Bombe (designed by Turing and Welchman at Bletchley) exploited the **no-self-encryption** property and **crib** information to test rotor configurations at electromechanical speed.

**Conceptual operation:**

1. Take a crib (known or suspected plaintext segment).
2. Drag the crib over the ciphertext, eliminating positions where any letter matches (self-encryption impossible).
3. For each valid position, form a **menu** — a graph of which letters must encrypt to which under the Enigma circuit.
4. The Bombe tests all rotor configurations looking for one that satisfies all the menu constraints simultaneously.
5. **Welchman's diagonal board** enhancement exploited the plugboard's reciprocal symmetry to eliminate additional configurations.

[Inference] The Bombe reduced the effective search space from $\sim 10^{23}$ to something tractable for electromechanical hardware — actual reduction depends on crib quality and menu structure. Behavior of any modern simulation of this process varies by implementation.

---

### CTF Scenario Patterns

#### Scenario 1: Standard Enigma with Known Settings

**Challenge:** Ciphertext is given. Settings (rotor choices, ring settings, starting positions, plugboard) are provided or hinted.

**Tool:** Use `py-enigma` (available on PyPI) or an online Enigma simulator.

```python
from enigma.machine import EnigmaMachine

machine = EnigmaMachine.from_key_sheet(
    rotors='I II III',         # Rotor selection, left to right
    reflector='B',             # Reflector type
    ring_settings=[1, 1, 1],  # Ring settings (Ringstellung), 1-indexed
    plugboard_settings='AV BS CG DL FU HZ IN KM OW RX'
    # Each pair is a plugboard swap
)

machine.set_display('AAA')  # Starting position of rotors
ciphertext = "BDZGOWCXLTKSBTMCDLPBMUQOFXYHCXTGYJFLINHNXSHIUNTHEOI"
plaintext = machine.process_text(ciphertext)
print(plaintext)
# Behavior depends on correct settings — verify output matches expected format
```

- `rotors='I II III'` — selects historical Enigma rotors by name; order is left to right
- `ring_settings=[1,1,1]` — Ringstellung (ring setting) shifts the alphabet ring relative to the rotor wiring; 1-indexed, 1 = no shift
- `set_display('AAA')` — sets initial rotor window letters (Grundstellung)
- `plugboard_settings` — space-separated letter pairs for plugboard swaps

#### Scenario 2: Custom Rotor Cipher (Enigma-Inspired)

**Challenge:** Source code is provided implementing a custom rotor substitution cipher. It differs from Enigma in rotor count, permutation definitions, or stepping logic.

**Approach:**
1. Read the code to extract the permutation tables for each rotor.
2. Determine the stepping/offset logic.
3. Determine if a reflector exists and whether it is self-reciprocal.
4. Determine plugboard equivalents.
5. Implement the inverse (decryption) or simulate forward with known plaintext to find the flag.

```python
# Generic rotor cipher simulation skeleton
# Adapt permutation tables and stepping logic per challenge

ROTOR = [4,10,12,5,11,6,3,16,21,25,13,19,14,22,24,7,23,20,18,15,0,8,1,17,2,9]
# Index i maps letter i to letter ROTOR[i]
# Behavior: verify by manual spot-check against provided examples

def apply_rotor(perm, letter_idx, offset):
    """Apply rotor permutation with current offset."""
    shifted_in = (letter_idx + offset) % 26
    out = perm[shifted_in]
    return (out - offset) % 26

def apply_rotor_inverse(perm, letter_idx, offset):
    """Apply inverse rotor permutation."""
    shifted_in = (letter_idx + offset) % 26
    # Build inverse permutation
    inv = [0] * 26
    for i, v in enumerate(perm):
        inv[v] = i
    out = inv[shifted_in]
    return (out - offset) % 26
```

#### Scenario 3: Crib Dragging to Find Starting Position

**Challenge:** Enigma ciphertext with known rotor/plugboard settings but unknown starting position.

**Approach:** Simulate Enigma across all $26^3 = 17{,}576$ starting positions, check if decryption contains expected plaintext patterns.

```python
from enigma.machine import EnigmaMachine
import itertools
import string

def try_all_starts(ciphertext, known_plaintext_fragment, rotors, reflector, ring_settings, plugboard):
    for a, b, c in itertools.product(string.ascii_uppercase, repeat=3):
        machine = EnigmaMachine.from_key_sheet(
            rotors=rotors,
            reflector=reflector,
            ring_settings=ring_settings,
            plugboard_settings=plugboard
        )
        machine.set_display(f"{a}{b}{c}")
        result = machine.process_text(ciphertext)
        if known_plaintext_fragment in result:
            print(f"Start: {a}{b}{c} → {result}")
            # Verify this is correct — multiple starts may match fragments
```

- `itertools.product(string.ascii_uppercase, repeat=3)` — generates all $26^3$ three-letter combinations exhaustively
- The inner `if` check uses a known plaintext fragment (crib) as an oracle

---

### Historical Rotor Specifications (CTF Reference)

Enigma I / Wehrmacht Rotors (historical values, confirmed):

| Rotor | Wiring (A→Z input) | Notch |
|-------|-------------------|-------|
| I     | EKMFLGDQVZNTOWYHXUSPAIBRCJ | Q |
| II    | AJDKSIRUXBLHWTMCQGZNPYFVOE | E |
| III   | BDFHJLCPRTXVZNYEIWGAKMUSQO | V |
| IV    | ESOVPZJAYQUIRHXLNFTGKDCMWB | J |
| V     | VZBRGITYUPSDNHLXAWMJQOFECK | Z |

| Reflector | Wiring |
|-----------|--------|
| B | YRUHQSLDPXNGOKMIEBFZCWVJAT |
| C | FVPJIAOYEDRZXWGCTKUQSBNMHL |

**Key Point:** These are historical confirmed values. CTF challenges using a custom "Enigma-inspired" cipher will provide their own permutation tables — never assume the historical tables apply unless the challenge explicitly states "standard Enigma."

---

### Why It Works (and Fails): Information-Theoretic Perspective

Enigma's strength derived from its enormous **period** — the number of characters encrypted before the rotor state repeats. For 3 rotors, the period is:

$$\text{Period} = 26^3 = 17{,}576 \text{ characters}$$

Before this period is reached, the substitution never repeats (approximately — the double-stepping anomaly slightly complicates this). This prevents the Index of Coincidence attack that breaks short-period Vigenère ciphers.

However, Enigma's weaknesses are **structural**, not a matter of key size:

- The reflector imposes algebraic constraints (involution, no fixed points).
- Message procedure errors provide cribs.
- The German military's predictable phrasing reduces entropy of the plaintext itself.

[Inference] The lesson for CTF and real cryptography: a large key space does not compensate for structural algebraic weaknesses or implementation/operator errors. Security depends on the entire system, not just the cipher algorithm.

---

### Quick Reference: CTF Enigma Checklist

```mermaid
flowchart TD
    A["Enigma CTF Challenge (svg_diagram)"] --> B{Settings provided?}
    B -->|Yes| C[Plug into py-enigma or online simulator
Verify rotor order and ring settings carefully]
    B -->|No| D{Partial settings?}
    D -->|Rotor types known, start unknown| E[Brute force 26³ = 17576 starts
Use crib as oracle]
    D -->|Nothing known| F{Crib available?}
    F -->|Yes| G[Crib drag to eliminate start positions
Apply no-self-encryption filter]
    F -->|No| H[Look for repeated sequences
Index of Coincidence on ciphertext
Check message for header/indicator patterns]
    G --> I[Combine with Bombe-style loop
over remaining configurations]
    H --> I
    I --> J{Flag found?}
    J -->|Yes| K[Submit]
    J -->|No| L[Re-examine ring settings vs start positions
Common confusion point in CTF]
    C --> J
    E --> J
```

---

### Common CTF Pitfalls with Enigma

- **Ring setting vs. start position confusion:** Ring settings (Ringstellung) shift the internal wiring relative to the alphabet ring. Starting position (Grundstellung) sets the initial window letter. These are independent and frequently confused. Swapping them produces garbage output silently.
- **Rotor order:** The challenge may list rotors left-to-right or right-to-left. Signal enters from the right. Verify which convention the simulator uses.
- **Plugboard format:** Some simulators use `AV BS ...` (space-separated pairs), others use `A:V,B:S,...`. Read the API documentation.
- **Spaces in ciphertext:** Enigma operated on letters only. Spaces in challenge ciphertext may be formatting artifacts — strip them before decryption.
- **Custom vs historical rotors:** Never assume historical wiring. If the challenge provides source code, extract permutation tables from it explicitly.

---

**Related Topics**

- SIGABA and Purple machine — other WWII-era rotor cipher systems with distinct stepping mechanisms
- Lorenz cipher (Tunny) — the German teleprinter cipher broken by Colossus; more complex than Enigma
- Index of Coincidence and Kasiski analysis — attacks on periodic polyalphabetic ciphers that Enigma was designed to defeat
- One-time pad and stream cipher theory — the theoretical endpoint Enigma was approaching
- Turing's Bombe and the Church-Turing thesis — historical and computational theory context
- Modern stream ciphers (RC4, ChaCha20) — descendants of the rotor cipher concept
- CTF rotor cipher challenges — custom implementations with weakened or modified Enigma-like logic
- Plugboard as S-box analogy — connection to modern symmetric cipher design (DES S-boxes)