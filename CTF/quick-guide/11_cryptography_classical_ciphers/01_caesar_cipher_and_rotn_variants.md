## Caesar Cipher and ROT-N Variants

### Underlying Concept

A Caesar cipher is a substitution cipher that shifts every letter in the plaintext by a fixed number of positions through the alphabet. Mathematically, treating each letter as an integer in $\mathbb{Z}_{26}$ (A=0, B=1, ..., Z=25), encryption is:

$$C = (P + k) \bmod 26$$

and decryption is:

$$P = (C - k) \bmod 26$$

where $P$ is the plaintext letter's numeric value, $C$ is the ciphertext letter's numeric value, and $k$ is the shift key, an integer from 0 to 25. This is the simplest possible instance of a monoalphabetic substitution cipher — every occurrence of a given plaintext letter always maps to the same ciphertext letter, which is precisely what makes it cryptographically trivial: it preserves letter frequency distribution exactly, just relabeled.

ROT-N is the same construction under a different name, with ROT13 ($k=13$) being the most culturally embedded variant because 13 is exactly half of 26, making the cipher its own inverse — applying ROT13 twice returns the original text, which made it historically popular for "spoiler obfuscation" in forums (not security, just casual readability hiding) rather than genuine secrecy.

### Why It's Trivially Breakable

There are only 26 possible keys (25 if you exclude $k=0$, the identity). This is a minuscule keyspace by any cryptographic standard — exhaustive brute force is effectively instantaneous on any computer, and even by hand it takes under a minute to try all shifts. Beyond brute force, the cipher leaks plaintext language statistics perfectly: English letter frequencies (E, T, A, O, I, N being the most common letters) shift uniformly with the key, so a frequency-count attack can recover $k$ from even moderately short ciphertext without any brute-force loop at all — you just measure which ciphertext letter is most frequent and assume it corresponds to E (or T, in shorter samples where the assumption is less reliable).

### What the Challenge Looks Like

Recognize this challenge type from: ciphertext consisting purely of A-Z characters with preserved word boundaries and punctuation (the cipher only touches alphabetic characters in nearly all CTF implementations, leaving spaces, digits, and symbols untouched, which is itself a major tell distinguishing it from a true polyalphabetic or block cipher); a challenge name or description containing "rot," "caesar," "shift," or playful references to Julius Caesar; or ciphertext that, when run through a quick visual scan, "looks like it could almost be English" — a property genuinely unique to Caesar-shifted text among common CTF crypto challenges, because the letter-pattern structure (double letters, common short words) is fully preserved.

A common CTF twist is layering: ROT13 applied to base64-encoded data, or a Caesar shift applied only to alphabetic characters within a string that also contains a flag format wrapper like `flag{...}`, where the brace characters and underscore are left untouched, which is often the single biggest giveaway since `synt{...}` (ROT13 of `flag{`) is recognizable on sight to anyone who's seen it before.

### Recognition Heuristics

- Ciphertext alphabet is restricted to A-Z/a-z with original casing pattern and word boundaries intact.
- Length and word-boundary statistics match plausible English (or whatever source language) sentence structure.
- The string `synt{` (ROT13 of `flag{`) or similar rotated flag-wrapper patterns appearing in output is close to a guaranteed signal.
- If digits or punctuation appear shifted too (e.g., a full ROT47, which operates on the full printable ASCII range 33–126 rather than just letters), that's a distinct variant requiring an adjusted modulus — ROT47 uses mod 94 over the printable ASCII range starting at `!` (33), not mod 26 over letters.

### Manual Decryption Technique

For a single unknown shift, brute-force all 26 rotations and visually scan for English:

```python
ciphertext = "Wkh iodj lv khuh"
for k in range(26):
    plain = ''.join(
        chr((ord(c) - ord('A') - k) % 26 + ord('A')) if c.isupper() else
        chr((ord(c) - ord('a') - k) % 26 + ord('a')) if c.islower() else c
        for c in ciphertext
    )
    print(k, plain)
```

This loop iterates every possible key `k` from 0 to 25 (`range(26)` is exclusive of 26, giving exactly the 26 valid shifts). For each character, `ord(c)` converts it to its ASCII code point; subtracting `ord('A')` or `ord('a')` re-bases the letter to a 0–25 range; subtracting `k` and taking `% 26` performs the modular decryption shift; adding the base ASCII value back converts the result to a character. Non-alphabetic characters fall through the `else c` branch unchanged, preserving spaces and punctuation exactly as the cipher itself does. Printing all 26 outputs lets you eyeball which one reads as plaintext — with such a small keyspace, automated "does this look like English" scoring is optional but useful for unattended/scripted solving (see below).

### Automated Detection via Frequency Scoring

For scripted CTF solving (especially when the shift must be determined programmatically across many ciphertexts, or embedded in a larger script), score each candidate decryption against expected English letter frequencies using a chi-squared-style statistic:

$$\chi^2 = \sum_{i=A}^{Z} \frac{(O_i - E_i)^2}{E_i}$$

where $O_i$ is the observed count of letter $i$ in the candidate plaintext and $E_i$ is the expected count based on known English letter frequency tables (E ≈ 12.7%, T ≈ 9.1%, A ≈ 8.2%, and so on down to Q and Z near 0.1%) scaled to the text length. The candidate shift producing the lowest $\chi^2$ value is the most likely correct decryption, since it's the one whose letter distribution deviates least from expected English. This technique generalizes directly to simple substitution and even some polyalphabetic ciphers, making it worth understanding deeply rather than as a one-off Caesar trick.

```python
import string

ENGLISH_FREQ = {
    'E': 12.70, 'T': 9.06, 'A': 8.17, 'O': 7.51, 'I': 6.97, 'N': 6.75,
    'S': 6.33, 'H': 6.09, 'R': 5.99, 'D': 4.25, 'L': 4.03, 'C': 2.78,
    'U': 2.76, 'M': 2.41, 'W': 2.36, 'F': 2.23, 'G': 2.02, 'Y': 1.97,
    'P': 1.93, 'B': 1.29, 'V': 0.98, 'K': 0.77, 'J': 0.15, 'X': 0.15,
    'Q': 0.10, 'Z': 0.07
}

def chi_squared_score(text):
    text = text.upper()
    n = sum(c.isalpha() for c in text)
    if n == 0:
        return float('inf')
    score = 0
    for letter in string.ascii_uppercase:
        observed = text.count(letter)
        expected = ENGLISH_FREQ[letter] / 100 * n
        if expected > 0:
            score += (observed - expected) ** 2 / expected
    return score

def decrypt(ciphertext, k):
    return ''.join(
        chr((ord(c) - ord('A') - k) % 26 + ord('A')) if c.isupper() else
        chr((ord(c) - ord('a') - k) % 26 + ord('a')) if c.islower() else c
        for c in ciphertext
    )

best_k, best_text, best_score = None, None, float('inf')
for k in range(26):
    candidate = decrypt(ciphertext, k)
    s = chi_squared_score(candidate)
    if s < best_score:
        best_k, best_text, best_score = k, candidate, s

print(f"Best shift: {best_k}, score: {best_score:.2f}")
print(best_text)
```

`n` counts only alphabetic characters since the chi-squared comparison is meaningless against spaces or punctuation; `expected` scales the known frequency percentage by the total letter count so observed and expected counts are on the same scale; the loop keeps track of whichever candidate has the lowest cumulative deviation, which empirically converges on the correct shift even with noisy or short ciphertext.

### CLI Tools for Speed

`tr` performs character-by-character transliteration directly in the shell and is the fastest way to test a known or guessed ROT13 shift without writing any script:

```bash
echo "Synt{guvf_vf_n_synt}" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

`tr 'A-Za-z' 'N-ZA-Mn-za-m'` builds a translation table mapping each letter to the one 13 positions ahead, wrapping around (N-Z then A-M covers the second half then first half of the alphabet for uppercase, same pattern for lowercase) — this specific mapping is hardcoded for ROT13 only; a different shift requires recalculating the wrap-around ranges, which is why scripted brute force is generally faster than hand-deriving `tr` ranges for arbitrary shifts. `CyberChef` (web-based, has an offline-capable version) provides a "ROT13 Brute Force" recipe that displays all 26 shifts simultaneously and is often the fastest path during live competition when a browser is available, since it avoids writing any code at all.

### Distinguishing From Related Ciphers

Caesar/ROT-N should not be confused with: the Vigenère cipher (a polyalphabetic generalization using a repeating key of multiple shift values rather than one fixed shift, requiring Kasiski examination or index-of-coincidence analysis to break rather than simple brute force); the Atbash cipher (a fixed substitution reversing the alphabet, $C = 25 - P$, which is sometimes mistaken for a Caesar variant but has no key at all — it's a single fixed permutation); and ROT47 (operates over the full printable ASCII range, $C = ((P - 33 + 47) \bmod 94) + 33$, used when the plaintext includes digits, punctuation, and symbols that a letters-only Caesar would leave untouched, making it a common choice when challenge authors want to obscure URLs or code snippets rather than prose).

### Worked Example Pattern

1. Identify ciphertext consisting only of A-Z/a-z with preserved structure; note any clue text mentioning "Caesar," "shift," or "ROT."
2. Run the 26-shift brute force script above and visually scan, or run the chi-squared scorer if scripting is more convenient than reading 26 lines.
3. If the flag wrapper itself appears shifted (e.g., `synt{...}` instead of `flag{...}`), that's effectively free confirmation of $k=13$ before even running a script.
4. If the result still doesn't look like English at any shift, reconsider: it may be layered with another encoding (try base64-decoding before or after the Caesar step), may be ROT47 rather than ROT13/Caesar (check for shifted digits/punctuation), or may be a different substitution cipher entirely (run a chi-squared scan across all 26 possible *additive* shifts first since it's cheap, before assuming a harder substitution cipher is in play).

**Related Topics**
- Vigenère cipher cryptanalysis (Kasiski examination, index of coincidence)
- General monoalphabetic substitution cipher solving (frequency analysis, hill-climbing/simulated annealing solvers)
- Atbash cipher recognition
- ROT47 and full-ASCII-range rotation ciphers
- Base64/Base32 encoding as a common layering partner with classical ciphers
- Chi-squared and index-of-coincidence statistics as general cryptanalysis tools