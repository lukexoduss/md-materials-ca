## Morse Code, Braille, Baudot, and Other Symbolic Encodings

### The Concept: Symbol Systems as Encoding Layers

Symbolic encodings map the characters of a writing system onto an alternative set of symbols — dots and dashes, raised dots, tones, binary bit patterns, or abstract glyphs. From an information-theoretic standpoint, each system is a **codebook**: a bijective mapping between a source alphabet and a target symbol set.

In CTF contexts these encodings almost never appear alone. They are layers in a chain: binary data → base encoding → symbolic encoding → obfuscation. Recognizing the symbol system is the first step; knowing its structure cold is what makes decoding fast.

Every symbolic encoding covered here can be characterized by three properties:

- **Alphabet coverage:** what characters can be represented (letters only, letters + digits, full ASCII, etc.)
- **Code type:** fixed-length (every symbol maps to the same number of bits/marks) or variable-length (shorter codes for common characters)
- **Delimiter requirement:** whether a separator is needed between symbols

---

### Morse Code

#### Structure and Encoding Model

Morse code is a **variable-length binary code** over a two-symbol alphabet: dot (`.`, dit) and dash (`-`, dah). Each character maps to a unique sequence of dots and dashes. No two characters share a prefix of another — this is a **prefix-free code**, which means it is uniquely decodable given a symbol boundary delimiter (usually `/` between words, space between letters in written form).

Timing ratios in transmitted Morse (for context):

| Element              | Duration |
| -------------------- | -------- |
| Dot                  | 1 unit   |
| Dash                 | 3 units  |
| Gap between elements | 1 unit   |
| Gap between letters  | 3 units  |
| Gap between words    | 7 units  |

In CTF challenges, Morse appears as text using `.` and `-`, audio files, images of signal traces, or substituted with other two-symbol pairs (0/1, ●/▬, etc.).

#### Full Morse Alphabet

```
A .-      B -...    C -.-.    D -..
E .       F ..-.    G --.     H ....
I ..      J .---    K -.-     L .-..
M --      N -.      O ---     P .--.
Q --.-    R .-.     S ...     T -
U ..-     V ...-    W .--     X -..-
Y -.--    Z --..

0 -----   1 .----   2 ..---   3 ...--
4 ....-   5 .....   6 -....   7 --...
8 ---..   9 ----.

. .-.-.-   , --..--   ? ..--..   ' .----.
! -.-.--   / -..-.    ( -.--.    ) -.--.-
& .-...    : ---...   ; -.-.-.   = -...-
+ .-.-.    - -....-   _ ..--.-   " .-..-.
$ ...-..-  @ .--.-.
```

#### CTF Recognition

- Strings of `.` and `-` with `/` or space as word/letter separator
- Other two-symbol substitutions: `*` and `|`, `●` and `▬`, `short` and `long`, `0` and `1`
- Audio files with audible tones (WAV/MP3 in forensics challenges) — spectrogram shows alternating short/long tones
- Images showing signal waveforms or blinking light patterns
- Text files with unusual whitespace patterns encoding dot/dash timing

**Fingerprints:**
- Single `.` = `E`, single `-` = `T` — extremely common letters, verify these appear
- `...` = `S`, `---` = `O` — SOS pattern `... --- ...` is recognizable immediately
- Flag prefix: `flag{` in Morse = `..-. .-.. .- --. {` — the `{` has no standard Morse; CTFs sometimes use `-.-.--` (!) or omit punctuation

#### Tool Application

```bash
# Python — morse decode
python3 -c "
MORSE = {
    '.-':'A', '-...':'B', '-.-.':'C', '-..':'D', '.':'E',
    '..-.':'F', '--.':'G', '....':'H', '..':'I', '.---':'J',
    '-.-':'K', '.-..':'L', '--':'M', '-.':'N', '---':'O',
    '.--.':'P', '--.-':'Q', '.-.':'R', '...':'S', '-':'T',
    '..-':'U', '...-':'V', '.--':'W', '-..-':'X', '-.--':'Y',
    '--..':'Z', '-----':'0', '.----':'1', '..---':'2',
    '...--':'3', '....-':'4', '.....':'5', '-....':'6',
    '--...':'7', '---..':'8', '----.':'9'
}
msg = '... --- ...'
words = msg.split(' / ')
print(' '.join(
    ''.join(MORSE.get(sym, '?') for sym in word.split())
    for word in words
))
"

# morse2ascii tool (BlackArch)
echo "... --- ..." | morse2ascii
# or
morse2ascii -d <<< "... --- ..."

# CW decoder for audio Morse (from BlackArch)
# fldigi, multimon-ng for audio-based Morse in WAV files
multimon-ng -t wav -a MORSE_CW input.wav
# -t wav: input type WAV
# -a MORSE_CW: activate Morse CW decoder module
```

#### Audio Morse Analysis

For WAV files containing Morse tones:

```bash
# View spectrogram (visual inspection)
sox input.wav -n spectrogram -o spectrogram.png
# sox: audio processing tool
# -n: null output (no audio output file)
# spectrogram: generate spectrogram image
# -o: output file

# Alternatively in Python with scipy
python3 -c "
import scipy.io.wavfile as wav
import numpy as np
rate, data = wav.read('input.wav')
# Compute envelope; threshold to get dot/dash pattern
envelope = np.abs(data.astype(float))
threshold = envelope.max() * 0.3
signal = (envelope > threshold).astype(int)
print(signal[:200])  # inspect first 200 samples
"
```

---

### Braille

#### Structure and Encoding Model

Standard Braille (Grade 1) uses a **6-dot cell** arranged in a 2×3 grid. Each cell is indexed:

```
Dot positions:
1 4
2 5
3 6
```

Each dot is either raised (1) or flat (0), giving $2^6 = 64$ possible cells. Of these, 63 are used (the blank cell is a space). The encoding is **fixed-length** — every character is exactly one cell. No delimiter is needed.

Standard Braille covers the 26 letters, digits (using a number prefix cell), punctuation, and in Grade 2 Braille, contractions for common words.

#### Braille Alphabet (Dot Positions)

Dots are listed as the positions that are raised.

```
a: 1          b: 1,2        c: 1,4        d: 1,4,5      e: 1,5
f: 1,2,4      g: 1,2,4,5    h: 1,2,5      i: 2,4        j: 2,4,5
k: 1,3        l: 1,2,3      m: 1,3,4      n: 1,3,4,5    o: 1,3,5
p: 1,2,3,4    q: 1,2,3,4,5  r: 1,2,3,5    s: 2,3,4      t: 2,3,4,5
u: 1,3,6      v: 1,2,3,6    w: 2,4,5,6    x: 1,3,4,6    y: 1,3,4,5,6
z: 1,3,5,6
```

As 6-bit binary (dots 1–6, MSB = dot 1):

```
a: 100000 = 0x20    b: 110000 = 0x30    c: 100100 = 0x24
d: 100110 = 0x26    e: 100010 = 0x22    f: 110100 = 0x34
g: 110110 = 0x36    h: 110010 = 0x32    i: 010100 = 0x14
j: 010110 = 0x16
```

#### CTF Recognition

- Unicode Braille block: U+2800–U+283F. Each character encodes its 8-dot pattern (Grade 1 uses 6 dots; Unicode Braille is 8-dot but the lower 6 match)
- Images of physical Braille (embossed dots on paper)
- Binary strings where each 6-bit group maps to a Braille cell
- Dot/grid diagrams in challenge descriptions

**Unicode Braille mapping:** Unicode Braille character = U+2800 + bitmask where bit $i$ corresponds to dot $i+1$:

$$\text{codepoint} = \texttt{0x2800} + \sum_{i=0}^{7} d_{i+1} \cdot 2^i$$

Dot 1 = bit 0 (LSB), dot 2 = bit 1, ..., dot 6 = bit 5.

#### Tool Application

```python
# Decode Unicode Braille to text
BRAILLE_TO_ALPHA = {
    0x01: 'a', 0x03: 'b', 0x09: 'c', 0x19: 'd', 0x11: 'e',
    0x0B: 'f', 0x1B: 'g', 0x13: 'h', 0x0A: 'i', 0x1A: 'j',
    0x05: 'k', 0x07: 'l', 0x0D: 'm', 0x1D: 'n', 0x15: 'o',
    0x0F: 'p', 0x1F: 'q', 0x17: 'r', 0x0E: 's', 0x1E: 't',
    0x25: 'u', 0x27: 'v', 0x3A: 'w', 0x2D: 'x', 0x3D: 'y',
    0x35: 'z', 0x00: ' '
}

def decode_braille(s):
    result = []
    for c in s:
        cp = ord(c) - 0x2800
        result.append(BRAILLE_TO_ALPHA.get(cp, f'[{cp:06b}]'))
    return ''.join(result)

# Example: decode Braille Unicode string
text = "⠋⠇⠁⠛"  # Unicode Braille characters
print(decode_braille(text))

# Inspect a Braille character
c = '⠋'
cp = ord(c) - 0x2800
print(f"Codepoint offset: {cp} = {cp:06b}")
# Identify which dots are raised
dots = [i+1 for i in range(6) if cp & (1 << i)]
print(f"Raised dots: {dots}")
```

---

### Baudot Code

#### Structure and Encoding Model

Baudot code (ITA2, International Telegraph Alphabet No. 2) was the standard encoding for teleprinters and early digital communications. It uses **5-bit codes** ($2^5 = 32$ symbols) and a **shift mechanism** to extend coverage beyond 32 characters.

Two shift characters switch between two character sets:

- **LTRS (Letters shift):** `11111` (0x1F) — subsequent codes are letters
- **FIGS (Figures shift):** `11011` (0x1B) — subsequent codes are digits/punctuation

The shift persists until the other shift character is received. This doubles the code space to ~62 usable characters from a 5-bit alphabet.

#### ITA2 Code Table

Bit pattern (binary, MSB first) with Letters / Figures:

```
00000: NULL  / NULL    00001: E  / 3
00010: LF    / LF      00011: A  / -
00100: SP    / SP      00101: S  / '
00110: I     / 8       00111: U  / 7
01000: CR    / CR      01001: D  / ENQ
01010: R     / 4       01011: J  / BELL
01100: N     / ,       01101: F  / !
01110: C     / :       01111: K  / (
10000: T     / 5       10001: Z  / "
10010: L     / )       10011: W  / 2
10100: H     / #       10101: Y  / 6
10110: P     / 0       10111: Q  / 1
11000: O     / 9       11001: B  / ?
11010: G     / &       11011: FIGS
11100: M     / .       11101: X  / /
11110: V     / =       11111: LTRS
```

#### CTF Recognition

- 5-bit binary strings or streams
- Presence of shift codes (`11111` or `11011`) in the bit stream
- Historical telegraphy or radio communication theme in challenge description
- RTTY (Radio Teletype) audio in forensics challenges — Baudot transmitted at 45.45 or 50 baud

```bash
# multimon-ng decodes RTTY/Baudot from audio
multimon-ng -t wav -a RTTY input.wav
# -a RTTY: activate RTTY (Baudot) decoder

# Python Baudot decode
python3 -c "
ITA2_LTRS = ['\x00','E','\n','A',' ','S','I','U','\r','D','R','J','N','F','C','K',
             'T','Z','L','W','H','Y','P','Q','O','B','G','FIGS','M','X','V','LTRS']
ITA2_FIGS = ['\x00','3','\n','-',' ','\'','8','7','\r','\x05','4','\x07',',','!',':','(',
             '5','\"',')',2,'#','6','0','1','9','?','&','FIGS','.','/',='LTRS']

bits = '1111110001000001101101111'  # example stream
codes = [int(bits[i:i+5], 2) for i in range(0, len(bits)-4, 5)]
mode = 'LTRS'
result = []
for code in codes:
    table = ITA2_LTRS if mode == 'LTRS' else ITA2_FIGS
    char = table[code]
    if char == 'LTRS': mode = 'LTRS'
    elif char == 'FIGS': mode = 'FIGS'
    else: result.append(char)
print(''.join(result))
"
```

---

### Other Symbolic Encodings Encountered in CTF

#### NATO Phonetic Alphabet

Maps letters to spoken words: Alpha, Bravo, Charlie, Delta, Echo, Foxtrot, Golf, Hotel, India, Juliet, Kilo, Lima, Mike, November, Oscar, Papa, Quebec, Romeo, Sierra, Tango, Uniform, Victor, Whiskey, X-ray, Yankee, Zulu.

**CTF form:** Challenge text reads like a military communication — `"Foxtrot Lima Alpha Golf"` → `FLAG`.

```python
NATO = {
    'ALPHA':'A','BRAVO':'B','CHARLIE':'C','DELTA':'D','ECHO':'E',
    'FOXTROT':'F','GOLF':'G','HOTEL':'H','INDIA':'I','JULIET':'J',
    'KILO':'K','LIMA':'L','MIKE':'M','NOVEMBER':'N','OSCAR':'O',
    'PAPA':'P','QUEBEC':'Q','ROMEO':'R','SIERRA':'S','TANGO':'T',
    'UNIFORM':'U','VICTOR':'V','WHISKEY':'W','XRAY':'X',
    'YANKEE':'Y','ZULU':'Z'
}

def decode_nato(s):
    return ''.join(NATO.get(w.upper(), w) for w in s.split())

print(decode_nato("Foxtrot Lima Alpha Golf"))
# FLAG
```

#### Semaphore (Flag Semaphore)

Each letter is represented by the position of two handheld flags. 8 directions × 8 directions = 64 combinations, of which 26 are used for letters. Digits reuse letter codes with a preceding "Numerals" signal.

**CTF form:** Images of stick figures or diagrams showing arm positions. Rarely appears as text. Requires visual lookup table.

```
A: L=Down-Left,  R=Down       (7 o'clock / 6 o'clock)
B: L=Left,       R=Down
C: L=Up-Left,    R=Down
...
```

[Inference] Semaphore challenges in CTFs almost always provide an image. Recognition relies on matching the arm angle diagram to the lookup table. No automated tool is widely available; manual lookup is the expected approach.

#### Tap Code

A 5×5 grid (Polybius square variant, C and K merged) encodes letters as two numbers: row then column. Each number is transmitted as a sequence of taps.

```
    1   2   3   4   5
1   A   B  C/K  D   E
2   F   G   H   I   J
3   L   M   N   O   P
4   Q   R   S   T   U
5   V   W   X   Y   Z
```

`flag` = F(2,1) L(3,1) A(1,1) G(1,2)

As taps: `.. .` / `... .` / `. .` / `. ..`

**CTF form:** Sequences of numbers in pairs, or dot/tap patterns. Common in prison/POW-themed challenges.

```python
TAP_GRID = [
    ['A','B','C','D','E'],
    ['F','G','H','I','J'],
    ['L','M','N','O','P'],
    ['Q','R','S','T','U'],
    ['V','W','X','Y','Z']
]

def decode_tap(pairs):
    # pairs: list of (row, col) tuples, 1-indexed
    return ''.join(TAP_GRID[r-1][c-1] for r, c in pairs)

print(decode_tap([(2,1),(3,1),(1,1),(1,2)]))
# FLAG (C/K ambiguity handled by context)
```

#### Polybius Square

A 5×5 grid (I and J share a cell) where each letter is encoded as its row and column number.

```
    1   2   3   4   5
1   A   B   C   D   E
2   F   G   H  I/J  K
3   L   M   N   O   P
4   Q   R   S   T   U
5   V   W   X   Y   Z
```

`flag` = 21 31 11 22

**CTF form:** Pairs of digits where each digit is 1–5. Often appears alongside other classical cipher layers. The grid key may be scrambled — a keyed Polybius square uses a keyword to rearrange letters in the grid.

```python
def make_polybius(key=''):
    alpha = []
    seen = set()
    for c in (key + 'ABCDEFGHIKLMNOPQRSTUVWXYZ'):
        c = c.upper().replace('J', 'I')
        if c not in seen and c.isalpha():
            alpha.append(c)
            seen.add(c)
    grid = [alpha[i*5:(i+1)*5] for i in range(5)]
    table = {}
    for r, row in enumerate(grid):
        for c, ch in enumerate(row):
            table[ch] = (r+1, c+1)
            table[(r+1, c+1)] = ch
    return table

def polybius_decode(pairs, key=''):
    table = make_polybius(key)
    result = []
    for i in range(0, len(pairs)-1, 2):
        r, c = int(pairs[i]), int(pairs[i+1])
        result.append(table.get((r, c), '?'))
    return ''.join(result)

print(polybius_decode('21311122'))
# FLAG
```

#### Pigpen Cipher (Masonic Cipher)

A geometric substitution cipher using fragments of two grids (tic-tac-toe and X shapes) and dots to represent letters. Not encodable as text — purely visual.

```
Grid 1 (no dot): A-I     Grid 1 (with dot): J-R
Grid 2 (no dot): S-V     Grid 2 (with dot): W-Z
```

**CTF form:** Images of angular/geometric symbols. No text representation exists. Recognition is visual; decode by matching symbol shape to grid position.

[Inference] Pigpen challenges in CTFs always require image input. No command-line tool handles automated recognition. Manual decode against the standard grid is expected.

#### Wingdings / Webdings / Symbol Fonts

Font-based substitution: glyphs from decorative fonts are pasted as Unicode private-use area characters or rendered in an image. Each glyph position maps to an ASCII letter by font encoding.

**CTF form:** Text that renders as symbols/icons in a specific font, or an image of those symbols. The challenge may provide the font name, or it may need to be identified.

```bash
# If given Unicode characters in Wingdings range
# Wingdings maps Unicode private-use area to glyphs
# Map glyph index → ASCII by the Wingdings encoding table

python3 -c "
# Wingdings 1: symbol offset is approximately ord(char) - 0xF000 + 0x20
# This is a heuristic approximation — actual mapping is font-specific [Inference]
s = '\uf066\uf06c\uf061\uf067'  # example Wingdings-encoded
decoded = ''.join(chr(ord(c) - 0xF000 + 0x20) if 0xF000 <= ord(c) <= 0xF0FF else c for c in s)
print(decoded)
"
```

[Inference] Wingdings encoding is not standardized as a text protocol. The mapping depends on the specific font variant (Wingdings 1, 2, 3, Webdings). Automated decoding requires a lookup table for the specific font. Behavior of the above heuristic is not guaranteed across all inputs.

#### T9 / Phone Keypad Encoding

Letters encoded as digit sequences corresponding to phone keypad presses:

```
2: ABC    3: DEF    4: GHI    5: JKL
6: MNO    7: PQRS   8: TUV    9: WXYZ
```

`flag` = F(33) L(555) A(2) G(4)

**CTF form:** Sequences of repeated digits, or digit strings where each group maps to a letter by press count.

```python
KEYPAD = {
    '2': 'ABC', '3': 'DEF', '4': 'GHI', '5': 'JKL',
    '6': 'MNO', '7': 'PQRS', '8': 'TUV', '9': 'WXYZ'
}

def decode_t9(s):
    # s: space-separated groups like "33 555 2 4"
    result = []
    for group in s.split():
        digit = group[0]
        count = len(group)
        if digit in KEYPAD:
            letters = KEYPAD[digit]
            result.append(letters[(count - 1) % len(letters)])
    return ''.join(result)

print(decode_t9("33 555 2 4"))
# FLAG
```

---

### Unified CTF Recognition Heuristics

When you encounter an unknown symbolic encoding, apply this pattern:

```
1. Count distinct symbols in the input
   2 symbols  → binary, Morse, other two-state (on/off, dot/dash)
   5 symbols  → Baudot codes, numeric cipher grid
   6 symbols  → might be Braille cell notation
   26 symbols → substitution cipher (1-to-1 letter mapping)
   Many       → probably font-based or image-based

2. Check symbol length/regularity
   All same length → fixed-width code (Braille, Baudot, binary)
   Variable length → Morse or variable-length code

3. Look for separators
   Spaces between groups → letter-separated encoding
   Slashes between groups → word-separated encoding
   No separators → fixed-width, decode by chunk size

4. Check for numeric pairs (both 1–5) → Polybius / Tap Code
5. Check for spoken words → NATO phonetic
6. Check for geometric/angular symbols in image → Pigpen / Semaphore
7. Check for Unicode range 0x2800–0x28FF → Braille
```

---

### Worked CTF Example: Chained Symbolic Encoding

**Challenge input:**

```
.-- .. -. / -. . ...- . .-. / --. --- -. -. .- / --. .. ...- . / -.-- --- ..- / ..- .--.
```

**Step 1 — Recognize:** `.` and `-` separated by `/` for words and space for letters → Morse code.

```python
MORSE = {'.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F',
         '--.':'G','....':'H','..':'I','.---':'J','-.-':'K','.-..':'L',
         '--':'M','-.':'N','---':'O','.--.':'P','--.-':'Q','.-.':'R',
         '...':'S','-':'T','..-':'U','...-':'V','.--':'W','-..-':'X',
         '-.--':'Y','--..':'Z'}

msg = ".-- .. -. / -. . ...- . .-. / --. --- -. -. .- / --. .. ...- . / -.-- --- ..- / ..- .--"
words = msg.split(' / ')
print(' '.join(''.join(MORSE.get(s,'?') for s in w.split()) for w in words))
# WIN NEVER GONNA GIVE YOU UP
```

[Inference] CTF challenges may use non-standard Morse conventions (different separators, reversed dot/dash assignment). If standard decode fails, try swapping `.` and `-` or changing the separator assumption.

---

### Tool Reference Summary

```bash
# Morse: multimon-ng for audio
multimon-ng -t wav -a MORSE_CW input.wav

# Morse: morse2ascii for text
echo "... --- ..." | morse2ascii -d

# Braille: Unicode inspection
python3 -c "
for c in '⠋⠇⠁⠛':
    print(f'{c} = U+{ord(c):04X}, offset={ord(c)-0x2800:06b}')
"

# RTTY/Baudot: multimon-ng
multimon-ng -t wav -a RTTY input.wav

# General audio signal analysis
sox input.wav -n spectrogram -o spec.png   # visualize
audacity input.wav                          # manual inspection

# CyberChef (web): handles Morse, Braille, Baudot, NATO, T9
# Use the 'From Morse Code', 'From Braille', operations directly
```

---

**Related Topics**

- Steganography in audio files — Morse encoded in audio spectrograms, SSTV, DTMF tones
- Classical substitution ciphers — Polybius square as a component of ADFGVX cipher
- Binary encoding review — Baudot as a precursor to ASCII and modern character encoding standards
- Unicode and code point analysis — Braille Unicode block, PUA (Private Use Area) font encodings
- SSTV (Slow Scan Television) — image transmission over audio, frequently appears in radio CTF challenges
- QR codes and barcodes — 2D symbolic encodings in forensics and OSINT challenges
- Automated encoding detection — `dcode.fr`, CyberChef Magic, `stegsolve` for image-based symbols
- Number station ciphers — Phonetic alphabet combined with OTP, historical CTF flavor challenges