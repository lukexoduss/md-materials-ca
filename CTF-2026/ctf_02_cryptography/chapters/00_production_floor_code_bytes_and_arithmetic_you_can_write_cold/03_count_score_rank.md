## Count, Score, Rank

### Advance Organizer

**Goal:** given a ciphertext that was made by XORing every byte with one key byte, recover the plaintext by writing a scorer yourself. The scorer rates each of the 256 candidate plaintexts by how English it looks, and a sort puts the best on top. No wrapper script.

**Prerequisite refresher (ch00.it02):** you can loop over bytes, keep an accumulator, and wrap logic in a function with an `assert` test.

**Three new tools:**

- A **frequency table**: a Python dictionary mapping each byte value to how often it appears in known English text.
- A **scoring function**: takes one candidate plaintext and returns one number, higher meaning more English-like.
- A **ranked search**: score every candidate, sort, and read from the top.

**Real artifact:** Cryptopals Set 1, Challenge 3, "Single-byte XOR cipher". It is a permanent public exercise set, not a live competition. Its ciphertext is this hex string:

`1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736`

**When this applies:** the challenge text, or the encryption source if you have it, says one key byte is XORed across the whole message. We use only that XOR-ing with the right key byte brings the text back. Why that works is a later unit's job.

**Timebox (novice):** about 40 minutes in total: table 5, scorer 10, ranked search 10, reading and failure analysis 15.

**Stop and re-triage if:** the loop has been written for 15 minutes and none of the top 3 candidates reads as English. Also stop if the top two scores are within about 10% of each other (a rule of thumb, [Inference]), or the ciphertext is under about 10 bytes.

```mermaid
flowchart LR
  R[Reference English text] -->|count each byte| T[Frequency table: dict of byte to share]
  C[Ciphertext bytes] -->|XOR with each key 0 to 255| K[256 candidate plaintexts]
  K --> S[Scorer: average table share per byte]
  T --> S
  S --> Q[Sort high to low]
  Q --> H[Read the top 3 by eye]
  H -->|none is English, or top two scores close| X[Stop and re-triage]
```

> [!question] Entry Prediction  
> Try all 256 key bytes on the Challenge 3 ciphertext. Keep only candidates whose every byte is a printable ASCII character (values 32 to 126). **How many of the 256 survive, and how many of the survivors are the real message?** Write down your guess first.
>
> > [!check]- Answer & Why  
> > **17 survive. Exactly 1 is the real message; the other 16 are printable nonsense** (observed below). The ciphertext bytes sit in a narrow band (0x15 to 0x7f), so keys 71 through 95 all keep every byte inside the printable range. "Printable" therefore says almost nothing about "correct". That is the wrong hypothesis this unit kills.

### Conceptual Why + Worked Example

**Why counting works:** English is lopsided. In the reference text below, a space makes up about 17% of all bytes and `e` about 9%. Noise is not lopsided. A candidate that uses bytes in English proportions will have a high average share. A candidate full of control characters will have a low one.

**Step 0, decide before you code.** Here are the options I considered and why each was rejected.

| Option | Verdict | Evidence |
| --- | --- | --- |
| Hex-decode and read | Rejected | Decoded bytes include 0x15, 0x1b and 0x7f, which are control characters, not text |
| Repeating-key attack | Rejected | The challenge says a single character, and 256 tries is trivial |
| Filter for printable output | Rejected | 17 of 256 survive (Entry Prediction) |
| Read all 256 by eye | Rejected | Slow, and the sort does it for you |
| **Frequency table, score, rank** | **Chosen** | Works on any single-byte key |

**Step 1, the frequency table.** The reference text is `/usr/share/common-licenses/GPL-3`, a long English document already on the image.

```python
# Base image: Debian (pinned lab image). Observed run: Ubuntu 24.04.5 LTS container.
# Package: python3 3.12.3, standard library only. File: step1.py
text = open("/usr/share/common-licenses/GPL-3", "rb").read()
counts = {}
for b in text:
    counts[b] = counts.get(b, 0) + 1
print("total bytes:", len(text))
print("distinct byte values:", len(counts))
for b, n in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:8]:
    print(repr(chr(b)), n)
```

Observed output:

```text
total bytes: 35149
distinct byte values: 76
' ' 5835
'e' 3106
'o' 2503
't' 2300
'r' 2073
'i' 2037
'n' 1804
'a' 1793
```

The corpus has sha256 `3972dc97…6986` on the observed container. On the Debian image, check yours with `sha256sum`. If it differs, your scores shift slightly. I expect the ranks to stay the same, [Inference].

**Step 2, the scoring function.** Divide each count by the total to get a share. The score of a candidate $c$ of length $n$ is the average share:

$$
\text{score}(c)=\frac{1}{n}\sum_{i=1}^{n} T[c_i],\qquad T[b]=0 \text{ if } b \text{ never appeared}
$$

Dividing by $n$ matters because it lets candidates of different lengths be compared fairly.

```python
# solve.py (same environment as above)
CT = bytes.fromhex("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")

def build_table(path):
    data = open(path, "rb").read()
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    return {b: n / len(data) for b, n in counts.items()}

TABLE = build_table("/usr/share/common-licenses/GPL-3")

def xor_key(data, k):
    out = bytearray()
    for b in data:
        out.append(b ^ k)
    return bytes(out)

def score(cand):
    total = 0.0
    for b in cand:
        total += TABLE.get(b, 0.0)
    return total / len(cand)

assert score(b"the cat sat") > score(b"\x00\x01\x02\x03")
```

The `assert` printed nothing, so it passed.

**Step 3, the ranked search.**

```python
rows = sorted(((score(xor_key(CT, k)), k) for k in range(256)), reverse=True)
```

Observed top six, with the printable check added in the printing loop:

```text
rank score  key  printable  candidate
   1 0.0598  88  True       b"Cooking MC's like a pound of bacon"
   2 0.0386  23  False      b'\x0c  $&!(o\x02\x0ch<o#&$*o.o? :!+o )o-., !'
   3 0.0300  95  True       b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
   4 0.0290  82  False      b'Ieeacdm*GI-y*fcao*k*ze\x7fdn*el*hkied'
   5 0.0259  22  False      b'\r!!%\' )n\x03\ri=n"\'%+n/n>!; *n!(n,/-! '
   6 0.0255  94  True       b'Eiimoha&KE!u&jomc&g&vishb&i`&dgeih'
```

Key 88 wins and the plaintext is readable.

### Why the Wrong Candidates Scored High

**Key 23 ranks second even though it is garbage.** Space is the heaviest entry in the table, at about 0.166. Key 23 turns the five `0x37` bytes into spaces, and 5 spaces contribute about $5 \times 0.166 / 34 \approx 0.024$ of its 0.0386. The real key also makes spaces: 6 of 34 (observed), which is about half of its 0.0598. Both keys exploit the heaviest table entry, and the real one simply does it better.

**The printable decoys.** Keys 95, 94 and 89 are all printable, but their letters are the wrong letters, so they rank 3, 6 and 7. A sample of the printable list, as observed:

```text
key  71 rank  31 score 0.0120 b'\\pptvqx?R\\8l?svtz?~?opjq{?py?}~|pq'
key  86 rank   9 score 0.0231 b'Maaeg`i.CM)}.bgek.o.~a{`j.ah.loma`'
key  89 rank   7 score 0.0254 b'Bnnjhof!LB&r!mhjd!`!qntoe!ng!c`bno'
key  95 rank   3 score 0.0300 b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
```

Only rank 1 is English. The scorer separates them where "printable" cannot.

**Shortcut as a hypothesis generator:** the most common ciphertext byte is `0x78` (6 times), and $\texttt{0x78} \oplus \texttt{0x20} = \texttt{0x58} = 88$. The runner-up byte `0x37` (5 times) points at key 23. So a one-byte-frequency guess gives a shortlist of two, and only scoring the whole candidate decides.

### Faded Example

Add a rule: if a candidate contains any byte outside 32 to 126, its score is 0. Fill in the three blanks, then predict who takes rank 2.

> [!question]
>
> 
>
```python
def score_strict(cand):
    for b in cand:
        if not (____ <= b <= ____):
            return ____
    return score(cand)
```
>
> Which key takes rank 2 now, and does the strict rule fix the printable decoys?
>
> > [!check]- Answer & Why  
> > Blanks: `32`, `126`, `0.0`. Observed output:
> >
> > 
> >
> > ```text
> > 1 0.0598 key  88 b"Cooking MC's like a pound of bacon"
> > 2 0.0300 key  95 b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
> > 3 0.0255 key  94 b'Eiimoha&KE!u&jomc&g&vishb&i`&dgeih'
> > 4 0.0254 key  89 b'Bnnjhof!LB&r!mhjd!`!qntoe!ng!c`bno'
> > ```
> >
> > Key 23 drops out because its candidate contains `\x0c` and `\x02`. The rule removes unreadable candidates but does nothing about printable nonsense. Key 95 still ranks 2 on score alone, so you still read the top of the list.

### Boundary Conditions & Failure Modes

| Failure | Evidence (observed) | What to do |
| --- | --- | --- |
| **Ciphertext too short** | First 8 bytes: key 88 wins, but 0.0547 vs 0.0506 for key 23. First 4 bytes: key 23 wins (`0.0830`) over key 82 (`0.0579`), and key 88 is not in the top three | Get more ciphertext, or keep a shortlist and use context |
| **Weak scoring signal** | Letters-only scorer (space weighted 0): key 88 still wins, but 0.0305 vs 0.0290 | Keep the space in your table; it carries most of the margin |
| **Key longer than one byte** | No candidate in the top 3 reads as English | Re-triage; this procedure does not apply |
| **Reference text mismatch** | Table built from English legalese; other languages or hex dumps score unpredictably | Rebuild the table from text like your target |
| **Plaintext is not text** | Compressed or binary plaintext has no English proportions | Stop; check file magic bytes first |

The 4-byte row is the same wrong hypothesis at small scale: a candidate full of spaces looks "most English" when there is little data.

### Exit Check (Unassisted Problem & Transfer)

**Unassisted problem.** Using the same ciphertext, build a scorer from letters only (space and punctuation weigh 0). Predict, before running it, whether key 88 stays first and what happens to the gap between ranks 1 and 2.

> [!question]  
> State your prediction, then run it.
>
> > [!check]- Answer & Why  
> > Key 88 stays first, but the gap collapses (observed):
> >
> > 
> >
> > ```text
> > 1 0.0305 key  88 b"Cooking MC's like a pound of bacon"
> > 2 0.0290 key  82 b'Ieeacdm*GI-y*fcao*k*ze\x7fdn*el*hkied'
> > ```
> >
> > The top two are now within about 5%, so by this unit's stop rule you would re-triage rather than trust the result. Space was doing half the work, which is why key 23 earned its high score before.

**Transfer.** Cryptopals Set 1, Challenge 4 gives a file of 60 hex strings; exactly one was XORed with a single character. Outline how to find it with today's tools. Why does dividing by length in `score` matter here?

> [!question]  
> Write your plan in 3 or 4 steps.
>
> > [!check]- Answer & Why  
> > For each line: hex-decode, run the 256-key ranked search, and keep that line's best score. Then rank the 60 lines by best score and read the top few. Because `score` is an average, lines of different lengths compare fairly; a plain sum would favour long lines whatever they contain. I did not run Challenge 4 here, so I make no claim about its output.

### Retention Anchors

| Trigger | Action |
| --- | --- |
| Source or text says one key byte | Run all 256 keys, score, sort |
| Many candidates look printable | Do not choose by printability; sort by score |
| A wrong candidate scores high | Count its spaces; the heaviest table entry drives it |
| Top two scores within about 10% | Stop and re-triage |
| Ciphertext under about 10 bytes | Expect a wrong winner; get more data |

**Invariants:** the table comes from text like your target; the score is an average; you always read the top 3.

**Error traps:**

- Choosing the printable candidate.
- Summing instead of averaging.
- Dropping the space from the table.

**Next:** ch00.it04 turns byte arithmetic into wraparound arithmetic.
