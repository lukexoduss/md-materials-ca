## Repeating-Key XOR and Column Splitting

### Advance Organizer

**Where you are.** Chapter 2 of 10 (XOR With Short or Predictable Keys), unit 14 of 57. In the last unit you broke a cipher whose key was a single byte. This unit handles a key that is several bytes long and repeats.

**Two refreshers you need first.**

- *Single-byte XOR by exhaustion (ch02.it01):* try all 256 possible key bytes, score each candidate plaintext by how English it looks, and keep the best.
- *Wraparound arithmetic (ch00.it04):* a counter that runs past the end of a range returns to 0. The remainder operator `%` does this, so `7 % 3` is `1`.

**Problem solved.** A longer key looks like it should make the search enormously bigger. By the end of this unit you will see why it doesn't, and you will have working code that proves it.

**New terms, defined once.**

- *Plaintext* is the readable message. *Ciphertext* is the scrambled output.
- *Key position* is which byte of the key is applied to a given message byte.
- *Column* is the set of ciphertext bytes that all share the same key byte (defined properly below).

**The artifact.** Cryptopals Set 1, Challenge 5 is a public archived exercise. It asks you to encrypt a two-line stanza under the repeating key "ICE". You will do that for real in the practice section. The second half of this unit then runs the attack on a text I encrypted myself, and it is labelled as such. [cryptopals](https://cryptopals.com/sets/1/challenges/5)

**Lab setup.**

- **Image observed:** Ubuntu 24.04.5 LTS container (from `/etc/os-release`), Python 3.12.3, standard library only, no packages installed.
- **Pinned Debian lab image:** [Unverified] I did not run this on that image. The script uses only built-in Python, so I expect identical behaviour, which is an [Inference].
- **Hardware or licensed tools:** none needed.

> [!question] Entry Prediction  
> The key is `ICE` (3 bytes). The message is 406 bytes long. Before reading on, commit to answers for these:
>
> 1. Which key byte is applied to message byte at index 7? (Index counting starts at 0.)
> 2. The plaintext byte at index 7 is `0x20` (a space). What is the ciphertext byte there, in hex? Use `I` = `0x49`, `C` = `0x43`, `E` = `0x45`.
> 3. How many ciphertext bytes end up sharing the key byte `I`?

> [!check]- Answer & Why
>
> 1. $7 \bmod 3 = 1$, so key index 1, which is `C`. The key is used round and round, so the position inside the key is the message index with wraparound.
> 2. `0x20 ^ 0x43 = 0x63`. XOR flips exactly the bits that are 1 in the key byte.
> 3. 136. `I` is used at indices 0, 3, 6, …, 405, which is $405/3 + 1 = 136$ positions. The other two key bytes get 135 each. You will see these numbers again in the observed output.

### Concrete-to-Abstract Model

**Concrete first: ten bytes, key `ICE`.** Here is the message `We hold th` encrypted (your code will print this exact table in a moment).

| i | plain | key byte | i % 3 | cipher |
| --- | --- | --- | --- | --- |
| 0 | `0x57` | I | 0 | `0x1e` |
| 1 | `0x65` | C | 1 | `0x26` |
| 2 | `0x20` | E | 2 | `0x65` |
| 3 | `0x68` | I | 0 | `0x21` |
| 4 | `0x6f` | C | 1 | `0x2c` |
| 5 | `0x6c` | E | 2 | `0x29` |
| 6 | `0x64` | I | 0 | `0x2d` |
| 7 | `0x20` | C | 1 | `0x63` |
| 8 | `0x74` | E | 2 | `0x31` |
| 9 | `0x68` | I | 0 | `0x21` |

**Representational step: write the ciphertext in rows of 3.** Rows of width 3 line up bytes that share a key byte. Reading **down** each vertical stack gives a *column*:

|  | col 0 (I) | col 1 (C) | col 2 (E) |
| --- | --- | --- | --- |
| row 0 | `1e` (i=0) | `26` (i=1) | `65` (i=2) |
| row 1 | `21` (i=3) | `2c` (i=4) | `29` (i=5) |
| row 2 | `2d` (i=6) | `63` (i=7) | `31` (i=8) |
| row 3 | `21` (i=9) |  |  |

Re-reading a grid by columns instead of by rows is called **column transposition**. Here it means "collect every $k$-th byte, starting at offset $j$." In Python that is the slice `ct[j::k]`.

```mermaid
flowchart LR
  A["ciphertext, idx 0..9"] --> B["write in rows of K=3"]
  B --> C0["column 0: idx 0,3,6,9"]
  B --> C1["column 1: idx 1,4,7"]
  B --> C2["column 2: idx 2,5,8"]
  C0 --> S0["single-byte search, 256 tries"]
  C1 --> S1["single-byte search, 256 tries"]
  C2 --> S2["single-byte search, 256 tries"]
  S0 --> K0["key byte 0"]
  S1 --> K1["key byte 1"]
  S2 --> K2["key byte 2"]
```

**The invariant.** Every byte in column $j$ was XORed with the *same* key byte, because $i \bmod k = j$ for all of them. Each column is therefore a single-byte XOR problem, and you already know how to solve that. This is **reduction to single-byte problems**: a hard-looking problem turns into $k$ copies of one you have solved.

### Worked → Faded Practice + Misconception Repair

#### Procedure card

| Field | Content |
| --- | --- |
| **Trigger artifact** | The challenge text says the key is a word that "repeats", or the source code contains `key[i % len(key)]`, **and** your single-byte search from the last unit produces no readable candidate. |
| **Alternatives rejected** | (a) One byte over the whole ciphertext: tried below, produces junk. (b) Search every whole key: 16,777,216 tries for 3 bytes, impractical for long keys. |
| **Chosen method** | Split into $k$ columns, run the 256-key search on each, join the winners. |
| **Timebox (novice)** | [Inference] Planning estimate, not measured on learners: 45 min to write the cipher and match Challenge 5, then 30 min for the column attack. |
| **Stop and re-triage if** | A column's best score is not clearly ahead of its runner-up (see below), or you pass 30 min on the attack without a readable first line. First action: print `i % k` beside each index and check your slicing. |

In this unit the key length $k$ is given to you. Finding it when it is hidden is the next unit.

#### Step 1: implement the cipher (Challenge 5 practice)

Save as `rk.py`. Run on Ubuntu 24.04.5, Python 3.12.3, no packages.

```python
# ---------- part 1: the cipher and the position table ----------
KEY = b"ICE"

def rk_xor(data: bytes, key: bytes) -> bytes:
    out = bytearray()
    for i, b in enumerate(data):
        out.append(b ^ key[i % len(key)])   # key position = index remainder
    return bytes(out)

assert rk_xor(rk_xor(b"hello world", KEY), KEY) == b"hello world"   # self-inverse

msg = b"We hold th"
ct = rk_xor(msg, KEY)
print("i  plain  key  i%3  cipher")
for i, (p, c) in enumerate(zip(msg, ct)):
    print(f"{i}  0x{p:02x}   {chr(KEY[i % 3])}    {i % 3}    0x{c:02x}")
print("hex:", ct.hex())
```

**Prediction rule:** before running, predict the cipher byte at i=4. (It is `0x6f ^ 0x43 = 0x2c`.)

**Observed output (this session):**

```
i  plain  key  i%3  cipher
0  0x57   I    0    0x1e
1  0x65   C    1    0x26
2  0x20   E    2    0x65
3  0x68   I    0    0x21
4  0x6f   C    1    0x2c
5  0x6c   E    2    0x29
6  0x64   I    0    0x2d
7  0x20   C    1    0x63
8  0x74   E    2    0x31
9  0x68   I    0    0x21
hex: 1e2665212c292d633121
```

The `assert` passing silently confirms that XOR twice with the same key returns the original (the self-inverse property).

**Now do the real artifact.** Open the Challenge 5 page (<https://cryptopals.com/sets/1/challenges/5>). Paste its two-line stanza into `rk_xor` with key `ICE`, print `.hex()`, and compare to the expected hex printed on that page. If they match, your cipher is correct. I deliberately don't reprint the challenge's text or expected output here, so this comparison is the check.

#### Step 2: the failed path (cheapest falsifying test)

**Wrong hypothesis:** "The key is short, so one byte will still do it." The cheapest way to test this is the single-byte search from the last unit on the whole ciphertext. It takes seconds.

For this and the next step I use a text I encrypted myself with key `ICE`: the opening of the U.S. Declaration of Independence, which is public domain. It is **not** an archived challenge. It is 406 bytes, long enough for scoring to work. Append this to `rk.py`:

```python
# ---------- part 2: break it by columns ----------
PT = (b"When in the Course of human events, it becomes necessary for one people to "
      b"dissolve the political bands which have connected them with another, and to "
      b"assume among the powers of the earth, the separate and equal station to which "
      b"the Laws of Nature and of Nature's God entitle them, a decent respect to the "
      b"opinions of mankind requires that they should declare the causes which impel "
      b"them to the separation.")
CT = rk_xor(PT, KEY)
print("\nciphertext length:", len(CT), "first 12 bytes:", CT[:12].hex())

WEIGHTS = {' ':13,'e':12,'t':9,'a':8,'o':8,'i':7,'n':7,'s':6,'h':6,'r':6,'d':4,'l':4,'u':3}
def score(b: bytes) -> float:
    s = 0.0
    for x in b:
        s += -20 if (x < 32 or x > 126) else WEIGHTS.get(chr(x).lower(), 0)
    return s

def ranked(col: bytes):
    return sorted(((score(bytes(c ^ k for c in col)), k) for k in range(256)), reverse=True)

r = ranked(CT)
print("one byte on whole ciphertext, top 3:", [(round(s), hex(k)) for s, k in r[:3]])
print("best candidate reads:", bytes(c ^ r[0][1] for c in CT)[:40])
```

The `WEIGHTS` numbers are rough values I chose by hand for common English letters. They are not a published frequency table. Any reasonable scorer from the last unit works here.

**Observed output (this session):**

```
ciphertext length: 406 first 12 bytes: 1e2b2027632c276331212665
one byte on whole ciphertext, top 3: [(1618, '0x43'), (1616, '0x45'), (1489, '0x49')]
best candidate reads: b']hcd od rbe&Iosxsc*o`*hsgah*eponry,&ct&h'
```

The hypothesis is dead: the best single byte yields garbage. There is one more clue. In that garbage, the characters at indices 1, 4 and 7 (`h`, space, space) are correct, so key byte `0x43` decodes only every third position. [Inference] This is why the top three scorers are exactly `C`, `E` and `I`: each one is the right key byte for one column and wrong for the other two.

#### Step 3: the column attack, worked

Take column 0 of the ten-byte example: bytes `1e 21 2d 21`.

1. All four were XORed with `I` = `0x49` (index remainder 0).
2. Try the right key byte: `0x1e^0x49 = 0x57` (`W`), `0x21^0x49 = 0x68` (`h`), `0x2d^0x49 = 0x64` (`d`), `0x21^0x49 = 0x68` (`h`).
3. Those are exactly the plaintext bytes at indices 0, 3, 6, 9 of `We hold th`.

The code is the same idea at scale: slice into columns, search each, join.

```python
K = 3
cols = [CT[j::K] for j in range(K)]
print("column sizes:", [len(c) for c in cols])
key = bytearray()
for j, col in enumerate(cols):
    rk = ranked(col)
    print("column", j, "top 3:", [(round(s), hex(k)) for s, k in rk[:3]])
    key.append(rk[0][1])
print("recovered key:", bytes(key))
print("plaintext starts:", rk_xor(CT, bytes(key))[:60])
assert rk_xor(CT, bytes(key)) == PT
print("whole-key tries:", 256**K, " column tries:", K * 256)
```

**Observed output (this session):**

```
column sizes: [136, 135, 135]
column 0 top 3: [(986, '0x49'), (486, '0x48'), (448, '0x4e')]
column 1 top 3: [(993, '0x43'), (478, '0x6'), (455, '0x42')]
column 2 top 3: [(1064, '0x45'), (530, '0x0'), (507, '0x44')]
recovered key: b'ICE'
plaintext starts: b'When in the Course of human events, it becomes necessary for'
whole-key tries: 16777216  column tries: 768
```

Two things to notice. The column sizes 136/135/135 match your entry prediction. In each column the winner scores about twice the runner-up (for example 986 versus 486). [Inference] That roughly 2× gap is a reasonable "clearly ahead" check, but it comes from this one run and I have not tested it on other texts or key lengths.

> [!question] Faded Step A: finish a column  
> Column 1 of the ten-byte example holds `26 2c 63`. All three were XORed with the same key byte, which your entry prediction identified as `C` = `0x43`. Decode them and write the three plaintext characters.

> [!check]- Answer & Why  
> `0x26^0x43 = 0x65` (`e`), `0x2c^0x43 = 0x6f` (`o`), `0x63^0x43 = 0x20` (space), giving `eo` . These match plaintext indices 1, 4, 7 of `We hold th`. The key byte was shared by all three, so undoing it needs only one XOR per byte. A column of 3 is far too short to *score* reliably, though. [Unverified] I did not measure the minimum column length that works. The run above used columns of 135 bytes.

> [!question] Faded Step B: column sizes  
> A 10-byte ciphertext uses a 4-byte key. Which indices land in each column, and how many bytes does each column hold?

> [!check]- Answer & Why  
> Column 0: indices 0, 4, 8 (3 bytes). Column 1: 1, 5, 9 (3). Column 2: 2, 6 (2). Column 3: 3, 7 (2). Index $i$ goes to column $i \bmod 4$. Sizes differ by at most 1 when the length isn't a multiple of $k$, exactly as 406 split into 136/135/135.

#### Misconception repair

**Hypothesis (killed):** "A longer key forces an exhaustive search over the whole key."

**Evidence against:** The whole-key search for 3 bytes is $256^3 = 16{,}777{,}216$ tries. The column method used $3 \times 256 = 768$. For an 8-byte key the whole-key space is $256^8 = 18{,}446{,}744{,}073{,}709{,}551{,}616$, while columns need only $8 \times 256 = 2048$.

**Why it fails:** The whole-key search treats the key bytes as one tangled unknown. They are independent, because each key byte only ever touches its own column. The cost grows as $k \cdot 256$ (add), not $256^k$ (multiply).

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Part 1 (explain).** In your own words, why can each column be solved without knowing any other key byte? Name the property of the key positions that makes it true.
>
> **Part 2 (transfer).** You receive a 1000-byte ciphertext, and the challenge text says the key is an 8-letter word that repeats. (a) Which key byte covers ciphertext index 999? (b) How big is each column? (c) What is the total number of single-byte tries? (d) Name the observation that would tell you to stop and re-triage.

> [!check]- Answer & Why  
> **Part 1.** Every byte in column $j$ has $i \bmod k = j$, so all of them were XORed with the same key byte, and no other key byte ever touches them. That makes each column an independent single-byte problem, so no key byte needs information from any other.
>
> **Part 2.**  
> (a) $999 \bmod 8 = 7$, so key index 7 (the 8th byte).  
> (b) $1000/8 = 125$ bytes in every column, since 1000 divides evenly.  
> (c) $8 \times 256 = 2048$ tries, versus $256^8 \approx 1.8 \times 10^{19}$ for the whole key.  
> (d) A column whose best score is not clearly ahead of its runner-up, or no readable first line after 30 minutes. Either one suggests the key length is not what you assumed or the columns are too short to score. That is the situation the next unit addresses.

### Retention Anchors

**Core primitives**

- Key position $= i \bmod k$ (index remainder).
- Column $j$ $=$ `ct[j::k]`, the bytes whose index remainder is $j$.
- Solving: run the single-byte 256-key search plus scoring on each column, then join the winners.

**Causal edges**

- Same key byte for every byte in a column $\Rightarrow$ each column is an independent single-byte problem.
- Independence $\Rightarrow$ cost is $k \cdot 256$ rather than $256^k$.
- Single-byte search on the whole ciphertext $\Rightarrow$ only every $k$-th position decodes, so the result is garbage with a regular pattern.

**Boundary conditions**

- You must know $k$. Here it was given, and recovering it is the next unit (ch02.it03).
- Columns need enough bytes to score. 135 worked in this run, and the minimum is not measured here ([Unverified]).
- The scoring weights are hand-picked. If a column's top two scores are close, treat that column as unresolved and re-triage.
